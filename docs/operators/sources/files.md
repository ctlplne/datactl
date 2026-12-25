# Local paths and mounted shares

Connector kind: `files`. It reads files and folders under explicit absolute root paths on the host where the worker runs, including NFS, SMB and NAS volumes that the operating system has mounted. The connector makes no network connection itself and has no network endpoints. It never creates, changes or deletes anything.

## Supported systems

| System | Walk, content, ownership, mode bits | ACLs | Extended attributes |
|---|---|---|---|
| Linux | Yes | POSIX ACLs (`system.posix_acl_access`, default ACLs). NFSv4 and SMB ACLs are detected and not decoded. | Yes, through `O_PATH` and `/proc/self/fd` |
| macOS | Yes | macOS ACLs, read without cgo and without running programs | Yes |
| Other | Does not build a walk; the package compiles and reports that the platform is unsupported | | |

On macOS the ACL is read with the `getattrlistat` system call through `golang.org/x/sys/unix` and decoded from the `kauth_filesec` structure it returns, which is what `acl_get_file` returns. No cgo is needed and no `ls -le` output is parsed. The Linux code is built and vetted for `linux/amd64` and `linux/arm64` but the tests that read real Linux ACLs only run on Linux hosts.

## Roots and the walk

Settings: `roots` (one absolute path per line; roots must not contain each other), `cross_devices`, `max_depth` (default 128), `read_xattrs`, `read_acls`, `checkpoint_every` (default 1000 entries) and `directory_chunk` (default 50,000 names).

- Every directory is opened with `openat` and `O_NOFOLLOW | O_DIRECTORY` relative to its parent. A symbolic link, even one swapped in during the walk, is never followed. The opened handle is compared with the entry that was listed (device and inode); a mismatch is reported as excluded and not entered.
- Symbolic links are recorded as `symlink` objects with their target as an attribute and whether the target stays inside the root. They are not read.
- Sockets, FIFOs and devices are recorded as `special` objects in state `unsupported`. FIFOs are never opened.
- A directory on another device is a mount point and is reported as `excluded` and not entered, unless `cross_devices` is true. A walk into another device also refuses a directory that is already on the current path, so loops cannot occur. `max_depth` bounds everything else.
- Hard links are detected by device and inode. The first path in walk order is reported; later paths to the same inode are not reported again (`hard_links` on the object holds the link count). Tracking is capped at about a million linked inodes in one pass; beyond that duplicates have the same stable ID and merge in the inventory.
- Hidden files and system directories follow the scope patterns only. Scope patterns match the absolute path without the leading slash, for example `Users/alice/**` or `**/.git/**`.
- Directory names are read in sorted order. A directory with more names than `directory_chunk` is read again for each chunk, so memory stays bounded and the order is stable. The resume point is the path of the last reported entry; a resumed walk repeats at most the ancestors of that entry.
- Directories that cannot be listed are reported as `denied`, never as empty.
- Which folders a source may name is up to the operator of the server; see [files, folders and the identity of the server](../secrets.md#files-folders-and-the-identity-of-the-server). The files of datactl itself (by device and inode) and views of the running system such as `/proc`, `/sys` and `/dev` on macOS are `excluded` and can never be opened.

## Identity and revision

The stable ID is `files:<device>:<inode>` plus the creation time in nanoseconds where the file system keeps one (APFS, ext4, xfs, btrfs; not NFS). A rename keeps the ID and changes `Path`. The revision is `s<size>.m<mtime>.c<ctime>` in nanoseconds. Device numbers can change when a volume is remounted or after a reboot; the next listing then reports the files as new.

## Protection and attributes

`Protection`: `mode`, `permissions` (as `ls -l`), `acl` (the ACL text, `none`, or `unknown: …`), `setuid`, `setgid`, `sticky`, `fs_type`. `Attributes`: `uid`, `gid`, `group`, `hard_links`, `link_target`, `xattrs` (names), `quarantine` (flags and downloading application of `com.apple.quarantine`) and `label.<name>` for attributes whose name contains `label` or `classification`. Values of other extended attributes are not recorded because they can hold file names, URLs or free text. Owner names come from the operating system's user database and fall back to `uid:<n>`.

## Reading content

`OpenObject` opens the path component by component with `O_NOFOLLOW`, checks that the handle is a regular file with the listed device and inode, refuses a file whose revision differs from the listed one, and reads at most `MaxBytes`. At the end of the stream, and when the size limit is reached, it compares size, mtime and ctime with the opened revision and returns `files.ErrChanged` if the file changed. A file that is replaced by a link, or whose parent directory is replaced by a link, returns `files.ErrChanged`. A refused open returns `connector.ErrDenied`. The byte budget paces reads.

## Who can reach a file

`ReadAccess` emits users and groups that appear as owners or in ACLs, the memberships of those users, an `everyone` principal for the other class, and grants per object:

- The owner is judged by the owner bits only, the owning group by the group bits, everyone else by the other bits. An identity that is the owner is not helped by group or other bits; grants for the group and other classes carry `excludes_owner=true`.
- POSIX ACLs apply named users, named groups and the mask. macOS ACL entries are evaluated in order before the mode bits, with deny entries. Identities from a directory service that cannot be resolved locally make the answer `uncertain`.
- Actions: `read` (r), `write` (w), `list` and `write` for directories (r, and w with x), `delete` from the parent directory (w and x, and the sticky bit rule), and `admin` for the owner.
- Search permission (x) of every directory from `/` down to the file is taken into account, including the directories above the root. A class that cannot search the path gets no grant. When the answer depends on a group membership or an ACL that could not be resolved, the grant is reported with `traverse=unknown` or `uncertain_actions`.
- Group membership is read for the users that appear, through the system's user database, and for the groups that appear from `/etc/group` and the primary groups in `/etc/passwd`. On Linux these files list local groups completely. A group of a directory service, and every group on macOS, can have more members than datactl can see; it is then listed as a reader itself and marked "members unknown".

Limits: the superuser and capabilities that override permission bits are not listed; mandatory access control (SELinux, AppArmor, macOS sandbox) is not read; NFSv4 and SMB ACLs are detected and not decoded, and facts that depend on them are marked unknown; share-level permissions of an SMB or NFS export are outside the file system and are not read.

## Permissions to grant

The account that runs the worker needs read and search permission on every directory in scope and read permission on files to be inspected. A POSIX ACL grants this without changing ownership:

```
setfacl -R -m u:datactl:rX /srv/shares/finance
setfacl -R -d -m u:datactl:rX /srv/shares/finance   # for files created later
```

To remove it: `setfacl -R -x u:datactl /srv/shares/finance`. On macOS use `chmod -R +a "datactl allow list,search,read,readattr,readextattr,readsecurity" /path`, and grant Full Disk Access to the worker for protected folders. `Check` reports write access to a root as excess privilege, and whether a mount is read-only.

## Load

A pass makes one `fstatat` per entry, one `openat` and `getattrlistat` or `getxattr` calls for ACLs and extended attributes (turn them off with `read_acls` and `read_xattrs` when only names and sizes matter), and one `getdents` per directory chunk. On network mounts each of these is a round trip. The load budget's request rate limits entries per second (default 50,000) and its byte rate limits content reads. The connector is single-threaded per session.
