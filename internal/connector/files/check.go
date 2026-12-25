package files

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

var networkFS = map[string]bool{"nfs": true, "nfs4": true, "smbfs": true, "cifs": true, "smb2": true, "afpfs": true, "webdav": true, "autofs": true, "fuse.sshfs": true, "ceph": true, "9p": true, "v9fs": true, "glusterfs": true, "lustre": true, "gpfs": true}

// Check opens every root, lists one entry and reports who the process is.
func (s *session) Check(ctx context.Context) (connector.CheckReport, error) {
	uid, gid := os.Getuid(), os.Getgid()
	rep := connector.CheckReport{
		Reachable: true, Product: "local file system",
		Identity:   fmt.Sprintf("uid=%d(%s) gid=%d(%s)", uid, s.dir.userName(uint32(uid)), gid, s.dir.groupName(uint32(gid))),
		ReadProof:  "open(root, O_DIRECTORY), getdents of the first entries, fstatat on the first entry, fstatfs on the root",
		Properties: map[string]string{},
	}
	if gs, err := os.Getgroups(); err == nil {
		var names []string
		for _, g := range gs {
			n := s.dir.groupName(uint32(g))
			if n == "" {
				n = strconv.Itoa(g)
			}
			names = append(names, n)
		}
		rep.Properties["groups"] = strings.Join(names, ",")
	}
	network := false
	for _, root := range s.set.roots {
		prop := "root." + root
		fd, err := openRootDir(root)
		if err != nil {
			rep.Missing = append(rep.Missing, fmt.Sprintf("root %s: cannot be opened (%s)", root, reasonOf(err)))
			rep.Properties[prop] = "not readable: " + reasonOf(err)
			if isNotExist(err) {
				rep.Reachable = false
			}
			continue
		}
		names, _, lerr := readSorted(fd, "", true, 1)
		typ, ro, _ := fsTypeOf(fd)
		st, _ := statFd(fd)
		if err := s.allowed(fd, st); err != nil {
			closeFD(fd)
			rep.Missing = append(rep.Missing, fmt.Sprintf("root %s: %s", root, reasonOf(err)))
			rep.Properties[prop] = "not read: " + reasonOf(err)
			continue
		}
		closeFD(fd)
		detail := "fs=" + typ
		switch {
		case lerr != nil:
			rep.Missing = append(rep.Missing, fmt.Sprintf("root %s: cannot be listed (%s)", root, reasonOf(lerr)))
			detail += "; not listable"
		case len(names) == 0:
			detail += "; listable; empty"
		default:
			if fd2, err := openRootDir(root); err == nil {
				if _, serr := statAt(fd2, names[0]); serr != nil {
					rep.Missing = append(rep.Missing, fmt.Sprintf("root %s: entries are listed but cannot be examined (%s)", root, reasonOf(serr)))
				}
				closeFD(fd2)
			}
			detail += "; listable"
		}
		if ro {
			detail += "; mounted read-only"
		} else if writable(root) {
			detail += "; writable by this account"
			rep.Excess = append(rep.Excess, fmt.Sprintf("write access to %s: this account can create and delete entries there; a read-only mount or a group without write removes it", root))
		}
		if st.dev != 0 {
			detail += fmt.Sprintf("; device %d", st.dev)
		}
		rep.Properties[prop] = detail
		if networkFS[typ] {
			network = true
		}
	}
	switch {
	case network:
		rep.Properties["transport_security"] = "network file system: protection in transit (Kerberos privacy for NFS, SMB signing and encryption) is set by the operating system mount and is not visible to this connector"
	default:
		rep.Properties["transport_security"] = "not applicable: local file systems"
	}
	return rep, nil
}
