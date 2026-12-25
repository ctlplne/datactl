package files

import "time"

// errUnsupportedPlatform is returned on systems without the openat family.

// File type bits of st_mode. They are the same on every Unix.
const (
	sIFMT   = 0o170000
	sIFDIR  = 0o040000
	sIFREG  = 0o100000
	sIFLNK  = 0o120000
	sIFIFO  = 0o010000
	sIFCHR  = 0o020000
	sIFBLK  = 0o060000
	sIFSOCK = 0o140000
	sISVTX  = 0o001000
)

// statInfo is what the walk needs of a stat call.
type statInfo struct {
	dev, ino, rdev uint64
	mode           uint32 // full st_mode
	nlink          uint64
	uid, gid       uint32
	size           int64
	mtime, ctime   time.Time
	btime          time.Time // zero when the file system does not report creation time
}

func (s statInfo) typ() uint32  { return s.mode & sIFMT }
func (s statInfo) perm() uint32 { return s.mode & 0o7777 }
func (s statInfo) isDir() bool  { return s.typ() == sIFDIR }

// ace is one access control entry in a platform-neutral form. Rights use the
// three classes the model evaluates: 4 read (or list), 2 write (or add), 1
// execute (or search).
type ace struct {
	kind   string // user, group, everyone, owner, owner_group, mask, other, guid
	id     uint32 // uid or gid for user and group
	hasID  bool
	guid   string // for principals that are not local users or groups
	rights uint32
	deny   bool
	flags  string // inheritance flags, as the platform writes them
	raw    uint32 // platform rights bits before reduction
}

// undecoded reports ACLs that exist or could not be read but cannot be
// evaluated here. Access that depends on them is unknown.
func (a *aclInfo) undecoded() bool {
	return a.flavor == "nfs4" || a.flavor == "smb" || a.flavor == "unreadable"
}

// aclInfo is the ACL of one object.
type aclInfo struct {
	flavor  string // posix, macos or nfs4
	entries []ace  // access ACL, in evaluation order
	text    string // readable form kept as an attribute
}
