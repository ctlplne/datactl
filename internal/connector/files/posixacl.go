package files

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// POSIX ACL tags as stored in the system.posix_acl_access extended attribute.
const (
	aclUserObj  = 0x01
	aclUser     = 0x02
	aclGroupObj = 0x04
	aclGroup    = 0x08
	aclMask     = 0x10
	aclOther    = 0x20
)

// parsePosixACL decodes the xattr format: a version word (2) followed by
// 8-byte entries of tag, permission and id.
func parsePosixACL(b []byte) ([]ace, string, error) {
	if len(b) < 4 || (len(b)-4)%8 != 0 {
		return nil, "", errors.New("POSIX ACL attribute has a bad length")
	}
	if v := binary.LittleEndian.Uint32(b[:4]); v != 2 {
		return nil, "", fmt.Errorf("POSIX ACL attribute has version %d", v)
	}
	var out []ace
	var text []string
	for off := 4; off < len(b); off += 8 {
		tag := binary.LittleEndian.Uint16(b[off:])
		perm := uint32(binary.LittleEndian.Uint16(b[off+2:])) & 7
		id := binary.LittleEndian.Uint32(b[off+4:])
		a := ace{rights: perm}
		switch tag {
		case aclUserObj:
			a.kind = "owner"
		case aclUser:
			a.kind, a.hasID, a.id = "user", true, id
		case aclGroupObj:
			a.kind = "owner_group"
		case aclGroup:
			a.kind, a.hasID, a.id = "group", true, id
		case aclMask:
			a.kind = "mask"
		case aclOther:
			a.kind = "other"
		default:
			return nil, "", fmt.Errorf("POSIX ACL entry has unknown tag %#x", tag)
		}
		out = append(out, a)
		who := a.kind
		if a.hasID {
			who = fmt.Sprintf("%s:%d", a.kind, a.id)
		}
		text = append(text, who+":"+permText(perm))
	}
	return out, strings.Join(text, ","), nil
}

func permText(p uint32) string {
	b := []byte("---")
	if p&4 != 0 {
		b[0] = 'r'
	}
	if p&2 != 0 {
		b[1] = 'w'
	}
	if p&1 != 0 {
		b[2] = 'x'
	}
	return string(b)
}
