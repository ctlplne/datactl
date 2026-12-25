// Package ids creates and formats identifiers. Storage uses UUIDv7 so that
// indexes stay local in time. APIs show a type prefix and base32 text, for
// example "src_01kd9v5s3ye4z8x0qf3m2c7h1a", which makes a pasted ID
// self-describing and a mix-up between types an error.
package ids

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// UUID is a 128-bit identifier.
type UUID [16]byte

// Nil is the zero identifier.
var Nil UUID

var (
	mu     sync.Mutex
	lastMs int64
	seq    uint16
)

// New returns a UUIDv7. Values created by one process increase strictly, which
// keeps page order stable for records created in the same millisecond.
func New() UUID {
	var u UUID
	if _, err := rand.Read(u[:]); err != nil {
		panic("ids: system random source failed: " + err.Error())
	}
	mu.Lock()
	ms := time.Now().UnixMilli()
	if ms <= lastMs {
		ms = lastMs
		seq++
		if seq > 0x0fff {
			ms++
			seq = 0
		}
	} else {
		seq = binary.BigEndian.Uint16(u[6:8]) & 0x01ff
	}
	lastMs = ms
	s := seq
	mu.Unlock()
	u[0], u[1], u[2] = byte(ms>>40), byte(ms>>32), byte(ms>>24)
	u[3], u[4], u[5] = byte(ms>>16), byte(ms>>8), byte(ms)
	u[6] = 0x70 | byte(s>>8)
	u[7] = byte(s)
	u[8] = 0x80 | u[8]&0x3f
	return u
}

// IsNil reports whether the identifier is unset.
func (u UUID) IsNil() bool { return u == Nil }

// Time returns the creation time embedded in a version 7 identifier.
func (u UUID) Time() time.Time {
	ms := int64(u[0])<<40 | int64(u[1])<<32 | int64(u[2])<<24 | int64(u[3])<<16 | int64(u[4])<<8 | int64(u[5])
	return time.UnixMilli(ms).UTC()
}

// String returns the canonical hyphenated form.
func (u UUID) String() string {
	var b [36]byte
	hex.Encode(b[0:8], u[0:4])
	b[8] = '-'
	hex.Encode(b[9:13], u[4:6])
	b[13] = '-'
	hex.Encode(b[14:18], u[6:8])
	b[18] = '-'
	hex.Encode(b[19:23], u[8:10])
	b[23] = '-'
	hex.Encode(b[24:], u[10:])
	return string(b[:])
}

// ParseUUID accepts the canonical hyphenated form.
func ParseUUID(s string) (UUID, error) {
	var u UUID
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return u, errors.New("ids: not a UUID")
	}
	h := strings.ReplaceAll(s, "-", "")
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 16 {
		return u, errors.New("ids: not a UUID")
	}
	copy(u[:], b)
	return u, nil
}

const alphabet = "0123456789abcdefghjkmnpqrstvwxyz" // Crockford base32

var decodeTable = func() (t [256]int8) {
	for i := range t {
		t[i] = -1
	}
	for i, c := range alphabet {
		t[c] = int8(i)
	}
	return t
}()

// Format renders an identifier with its type prefix.
func Format(prefix string, u UUID) string {
	var out [26]byte
	hi := binary.BigEndian.Uint64(u[:8])
	lo := binary.BigEndian.Uint64(u[8:])
	for i := 25; i >= 0; i-- {
		out[i] = alphabet[lo&31]
		lo = lo>>5 | hi<<59
		hi >>= 5
	}
	return prefix + "_" + string(out[:])
}

// ErrInvalid means the text is not an identifier of the expected type.
var ErrInvalid = errors.New("ids: invalid identifier")

// Parse reads an identifier and checks its type prefix.
func Parse(prefix, s string) (UUID, error) {
	var u UUID
	body, ok := strings.CutPrefix(s, prefix+"_")
	if !ok || len(body) != 26 || body[0] > '7' {
		return u, fmt.Errorf("%w: expected %s_…", ErrInvalid, prefix)
	}
	var hi, lo uint64
	for i := 0; i < 26; i++ {
		v := decodeTable[body[i]]
		if v < 0 {
			return u, fmt.Errorf("%w: expected %s_…", ErrInvalid, prefix)
		}
		hi = hi<<5 | lo>>59
		lo = lo<<5 | uint64(v)
	}
	binary.BigEndian.PutUint64(u[:8], hi)
	binary.BigEndian.PutUint64(u[8:], lo)
	return u, nil
}

// Prefix returns the type prefix of a formatted identifier.
func Prefix(s string) string {
	p, _, ok := strings.Cut(s, "_")
	if !ok {
		return ""
	}
	return p
}
