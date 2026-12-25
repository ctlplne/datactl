package ldap

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	goldap "github.com/go-ldap/ldap/v3"
)

// This file holds the decoders for the binary and odd-valued attributes of
// Active Directory and the time formats of LDAP. They take bytes or text from
// the network and never panic; every function is fuzzed.

// sidString renders a binary security identifier as "S-1-5-21-...". It
// rejects anything that is not exactly one well-formed SID: revision 1, at
// most 15 sub-authorities, and a length that matches the count.
func sidString(b []byte) (string, error) {
	if len(b) < 8 {
		return "", fmt.Errorf("security identifier is %d bytes, need at least 8", len(b))
	}
	if b[0] != 1 {
		return "", fmt.Errorf("security identifier revision %d is not supported", b[0])
	}
	n := int(b[1])
	if n > 15 {
		return "", fmt.Errorf("security identifier has %d sub-authorities, the maximum is 15", n)
	}
	if len(b) != 8+4*n {
		return "", fmt.Errorf("security identifier length %d does not match %d sub-authorities", len(b), n)
	}
	var auth uint64
	for _, c := range b[2:8] {
		auth = auth<<8 | uint64(c)
	}
	var sb strings.Builder
	sb.WriteString("S-1-")
	sb.WriteString(strconv.FormatUint(auth, 10))
	for i := 0; i < n; i++ {
		sb.WriteByte('-')
		sb.WriteString(strconv.FormatUint(uint64(binary.LittleEndian.Uint32(b[8+4*i:])), 10))
	}
	return sb.String(), nil
}

// sidParts splits a SID string into the domain part (everything but the last
// sub-authority) and the relative identifier.
func sidParts(sid string) (domain string, rid uint32, ok bool) {
	i := strings.LastIndexByte(sid, '-')
	if i < 0 || !strings.HasPrefix(sid, "S-1-") {
		return "", 0, false
	}
	n, err := strconv.ParseUint(sid[i+1:], 10, 32)
	if err != nil {
		return "", 0, false
	}
	return sid[:i], uint32(n), true
}

// guidString renders the 16 bytes of an Active Directory objectGUID. The
// first three fields are little-endian, as Microsoft stores a GUID.
func guidString(b []byte) (string, error) {
	if len(b) != 16 {
		return "", fmt.Errorf("GUID is %d bytes, need 16", len(b))
	}
	var out [36]byte
	hex.Encode(out[0:8], []byte{b[3], b[2], b[1], b[0]})
	out[8] = '-'
	hex.Encode(out[9:13], []byte{b[5], b[4]})
	out[13] = '-'
	hex.Encode(out[14:18], []byte{b[7], b[6]})
	out[18] = '-'
	hex.Encode(out[19:23], b[8:10])
	out[23] = '-'
	hex.Encode(out[24:36], b[10:16])
	return string(out[:]), nil
}

// guidBytes is the inverse of guidString, for filters on objectGUID.
func guidBytes(s string) ([]byte, error) {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return nil, fmt.Errorf("not a GUID")
	}
	raw, err := hex.DecodeString(s[0:8] + s[9:13] + s[14:18] + s[19:23] + s[24:36])
	if err != nil {
		return nil, fmt.Errorf("not a GUID")
	}
	return []byte{raw[3], raw[2], raw[1], raw[0], raw[5], raw[4], raw[7], raw[6], raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15]}, nil
}

// canonicalUUID lower-cases a textual UUID such as entryUUID or nsUniqueId and
// reports false for anything else, so that an unexpected value never becomes
// a principal ID by accident. 389 Directory Server writes nsUniqueId as four
// groups of eight hex digits separated by dashes; both shapes are accepted.
func canonicalUUID(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	switch len(s) {
	case 36:
		if s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
			return "", false
		}
		if _, err := hex.DecodeString(s[0:8] + s[9:13] + s[14:18] + s[19:23] + s[24:36]); err != nil {
			return "", false
		}
		return s, true
	case 35:
		parts := strings.Split(s, "-")
		if len(parts) != 4 {
			return "", false
		}
		for _, p := range parts {
			if len(p) != 8 {
				return "", false
			}
			if _, err := hex.DecodeString(p); err != nil {
				return "", false
			}
		}
		return s, true
	}
	return "", false
}

// Time states of accountExpires and similar 64-bit FILETIME attributes.
const (
	timeUnset   = "unset"   // absent or zero
	timeNever   = "never"   // 0x7FFFFFFFFFFFFFFF or a date beyond year 9999
	timeValid   = "valid"   // a real instant
	timeInvalid = "invalid" // not a number, or negative
)

const (
	filetimeEpochDelta = 11644473600 // seconds between 1601-01-01 and 1970-01-01
	maxFiletime        = int64(0x7FFFFFFFFFFFFFFF)
)

// filetime decodes a Windows FILETIME (100 ns ticks since 1601-01-01 UTC).
//
// accountExpires is the awkward one: absent, 0 and 0x7FFFFFFFFFFFFFFF all
// mean the account never expires, and any value that lands beyond year 9999
// cannot be a real date. pwdLastSet uses 0 for "must change at next logon",
// which callers handle themselves through the returned state.
func filetime(s string) (time.Time, string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, timeUnset
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return time.Time{}, timeInvalid
	}
	switch n {
	case 0:
		return time.Time{}, timeUnset
	case maxFiletime:
		return time.Time{}, timeNever
	}
	sec := n/10_000_000 - filetimeEpochDelta
	t := time.Unix(sec, (n%10_000_000)*100).UTC()
	if t.Year() > 9999 || t.Year() < 1 {
		return time.Time{}, timeNever
	}
	return t, timeValid
}

// generalizedTime parses LDAP GeneralizedTime such as 20260102150405Z,
// 20260102150405.0Z or 20260102150405+0100, and the shortened forms without
// seconds or minutes that RFC 4517 permits.
func generalizedTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if len(s) < 11 || len(s) > 40 {
		return time.Time{}, false
	}
	for _, layout := range []string{"20060102150405Z0700", "200601021504Z0700", "2006010215Z0700"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// formatGeneralized writes the form servers compare in a modifyTimestamp
// filter.
func formatGeneralized(t time.Time) string { return t.UTC().Format("20060102150405") + ".0Z" }

// rangeAttr describes an attribute option such as member;range=0-1499.
type rangeAttr struct {
	base string
	low  int
	high int // -1 when the server wrote "*", the last chunk
}

// parseRangeAttr decodes ranged attribute descriptions. ok is false for
// ordinary attributes and for malformed range options.
func parseRangeAttr(desc string) (r rangeAttr, ok bool) {
	i := strings.IndexByte(desc, ';')
	if i < 0 {
		return r, false
	}
	r.base = desc[:i]
	for _, opt := range strings.Split(desc[i+1:], ";") {
		v, found := cutFold(opt, "range=")
		if !found {
			continue
		}
		lo, hi, found := strings.Cut(v, "-")
		if !found {
			return rangeAttr{}, false
		}
		l, err := strconv.Atoi(lo)
		if err != nil || l < 0 {
			return rangeAttr{}, false
		}
		h := -1
		if hi != "*" {
			if h, err = strconv.Atoi(hi); err != nil || h < l {
				return rangeAttr{}, false
			}
		}
		r.low, r.high = l, h
		return r, true
	}
	return rangeAttr{}, false
}

func cutFold(s, prefix string) (string, bool) {
	if len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix) {
		return s[len(prefix):], true
	}
	return "", false
}

// rangeRequest names the next chunk to ask for.
func rangeRequest(attr string, from int) string { return attr + ";range=" + strconv.Itoa(from) + "-*" }

// userAccountControl bits that matter to access.
const (
	uacAccountDisable       = 0x0002
	uacLockout              = 0x0010
	uacPasswdNotReqd        = 0x0020
	uacNormalAccount        = 0x0200
	uacInterdomainTrust     = 0x0800
	uacWorkstationTrust     = 0x1000
	uacServerTrust          = 0x2000
	uacDontExpirePassword   = 0x10000
	uacSmartcardRequired    = 0x40000
	uacTrustedForDelegation = 0x80000
	uacNotDelegated         = 0x100000
	uacPasswordExpired      = 0x800000
	uacTrustedToAuthForDel  = 0x1000000
)

// parseUint parses a decimal attribute value into an unsigned number.
func parseUint(s string) (uint64, bool) {
	n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 64)
	return n, err == nil
}

// normDN makes a DN comparable. Directories return the same DN in the same
// form for the same entry, so the usual difference is letter case and spacing
// around separators. DNs with escapes go through the full parser; anything the
// parser rejects falls back to ASCII lower-casing, which cannot make two
// different byte strings equal.
func normDN(dn string) string {
	if dn == "" {
		return ""
	}
	if !utf8.ValidString(dn) {
		return asciiLower(dn)
	}
	if strings.ContainsAny(dn, "\\\"+;") {
		if p, err := goldap.ParseDN(dn); err == nil {
			var sb strings.Builder
			for i, rdn := range p.RDNs {
				if i > 0 {
					sb.WriteByte(',')
				}
				for j, a := range rdn.Attributes {
					if j > 0 {
						sb.WriteByte('+')
					}
					sb.WriteString(strings.ToLower(a.Type))
					sb.WriteByte('=')
					sb.WriteString(escapeRDNValue(strings.ToLower(a.Value)))
				}
			}
			return sb.String()
		}
		return asciiLower(dn)
	}
	var sb strings.Builder
	sb.Grow(len(dn))
	lastSep := true
	for i := 0; i < len(dn); i++ {
		c := dn[i]
		if c == ' ' && lastSep {
			continue
		}
		lastSep = c == ',' || c == '='
		sb.WriteByte(c)
	}
	out := sb.String()
	// Spaces before a separator.
	if strings.Contains(out, " ,") || strings.Contains(out, " =") {
		out = strings.NewReplacer(" ,", ",", " =", "=").Replace(out)
	}
	return strings.ToLower(strings.TrimRight(out, " "))
}

func escapeRDNValue(v string) string { return goldap.EscapeDN(v) }

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// dnPath turns a DN into the forward-slash path that scope patterns match:
// domain components first as a dotted name, then each organisational unit from
// the top, for example corp.example.com/Staff/Sales.
func dnPath(dn string) string {
	p, err := goldap.ParseDN(dn)
	if err != nil {
		return ""
	}
	var dc []string
	var rest []string
	for i := len(p.RDNs) - 1; i >= 0; i-- {
		var vals []string
		isDC := false
		for _, a := range p.RDNs[i].Attributes {
			vals = append(vals, a.Value)
			isDC = isDC || strings.EqualFold(a.Type, "dc")
		}
		v := strings.ReplaceAll(strings.Join(vals, "+"), "/", "_")
		if isDC && len(rest) == 0 {
			dc = append(dc, v)
		} else {
			rest = append(rest, v)
		}
	}
	// dc components were collected root first; the dotted name is leaf-first.
	for i, j := 0, len(dc)-1; i < j; i, j = i+1, j-1 {
		dc[i], dc[j] = dc[j], dc[i]
	}
	head := strings.Join(dc, ".")
	if head == "" {
		return strings.Join(rest, "/")
	}
	if len(rest) == 0 {
		return head
	}
	return head + "/" + strings.Join(rest, "/")
}

// rdnValue returns the first value of the leftmost RDN, a human name for an
// entry that has no better one.
func rdnValue(dn string) string {
	p, err := goldap.ParseDN(dn)
	if err != nil || len(p.RDNs) == 0 || len(p.RDNs[0].Attributes) == 0 {
		return ""
	}
	return p.RDNs[0].Attributes[0].Value
}

// dnUnder reports whether dn equals base or sits below it.
func dnUnder(dn, base string) bool {
	d, b := normDN(dn), normDN(base)
	return d == b || strings.HasSuffix(d, ","+b)
}

// validText makes provider text safe to store: invalid UTF-8 is replaced and
// control characters are dropped. The second result says whether anything
// had to change.
func validText(s string) (string, bool) {
	clean := true
	if !utf8.ValidString(s) {
		s, clean = strings.ToValidUTF8(s, "�"), false
	}
	if strings.IndexFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		clean = false
		s = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, s)
	}
	return s, clean
}
