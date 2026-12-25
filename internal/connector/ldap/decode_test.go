package ldap

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// mkSID builds a binary security identifier at run time.
func mkSID(auth uint64, subs ...uint32) []byte {
	b := []byte{1, byte(len(subs))}
	for i := 5; i >= 0; i-- {
		b = append(b, byte(auth>>(8*i)))
	}
	for _, s := range subs {
		b = binary.LittleEndian.AppendUint32(b, s)
	}
	return b
}

// mkGUID builds the mixed-endian bytes AD stores for a textual GUID.
func mkGUID(t testing.TB, s string) []byte {
	t.Helper()
	b, err := guidBytes(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSIDDecoding(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
		want string
		bad  bool
	}{
		{"domain user", mkSID(5, 21, 1004336348, 1177238915, 682003330, 1001), "S-1-5-21-1004336348-1177238915-682003330-1001", false},
		{"builtin administrators", mkSID(5, 32, 544), "S-1-5-32-544", false},
		{"everyone", mkSID(1, 0), "S-1-1-0", false},
		{"no sub-authorities", mkSID(5), "S-1-5", false},
		{"high identifier authority", mkSID(0x010203040506, 1), "S-1-1108152157446-1", false},
		{"max sub-authority value", mkSID(5, 0xFFFFFFFF), "S-1-5-4294967295", false},
		{"truncated", mkSID(5, 21, 1)[:10], "", true},
		{"too long", append(mkSID(5, 21), 0), "", true},
		{"wrong revision", append([]byte{2}, mkSID(5, 1)[1:]...), "", true},
		{"sixteen sub-authorities", append([]byte{1, 16, 0, 0, 0, 0, 0, 5}, make([]byte, 64)...), "", true},
		{"empty", nil, "", true},
	}
	for _, c := range cases {
		got, err := sidString(c.in)
		if (err != nil) != c.bad || got != c.want {
			t.Errorf("%s: got %q, %v; want %q (bad=%v)", c.name, got, err, c.want, c.bad)
		}
	}
	dom, rid, ok := sidParts("S-1-5-21-1-2-3-513")
	if !ok || dom != "S-1-5-21-1-2-3" || rid != 513 {
		t.Errorf("sidParts = %q %d %v", dom, rid, ok)
	}
	if _, _, ok := sidParts("S-1-5-21-1-2-x"); ok {
		t.Error("a non-numeric RID must not parse")
	}
}

func TestGUIDDecoding(t *testing.T) {
	// The text is the canonical form; the bytes are what AD returns, with the
	// first three fields little-endian.
	const text = "6f9619ff-8b86-d011-b42d-00c04fc964ff"
	raw := mkGUID(t, text)
	if raw[0] != 0xff || raw[3] != 0x6f || raw[4] != 0x86 || raw[5] != 0x8b || raw[8] != 0xb4 {
		t.Fatalf("mixed-endian encoding is wrong: % x", raw)
	}
	got, err := guidString(raw)
	if err != nil || got != text {
		t.Fatalf("guidString = %q, %v", got, err)
	}
	if _, err := guidString(raw[:15]); err == nil {
		t.Error("a 15 byte GUID must be rejected")
	}
	for _, bad := range []string{"", "6f9619ff8b86d011b42d00c04fc964ff", "zz9619ff-8b86-d011-b42d-00c04fc964ff", text + "0"} {
		if _, err := guidBytes(bad); err == nil {
			t.Errorf("guidBytes(%q) must fail", bad)
		}
	}
	if u, ok := canonicalUUID("A7B1C2D3-0000-4000-8000-0123456789AB"); !ok || u != "a7b1c2d3-0000-4000-8000-0123456789ab" {
		t.Errorf("canonicalUUID = %q %v", u, ok)
	}
	if u, ok := canonicalUUID("11111111-22222222-33333333-44444444"); !ok || u == "" {
		t.Errorf("389 style identifier rejected: %q %v", u, ok)
	}
	if _, ok := canonicalUUID("not-a-uuid"); ok {
		t.Error("garbage accepted as UUID")
	}
}

func TestFiletimeValues(t *testing.T) {
	// 2030-01-01T00:00:00Z as FILETIME.
	want := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	ticks := (want.Unix() + filetimeEpochDelta) * 10_000_000
	cases := []struct {
		in    string
		state string
		at    time.Time
	}{
		{"", timeUnset, time.Time{}},
		{"0", timeUnset, time.Time{}},
		{"9223372036854775807", timeNever, time.Time{}},
		{"9223372036854775806", timeNever, time.Time{}}, // beyond year 9999
		{"-1", timeInvalid, time.Time{}},
		{"12 3", timeInvalid, time.Time{}},
		{"abc", timeInvalid, time.Time{}},
		{"99999999999999999999", timeInvalid, time.Time{}},
		{formatInt(ticks), timeValid, want},
		{"1", timeValid, time.Date(1601, 1, 1, 0, 0, 0, 100, time.UTC)},
	}
	for _, c := range cases {
		at, st := filetime(c.in)
		if st != c.state || !at.Equal(c.at) {
			t.Errorf("filetime(%q) = %v %s, want %v %s", c.in, at, st, c.at, c.state)
		}
	}
}

func formatInt(n int64) string {
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func TestGeneralizedTime(t *testing.T) {
	for in, want := range map[string]time.Time{
		"20260102150405Z":        time.Date(2026, 1, 2, 15, 4, 5, 0, time.UTC),
		"20260102150405.0Z":      time.Date(2026, 1, 2, 15, 4, 5, 0, time.UTC),
		"20260102150405.123456Z": time.Date(2026, 1, 2, 15, 4, 5, 123456000, time.UTC),
		"20260102150405+0100":    time.Date(2026, 1, 2, 14, 4, 5, 0, time.UTC),
		"202601021504Z":          time.Date(2026, 1, 2, 15, 4, 0, 0, time.UTC),
		"000001010000Z":          {},
	} {
		got, ok := generalizedTime(in)
		if want.IsZero() {
			// year 0 is accepted by the parser; callers treat Year()<=1 as the permanent marker
			if ok && got.Year() > 1 {
				t.Errorf("%q = %v", in, got)
			}
			continue
		}
		if !ok || !got.Equal(want) {
			t.Errorf("generalizedTime(%q) = %v %v, want %v", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", "yesterday", "2026", "20261302150405Z", strings.Repeat("9", 50)} {
		if _, ok := generalizedTime(bad); ok {
			t.Errorf("%q must not parse", bad)
		}
	}
}

func TestRangeAttribute(t *testing.T) {
	cases := []struct {
		in   string
		want rangeAttr
		ok   bool
	}{
		{"member;range=0-1499", rangeAttr{"member", 0, 1499}, true},
		{"member;range=1500-*", rangeAttr{"member", 1500, -1}, true},
		{"member;Range=3000-4499", rangeAttr{"member", 3000, 4499}, true},
		{"member;binary;range=0-9", rangeAttr{"member", 0, 9}, true},
		{"member", rangeAttr{}, false},
		{"member;range=5", rangeAttr{}, false},
		{"member;range=a-b", rangeAttr{}, false},
		{"member;range=10-5", rangeAttr{}, false},
		{"member;range=-1-5", rangeAttr{}, false},
		{"member;lang-en", rangeAttr{}, false},
	}
	for _, c := range cases {
		got, ok := parseRangeAttr(c.in)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("parseRangeAttr(%q) = %+v %v, want %+v %v", c.in, got, ok, c.want, c.ok)
		}
	}
	if rangeRequest("member", 1500) != "member;range=1500-*" {
		t.Error("range request text")
	}
}

func TestDNHandling(t *testing.T) {
	same := [][2]string{
		{"CN=Alice Smith,OU=Staff,DC=Corp,DC=Example,DC=Org", "cn=alice smith, ou=staff, dc=corp, dc=example, dc=org"},
		{"cn=a\\,b,dc=x", "CN=A\\2cB,DC=X"},
	}
	for _, p := range same {
		if normDN(p[0]) != normDN(p[1]) {
			t.Errorf("normDN differs: %q vs %q", normDN(p[0]), normDN(p[1]))
		}
	}
	if normDN("cn=a,dc=x") == normDN("cn=b,dc=x") {
		t.Error("different DNs normalised equal")
	}
	// Invalid UTF-8 must not make two different DNs equal.
	if normDN("cn=\xff,dc=x") == normDN("cn=\xfe,dc=x") {
		t.Error("invalid bytes collapsed")
	}
	if got := dnPath("CN=Sam,OU=Sales,OU=Staff,DC=corp,DC=example,DC=org"); got != "corp.example.org/Staff/Sales/Sam" {
		t.Errorf("dnPath = %q", got)
	}
	if !dnUnder("cn=a,ou=x,dc=y", "OU=X, DC=Y") || dnUnder("cn=a,ou=x,dc=y", "ou=z,dc=y") {
		t.Error("dnUnder")
	}
	if rdnValue("cn=Alice\\, B,dc=x") != "Alice, B" {
		t.Errorf("rdnValue = %q", rdnValue("cn=Alice\\, B,dc=x"))
	}
}

func TestValidText(t *testing.T) {
	got, clean := validText("ok")
	if got != "ok" || !clean {
		t.Fatal("plain text changed")
	}
	got, clean = validText("a\xffb\x00c\x07")
	if clean || !utf8.ValidString(got) || strings.ContainsAny(got, "\x00\x07") {
		t.Fatalf("not repaired: %q", got)
	}
}

func FuzzDecoders(f *testing.F) {
	f.Add([]byte{1, 1, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0}, "member;range=0-1499", "132000000000000000", "20260102150405.0Z")
	f.Add(mkSID(5, 21, 1, 2, 3, 500), "member;range=1500-*", "9223372036854775807", "202601021504+0100")
	f.Add([]byte{}, ";;;", "-9223372036854775808", "Z")
	f.Fuzz(func(t *testing.T, b []byte, attr, ft, gt string) {
		if s, err := sidString(b); err == nil {
			if !strings.HasPrefix(s, "S-1-") {
				t.Fatalf("sidString(% x) = %q", b, s)
			}
			if _, _, ok := sidParts(s); !ok && len(b) > 8 {
				t.Fatalf("a valid SID %q did not split", s)
			}
		}
		if g, err := guidString(b); err == nil {
			back, err := guidBytes(g)
			if err != nil || string(back) != string(b) {
				t.Fatalf("guid round trip failed for % x", b)
			}
		}
		if r, ok := parseRangeAttr(attr); ok && r.low < 0 {
			t.Fatalf("negative range start from %q", attr)
		}
		if at, st := filetime(ft); st == timeValid && (at.Year() < 1601 || at.Year() > 9999) {
			t.Fatalf("filetime(%q) = %v", ft, at)
		}
		if at, ok := generalizedTime(gt); ok && at.Location() != time.UTC {
			t.Fatalf("generalizedTime(%q) not UTC", gt)
		}
		_ = normDN(attr)
		_ = dnPath(attr)
		validText(attr)
		canonicalUUID(attr)
	})
}
