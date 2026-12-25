package ldap

import (
	"context"
	"strings"
	"sync"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	goldap "github.com/go-ldap/ldap/v3"

	"github.com/ctlplne/datactl/internal/connector"
)

// filterCount compiles a filter and returns how many top-level assertions the
// outermost operator has, so a test can see that a value did not add one.
func filterShape(t *testing.T, f string) (op byte, children int) {
	t.Helper()
	p, err := goldap.CompileFilter(f)
	if err != nil {
		t.Fatalf("filter %q does not compile: %v", f, err)
	}
	return byte(p.Tag), len(p.Children)
}

var hostile = []string{
	"*", "*)(uid=*", "x)(|(objectClass=*", "\\", "\\2a", "a\x00b", "()", "admin)(&(objectClass=*)(userPassword=*", "é\xff",
}

func TestEscapeFilterNeutralisesEveryMetacharacter(t *testing.T) {
	for _, h := range hostile {
		esc := goldap.EscapeFilter(h)
		for _, c := range []string{"(", ")", "*"} {
			if strings.Contains(esc, c) {
				t.Errorf("EscapeFilter(%q) = %q still holds %q", h, esc, c)
			}
		}
		f := "(cn=" + esc + ")"
		if op, n := filterShape(t, f); n != 2 || op != byte(goldap.FilterEqualityMatch) {
			t.Errorf("%q compiled to op %d with %d children", f, op, n)
		}
	}
}

// recordingDir wraps the AD fixture and keeps every filter the connector sent.
func recordingDir(t *testing.T, d *miniDir) (*fakeServer, func() []string) {
	srv := adServer(t, d)
	var mu sync.Mutex
	var filters []string
	h := srv.search
	srv.search = func(r srvSearch) srvReply {
		mu.Lock()
		filters = append(filters, r.filter)
		mu.Unlock()
		return h(r)
	}
	return srv, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), filters...) }
}

func TestBindNameCannotInjectIntoTheSelfLookup(t *testing.T) {
	for _, h := range hostile {
		d, _ := adFixture(t)
		srv, filters := recordingDir(t, d)
		srv.extended = func(string) (int, string, []byte) { return 0, "", nil } // no authzId: the account is looked up
		s, err := openAgainst(t, KindAD, map[string]string{"bind_dn": h}, srv)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = s.Check(context.Background())
		found := false
		for _, f := range filters() {
			if !strings.Contains(f, "userPrincipalName=") {
				continue
			}
			found = true
			if op, n := filterShape(t, f); op != byte(goldap.FilterOr) || n != 3 {
				t.Errorf("bind name %q produced %q: op %d, %d alternatives", h, f, op, n)
			}
			if !strings.Contains(f, "(userPrincipalName="+goldap.EscapeFilter(h)+")") {
				t.Errorf("bind name %q was not escaped in %q", h, f)
			}
		}
		if !found && !strings.Contains(h, "=") {
			t.Errorf("no self lookup was sent for %q", h)
		}
	}
}

func TestGroupDNCannotInjectIntoTheHiddenMemberProbe(t *testing.T) {
	for _, h := range []string{"x)(objectClass=*", "a*b", "p\\)q"} {
		d, _ := adFixture(t)
		d.groups = append(d.groups, srvEntry{dn: "CN=" + h + ",OU=Groups," + adBase, attrs: []srvAttr{attr("objectClass", "top", "group"), battr("objectGUID", mkGUID(t, guidFor(77)))}})
		srv, filters := recordingDir(t, d)
		s, err := openAgainst(t, KindAD, nil, srv)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := collect(t, s, connector.Scope{}); err != nil {
			t.Fatal(err)
		}
		probes := 0
		for _, f := range filters() {
			if strings.HasPrefix(f, "(memberOf=") {
				probes++
				if op, n := filterShape(t, f); op != byte(goldap.FilterEqualityMatch) || n != 2 {
					t.Errorf("the probe for %q became %q (op %d, %d children)", h, f, op, n)
				}
			}
		}
		if probes == 0 {
			t.Errorf("no probe was sent for %q", h)
		}
	}
}

func TestCursorCannotInjectIntoDeltaFilters(t *testing.T) {
	d, _ := adFixture(t)
	d.root.attrs = append(d.root.attrs, attr("invocationId", "x"))
	for _, cur := range []string{
		`{"v":1,"mode":"time","ts":"20260101000000Z)(objectClass=*","bases":["dc=example,dc=org"],"at":"2026-06-01T00:00:00Z"}`,
		`{"v":1,"mode":"time","ts":"20260101000000.0Z","csn":{"001":"20260102150405.123456Z#000000#001#000000)(x=*"},"bases":["dc=example,dc=org"],"at":"2026-06-01T00:00:00Z"}`,
		`{"v":1,"mode":"usn","usn":"1)(objectClass=*","invocation":"00000000-0000-4000-8000-000000000001","bases":[],"at":"2026-06-01T00:00:00Z"}`,
		`{"v":1,"mode":"usn","invocation":"1)(x","bases":[],"at":"2026-06-01T00:00:00Z"}`,
		`{"v":1,"mode":"usn","usn":5,"invocation":"00000000-0000-4000-8000-000000000001","extra":"(x)"}`,
		`not json`, `{"v":2}`, `{"v":1,"mode":"other"}`,
	} {
		if _, err := decodeCursor(cur); err == nil || !strings.Contains(err.Error(), "cursor") {
			t.Errorf("cursor %q accepted: %v", cur, err)
		}
		if _, err := decodeCursor(cur); err != nil && !isExpired(err) {
			t.Errorf("a bad cursor must be ErrCursorExpired: %v", err)
		}
	}
	// A valid cursor yields filters built from numbers and fixed-shape strings.
	f := (&session{}).changedFilter(&deltaCursor{Mode: "usn", USN: 42})
	if f != "(uSNChanged>=42)" {
		t.Errorf("filter = %s", f)
	}
	f = (&session{}).changedFilter(&deltaCursor{Mode: "time", TS: "20260101000000.0Z"})
	if filterOnly(t, f) != 2 {
		t.Errorf("filter = %s", f)
	}
}

func filterOnly(t *testing.T, f string) int {
	_, n := filterShape(t, f)
	return n
}

func isExpired(err error) bool {
	return strings.Contains(err.Error(), connector.ErrCursorExpired.Error())
}

func TestDNsAreNotBuiltFromValues(t *testing.T) {
	// The only DN the connector builds is the Deleted Objects container, from a
	// naming context the server named. A hostile root DSE value stays inside
	// the base field of a search and cannot change its filter.
	d, _ := adFixture(t)
	d.root.attrs = append(d.root.attrs, attr("namingContexts", "CN=Evil)(objectClass=*,"+adBase))
	srv, filters := recordingDir(t, d)
	s, err := openAgainst(t, KindAD, nil, srv)
	if err != nil {
		t.Fatal(err)
	}
	_ = s
	for _, f := range filters() {
		if strings.Contains(f, "Evil") {
			t.Errorf("a root DSE value reached a filter: %s", f)
		}
	}
	_ = ber.TagSequence
}
