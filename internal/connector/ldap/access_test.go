package ldap

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ctlplne/datactl/internal/connector"
)

const adBase = "DC=corp,DC=example,DC=org"

var domSID = []uint32{21, 111, 222, 333}

func guidFor(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }

func sidWith(rid uint32) []byte { return mkSID(5, append(slices.Clone(domSID), rid)...) }

func ldapTime(year int) string {
	return strconv.FormatInt((int64(year-1601)*365*86400+int64((year-1601)/4)*86400)*10_000_000, 10)
}

type adObj struct {
	cn      string
	ou      string
	guid    int
	rid     uint32
	classes []string
	extra   []srvAttr
	members []string
}

func (o adObj) dn() string { return "CN=" + o.cn + ",OU=" + o.ou + "," + adBase }

func (o adObj) entry(t testing.TB) srvEntry {
	e := srvEntry{dn: o.dn(), attrs: []srvAttr{attr("objectClass", o.classes...), battr("objectGUID", mkGUID(t, guidFor(o.guid))), attr("cn", o.cn)}}
	if o.rid != 0 {
		e.attrs = append(e.attrs, battr("objectSid", sidWith(o.rid)))
	}
	e.attrs = append(e.attrs, o.extra...)
	if o.members != nil {
		e.attrs = append(e.attrs, attr("member", o.members...))
	}
	return e
}

func userClasses(more ...string) []string {
	return append([]string{"top", "person", "organizationalPerson", "user"}, more...)
}

// adFixture builds the AD-shaped directory used by several tests.
func adFixture(t testing.TB) (*miniDir, map[string]adObj) {
	t.Helper()
	objs := map[string]adObj{}
	add := func(key string, o adObj) { objs[key] = o }
	add("alice", adObj{cn: "Alice Smith", ou: "Staff", guid: 1, rid: 1105, classes: userClasses(), extra: []srvAttr{
		attr("sAMAccountName", "asmith"), attr("userPrincipalName", "asmith@corp.example.org"), attr("mail", "Alice.Smith@Example.org"), attr("department", "Finance"),
		attr("manager", "CN=Bob Jones,OU=Staff,"+adBase), attr("userAccountControl", "512"), attr("primaryGroupID", "513"), attr("accountExpires", "0"),
		attr("pwdLastSet", ldapTime(2025)), attr("lastLogonTimestamp", ldapTime(2026))}})
	add("bob", adObj{cn: "Bob Jones", ou: "Staff", guid: 2, rid: 1106, classes: userClasses(), extra: []srvAttr{
		attr("sAMAccountName", "bjones"), attr("userAccountControl", "514"), attr("primaryGroupID", "513"), attr("accountExpires", "9223372036854775807"), attr("pwdLastSet", "0")}})
	add("carol", adObj{cn: "Carol Expired", ou: "Staff", guid: 3, rid: 1107, classes: userClasses(), extra: []srvAttr{
		attr("sAMAccountName", "cexpired"), attr("userAccountControl", "66048"), attr("primaryGroupID", "513"), attr("accountExpires", ldapTime(2020))}})
	add("dave", adObj{cn: "Dave Locked", ou: "Staff", guid: 4, rid: 1108, classes: userClasses(), extra: []srvAttr{
		attr("sAMAccountName", "dlocked"), attr("userAccountControl", "512"), attr("primaryGroupID", "513"), attr("msDS-User-Account-Control-Computed", strconv.Itoa(uacLockout))}})
	add("ws", adObj{cn: "WS01", ou: "Computers", guid: 5, rid: 2001, classes: userClasses("computer"), extra: []srvAttr{
		attr("sAMAccountName", "WS01$"), attr("userAccountControl", "4096"), attr("primaryGroupID", "515")}})
	add("gmsa", adObj{cn: "svc-report", ou: "Managed Service Accounts", guid: 6, rid: 2002, classes: userClasses("computer", "msDS-GroupManagedServiceAccount"), extra: []srvAttr{
		attr("sAMAccountName", "svc-report$"), attr("userAccountControl", "4096"), attr("primaryGroupID", "515")}})
	add("svc", adObj{cn: "svc-sql", ou: "Service", guid: 7, rid: 1200, classes: userClasses(), extra: []srvAttr{
		attr("sAMAccountName", "svc-sql"), attr("userAccountControl", "66048"), attr("primaryGroupID", "513"), attr("servicePrincipalName", "MSSQLSvc/db1.corp.example.org:1433", "MSSQLSvc/db1")}})
	add("badtext", adObj{cn: "Bad\xffName", ou: "Staff", guid: 8, rid: 1300, classes: userClasses(), extra: []srvAttr{
		attr("displayName", "Bad\xffName\x00"), attr("sAMAccountName", "bad"), attr("userAccountControl", "512"), attr("primaryGroupID", "513")}})

	add("domusers", adObj{cn: "Domain Users", ou: "Groups", guid: 20, rid: 513, classes: []string{"top", "group"}, extra: []srvAttr{attr("groupType", "-2147483646")}})
	add("domcomp", adObj{cn: "Domain Computers", ou: "Groups", guid: 21, rid: 515, classes: []string{"top", "group"}, extra: []srvAttr{attr("groupType", "-2147483646")}})
	add("admins", adObj{cn: "Domain Admins", ou: "Groups", guid: 22, rid: 512, classes: []string{"top", "group"}, extra: []srvAttr{attr("groupType", "-2147483646"), attr("adminCount", "1")},
		members: []string{objs["alice"].dn()}})
	fsp := "CN=S-1-5-21-999-1-2-500,CN=ForeignSecurityPrincipals," + adBase
	add("hr", adObj{cn: "HR", ou: "Groups", guid: 23, rid: 3001, classes: []string{"top", "group"}, extra: []srvAttr{attr("groupType", "-2147483646")},
		members: []string{objs["alice"].dn(), objs["carol"].dn(), fsp, "CN=Other,OU=Staff,DC=other,DC=example,DC=com", "CN=Gone,OU=Staff," + adBase,
			"CN=Payroll,OU=Groups," + adBase}}) // Payroll contains HR and HR contains Payroll: a cycle
	add("payroll", adObj{cn: "Payroll", ou: "Groups", guid: 24, rid: 3002, classes: []string{"top", "group"}, extra: []srvAttr{attr("groupType", "-2147483646")},
		members: []string{"CN=HR,OU=Groups," + adBase, objs["bob"].dn(), objs["ws"].dn()}})
	big := []string{objs["alice"].dn(), objs["bob"].dn(), objs["carol"].dn(), objs["dave"].dn(), objs["ws"].dn(), objs["gmsa"].dn(), objs["svc"].dn(), objs["badtext"].dn(),
		"CN=Gone,OU=Staff," + adBase}
	add("big", adObj{cn: "Everyone Big", ou: "Groups", guid: 25, rid: 3003, classes: []string{"top", "group"}, extra: []srvAttr{attr("groupType", "-2147483646")}, members: big})

	d := &miniDir{backlinks: map[string]bool{}, root: srvEntry{dn: "", attrs: []srvAttr{
		attr("supportedCapabilities", "1.2.840.113556.1.4.800"), attr("supportedControl", oidPaging, oidShowDel, oidInChain), attr("defaultNamingContext", adBase),
		attr("namingContexts", adBase, "CN=Configuration,"+adBase), attr("configurationNamingContext", "CN=Configuration,"+adBase), attr("highestCommittedUSN", "5000"), attr("domainControllerFunctionality", "7"),
		attr("dsServiceName", "CN=NTDS Settings,CN=DC1,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,"+adBase),
		attr("supportedExtension", oidWhoAmI, oidStartTLS), attr("currentTime", "20260601120000.0Z")}}}
	for _, k := range []string{"alice", "bob", "carol", "dave", "ws", "gmsa", "svc", "badtext"} {
		d.users = append(d.users, objs[k].entry(t))
	}
	for _, k := range []string{"domusers", "domcomp", "admins", "hr", "payroll", "big"} {
		d.groups = append(d.groups, objs[k].entry(t))
	}
	d.foreign = []srvEntry{{dn: fsp, attrs: []srvAttr{attr("objectClass", "top", "foreignSecurityPrincipal"), battr("objectGUID", mkGUID(t, guidFor(30))), battr("objectSid", mkSID(5, 21, 999, 1, 2, 500)), attr("cn", "S-1-5-21-999-1-2-500")}}}
	return d, objs
}

func adServer(t *testing.T, d *miniDir) *fakeServer {
	s := newFakeServer(t)
	s.search = d.handler
	return s
}

func gid(n int) string { return "guid:" + guidFor(n) }

func TestADReadAccess(t *testing.T) {
	d, _ := adFixture(t)
	d.rangeSize = 4 // the 9 members of "Everyone Big" arrive in three ranges
	srv := adServer(t, d)
	s, err := openAgainst(t, KindAD, map[string]string{"page_size": "10"}, srv)
	if err != nil {
		t.Fatal(err)
	}
	c, err := collect(t, s, connector.Scope{})
	if err != nil {
		// Groups with no member attribute are checked against the memberOf
		// back-link; here none points at them, so they are genuinely empty.
		t.Fatalf("every group in this directory can be read completely, got %v", err)
	}
	c.assertPrincipalsFirst(t)

	// Principals: 8 users/computers, 6 groups, 1 FSP, plus unresolved
	// references for the other-domain DN and the dangling DN.
	if len(c.principals) < 15 {
		t.Fatalf("expected at least 15 principals, got %d", len(c.principals))
	}
	alice := c.byName(t, "Alice Smith")
	if alice.Ref.ID != gid(1) || alice.Kind != "user" || alice.Email != "Alice.Smith@Example.org" || alice.Enabled == nil || !*alice.Enabled {
		t.Errorf("alice = %+v", alice)
	}
	for k, want := range map[string]string{"sid": "S-1-5-21-111-222-333-1105", "upn": "asmith@corp.example.org", "login": "asmith", "department": "Finance",
		"identity_class": "human", "account_state": "enabled", "account_expires": "never", "manager": gid(2), "id_source": "objectGUID", "password_never_expires": "false"} {
		if alice.Attributes[k] != want {
			t.Errorf("alice %s = %q, want %q", k, alice.Attributes[k], want)
		}
	}
	if !strings.Contains(alice.Attributes["last_logon_accuracy"], "14 days") {
		t.Error("lastLogonTimestamp must carry its accuracy note")
	}
	bob := c.byName(t, "Bob Jones")
	if bob.Enabled == nil || *bob.Enabled || bob.Attributes["account_state"] != "disabled" || bob.Attributes["password_last_set"] != "must_change_at_next_logon" || bob.Attributes["account_expires"] != "never" {
		t.Errorf("bob = %+v", bob.Attributes)
	}
	carol := c.byName(t, "Carol Expired")
	if carol.Attributes["account_state"] != "expired" || carol.Enabled == nil || *carol.Enabled || carol.Attributes["password_never_expires"] != "true" {
		t.Errorf("carol = %+v", carol.Attributes)
	}
	dave := c.byName(t, "Dave Locked")
	if dave.Attributes["account_state"] != "locked" || dave.Attributes["locked"] != "true" || dave.Enabled == nil || !*dave.Enabled {
		t.Errorf("dave = %+v", dave.Attributes)
	}
	ws := c.byName(t, "WS01")
	if ws.Kind != "service" || ws.Attributes["identity_class"] != "machine" || ws.Attributes["identity_confidence"] != "certain" || !strings.Contains(ws.Attributes["identity_basis"], "objectClass=computer") {
		t.Errorf("computer = %+v", ws.Attributes)
	}
	gm := c.byName(t, "svc-report")
	if gm.Kind != "service" || gm.Attributes["managed_service_account"] != "gmsa" {
		t.Errorf("gMSA = %+v", gm.Attributes)
	}
	svc := c.byName(t, "svc-sql")
	if svc.Kind != "service" || svc.Attributes["identity_class"] != "service" || svc.Attributes["service_principal_names"] != "2" || svc.Attributes["identity_confidence"] != "likely" {
		t.Errorf("SPN account = %+v", svc.Attributes)
	}
	bad := c.principals[gid(8)]
	if bad == nil || !strings.Contains(bad.Attributes["value_issues"], "UTF-8") {
		t.Errorf("invalid UTF-8 must be repaired and flagged: %+v", bad)
	}
	if !utf8.ValidString(bad.Name) || strings.Contains(bad.Name, "\x00") {
		t.Errorf("name not repaired: %q", bad.Name)
	}

	// Memberships.
	hr, payroll, big := gid(23), gid(24), gid(25)
	for _, e := range [][2]string{
		{gid(1), hr}, {gid(3), hr}, {payroll, hr}, {hr, payroll}, {gid(2), payroll}, {gid(5), payroll}, // direct and the HR/Payroll cycle
		{gid(1), gid(22)},                    // Domain Admins
		{gid(1), gid(20)}, {gid(2), gid(20)}, // primary group Domain Users
		{gid(5), gid(21)}, {gid(6), gid(21)}, // computers' primary group
		{gid(1), big}, {gid(8), big}, // first and last of the ranged member list
	} {
		if !c.hasEdge(e[0], e[1]) {
			t.Errorf("missing edge %s > %s", e[0], e[1])
		}
	}
	for _, m := range c.memberships {
		if m.Group == big {
			continue
		}
	}
	nBig := 0
	for _, m := range c.memberships {
		if m.Group == big {
			nBig++
		}
	}
	if nBig != 9 { // 8 resolved members and one dangling reference
		t.Errorf("Everyone Big has %d edges, want 9 (ranges 0-3, 4-7, 8-*)", nBig)
	}
	if d.rangeCalls != 3 { // HR (6 members) needs one, Everyone Big (9) needs two
		t.Errorf("range follow-ups = %d, want 3", d.rangeCalls)
	}
	if p := c.principals[big]; p.Attributes["members_complete"] != "true" || p.Attributes["members_read"] != "9" {
		t.Errorf("a fully read ranged group must be complete: %+v", p.Attributes)
	}
	primary := 0
	for _, m := range c.memberships {
		if m.Attributes["primary_group"] == "true" {
			primary++
		}
	}
	if primary != 8 { // every user and computer
		t.Errorf("primary group edges = %d, want 8", primary)
	}

	// Unresolved references stay visible.
	other := c.principals["dn:cn=other,ou=staff,dc=other,dc=example,dc=com"]
	if other == nil || other.Kind != "external" || other.Attributes["resolution"] != "unresolved" || !c.hasEdge(other.Ref.ID, hr) {
		t.Errorf("a member from another domain must stay visible as an unresolved reference: %+v", other)
	}
	gone := c.principals["dn:cn=gone,ou=staff,dc=corp,dc=example,dc=org"]
	if gone == nil || !c.hasEdge(gone.Ref.ID, big) {
		t.Errorf("a dangling member must stay visible: %+v", gone)
	}
	fsp := c.principals[gid(30)]
	if fsp == nil || fsp.Kind != "external" || fsp.Attributes["sid"] != "S-1-5-21-999-1-2-500" || !c.hasEdge(fsp.Ref.ID, hr) {
		t.Errorf("foreign security principal = %+v", fsp)
	}

	// Groups with no members cannot be verified as empty without a back-link,
	// so they are reported as incomplete unless the probe says otherwise.
	for _, id := range []string{gid(20), gid(21)} {
		if c.principals[id].Attributes["members_complete"] == "unknown" {
			t.Errorf("group %s still unknown after its group pass", id)
		}
	}
	if c.principals[hr].Attributes["members_complete"] != "true" {
		t.Errorf("HR must be complete: %+v", c.principals[hr].Attributes)
	}
}

func TestEmptyGroupWithHiddenMembersIsPartial(t *testing.T) {
	d, _ := adFixture(t)
	// The back-link says Domain Users has members, but the group shows none.
	d.backlinks["CN=Domain Users,OU=Groups,"+adBase] = true
	srv := adServer(t, d)
	s, err := openAgainst(t, KindAD, nil, srv)
	if err != nil {
		t.Fatal(err)
	}
	c, err := collect(t, s, connector.Scope{})
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	du := c.principals[gid(20)]
	if du.Attributes["members_complete"] != "false" || !strings.Contains(du.Attributes["members_incomplete_reason"], "may not read") {
		t.Errorf("Domain Users = %+v", du.Attributes)
	}
	// Domain Computers has no back-link: genuinely empty.
	if c.principals[gid(21)].Attributes["members_complete"] != "true" {
		t.Errorf("Domain Computers = %+v", c.principals[gid(21)].Attributes)
	}
	if len(c.gaps) != 1 || !strings.Contains(c.gaps[gid(20)], "may not read") {
		t.Errorf("gaps = %v", c.gaps)
	}
}

func TestInterruptedRangeIsPartial(t *testing.T) {
	d, _ := adFixture(t)
	d.rangeSize = 4
	d.failRange = true
	srv := adServer(t, d)
	s, err := openAgainst(t, KindAD, nil, srv)
	if err != nil {
		t.Fatal(err)
	}
	c, err := collect(t, s, connector.Scope{})
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(c.gaps[gid(25)], "interrupted after 4 members") {
		t.Fatalf("gaps = %v", c.gaps)
	}
	p := c.principals[gid(25)]
	if p.Attributes["members_complete"] != "false" || !strings.Contains(p.Attributes["members_incomplete_reason"], "interrupted after 4 members") {
		t.Errorf("an interrupted range must be partial with its reason: %+v", p.Attributes)
	}
	if p.Attributes["members_read"] != "4" {
		t.Errorf("members_read = %q", p.Attributes["members_read"])
	}
}

func TestSizeLimitDuringUsersIsReported(t *testing.T) {
	d, _ := adFixture(t)
	d.sizeLimitUsers = 3
	srv := adServer(t, d)
	s, err := openAgainst(t, KindAD, nil, srv)
	if err != nil {
		t.Fatal(err)
	}
	_, err = collect(t, s, connector.Scope{})
	var inc *IncompleteError
	if !errors.As(err, &inc) || !strings.Contains(strings.Join(inc.Reasons, "|"), "size_limit") {
		t.Fatalf("a size limit must surface as an incomplete read with its reason, got %v", err)
	}
}

func TestScopeKeepsExcludedPrincipalsOut(t *testing.T) {
	d, _ := adFixture(t)
	srv := adServer(t, d)
	s, err := openAgainst(t, KindAD, nil, srv)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := collect(t, s, connector.Scope{Exclude: []string{"corp.example.org/Computers/**"}})
	if _, ok := c.principals[gid(5)]; ok {
		t.Error("an excluded computer must not be emitted")
	}
	for _, m := range c.memberships {
		if m.Member == gid(5) {
			t.Errorf("an edge from an excluded principal was emitted: %+v", m)
		}
	}
	if !c.hasEdge(gid(1), gid(23)) {
		t.Error("in-scope edges must remain")
	}
}

func TestCheckADReport(t *testing.T) {
	d, _ := adFixture(t)
	srv := adServer(t, d)
	// The account is a member of Domain Admins: tokenGroups says so.
	base := d.handler
	srv.search = func(r srvSearch) srvReply {
		if r.scope == 0 && strings.EqualFold(r.base, "svc@corp.example.org") || (r.scope == 0 && len(r.attrs) > 0 && r.attrs[0] == "tokenGroups") {
			return srvReply{entries: []srvEntry{{dn: r.base, attrs: []srvAttr{battr("tokenGroups", sidWith(512), mkSID(5, 32, 544), sidWith(513)), attr("adminCount", "1")}}}}
		}
		if strings.Contains(r.filter, "userPrincipalName=") {
			return srvReply{entries: []srvEntry{{dn: "CN=svc,OU=Service," + adBase}}}
		}
		if r.base == "CN=Default Query Policy,CN=Query-Policies,CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,"+adBase {
			return srvReply{code: 50}
		}
		return base(r)
	}
	s, err := openAgainst(t, KindAD, map[string]string{"page_size": "50"}, srv)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := s.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Reachable || !strings.Contains(rep.Product, "Active Directory") || !strings.Contains(rep.Product, "Windows Server 2016") {
		t.Errorf("product = %q", rep.Product)
	}
	if !strings.Contains(rep.Identity, "dn:cn=reader") {
		t.Errorf("identity = %q", rep.Identity)
	}
	joined := strings.Join(rep.Excess, "\n")
	for _, want := range []string{"Domain Admins (RID 512)", "Administrators (S-1-5-32-544)"} {
		if !strings.Contains(joined, want) {
			t.Errorf("excess lacks %q: %v", want, rep.Excess)
		}
	}
	if strings.Contains(joined, "RID 513") {
		t.Error("Domain Users is not a privileged group")
	}
	if !strings.Contains(strings.Join(rep.Warnings, "\n"), "clear text") {
		t.Errorf("clear text must be a warning: %v", rep.Warnings)
	}
	if !strings.Contains(rep.ReadProof, "returned") || rep.Properties["delta_mode"] != "uSNChanged" || rep.Properties["paged_results"] != "true" {
		t.Errorf("proof %q props %v", rep.ReadProof, rep.Properties)
	}
	if !strings.Contains(strings.Join(rep.Missing, "\n"), "query policy") {
		t.Errorf("an unreadable query policy must be reported: %v", rep.Missing)
	}
	if fmt.Sprint(rep) == "" || strings.Contains(fmt.Sprint(rep), testPassword) {
		t.Error("the report must never contain the password")
	}
}

func TestCheckWarnsWhenIDsFallBackToTheDN(t *testing.T) {
	d, _ := adFixture(t)
	d.users = append(d.users, srvEntry{dn: "CN=Bare,OU=Staff," + adBase, attrs: []srvAttr{attr("objectClass", "user")}})
	srv := adServer(t, d)
	s, err := openAgainst(t, KindAD, nil, srv)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := s.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(rep.Warnings, "|"), "their ID is their DN") {
		t.Errorf("warnings = %v", rep.Warnings)
	}
}
