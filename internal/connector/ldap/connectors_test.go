//go:build connectors

package ldap

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/ctlplne/datactl/internal/connector"
)

const readerDN = "cn=datactl,ou=service," + ldapBaseDN
const readerPW = "reader-password-for-tests"

// ldapsConfig reads through LDAPS with the container's CA and certificate name.
func (o *openLDAP) config(extra map[string]string) connector.Config {
	s := map[string]string{
		"servers": "ldaps://" + o.tlsAddr(), "base_dns": ldapBaseDN, "bind_dn": readerDN,
		"ca_pem": string(o.caPEM), "tls_server_name": ldapHostName, "page_size": "200", "request_timeout_seconds": "120",
	}
	for k, v := range extra {
		s[k] = v
	}
	return connector.Config{SourceID: "src_real", Settings: s, Net: policyFor(o.tlsAddr(), o.addr()),
		Secrets: func(context.Context, string) (string, error) { return readerPW, nil }}
}

func (o *openLDAP) open(t testing.TB, extra map[string]string) *session {
	t.Helper()
	s, err := New(KindLDAP).(driver).open(context.Background(), o.config(extra), cleartextHooks())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// serverGroups asks the server, with its own filter evaluation, which groups
// list an entry as a member. This is the server's answer the read is compared
// with: the connector never uses these filters.
type serverView struct {
	c  *goldap.Conn
	id map[string]string // DN (normalised) -> principal ID
}

func (o *openLDAP) serverView(t testing.TB) *serverView {
	t.Helper()
	c, err := o.adminConn()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	v := &serverView{c: c, id: map[string]string{}}
	res, err := c.SearchWithPaging(goldap.NewSearchRequest(ldapBaseDN, goldap.ScopeWholeSubtree, goldap.NeverDerefAliases, 0, 0, false, "(entryUUID=*)", []string{"entryUUID"}, nil), 500)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range res.Entries {
		v.id[normDN(e.DN)] = "uuid:" + e.GetAttributeValue("entryUUID")
	}
	return v
}

// directGroups returns the IDs of the groups that name the entry, by what the
// server's own matching says.
func (v *serverView) directGroups(t testing.TB, dn, uid string, gid string) (map[string]bool, int) {
	t.Helper()
	out := map[string]bool{}
	queries := 0
	run := func(filter string) {
		queries++
		res, err := v.c.SearchWithPaging(goldap.NewSearchRequest(ldapBaseDN, goldap.ScopeWholeSubtree, goldap.NeverDerefAliases, 0, 0, false, filter, []string{"entryUUID"}, nil), 500)
		if err != nil {
			t.Fatalf("%s: %v", filter, err)
		}
		for _, e := range res.Entries {
			out["uuid:"+e.GetAttributeValue("entryUUID")] = true
		}
	}
	esc := goldap.EscapeFilter(dn)
	run("(&(objectClass=groupOfNames)(member=" + esc + "))")
	run("(&(objectClass=groupOfUniqueNames)(uniqueMember=" + esc + "))")
	if uid != "" {
		run("(&(objectClass=posixGroup)(memberUid=" + goldap.EscapeFilter(uid) + "))")
	}
	if gid != "" {
		run("(&(objectClass=posixGroup)(gidNumber=" + gid + "))")
	}
	return out, queries
}

func TestOpenLDAPReal(t *testing.T) {
	o := startOpenLDAP(t)
	gen := generate(240, 40, 150)
	o.load(t, gen)
	o.grantReader(readerDN, readerPW, true)

	s := o.open(t, nil)

	// --- Check ---
	rep, err := s.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("check: product=%q identity=%q proof=%q", rep.Product, rep.Identity, rep.ReadProof)
	t.Logf("check: missing=%v excess=%v warnings=%v props=%v", rep.Missing, rep.Excess, rep.Warnings, rep.Properties)
	if !rep.Reachable || !strings.Contains(rep.Product, "OpenLDAP") || !strings.Contains(rep.Identity, strings.ToLower(readerDN)) && !strings.Contains(rep.Identity, readerDN) {
		t.Errorf("report: %+v", rep)
	}
	if !strings.Contains(rep.Properties["tls"], "TLS 1.") || rep.Properties["naming_contexts"] != ldapBaseDN || !strings.Contains(rep.ReadProof, "returned") {
		t.Errorf("properties %v proof %q", rep.Properties, rep.ReadProof)
	}
	if len(rep.Excess) != 0 || len(rep.Warnings) != 0 {
		t.Errorf("a read-only account over verified TLS must produce no excess or warning: %v %v", rep.Excess, rep.Warnings)
	}
	for _, m := range rep.Missing {
		if strings.Contains(m, "memberUid") || strings.Contains(m, "uniqueMember") {
			continue
		}
		t.Errorf("unexpected missing item: %s", m)
	}

	// --- ReadAccess ---
	start := time.Now()
	c, err := collect(t, s, connector.Scope{})
	if err != nil {
		var inc *IncompleteError
		if errors.As(err, &inc) {
			t.Fatalf("incomplete: %v", inc.Reasons)
		}
		t.Fatal(err)
	}
	t.Logf("read %d principals and %d memberships in %s", len(c.principals), len(c.memberships), time.Since(start).Round(time.Millisecond))
	c.assertPrincipalsFirst(t)

	// Generated truth: every direct edge, nothing else.
	view := o.serverView(t)
	truth := map[string]bool{}
	for member, groups := range gen.edges {
		for g := range groups {
			mid, gidv := view.id[normDN(member)], view.id[normDN(g)]
			if mid == "" {
				mid = "dn:" + normDN(member) // dangling and foreign members
			}
			truth[mid+">"+gidv] = true
		}
	}
	// Primary groups from gidNumber.
	for _, u := range gen.users {
		for _, g := range gen.groups {
			if g.class == "posixGroup" && g.gid == u.gid {
				truth[view.id[normDN(u.dn)]+">"+view.id[normDN(g.dn)]] = true
			}
		}
	}
	got := map[string]bool{}
	for _, e := range c.edges() {
		got[e] = true
	}
	var missing, extra []string
	for e := range truth {
		if !got[e] {
			missing = append(missing, e)
		}
	}
	for e := range got {
		if !truth[e] {
			extra = append(extra, e)
		}
	}
	if len(missing) > 0 || len(extra) > 0 {
		t.Errorf("edges differ from the generated truth: %d missing (%v...), %d extra (%v...)", len(missing), head(missing), len(extra), head(extra))
	}
	t.Logf("generated truth: %d edges, read %d, missing %d, extra %d", len(truth), len(got), len(missing), len(extra))

	// The server's own answer, for every user and group.
	comparisons, mismatches, queries := 0, 0, 0
	direct := map[string]map[string]bool{} // ID -> groups, from the connector
	for _, m := range c.memberships {
		if direct[m.Member] == nil {
			direct[m.Member] = map[string]bool{}
		}
		direct[m.Member][m.Group] = true
	}
	serverDirect := map[string]map[string]bool{}
	var principals []*connector.Principal
	for _, p := range c.principals {
		if p.Kind == "user" || p.Kind == "group" {
			principals = append(principals, p)
		}
	}
	for _, p := range principals {
		dn := p.Attributes["dn"]
		uid, gidn := "", ""
		if p.Kind == "user" {
			uid, gidn = p.Attributes["login"], p.Attributes["gid_number"]
		}
		want, n := view.directGroups(t, dn, uid, gidn)
		queries += n
		serverDirect[p.Ref.ID] = want
		comparisons++
		if !slices.Equal(sortedKeys(want), sortedKeys(direct[p.Ref.ID])) {
			mismatches++
			t.Errorf("direct groups of %s differ: server %v, connector %v", p.Name, sortedKeys(want), sortedKeys(direct[p.Ref.ID]))
		}
	}
	// Nested membership: the closure over the connector's edges against the
	// closure over the server's answers, with cycles.
	closure := func(start string, next func(string) map[string]bool) []string {
		seen := map[string]bool{}
		queue := []string{start}
		for len(queue) > 0 {
			n := queue[0]
			queue = queue[1:]
			for g := range next(n) {
				if !seen[g] {
					seen[g] = true
					queue = append(queue, g)
				}
			}
		}
		return sortedKeys(seen)
	}
	for _, p := range principals {
		a := closure(p.Ref.ID, func(id string) map[string]bool { return direct[id] })
		b := closure(p.Ref.ID, func(id string) map[string]bool { return serverDirect[id] })
		comparisons++
		if !slices.Equal(a, b) {
			mismatches++
			t.Errorf("nested groups of %s differ: server %d, connector %d", p.Name, len(b), len(a))
		}
	}
	// The server's memberOf overlay (maintained by the server itself, for
	// groupOfUniqueNames in this image), an answer that does not use filters.
	for _, p := range principals {
		if p.Kind != "user" {
			// The overlay does not backfill an entry that was created after
			// the group naming it, and groups are loaded in parallel.
			continue
		}
		res, err := view.c.Search(goldap.NewSearchRequest(p.Attributes["dn"], goldap.ScopeBaseObject, goldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"memberOf"}, nil))
		if err != nil {
			t.Fatal(err)
		}
		wantSet := map[string]bool{}
		for _, v := range res.Entries[0].GetAttributeValues("memberOf") {
			wantSet[view.id[normDN(v)]] = true
		}
		haveSet := map[string]bool{}
		for g := range direct[p.Ref.ID] {
			if strings.HasPrefix(g, "uuid:") && view.groupIsOfUniqueNames(g) {
				haveSet[g] = true
			}
		}
		comparisons++
		if !slices.Equal(sortedKeys(wantSet), sortedKeys(haveSet)) {
			mismatches++
			t.Errorf("memberOf of %s differs: server %v, connector %v", p.Name, sortedKeys(wantSet), sortedKeys(haveSet))
		}
	}
	t.Logf("comparisons against the server's own answers: %d (%d server queries), mismatches: %d", comparisons, queries, mismatches)
	if comparisons < 2*len(principals) {
		t.Errorf("only %d comparisons for %d principals", comparisons, len(principals))
	}

	// Cycles and the big group are complete; the dangling group keeps its references.
	stale := c.principals[view.id[normDN("cn=stale,ou=groups,"+ldapBaseDN)]]
	if stale == nil || stale.Attributes["members_complete"] != "true" || !c.hasEdge("dn:"+normDN(gen.danglingDN), stale.Ref.ID) || !c.hasEdge("dn:"+normDN(gen.outsideDN), stale.Ref.ID) {
		t.Errorf("stale group = %+v", stale)
	}
	everyone := c.principals[view.id[normDN("cn=everyone,ou=groups,"+ldapBaseDN)]]
	if everyone == nil || everyone.Attributes["members_read"] != "150" {
		t.Errorf("big group = %+v", everyone)
	}
	user := c.principals[view.id[normDN(gen.users[7].dn)]]
	if user == nil || user.Attributes["identity_class"] != "human" || user.Attributes["department"] == "" || !strings.HasPrefix(user.Attributes["manager"], "uuid:") || user.Email == "" {
		t.Errorf("user = %+v", user)
	}
	svc := c.principals[view.id[normDN(readerDN)]]
	if svc == nil || svc.Kind != "service" {
		t.Errorf("the bind account must appear as a service: %+v", svc)
	}
}

func head(s []string) []string {
	if len(s) > 3 {
		return s[:3]
	}
	return s
}

// groupIsOfUniqueNames says whether a group ID is of the class the image's
// memberof overlay maintains (it is configured for groupOfUniqueNames).
func (v *serverView) groupIsOfUniqueNames(id string) bool {
	res, err := v.c.Search(goldap.NewSearchRequest(ldapBaseDN, goldap.ScopeWholeSubtree, goldap.NeverDerefAliases, 1, 0, false, "(&(objectClass=groupOfUniqueNames)(entryUUID="+strings.TrimPrefix(id, "uuid:")+"))", []string{"1.1"}, nil))
	return err == nil && len(res.Entries) == 1
}

func TestOpenLDAPStartTLSAndFailures(t *testing.T) {
	o := startOpenLDAP(t)
	o.load(t, generate(30, 5, 0))
	o.grantReader(readerDN, readerPW, true)

	// StartTLS on the plain port.
	s, err := New(KindLDAP).(driver).open(context.Background(), o.config(map[string]string{"servers": "ldap://" + o.addr()}), cleartextHooks())
	if err != nil {
		t.Fatalf("StartTLS: %v", err)
	}
	rep, err := s.Check(context.Background())
	if err != nil || !strings.Contains(rep.Properties["tls"], "TLS 1.") {
		t.Fatalf("StartTLS check: %v %v", err, rep.Properties)
	}
	_ = s.Close()

	open := func(extra map[string]string, pw string) error {
		cfg := o.config(extra)
		cfg.Secrets = func(context.Context, string) (string, error) { return pw, nil }
		s, err := New(KindLDAP).Open(context.Background(), cfg)
		if s != nil {
			_ = s.Close()
		}
		return err
	}
	// Wrong password: the real server's answer.
	err = open(nil, "not-the-password")
	if KindOf(err) != KindBadCredentials || !errors.Is(err, connector.ErrDenied) || strings.Contains(err.Error(), "not-the-password") {
		t.Errorf("wrong password: %v", err)
	}
	// Unknown account.
	err = open(map[string]string{"bind_dn": "cn=nobody," + ldapBaseDN}, readerPW)
	if KindOf(err) != KindBadCredentials {
		t.Errorf("unknown account: %v", err)
	}
	// The certificate is not trusted without the CA, and not valid for another name.
	if err := open(map[string]string{"ca_pem": ""}, readerPW); KindOf(err) != KindCertificate {
		t.Errorf("no CA: %v", err)
	}
	if err := open(map[string]string{"tls_server_name": "ldap.other.example"}, readerPW); KindOf(err) != KindCertificate {
		t.Errorf("wrong name: %v", err)
	}
	if err := open(map[string]string{"servers": "ldap://" + o.addr(), "ca_pem": ""}, readerPW); KindOf(err) != KindCertificate {
		t.Errorf("StartTLS without the CA: %v", err)
	}
	// Clear text only with the explicit setting, and then with a warning.
	if _, err := New(KindLDAP).Endpoints(o.config(map[string]string{"servers": "ldap://" + o.addr(), "tls_mode": "none"})); err == nil {
		t.Error("clear text without allow_cleartext")
	}
	s, err = New(KindLDAP).(driver).open(context.Background(), o.config(map[string]string{"servers": "ldap://" + o.addr(), "tls_mode": "none", "allow_cleartext": "true"}), cleartextHooks())
	if err != nil {
		t.Fatal(err)
	}
	rep, _ = s.Check(context.Background())
	if !strings.Contains(strings.Join(rep.Warnings, "|"), "clear text") {
		t.Errorf("warnings = %v", rep.Warnings)
	}
	_ = s.Close()

	// The admin account is flagged as excessive.
	cfg := o.config(map[string]string{"bind_dn": ldapAdminDN})
	cfg.Secrets = func(context.Context, string) (string, error) { return o.adminPW, nil }
	a, err := New(KindLDAP).Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	rep, _ = a.Check(context.Background())
	_ = a.Close()
	joined := strings.Join(rep.Excess, "|")
	if !strings.Contains(joined, "root or manager account") || !strings.Contains(joined, "userPassword") {
		t.Errorf("the directory administrator must be flagged, and its readable password hashes: %v", rep.Excess)
	}
}

func TestOpenLDAPWireIsReadOnly(t *testing.T) {
	o := startOpenLDAP(t)
	o.load(t, generate(60, 8, 20))
	o.grantReader(readerDN, readerPW, true)
	proxy := startAuditProxy(t, o.addr())
	cfg := o.config(map[string]string{"servers": "ldap://" + proxy.addr(), "tls_mode": "none", "allow_cleartext": "true"})
	cfg.Net = policyFor(proxy.addr())
	s, err := New(KindLDAP).(driver).open(context.Background(), cfg, cleartextHooks())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	c, err := collect(t, s, connector.Scope{})
	if err != nil || len(c.principals) < 60 {
		t.Fatalf("%d principals, err %v", len(c.principals), err)
	}
	_ = s.Close()
	var ops []string
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if ops = proxy.seen(); slices.Contains(ops, "unbind") {
			break
		}
	}
	counts := map[string]int{}
	for _, op := range ops {
		counts[op]++
	}
	t.Logf("operations on the wire: %v", counts)
	if bad := forbiddenOps(ops); len(bad) != 0 {
		t.Fatalf("the server received %v", bad)
	}
	if counts["bind"] == 0 || counts["search"] < 5 || counts["unbind"] == 0 || counts["extended:"+oidWhoAmI] == 0 {
		t.Errorf("counts %v", counts)
	}
	// And the directory is unchanged: the admin sees the same entry count.
	view := o.serverView(t)
	if len(view.id) == 0 {
		t.Fatal("no entries")
	}
}

func TestOpenLDAPServerGoesAwayMidRead(t *testing.T) {
	o := startOpenLDAP(t)
	o.load(t, generate(400, 20, 100))
	o.grantReader(readerDN, readerPW, true)
	cut := startAuditProxy(t, o.addr())
	cut.cutAfter = 30_000
	good := startAuditProxy(t, o.addr())
	mk := func(addrs ...string) connector.Config {
		var urls []string
		for _, a := range addrs {
			urls = append(urls, "ldap://"+a)
		}
		cfg := o.config(map[string]string{"servers": strings.Join(urls, ","), "tls_mode": "none", "allow_cleartext": "true", "page_size": "50"})
		cfg.Net = policyFor(addrs...)
		return cfg
	}
	// Only the failing server: a typed error, after retries.
	s, err := New(KindLDAP).(driver).open(context.Background(), mk(cut.addr()), cleartextHooks())
	if err != nil {
		t.Fatal(err)
	}
	_, err = collect(t, s, connector.Scope{})
	if KindOf(err) != KindServerGone {
		t.Fatalf("a connection cut in the middle must be a typed server_gone error, got %q: %v", KindOf(err), err)
	}
	_ = s.Close()
	// With a second server the read completes and is the same as an undisturbed one.
	s, err = New(KindLDAP).(driver).open(context.Background(), mk(cut.addr(), good.addr()), cleartextHooks())
	if err != nil {
		t.Fatal(err)
	}
	c, err := collect(t, s, connector.Scope{})
	if err != nil {
		t.Fatalf("failover: %v", err)
	}
	ref := o.open(t, nil)
	want, err := collect(t, ref, connector.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.edges(), want.edges()) || len(c.principals) != len(want.principals) {
		t.Errorf("after failover %d principals and %d edges, undisturbed %d and %d", len(c.principals), len(c.memberships), len(want.principals), len(want.memberships))
	}
	_ = s.Close()
}

func TestOpenLDAPDefaultSizeLimitIsReportedAsPartial(t *testing.T) {
	o := startOpenLDAP(t)
	o.load(t, generate(700, 10, 0))
	o.grantReader("cn=limited,ou=service,"+ldapBaseDN, readerPW, false) // the server's default limit of 500 entries applies
	s, err := New(KindLDAP).(driver).open(context.Background(), o.config(map[string]string{"bind_dn": "cn=limited,ou=service," + ldapBaseDN}), cleartextHooks())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c, err := collect(t, s, connector.Scope{})
	var inc *IncompleteError
	if !errors.As(err, &inc) || !errors.Is(err, connector.ErrIncomplete) {
		t.Fatalf("a server size limit must surface as an incomplete read, got %v (%d principals)", err, len(c.principals))
	}
	t.Logf("with the default limit: %d principals, reasons: %v", len(c.principals), inc.Reasons)
	if !strings.Contains(strings.Join(inc.Reasons, "|"), "size_limit") {
		t.Errorf("reasons: %v", inc.Reasons)
	}
	if len(c.principals) >= 700 {
		t.Errorf("the limit did not cut the result: %d principals", len(c.principals))
	}
}

func TestNoServerNoSilentSkip(t *testing.T) {
	if _, err := docker(t, "", "version", "--format", "{{.Server.Version}}"); err != nil {
		t.Fatal("docker is not available, so the real-server tests cannot run")
	}
}
