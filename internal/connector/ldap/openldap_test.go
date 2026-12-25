package ldap

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

const ldBase = "dc=example,dc=org"

func uuidFor(n int) string { return fmt.Sprintf("a0000000-0000-4000-8000-%012d", n) }

func person(n int, uid, name string, extra ...srvAttr) srvEntry {
	e := srvEntry{dn: "uid=" + uid + ",ou=people," + ldBase, attrs: []srvAttr{attr("objectClass", "top", "person", "inetOrgPerson", "posixAccount"),
		attr("entryUUID", uuidFor(n)), attr("uid", uid), attr("cn", name), attr("displayName", name), attr("mail", uid+"@example.org")}}
	e.attrs = append(e.attrs, extra...)
	return e
}

func ldapHandler(users, groups []srvEntry, root srvEntry) func(srvSearch) srvReply {
	return func(r srvSearch) srvReply {
		switch {
		case r.base == "" && r.scope == 0:
			return srvReply{entries: []srvEntry{root}}
		case strings.Contains(r.filter, "groupOfNames"):
			return page(r, groups)
		case strings.Contains(r.filter, "inetOrgPerson"):
			return page(r, users)
		}
		return srvReply{}
	}
}

func TestOpenLDAPReadAccess(t *testing.T) {
	users := []srvEntry{
		person(1, "alice", "Alice Smith", attr("gidNumber", "1000"), attr("uidNumber", "2001")),
		person(2, "bob", "Bob Jones", attr("gidNumber", "1000"), attr("uidNumber", "2002"), attr("pwdAccountLockedTime", "20250101000000Z"), attr("shadowExpire", "-1")),
		person(3, "twin", "Twin One", attr("gidNumber", "5000")),
		{dn: "uid=twin,ou=contractors," + ldBase, attrs: []srvAttr{attr("objectClass", "top", "person", "inetOrgPerson"), attr("entryUUID", uuidFor(4)), attr("uid", "twin"), attr("cn", "Twin Two")}},
		{dn: "uid=svc-app,ou=service," + ldBase, attrs: []srvAttr{attr("objectClass", "top", "simpleSecurityObject", "organizationalRole"), attr("entryUUID", uuidFor(5)), attr("uid", "svc-app"), attr("cn", "App Reader")}},
		{dn: "uid=daemon,ou=system," + ldBase, attrs: []srvAttr{attr("objectClass", "top", "account", "posixAccount"), attr("entryUUID", uuidFor(6)), attr("uid", "daemon"), attr("cn", "daemon"), attr("uidNumber", "1")}},
		person(7, "gone", "Gone Soon", attr("shadowExpire", "10"), attr("nsAccountLock", "false")),
	}
	staffDN := "cn=staff,ou=groups," + ldBase
	engDN := "cn=eng,ou=groups," + ldBase
	groups := []srvEntry{
		{dn: staffDN, attrs: []srvAttr{attr("objectClass", "top", "posixGroup"), attr("entryUUID", uuidFor(10)), attr("cn", "staff"), attr("gidNumber", "1000"), attr("memberUid", "bob", "ghost", "twin")}},
		{dn: engDN, attrs: []srvAttr{attr("objectClass", "top", "groupOfNames"), attr("entryUUID", uuidFor(11)), attr("cn", "eng"), attr("member", users[0].dn, staffDN, engDN, "cn=outside,ou=elsewhere,dc=other,dc=org")}},
		{dn: "cn=ops,ou=groups," + ldBase, attrs: []srvAttr{attr("objectClass", "top", "groupOfUniqueNames"), attr("entryUUID", uuidFor(12)), attr("cn", "ops"), attr("uniqueMember", users[1].dn+"#'0101'B", users[4].dn)}},
		{dn: "cn=dyn,ou=groups," + ldBase, attrs: []srvAttr{attr("objectClass", "top", "groupOfURLs"), attr("entryUUID", uuidFor(13)), attr("cn", "dyn"), attr("memberURL", "ldap:///ou=people,"+ldBase+"??sub?(l=x)")}},
		{dn: "cn=dyn2,ou=groups," + ldBase, attrs: []srvAttr{attr("objectClass", "top", "groupOfURLs"), attr("entryUUID", uuidFor(14)), attr("cn", "dyn2"), attr("memberURL", "ldap:///ou=people,"+ldBase+"??sub?(l=y)"), attr("member", users[0].dn)}},
		{dn: "cn=empty,ou=groups," + ldBase, attrs: []srvAttr{attr("objectClass", "top", "groupOfNames"), attr("entryUUID", uuidFor(15)), attr("cn", "empty")}},
	}
	root := srvEntry{attrs: []srvAttr{attr("objectClass", "top", "OpenLDAProotDSE"), attr("namingContexts", ldBase), attr("supportedControl", oidPaging), attr("configContext", "cn=config")}}
	srv := newFakeServer(t)
	srv.search = ldapHandler(users, groups, root)
	s, err := openAgainst(t, KindLDAP, map[string]string{"page_size": "10"}, srv)
	if err != nil {
		t.Fatal(err)
	}
	c, err := collect(t, s, connector.Scope{})
	var inc *IncompleteError
	if !errors.As(err, &inc) || inc.Groups != 1 || !strings.Contains(inc.Reasons[0], "dyn") {
		t.Fatalf("the dynamic group that the server did not resolve must be the only partial group: %v", err)
	}
	c.assertPrincipalsFirst(t)
	id := func(n int) string { return "uuid:" + uuidFor(n) }

	alice := c.principals[id(1)]
	if alice == nil || alice.Kind != "user" || alice.Attributes["identity_class"] != "human" || alice.Attributes["login"] != "alice" || alice.Email != "alice@example.org" || alice.Attributes["id_source"] != "entryUUID" {
		t.Fatalf("alice = %+v", alice)
	}
	if bob := c.principals[id(2)]; bob.Attributes["account_state"] != "locked" || bob.Attributes["locked"] != "true" {
		t.Errorf("a ppolicy lock must show: %+v", bob.Attributes)
	}
	if g := c.principals[id(7)]; g.Attributes["account_state"] != "expired" || g.Enabled == nil || *g.Enabled {
		t.Errorf("shadowExpire in the past: %+v", g.Attributes)
	}
	if svc := c.principals[id(5)]; svc.Kind != "service" || svc.Attributes["identity_class"] != "service" || !strings.Contains(svc.Attributes["identity_basis"], "simplesecurityobject") {
		t.Errorf("service entry = %+v", svc.Attributes)
	}
	if d := c.principals[id(6)]; d.Kind != "service" || d.Attributes["identity_class"] != "machine" || !strings.Contains(d.Attributes["identity_basis"], "uidNumber below 1000") {
		t.Errorf("system account = %+v", d.Attributes)
	}
	staff, eng, ops := id(10), id(11), id(12)
	for _, e := range [][2]string{
		{id(2), staff},                 // memberUid bob
		{id(1), staff}, {id(2), staff}, // gidNumber primary group of alice and bob
		{id(1), eng}, {staff, eng}, {eng, eng}, // member, nested group, and a group that lists itself
		{id(2), ops}, {id(5), ops}, // uniqueMember with and without the bit string suffix
		{id(1), id(14)}, // dynamic group resolved by the server
	} {
		if !c.hasEdge(e[0], e[1]) {
			t.Errorf("missing edge %s > %s", e[0], e[1])
		}
	}
	// memberUid twin matches two entries: it must not pick one.
	if c.hasEdge(id(3), staff) || c.hasEdge(id(4), staff) {
		t.Error("an ambiguous memberUid was resolved to one of two principals")
	}
	if p := c.principals["uid:twin"]; p == nil || !strings.Contains(p.Attributes["reason"], "more than one") || !c.hasEdge("uid:twin", staff) {
		t.Errorf("ambiguous login must stay visible: %+v", p)
	}
	if p := c.principals["uid:ghost"]; p == nil || p.Kind != "external" || !c.hasEdge("uid:ghost", staff) {
		t.Errorf("a dangling memberUid must stay visible: %+v", p)
	}
	if p := c.principals["dn:cn=outside,ou=elsewhere,dc=other,dc=org"]; p == nil || p.Attributes["resolution"] != "unresolved" {
		t.Errorf("a member in another directory must stay visible: %+v", p)
	}
	for _, n := range []struct {
		id       string
		complete string
	}{{id(10), "true"}, {id(11), "true"}, {id(13), "false"}, {id(14), "true"}, {id(15), "true"}} {
		if got := c.principals[n.id].Attributes["members_complete"]; got != n.complete {
			t.Errorf("group %s members_complete = %q, want %s (%v)", n.id, got, n.complete, c.principals[n.id].Attributes["members_incomplete_reason"])
		}
	}
	if c.principals[id(13)].Attributes["dynamic_group"] != "true" || !strings.Contains(c.principals[id(13)].Attributes["members_incomplete_reason"], "dynamic") {
		t.Errorf("dynamic group = %+v", c.principals[id(13)].Attributes)
	}
	// Edges in nested form are direct only: alice is not emitted as a member of
	// staff through eng.
	if c.hasEdge(id(1), staff) && c.memberships[0].Attributes["source"] == "" {
		t.Error("edges must name their source")
	}
}

func TestRootDSEProducts(t *testing.T) {
	cases := []struct {
		vals map[string][]string
		want string
	}{
		{map[string][]string{"vendorname": {"389 Project"}, "vendorversion": {"389-Directory/2.4.5 B2024.123"}}, "389 Project 389-Directory/2.4.5"},
		{map[string][]string{"objectclass": {"top", "OpenLDAProotDSE"}}, "OpenLDAP"},
		{map[string][]string{"supportedcapabilities": {"1.2.840.113556.1.4.800"}, "domaincontrollerfunctionality": {"7"}}, "Windows Server 2016"},
		{map[string][]string{}, "LDAPv3"},
	}
	for _, c := range cases {
		if got := (&rootDSE{vals: c.vals}).product(); !strings.Contains(got, c.want) {
			t.Errorf("product(%v) = %q, want %q", c.vals, got, c.want)
		}
	}
}
