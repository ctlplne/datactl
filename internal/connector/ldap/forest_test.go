package ldap

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/ctlplne/datactl/internal/connector"
)

// A real domain controller answers a search from the root of its domain with
// references to the other partitions of the forest. These tests have the
// shapes that a Samba domain controller sent.

const adConfig = "CN=Configuration," + adBase

func crossRef(name, nc, flags string) srvEntry {
	return srvEntry{dn: "CN=" + name + ",CN=Partitions," + adConfig, attrs: []srvAttr{attr("objectClass", "top", "crossRef"), attr("nCName", nc), attr("systemFlags", flags)}}
}

// forest makes a simulated server send the references of a domain root.
func forest(d *miniDir, readable bool, refs ...string) func(r srvSearch) srvReply {
	return func(r srvSearch) srvReply {
		if strings.EqualFold(r.base, "CN=Partitions,"+adConfig) {
			if !readable {
				return srvReply{code: goldap.LDAPResultInsufficientAccessRights, diag: "no"}
			}
			return srvReply{entries: []srvEntry{crossRef("CORP", adBase, "3"), crossRef("Enterprise Configuration", adConfig, "1"), crossRef("Enterprise Schema", "CN=Schema,"+adConfig, "1"),
				crossRef("zones", "DC=DomainDnsZones,"+adBase, "5"), crossRef("app", "DC=inventory-app,"+adBase, "5"), crossRef("EMEA", "DC=emea,"+adBase, "3")}}
		}
		rep := d.handler(r)
		if strings.EqualFold(r.base, adBase) && r.scope == goldap.ScopeWholeSubtree && len(rep.cookie) == 0 {
			for _, dn := range refs {
				rep.refs = append(rep.refs, "ldap://corp.example.org/"+dn)
			}
		}
		return rep
	}
}

func TestOnlyDomainsHoldAccounts(t *testing.T) {
	always := []string{adConfig, "DC=DomainDnsZones," + adBase, "DC=ForestDnsZones," + adBase}
	for _, c := range []struct {
		name     string
		readable bool
		refs     []string
		missing  string // what the read must say is missing; empty for a complete one
	}{
		{"the partitions of every forest", true, always, ""},
		{"a partition of an application", true, append(slices.Clone(always), "DC=inventory-app,"+adBase), ""},
		{"a child domain", true, append(slices.Clone(always), "DC=emea,"+adBase), "dc=emea,dc=corp,dc=example,dc=org"},
		{"the well-known partitions, without the right to list partitions", false, always, ""},
		{"an unknown partition, without the right to list partitions", false, append(slices.Clone(always), "DC=inventory-app,"+adBase), "dc=inventory-app,dc=corp,dc=example,dc=org"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d, _ := adFixture(t)
			srv := newFakeServer(t)
			srv.search = forest(d, c.readable, c.refs...)
			s, err := openAgainst(t, KindAD, nil, srv)
			if err != nil {
				t.Fatal(err)
			}
			got, err := collect(t, s, connector.Scope{})
			if len(got.principals) < 15 {
				t.Errorf("%d principals", len(got.principals))
			}
			if c.missing == "" {
				if err != nil {
					t.Errorf("a read that has everything is called incomplete: %v", err)
				}
				return
			}
			var inc *IncompleteError
			if !errors.As(err, &inc) || !strings.Contains(strings.ToLower(strings.Join(inc.Reasons, "|")), c.missing) {
				t.Errorf("the read must say that %s is missing: %v", c.missing, err)
			}
		})
	}
}

// TestAReferenceToTheSameServerIsNotFollowed covers a reference that leads back
// to where the search was: nothing more was read, so nothing may be claimed.
func TestAReferenceToTheSameServerIsNotFollowed(t *testing.T) {
	d, _ := adFixture(t)
	srv := newFakeServer(t)
	addr := srv.start()
	srv.search = func(r srvSearch) srvReply {
		rep := forest(d, true)(r)
		if strings.EqualFold(r.base, adBase) && r.scope == goldap.ScopeWholeSubtree && len(rep.cookie) == 0 {
			rep.refs = []string{"ldap://" + addr + "/DC=emea," + adBase}
		}
		return rep
	}
	s, err := openAgainst(t, KindAD, nil, srv)
	if err != nil {
		t.Fatal(err)
	}
	var inc *IncompleteError
	if _, err := collect(t, s, connector.Scope{}); !errors.As(err, &inc) {
		t.Errorf("the child domain is missing and nobody says so: %v", err)
	}
}

// TestTheAccountIsFoundHoweverItSignedIn uses the identifiers in the token of
// the connection. The server does not support Who Am I, and the account is
// outside the configured search base.
func TestTheAccountIsFoundHoweverItSignedIn(t *testing.T) {
	for _, bind := range []string{`CORP\svc-sql`, "svc-sql@corp.example.org", "CN=svc-sql,OU=Service," + adBase} {
		t.Run(bind, func(t *testing.T) {
			for _, token := range []bool{true, false} {
				d, objs := adFixture(t)
				d.root.attrs = slices.DeleteFunc(d.root.attrs, func(a srvAttr) bool { return a.name == "supportedExtension" })
				srv := newFakeServer(t)
				srv.extended = func(string) (int, string, []byte) { return goldap.LDAPResultProtocolError, "unsupported", nil }
				inner := forest(d, true)
				srv.search = func(r srvSearch) srvReply {
					self := objs["svc"].entry(t)
					self.attrs = append(self.attrs, battr("tokenGroups", sidWith(512), mkSID(5, 32, 544), sidWith(513)))
					switch {
					case r.base == "" && slices.Equal(r.attrs, []string{"tokenGroups"}):
						if !token {
							return srvReply{entries: []srvEntry{{}}}
						}
						return srvReply{entries: []srvEntry{{attrs: []srvAttr{battr("tokenGroups", sidWith(513), sidWith(512), mkSID(5, 32, 544), mkSID(1, 0), sidWith(1200))}}}}
					case strings.Contains(r.filter, "objectSid="):
						if !strings.EqualFold(r.base, adBase) || !strings.Contains(r.filter, goldap.EscapeFilter(string(sidWith(1200)))) {
							return srvReply{}
						}
						return srvReply{entries: []srvEntry{self}}
					case strings.Contains(r.filter, "sAMAccountName="):
						if !strings.EqualFold(r.base, adBase) || !strings.Contains(r.filter, "(sAMAccountName=svc-sql)") {
							return srvReply{}
						}
						return srvReply{entries: []srvEntry{self}}
					case strings.EqualFold(r.base, self.dn):
						return srvReply{entries: []srvEntry{self}}
					}
					return inner(r)
				}
				s, err := openAgainst(t, KindAD, map[string]string{"bind_dn": bind, "base_dns": "OU=Staff," + adBase}, srv)
				if err != nil {
					t.Fatal(err)
				}
				rep, err := s.Check(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(rep.Identity, "CN=svc-sql,OU=Service") {
					t.Errorf("token %v: signed in as %q", token, rep.Identity)
				}
				if x := strings.Join(rep.Excess, "|"); !strings.Contains(x, "Domain Admins (RID 512)") || !strings.Contains(x, "Administrators (S-1-5-32-544)") {
					t.Errorf("token %v: excess rights %v", token, rep.Excess)
				}
				confirmed := !strings.Contains(strings.ToLower(strings.Join(rep.Missing, "|")), "who am i")
				if confirmed != token {
					t.Errorf("token %v: missing %v", token, rep.Missing)
				}
			}
		})
	}
}
