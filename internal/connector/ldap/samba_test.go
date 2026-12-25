//go:build connectors

package ldap

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/ctlplne/datactl/internal/connector"
)

// The Samba test needs an image that can run on this machine. nowsci/samba-domain
// is linux/amd64; on an arm64 Docker host without amd64 emulation the container
// cannot execute a single binary. In that case the test fails and says why; it
// is never skipped. CI runs it on amd64.

const (
	sambaRealm  = "CORP.EXAMPLE.ORG"
	sambaBaseDN = "DC=corp,DC=example,DC=org"
)

type samba struct {
	*container
	adminPW string
}

func startSamba(t testing.TB) *samba {
	t.Helper()
	pw := make([]byte, 8)
	_, _ = rand.Read(pw)
	s := &samba{adminPW: "Pw-" + hex.EncodeToString(pw) + "-Zz9"}
	s.container = startContainer(t, sambaImage, "2g", []int{389, 636}, map[string]string{
		"DOMAIN": sambaRealm, "DOMAINPASS": s.adminPW, "NOCOMPLEXITY": "true", "INSECURELDAP": "true", "DOMAIN_DC": sambaBaseDN,
	}, nil, "--hostname", "dc1",
		"--cap-add", "SYS_TIME", // the image's init.sh starts ntpd
		"--cap-add", "SYS_ADMIN") // a new domain stores access lists in security.* file attributes
	deadline := time.Now().Add(240 * time.Second)
	for {
		if !s.alive() {
			logs, _ := docker(t, "", "logs", "--tail", "30", s.name)
			t.Fatalf("the Samba container is not running, so the Active Directory tests cannot run here. The image %s is %s; a Docker host that cannot execute that architecture reports \"exec format error\". Container log:\n%s",
				sambaImage, "linux/amd64", logs)
		}
		if c, err := s.adminConn(); err == nil {
			c.Close()
			return s
		}
		if time.Now().After(deadline) {
			logs, _ := docker(t, "", "logs", "--tail", "30", s.name)
			t.Fatalf("Samba did not accept an LDAP bind within 240 s:\n%s", logs)
		}
		time.Sleep(2 * time.Second)
	}
}

func (s *samba) addr() string { return fmt.Sprintf("127.0.0.1:%d", s.port[389]) }

func (s *samba) adminConn() (*goldap.Conn, error) {
	c, err := goldap.DialURL("ldap://" + s.addr())
	if err != nil {
		return nil, err
	}
	c.SetTimeout(30 * time.Second)
	if err := c.Bind("Administrator@"+strings.ToLower(sambaRealm), s.adminPW); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func TestSambaADAgainstServerAnswers(t *testing.T) {
	s := startSamba(t)
	c, err := s.adminConn()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ou := "OU=Lab," + sambaBaseDN
	mustAdd := func(dn string, attrs ...goldap.Attribute) {
		if err := c.Add(&goldap.AddRequest{DN: dn, Attributes: attrs}); err != nil {
			t.Fatalf("add %s: %v", dn, err)
		}
	}
	mustAdd(ou, goldap.Attribute{Type: "objectClass", Vals: []string{"organizationalUnit"}})
	const nUsers, nGroups, nBig = 120, 20, 1600 // the big group spans two ranges at MaxValRange 1500
	var users, groups []string
	for i := 0; i < nUsers+nBig; i++ {
		name := fmt.Sprintf("lab%05d", i)
		dn := "CN=" + name + "," + ou
		mustAdd(dn, goldap.Attribute{Type: "objectClass", Vals: []string{"user"}}, goldap.Attribute{Type: "sAMAccountName", Vals: []string{name}})
		users = append(users, dn)
	}
	for i := 0; i < nGroups; i++ {
		name := fmt.Sprintf("labg%03d", i)
		dn := "CN=" + name + "," + ou
		mustAdd(dn, goldap.Attribute{Type: "objectClass", Vals: []string{"group"}}, goldap.Attribute{Type: "sAMAccountName", Vals: []string{name}}, goldap.Attribute{Type: "groupType", Vals: []string{"-2147483640"}}) // universal security: nesting and cycles are allowed
		groups = append(groups, dn)
	}
	addMembers := func(group string, members []string) {
		for len(members) > 0 {
			n := min(len(members), 500)
			req := goldap.NewModifyRequest(group, nil)
			req.Add("member", members[:n])
			if err := c.Modify(req); err != nil {
				t.Fatalf("member of %s: %v", group, err)
			}
			members = members[n:]
		}
	}
	for i, g := range groups {
		addMembers(g, []string{users[(i*3)%nUsers], users[(i*3+1)%nUsers]})
		if i > 0 {
			addMembers(g, []string{groups[i-1]}) // a chain
		}
	}
	addMembers(groups[0], []string{groups[nGroups-1]}) // closes it into a cycle
	big := groups[nGroups-1]
	addMembers(big, users[nUsers:])
	// Primary groups: move users into a group other than Domain Users.
	for i := 0; i < 10; i++ {
		req := goldap.NewModifyRequest(groups[i], nil)
		req.Add("member", []string{users[i]})
		_ = c.Modify(req)
		sid := s.sidOf(t, c, groups[i])
		rid := sid[strings.LastIndex(sid, "-")+1:]
		mod := goldap.NewModifyRequest(users[i], nil)
		mod.Replace("primaryGroupID", []string{rid})
		if err := c.Modify(mod); err != nil {
			t.Fatalf("primary group of %s: %v", users[i], err)
		}
	}

	cfg := connector.Config{SourceID: "src_samba", Settings: map[string]string{
		"servers": "ldap://" + s.addr(), "tls_mode": "none", "allow_cleartext": "true", "base_dns": sambaBaseDN,
		"bind_dn": "Administrator@" + strings.ToLower(sambaRealm), "page_size": "500"},
		Net: policyFor(s.addr()), Secrets: func(context.Context, string) (string, error) { return s.adminPW, nil }}
	sess, err := New(KindAD).(driver).open(context.Background(), cfg, cleartextHooks())
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	rep, err := sess.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("check: product=%q identity=%q excess=%v missing=%v", rep.Product, rep.Identity, rep.Excess, rep.Missing)
	if !strings.Contains(rep.Product, "Active Directory") || len(rep.Excess) == 0 {
		t.Errorf("Samba must be recognised as AD and the Administrator flagged as privileged: %+v", rep)
	}
	got, err := collect(t, sess, connector.Scope{})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	got.assertPrincipalsFirst(t)
	bigID := ""
	for _, p := range got.principals {
		if p.Attributes["dn"] == big {
			bigID = p.Ref.ID
			if p.Attributes["members_complete"] != "true" {
				t.Errorf("the big group is %q: %v", p.Attributes["members_complete"], p.Attributes["members_incomplete_reason"])
			}
		}
	}
	nBigEdges := 0
	for _, m := range got.memberships {
		if m.Group == bigID {
			nBigEdges++
		}
	}
	if want := nBig + 3; nBigEdges != want { // and two ordinary members, and the previous group of the chain
		t.Errorf("the big group has %d edges, want %d (range retrieval)", nBigEdges, want)
	}

	// Compare with the server: tokenGroups (every group a user belongs to,
	// primary group included) and the in-chain matching rule (member links only).
	bySID := map[string]string{}
	byDN := map[string]string{}
	for _, p := range got.principals {
		if sid := p.Attributes["sid"]; sid != "" {
			bySID[sid] = p.Ref.ID
		}
		byDN[normDN(p.Attributes["dn"])] = p.Ref.ID
	}
	direct, directMember := map[string]map[string]bool{}, map[string]map[string]bool{}
	for _, m := range got.memberships {
		for _, set := range []map[string]map[string]bool{direct} {
			if set[m.Member] == nil {
				set[m.Member] = map[string]bool{}
			}
			set[m.Member][m.Group] = true
		}
		if m.Attributes["primary_group"] != "true" {
			if directMember[m.Member] == nil {
				directMember[m.Member] = map[string]bool{}
			}
			directMember[m.Member][m.Group] = true
		}
	}
	closure := func(start string, edges map[string]map[string]bool) []string {
		seen := map[string]bool{}
		queue := []string{start}
		for len(queue) > 0 {
			n := queue[0]
			queue = queue[1:]
			for g := range edges[n] {
				if !seen[g] {
					seen[g] = true
					queue = append(queue, g)
				}
			}
		}
		return sortedKeys(seen)
	}
	comparisons, mismatches, implicit, unanswered := 0, 0, 0, 0
	for _, dn := range append(slices.Clone(users[:nUsers]), groups...) {
		id := byDN[normDN(dn)]
		// tokenGroups
		res, err := c.Search(goldap.NewSearchRequest(dn, goldap.ScopeBaseObject, goldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"tokenGroups"}, nil))
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]bool{}
		for _, raw := range res.Entries[0].GetRawAttributeValues("tokenGroups") {
			sid, err := sidString(raw)
			if err != nil {
				t.Fatal(err)
			}
			if gid, ok := bySID[sid]; ok {
				want[gid] = true
			} else {
				implicit++ // Everyone, Authenticated Users and other SIDs that are not objects
			}
		}
		if len(res.Entries[0].GetRawAttributeValues("tokenGroups")) == 0 && slices.Contains(groups, dn) {
			unanswered++ // Samba computes tokenGroups for accounts only; the rule below covers groups
		} else {
			comparisons++
			if have := closure(id, direct); !slices.Equal(have, sortedKeys(want)) {
				mismatches++
				t.Errorf("tokenGroups of %s: server %d groups, connector %d", dn, len(want), len(have))
			}
		}
		// in-chain
		chain := map[string]bool{}
		sr, err := c.SearchWithPaging(goldap.NewSearchRequest(sambaBaseDN, goldap.ScopeWholeSubtree, goldap.NeverDerefAliases, 0, 0, false,
			"(&(objectClass=group)(member:"+oidInChain+":="+goldap.EscapeFilter(dn)+"))", []string{"objectGUID"}, nil), 500)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range sr.Entries {
			g, _ := guidString(e.GetRawAttributeValue("objectGUID"))
			chain["guid:"+g] = true
		}
		comparisons++
		if have := closure(id, directMember); !slices.Equal(have, sortedKeys(chain)) {
			mismatches++
			t.Errorf("in-chain groups of %s: server %d, connector %d", dn, len(chain), len(have))
		}
	}
	if comparisons < nUsers+nUsers+nGroups {
		t.Errorf("only %d comparisons", comparisons)
	}
	t.Logf("samba comparisons: %d, mismatches: %d, implicit token SIDs ignored: %d, groups without tokenGroups: %d", comparisons, mismatches, implicit, unanswered)
}

func (s *samba) sidOf(t testing.TB, c *goldap.Conn, dn string) string {
	res, err := c.Search(goldap.NewSearchRequest(dn, goldap.ScopeBaseObject, goldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"objectSid"}, nil))
	if err != nil {
		t.Fatal(err)
	}
	sid, err := sidString(res.Entries[0].GetRawAttributeValue("objectSid"))
	if err != nil {
		t.Fatal(err)
	}
	return sid
}
