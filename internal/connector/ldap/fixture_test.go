//go:build connectors

package ldap

import (
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"sync"
	"testing"

	goldap "github.com/go-ldap/ldap/v3"
)

// Invented people only.
var (
	firstNames = []string{"Ada", "Bruno", "Chiara", "Dmitri", "Elena", "Farid", "Greta", "Hugo", "Ines", "Jonas", "Kaito", "Lena", "Mateo", "Nadia", "Oskar", "Petra"}
	lastNames  = []string{"Alder", "Brook", "Castell", "Dunmore", "Ellery", "Fenwick", "Garrow", "Holloway", "Ivers", "Jarrow", "Kettle", "Lindqvist"}
)

type genUser struct {
	uid string
	dn  string
	gid int
	n   int
}

type genGroup struct {
	cn      string
	dn      string
	class   string // groupOfNames, groupOfUniqueNames, posixGroup
	gid     int
	members []string // DNs, or uids for posixGroup
}

// genDir is the directory a test generated, and so the truth that a read is
// compared with.
type genDir struct {
	users  []genUser
	groups []genGroup
	// edges is the direct membership by principal DN: member -> set of group DNs.
	edges map[string]map[string]bool
	// danglingDN is a member that does not exist; outsideDN is in another tree.
	danglingDN, outsideDN string
}

func (g *genDir) addEdge(member, group string) {
	if g.edges[member] == nil {
		g.edges[member] = map[string]bool{}
	}
	g.edges[member][group] = true
}

// generate builds the model; load writes it to a server.
func generate(users, groups, big int) *genDir {
	r := rand.New(rand.NewSource(42))
	g := &genDir{edges: map[string]map[string]bool{}, danglingDN: "uid=departed,ou=people," + ldapBaseDN, outsideDN: "uid=partner,ou=elsewhere,dc=other,dc=net"}
	for i := 0; i < users; i++ {
		uid := fmt.Sprintf("u%06d", i)
		g.users = append(g.users, genUser{uid: uid, dn: "uid=" + uid + ",ou=people," + ldapBaseDN, gid: 5000 + i%3, n: i})
	}
	// Posix groups: the primary groups of users and sources of memberUid.
	for k := 0; k < 3; k++ {
		pg := genGroup{cn: fmt.Sprintf("posix%d", k), class: "posixGroup", gid: 5000 + k}
		pg.dn = "cn=" + pg.cn + ",ou=groups," + ldapBaseDN
		for j := 0; j < 5 && users > 0; j++ {
			u := g.users[r.Intn(users)]
			pg.members = append(pg.members, u.uid)
			g.addEdge(u.dn, pg.dn)
		}
		g.groups = append(g.groups, pg)
	}
	var names []genGroup
	for k := 0; k < groups; k++ {
		gr := genGroup{cn: fmt.Sprintf("g%05d", k), class: "groupOfNames"}
		if k%7 == 3 {
			gr.class = "groupOfUniqueNames"
		}
		gr.dn = "cn=" + gr.cn + ",ou=groups," + ldapBaseDN
		seen := map[string]bool{}
		add := func(dn string) {
			if !seen[dn] {
				seen[dn] = true
				gr.members = append(gr.members, dn)
				g.addEdge(dn, gr.dn)
			}
		}
		for j := 0; j < 4 && users > 0; j++ {
			add(g.users[r.Intn(users)].dn)
		}
		if k > 0 && r.Intn(3) == 0 { // nesting
			add(names[r.Intn(len(names))].dn)
		}
		names = append(names, gr)
		g.groups = append(g.groups, gr)
	}
	if len(names) >= 3 {
		// A cycle (first <-> last), a group that contains itself, and a
		// three step ring.
		first, last := &g.groups[3], &g.groups[len(g.groups)-1]
		for _, p := range [][2]*genGroup{{first, last}, {last, first}, {first, first}} {
			p[0].members = append(p[0].members, p[1].dn)
			g.addEdge(p[1].dn, p[0].dn)
		}
	}
	if big > 0 {
		bg := genGroup{cn: "everyone", class: "groupOfNames", dn: "cn=everyone,ou=groups," + ldapBaseDN}
		for i := 0; i < big; i++ {
			u := g.users[i%users]
			if i >= users {
				break
			}
			bg.members = append(bg.members, u.dn)
			g.addEdge(u.dn, bg.dn)
		}
		g.groups = append(g.groups, bg)
	}
	dg := genGroup{cn: "stale", class: "groupOfNames", dn: "cn=stale,ou=groups," + ldapBaseDN, members: []string{g.danglingDN, g.outsideDN}}
	g.addEdge(g.danglingDN, dg.dn)
	g.addEdge(g.outsideDN, dg.dn)
	g.groups = append(g.groups, dg)
	empty := genGroup{cn: "nobody", class: "posixGroup", gid: 5099, dn: "cn=nobody,ou=groups," + ldapBaseDN}
	g.groups = append(g.groups, empty)
	return g
}

func (g *genDir) userEntry(u genUser) *goldap.AddRequest {
	first, last := firstNames[u.n%len(firstNames)], lastNames[(u.n/len(firstNames))%len(lastNames)]
	attrs := []goldap.Attribute{
		{Type: "objectClass", Vals: []string{"inetOrgPerson", "posixAccount"}},
		{Type: "uid", Vals: []string{u.uid}}, {Type: "cn", Vals: []string{fmt.Sprintf("%s %s %d", first, last, u.n)}}, {Type: "sn", Vals: []string{last}},
		{Type: "displayName", Vals: []string{fmt.Sprintf("%s %s", first, last)}},
		{Type: "mail", Vals: []string{strings.ToLower(first + "." + last + fmt.Sprint(u.n) + "@example.org")}},
		{Type: "uidNumber", Vals: []string{fmt.Sprint(20000 + u.n)}}, {Type: "gidNumber", Vals: []string{fmt.Sprint(u.gid)}},
		{Type: "homeDirectory", Vals: []string{"/home/" + u.uid}}, {Type: "departmentNumber", Vals: []string{[]string{"Finance", "Research", "Support"}[u.n%3]}},
	}
	if u.n > 0 {
		attrs = append(attrs, goldap.Attribute{Type: "manager", Vals: []string{g.users[u.n/2].dn}})
	}
	return &goldap.AddRequest{DN: u.dn, Attributes: attrs}
}

func (g *genDir) groupEntry(gr genGroup) *goldap.AddRequest {
	attrs := []goldap.Attribute{{Type: "objectClass", Vals: []string{gr.class}}, {Type: "cn", Vals: []string{gr.cn}}}
	switch gr.class {
	case "groupOfNames":
		attrs = append(attrs, goldap.Attribute{Type: "member", Vals: gr.members})
	case "groupOfUniqueNames":
		attrs = append(attrs, goldap.Attribute{Type: "uniqueMember", Vals: gr.members})
	case "posixGroup":
		attrs = append(attrs, goldap.Attribute{Type: "gidNumber", Vals: []string{fmt.Sprint(gr.gid)}})
		if len(gr.members) > 0 {
			attrs = append(attrs, goldap.Attribute{Type: "memberUid", Vals: gr.members})
		}
	}
	return &goldap.AddRequest{DN: gr.dn, Attributes: attrs}
}

// load writes the model to the server with a few parallel connections.
func (o *openLDAP) load(t testing.TB, g *genDir) {
	t.Helper()
	c, err := o.adminConn()
	if err != nil {
		t.Fatal(err)
	}
	for _, ou := range []string{"people", "groups"} {
		if err := c.Add(&goldap.AddRequest{DN: "ou=" + ou + "," + ldapBaseDN, Attributes: []goldap.Attribute{{Type: "objectClass", Vals: []string{"organizationalUnit"}}, {Type: "ou", Vals: []string{ou}}}}); err != nil {
			t.Fatal(err)
		}
	}
	c.Close()
	run := func(reqs []*goldap.AddRequest) {
		const workers = 6
		var wg sync.WaitGroup
		errs := make(chan error, workers)
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				conn, err := o.adminConn()
				if err != nil {
					errs <- err
					return
				}
				defer conn.Close()
				for i := w; i < len(reqs); i += workers {
					if err := conn.Add(reqs[i]); err != nil {
						errs <- fmt.Errorf("add %s: %w", reqs[i].DN, err)
						return
					}
					if w == 0 && (i/workers)%2000 == 0 {
						t.Logf("loading: about %d of %d entries written", i, len(reqs))
					}
				}
			}()
		}
		wg.Wait()
		close(errs)
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	var reqs []*goldap.AddRequest
	for _, u := range g.users {
		reqs = append(reqs, g.userEntry(u))
	}
	run(reqs)
	reqs = reqs[:0]
	for _, gr := range g.groups {
		reqs = append(reqs, g.groupEntry(gr))
	}
	run(reqs)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
