//go:build connectors

package mysql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	gomysql "github.com/go-sql-driver/mysql"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/ids"
)

// The differential test builds random privilege graphs, logs in as every
// generated account and tries a zero-row SELECT of every column of every table
// and view. A small evaluator that sees only the facts ReadAccess emitted
// predicts each outcome. Every disagreement is a defect of the connector, of
// the evaluator's reading of the facts, or of this test's assumptions, and
// each is investigated: the test fails on the first mismatch it reports.

type scenario struct {
	name            string
	activateAll     bool
	mandatoryRoles  bool
	partialRevokes  bool // MySQL only
	seed            int64
	users, roles    int
	grantsPerSubj   int
	publicGrants    bool // MariaDB only
	lockedAndExpire bool
	patternHeavy    bool // most grants are database patterns
}

type diffTable struct {
	db, name string
	cols     []string
	view     bool
}

type diffWorld struct {
	e       *env
	dbs     []string
	tables  []diffTable
	pats    []string // database patterns, as stored
	users   []string
	roles   []string
	pw      map[string]string
	rng     *rand.Rand
	restore []string // statements that put server variables back
	heavy   bool
}

// zeroRows runs a query and discards its rows.
func zeroRows(db *sql.DB, q string) error {
	rows, err := db.QueryContext(context.Background(), q)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
	}
	return rows.Err()
}

func (w *diffWorld) account(name string) string { return "'" + name + "'@'%'" }

// grantTarget returns how a principal is written in GRANT.
func (w *diffWorld) target(name string) string {
	if w.e.maria() && slices.Contains(w.roles, name) {
		return quoteIdent(name)
	}
	return w.account(name)
}

func (w *diffWorld) build(t *testing.T, sc scenario) {
	e := w.e
	p := e.prefix
	// Databases whose names exercise the wildcard rules.
	names := []string{p + "xplain", p + "xunder_1", p + "xunderX1", p + "xperc", p + "xpercent"}
	for _, n := range names {
		e.dbNamed(n)
		e.exec("CREATE DATABASE " + quoteIdent(n))
		e.exec("CREATE TABLE " + quoteIdent(n) + ".t1 (a INT PRIMARY KEY, b INT, c INT)")
		e.exec("CREATE TABLE " + quoteIdent(n) + ".t2 (a INT, b INT)")
		e.exec("CREATE TABLE " + quoteIdent(n) + ".t3 (x INT, y INT, z INT, w INT)")
		e.exec("CREATE SQL SECURITY DEFINER VIEW " + quoteIdent(n) + ".v1 AS SELECT a, b FROM " + quoteIdent(n) + ".t1")
		w.dbs = append(w.dbs, n)
		w.tables = append(w.tables,
			diffTable{db: n, name: "t1", cols: []string{"a", "b", "c"}},
			diffTable{db: n, name: "t2", cols: []string{"a", "b"}},
			diffTable{db: n, name: "t3", cols: []string{"x", "y", "z", "w"}},
			diffTable{db: n, name: "v1", cols: []string{"a", "b"}, view: true})
	}
	// Patterns as they are stored: exact, escaped underscore, wildcard underscore, percent.
	w.pats = []string{
		p + "xplain",
		p + `xunder\_1`,
		p + "xunder_1",
		p + "xperc%",
		p + "xperc",
		p + "x%",
	}
	w.pw = map[string]string{}
	for i := 0; i < sc.roles; i++ {
		n := fmt.Sprintf("%s_r%d", p, i)
		w.roles = append(w.roles, n)
		if e.maria() {
			e.exec("CREATE ROLE " + quoteIdent(n))
			e.users = append(e.users, quoteIdent(n))
		} else {
			e.exec("CREATE ROLE " + w.account(n))
			e.users = append(e.users, w.account(n))
		}
	}
	for i := 0; i < sc.users; i++ {
		n := fmt.Sprintf("%s_u%d", p, i)
		pw := randHex(8)
		w.users = append(w.users, n)
		w.pw[n] = pw
		e.users = append(e.users, w.account(n))
		e.exec("CREATE USER " + w.account(n) + " IDENTIFIED BY '" + pw + "'")
	}
	subjects := append(slices.Clone(w.roles), w.users...)
	for _, subj := range subjects {
		for k := 0; k < w.rng.Intn(sc.grantsPerSubj+1); k++ {
			w.randomGrant(w.target(subj))
		}
	}
	if sc.publicGrants && e.maria() {
		for k := 0; k < 3; k++ {
			w.randomGrant("PUBLIC")
		}
	}
	// Role grants, default roles, nesting.
	for i, r := range w.roles {
		for _, parent := range w.roles[i+1:] {
			if w.rng.Intn(5) == 0 {
				e.exec("GRANT " + w.target(r) + " TO " + w.target(parent))
			}
		}
	}
	for _, u := range w.users {
		var granted []string
		for _, r := range w.roles {
			if w.rng.Intn(4) == 0 {
				e.exec("GRANT " + w.target(r) + " TO " + w.account(u))
				granted = append(granted, r)
			}
		}
		if len(granted) == 0 {
			continue
		}
		switch w.rng.Intn(3) {
		case 0:
			if e.maria() {
				e.exec("SET DEFAULT ROLE " + quoteIdent(granted[0]) + " FOR " + w.account(u))
			} else {
				e.exec("SET DEFAULT ROLE ALL TO " + w.account(u))
			}
		case 1:
			if e.maria() {
				e.exec("SET DEFAULT ROLE " + quoteIdent(granted[len(granted)-1]) + " FOR " + w.account(u))
			} else {
				e.exec("SET DEFAULT ROLE " + w.target(granted[0]) + " TO " + w.account(u))
			}
		}
	}
	if sc.lockedAndExpire && len(w.users) >= 4 {
		e.exec("ALTER USER " + w.account(w.users[0]) + " ACCOUNT LOCK")
		e.exec("ALTER USER " + w.account(w.users[1]) + " PASSWORD EXPIRE")
	}
	if sc.activateAll && !e.maria() {
		e.exec("SET GLOBAL activate_all_roles_on_login = ON")
		w.restore = append(w.restore, "SET GLOBAL activate_all_roles_on_login = OFF")
	}
	if sc.mandatoryRoles && !e.maria() {
		e.exec("SET GLOBAL mandatory_roles = " + "'" + w.roles[0] + "@%'")
		w.restore = append(w.restore, "SET GLOBAL mandatory_roles = ''")
	}
	t.Cleanup(func() {
		// Restrictions keep partial_revokes on, so the accounts go first.
		for _, u := range w.users {
			_ = e.tryExec("DROP USER IF EXISTS " + w.account(u))
		}
		for _, r := range w.roles {
			_ = e.tryExec("DROP ROLE IF EXISTS " + w.target(r))
		}
		for _, s := range w.restore {
			if err := e.tryExec(s); err != nil {
				t.Errorf("%s: %v", s, err)
			}
		}
	})
}

func (w *diffWorld) randomGrant(target string) {
	e := w.e
	pickDB := func() string { return w.dbs[w.rng.Intn(len(w.dbs))] }
	pickTable := func() diffTable { return w.tables[w.rng.Intn(len(w.tables))] }
	var stmt string
	r := w.rng.Intn(20)
	if w.heavy && w.rng.Intn(2) == 0 {
		r = 1 + w.rng.Intn(4) // a database pattern
	}
	switch {
	case r == 0:
		stmt = "GRANT SELECT ON *.* TO " + target
	case r <= 4:
		stmt = "GRANT SELECT ON " + quoteIdent(w.pats[w.rng.Intn(len(w.pats))]) + ".* TO " + target
	case r == 5:
		stmt = "GRANT SELECT, INSERT ON " + quoteIdent(pickDB()) + ".* TO " + target
	case r == 6:
		stmt = "GRANT INSERT ON " + quoteIdent(pickDB()) + ".* TO " + target
	case r <= 10:
		t := pickTable()
		stmt = "GRANT SELECT ON " + qualified(t.db, t.name) + " TO " + target
	case r == 11:
		t := pickTable()
		stmt = "GRANT INSERT ON " + qualified(t.db, t.name) + " TO " + target
	default:
		t := pickTable()
		var cols []string
		for _, c := range t.cols {
			if w.rng.Intn(2) == 0 {
				cols = append(cols, quoteIdent(c))
			}
		}
		if len(cols) == 0 {
			cols = []string{quoteIdent(t.cols[0])}
		}
		priv := "SELECT"
		if w.rng.Intn(5) == 0 {
			priv = "INSERT"
		}
		stmt = "GRANT " + priv + " (" + strings.Join(cols, ", ") + ") ON " + qualified(t.db, t.name) + " TO " + target
	}
	if err := e.tryExec(stmt); err != nil {
		w.e.t.Fatalf("grant statement failed: %v: %.200s", err, stmt)
	}
	// Partial revokes: take a database away from an account that holds the global grant.
	if !e.maria() && w.rng.Intn(6) == 0 {
		_ = e.tryExec("REVOKE SELECT ON " + quoteIdent(pickDB()) + ".* FROM " + target)
	}
}

// evaluator --------------------------------------------------------------

type factModel struct {
	principals map[string]connector.Principal
	members    map[string][]connector.Membership
	grants     map[string][]connector.Grant
}

func newFactModel(facts []connector.AccessFact) *factModel {
	m := &factModel{principals: map[string]connector.Principal{}, members: map[string][]connector.Membership{}, grants: map[string][]connector.Grant{}}
	for _, f := range facts {
		switch {
		case f.Principal != nil:
			m.principals[f.Principal.Ref.ID] = *f.Principal
		case f.Membership != nil:
			m.members[f.Membership.Member] = append(m.members[f.Membership.Member], *f.Membership)
		case f.Grant != nil:
			m.grants[f.Grant.Principal] = append(m.grants[f.Grant.Principal], *f.Grant)
		}
	}
	return m
}

// holders returns every principal whose privileges an account has at login.
func (m *factModel) holders(id string) []string {
	seen := map[string]bool{}
	var out []string
	var walk func(string)
	walk = func(x string) {
		if seen[x] {
			return
		}
		seen[x] = true
		out = append(out, x)
		for _, mem := range m.members[x] {
			if mem.Inherits {
				walk(mem.Group)
			}
		}
	}
	walk(id)
	walk(publicID) // everyone: mandatory roles and the MariaDB PUBLIC role
	return out
}

// activeRoles reports whether the account has at least one active role: a
// membership that inherits, directly or through other roles. PUBLIC counts
// when its mandatory roles are active.
func (m *factModel) activeRoles(id string) bool {
	for _, h := range m.holders(id) {
		if h != id && h != publicID {
			return true
		}
	}
	return false
}

// canRead predicts whether the account can SELECT the column. The rules are
// the ones documented on ReadAccess: global, table and column grants add up;
// the database level follows the ranking rules of the product; a partial
// revoke removes the global-level grants for its database.
func (m *factModel) canRead(id, db, table, col string) bool {
	holders := m.holders(id)
	dbRes, tRes := dbID(db), tableID(db, table)
	// A partial revoke removes the global-level grants of the principal that holds
	// it for that database; privileges the account has through a role are the
	// role's own and are removed only by the role's own restriction.
	denied := map[string]bool{}
	for _, h := range holders {
		for _, g := range m.grants[h] {
			if g.Effect == "deny" && g.Resource == dbRes && slices.Contains(g.Actions, "read") {
				denied[h] = true
			}
		}
	}
	var entries []struct {
		holder string
		g      connector.Grant
		rank   int
	}
	for _, h := range holders {
		for _, g := range m.grants[h] {
			if g.Resource == dbRes && g.Effect == "allow" && g.Attributes["level"] == "database" {
				var rank int
				fmt.Sscanf(g.Attributes["rank"], "%d", &rank)
				entries = append(entries, struct {
					holder string
					g      connector.Grant
					rank   int
				}{h, g, rank})
			}
		}
	}
	counts := func(i int) bool { return true }
	switch {
	case len(entries) == 0:
	case entries[0].g.Attributes["rank_scope"] == "principal":
		// MariaDB: the best entries of each principal on its own.
		best := map[string]int{}
		for _, en := range entries {
			if b, ok := best[en.holder]; !ok || en.rank > b {
				best[en.holder] = en.rank
			}
		}
		counts = func(i int) bool { return entries[i].rank == best[entries[i].holder] }
	case m.activeRoles(id):
		// MySQL with active roles: exact entries hide wildcard ones; otherwise all add up.
		exact := false
		for _, en := range entries {
			exact = exact || en.g.Attributes["match"] == "exact"
		}
		counts = func(i int) bool { return !exact || entries[i].g.Attributes["match"] == "exact" }
	default:
		// MySQL without active roles: the best rank only.
		best := -1
		for _, en := range entries {
			best = max(best, en.rank)
		}
		counts = func(i int) bool { return entries[i].rank == best }
	}
	for i, en := range entries {
		if counts(i) && slices.Contains(en.g.Actions, "read") {
			return true
		}
	}
	for _, h := range holders {
		for _, g := range m.grants[h] {
			if !slices.Contains(g.Actions, "read") || g.Attributes["kind"] == "routine" {
				continue
			}
			switch {
			case g.Effect != "allow":
			case g.Resource == tRes && (len(g.Columns) == 0 || slices.Contains(g.Columns, col)):
				return true
			}
		}
	}
	for _, h := range holders {
		if denied[h] {
			continue
		}
		for _, g := range m.grants[h] {
			if g.Effect == "allow" && g.Resource == dbRes && g.Attributes["level"] == "global" && slices.Contains(g.Actions, "read") {
				return true
			}
		}
	}
	return false
}

// productModel asks the evaluator that answers operators, with the facts kept
// in memory instead of in the inventory.
type productModel struct {
	graph  *access.Graph
	who    map[string]*access.Principal
	object map[string]*access.Object
	grants []*access.Grant
}

func newProduct(kind string, facts []connector.AccessFact) *productModel {
	m := &productModel{who: map[string]*access.Principal{}, object: map[string]*access.Object{}}
	var people []*access.Principal
	var edges []*access.Edge
	for _, f := range facts {
		if p := f.Principal; p != nil {
			x := &access.Principal{ID: ids.New(), ProviderID: p.Ref.ID, Kind: p.Kind, Name: p.Name, Enabled: p.Enabled, Attributes: p.Attributes}
			m.who[p.Ref.ID] = x
			people = append(people, x)
		}
	}
	object := func(id string) *access.Object {
		if m.object[id] == nil {
			m.object[id] = &access.Object{ID: ids.New(), Kind: "database", Name: id, Path: id, Attributes: map[string]string{"provider_id": id}}
		}
		return m.object[id]
	}
	for _, f := range facts {
		if e := f.Membership; e != nil && m.who[e.Member] != nil && m.who[e.Group] != nil {
			edges = append(edges, &access.Edge{ID: ids.New(), Member: m.who[e.Member].ID, Group: m.who[e.Group].ID, Inherits: e.Inherits, Condition: e.Condition, Attributes: e.Attributes})
		}
		if g := f.Grant; g != nil && m.who[g.Principal] != nil {
			at := g.Attributes
			if at == nil {
				at = map[string]string{}
			}
			m.grants = append(m.grants, &access.Grant{ID: ids.New(), Object: object(g.Resource).ID, Principal: m.who[g.Principal].ID, Actions: g.Actions, Native: g.Native, Deny: g.Effect == "deny", Columns: g.Columns, Condition: g.Condition, Attributes: at})
		}
	}
	m.graph = access.NewGraph(ids.New(), kind, time.Now(), people, edges)
	return m
}

// answer returns the columns that the evaluator expects an account to read
// right after it has signed in.
func (m *productModel) answer(account string, tb diffTable) (access.State, []string) {
	o := &access.Object{ID: ids.New(), Kind: "table", Name: tb.name, Path: tb.db + "/" + tb.name, Columns: tb.cols, Attributes: map[string]string{}}
	if x := m.object[tableID(tb.db, tb.name)]; x != nil {
		o.ID = x.ID
	}
	if x := m.object[dbID(tb.db)]; x != nil {
		o.Within = []*access.Object{x}
	}
	a := access.NewEvaluator(m.graph, o, "read", m.grants).For(m.who[account])
	switch {
	case a.State == access.Allowed:
		return a.State, tb.cols
	case a.State == access.Limited && a.Columns == nil:
		return a.State, tb.cols
	case a.State == access.Limited:
		var cols []string // in the order of the table
		for _, c := range tb.cols {
			if slices.Contains(a.Columns, c) {
				cols = append(cols, c)
			}
		}
		return a.State, cols
	}
	return a.State, nil
}

// actual outcomes ----------------------------------------------------------

func isDenied(err error) bool {
	var me *gomysql.MySQLError
	return errors.As(err, &me) && (me.Number == errTableAccessDenied || me.Number == errColAccessDenied || me.Number == errDBAccessDenied)
}

func (w *diffWorld) login(user string) (*sql.DB, error) {
	cfg := gomysql.NewConfig()
	cfg.User, cfg.Passwd, cfg.Net, cfg.Addr = user, w.pw[user], "tcp", w.e.f.srv.Addr()
	cfg.TLS = nil
	cfg.Params = map[string]string{}
	cfg.Timeout = 10 * time.Second
	cfg.AllowNativePasswords = true
	cfg.TLSConfig = "skip-verify"
	c, err := gomysql.NewConnector(cfg)
	if err != nil {
		return nil, err
	}
	db := sql.OpenDB(c)
	db.SetMaxOpenConns(1)
	if err := db.PingContext(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func runDifferential(t *testing.T, e *env, sc scenario) (comparisons int) {
	w := &diffWorld{e: e, rng: rand.New(rand.NewSource(sc.seed)), heavy: sc.patternHeavy} //nolint:gosec // test data
	if sc.partialRevokes && !e.maria() {
		e.exec("SET GLOBAL partial_revokes = ON")
		w.restore = append(w.restore, "SET GLOBAL partial_revokes = OFF")
	}
	w.build(t, sc)
	scan, scanPW := e.user("diffscan", "GRANT SELECT ON *.* TO %u")
	e.grantAccessReads(scan)
	s := e.open(scan, scanPW, "databases", strings.Join(w.dbs, ","))
	facts := accessAll(t, s, connector.Scope{})
	model, product := newFactModel(facts), newProduct(e.f.kind, facts)

	for _, u := range w.users {
		id := accountID(u, "%")
		p, ok := model.principals[id]
		if !ok {
			t.Fatalf("account %s has no principal fact", u)
		}
		db, err := w.login(u)
		enabled := p.Enabled != nil && *p.Enabled
		expired := p.Attributes["password_expired"] == "true"
		// MariaDB lets an account with an expired password connect and refuses
		// every statement; either way it cannot read.
		if (err == nil) != enabled && (err != nil || !expired || !e.maria()) {
			t.Errorf("login as %s: connected=%v but the principal says enabled=%v (attributes %v)", u, err == nil, enabled, p.Attributes)
		}
		comparisons++
		if err != nil {
			continue
		}
		if !enabled {
			qerr := zeroRows(db, "SELECT 1")
			var me *gomysql.MySQLError
			if !errors.As(qerr, &me) || me.Number != errMustChangePassword {
				t.Errorf("an account the principal says is disabled ran a statement: %v", qerr)
			}
			comparisons++
			db.Close()
			continue
		}
		for _, tb := range w.tables {
			var readable []string
			for _, col := range tb.cols {
				want := model.canRead(id, tb.db, tb.name, col)
				qerr := zeroRows(db, "SELECT "+quoteIdent(col)+" FROM "+qualified(tb.db, tb.name)+" WHERE 1 = 0")
				got := qerr == nil
				if qerr != nil && !isDenied(qerr) {
					t.Fatalf("unexpected error as %s on %s.%s.%s: %v", u, tb.db, tb.name, col, qerr)
				}
				comparisons++
				if got {
					readable = append(readable, col)
				}
				if got != want {
					var role sql.NullString
					_ = db.QueryRowContext(context.Background(), "SELECT CURRENT_ROLE()").Scan(&role)
					t.Errorf("active roles at login: %q", role.String)
					t.Errorf("MISMATCH as %s on %s.%s.%s: server allows=%v, facts predict=%v\n  holders: %v\n  grants of holders: %s",
						strings.TrimPrefix(u, e.prefix+"_"), strings.TrimPrefix(tb.db, e.prefix), tb.name, col, got, want,
						shortIDs(model.holders(id), e.prefix), describeGrants(model, model.holders(id), e.prefix))
				}
			}
			// The product's own evaluator has to agree with the server as well.
			state, cols := product.answer(id, tb)
			comparisons++
			if !slices.Equal(cols, readable) {
				t.Errorf("PRODUCT MISMATCH as %s on %s.%s: the server lets it read %v, the evaluator says %s %v\n  grants of holders: %s", strings.TrimPrefix(u, e.prefix+"_"),
					strings.TrimPrefix(tb.db, e.prefix), tb.name, readable, state, cols, describeGrants(model, model.holders(id), e.prefix))
			}
		}
		db.Close()
	}
	return comparisons
}

func shortIDs(ids []string, prefix string) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = strings.ReplaceAll(id, prefix, "")
	}
	return out
}

func describeGrants(m *factModel, holders []string, prefix string) string {
	var b strings.Builder
	for _, h := range holders {
		for _, g := range m.grants[h] {
			if g.Attributes["level"] == "definer" {
				continue
			}
			fmt.Fprintf(&b, "\n    %s %s %v on %s level=%s cols=%v pattern=%q", strings.ReplaceAll(h, prefix, ""), g.Effect, g.Actions, strings.ReplaceAll(g.Resource, prefix, ""), g.Attributes["level"], g.Columns, g.Attributes["pattern"])
		}
	}
	return b.String()
}

func TestDifferentialAccess(t *testing.T) {
	scenarios := []scenario{
		{name: "default roles", seed: 1, users: 40, roles: 10, grantsPerSubj: 4, lockedAndExpire: true},
		{name: "default roles again", seed: 2, users: 40, roles: 10, grantsPerSubj: 5},
		{name: "activate all roles", seed: 3, users: 40, roles: 10, grantsPerSubj: 4, activateAll: true},
		{name: "mandatory role and public", seed: 4, users: 40, roles: 10, grantsPerSubj: 4, mandatoryRoles: true, publicGrants: true},
		{name: "partial revokes", seed: 5, users: 40, roles: 10, grantsPerSubj: 5, partialRevokes: true},
		{name: "patterns with roles", seed: 6, users: 40, roles: 10, grantsPerSubj: 6, patternHeavy: true},
		{name: "patterns with all roles active", seed: 7, users: 40, roles: 10, grantsPerSubj: 6, patternHeavy: true, activateAll: true},
		{name: "patterns with partial revokes", seed: 8, users: 40, roles: 10, grantsPerSubj: 6, patternHeavy: true, partialRevokes: true},
	}
	// DATACTL_DIFF_SEEDS=n adds n more random graphs per product.
	if v := os.Getenv("DATACTL_DIFF_SEEDS"); v != "" {
		n, _ := strconv.Atoi(v)
		for i := 0; i < n; i++ {
			scenarios = append(scenarios, scenario{name: fmt.Sprintf("random seed %d", 100+i), seed: int64(100 + i), users: 40, roles: 10, grantsPerSubj: 6,
				patternHeavy: i%2 == 0, activateAll: i%3 == 1, mandatoryRoles: i%3 == 2, publicGrants: true, lockedAndExpire: true})
		}
	}
	total := 0
	for _, k := range kinds {
		for _, sc := range scenarios {
			if sc.partialRevokes && k == KindMariaDB {
				continue // MariaDB has no partial revokes
			}
			t.Run(k+"/"+sc.name, func(t *testing.T) {
				e := newEnv(t, k)
				n := runDifferential(t, e, sc)
				total += n
				t.Logf("%d comparisons", n)
			})
		}
	}
	t.Logf("total comparisons: %d", total)
}
