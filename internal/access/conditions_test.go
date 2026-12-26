package access_test

// A right that rests on a condition is never certain. This holds for every
// rule set, wherever the condition sits: on the grant, on a membership on the
// way, on a denial, or on a right that the provider asks for besides, such as
// USAGE on a schema. Random accounts are compared with a second evaluator that
// knows only the documented shape of each provider: which grants on a container
// reach what is inside, which further rights are needed, and that a denial wins.

import (
	"math/rand/v2"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/ids"
)

// shape is what the second evaluator knows about one kind of source.
type shape struct {
	// noSchemaGrants: no grant on a schema reaches what is in it.
	noSchemaGrants bool
	// down reports whether a grant on a container reaches the object.
	down map[string]string // attributes of such a grant; nil when none does
	// needs are the words of the rights needed on every container.
	needs []string
	// inherited: a needed right counts on the containers above as well.
	inherited             bool
	steps, denies         bool
	memberConditions      bool // the connector's conditions on memberships restrict
	objectGrantConditions bool // a condition on a grant on the object restricts
}

var shapes = map[string]shape{
	"kafka":           {down: map[string]string{}, steps: true, denies: true, memberConditions: true, objectGrantConditions: true},
	"dynamodb":        {down: map[string]string{"store_types": "bucket database"}, steps: true, denies: true, memberConditions: true, objectGrantConditions: true},
	"opensearch":      {down: map[string]string{}, steps: true, denies: true, memberConditions: true, objectGrantConditions: true},
	"okta":            {down: map[string]string{"scope": "tree"}, memberConditions: true, objectGrantConditions: true},
	"redis":           {down: map[string]string{}, steps: true, denies: true, memberConditions: true, objectGrantConditions: true},
	"s3":              {down: map[string]string{}, denies: true, memberConditions: true, objectGrantConditions: true},
	"gcs":             {down: map[string]string{}, denies: true, memberConditions: true, objectGrantConditions: true},
	"azureblob":       {down: map[string]string{}, denies: true, memberConditions: true, objectGrantConditions: true},
	"googleworkspace": {memberConditions: true, objectGrantConditions: true},
	"files":           {memberConditions: true, objectGrantConditions: true},
	"microsoft365":    {down: map[string]string{"scope": "tree"}, memberConditions: true, objectGrantConditions: true},
	"mongodb":         {down: map[string]string{}, memberConditions: true, objectGrantConditions: true},
	"slack":           {down: map[string]string{"scope": "tree"}, memberConditions: true, objectGrantConditions: true},
	// A grant on the account reaches the kinds of store that it names.
	"aws_account":        {down: map[string]string{"store_types": "bucket database"}, steps: true, denies: true, memberConditions: true, objectGrantConditions: true},
	"azure_subscription": {down: map[string]string{"store_types": "bucket database"}, steps: true, denies: true, memberConditions: true, objectGrantConditions: true},
	"gcp_project":        {down: map[string]string{"store_types": "bucket database"}, steps: true, denies: true, memberConditions: true, objectGrantConditions: true},
	// Without a restriction, a security level or a private comment. What those
	// ask for is tested with the connector.
	"confluence": {down: map[string]string{"scope": "tree"}, memberConditions: true, objectGrantConditions: true},
	"jira":       {down: map[string]string{"scope": "tree"}, memberConditions: true, objectGrantConditions: true},
	"github":     {down: map[string]string{"scope": "tree"}, memberConditions: true, objectGrantConditions: true},
	"gitlab":     {down: map[string]string{"scope": "tree"}, memberConditions: true, objectGrantConditions: true},
	"redshift":   {down: map[string]string{"scope": "tree"}, needs: []string{"USAGE"}, memberConditions: true, objectGrantConditions: true},
	"bigquery":   {down: map[string]string{"scope": "tree"}, memberConditions: true, objectGrantConditions: true},
	"snowflake":  {down: map[string]string{"scope": "tree"}, needs: []string{"USAGE", "USAGE"}, steps: true, memberConditions: true, objectGrantConditions: true},
	"databricks": {down: map[string]string{"scope": "tree"}, needs: []string{"USE_SCHEMA", "USE_CATALOG"}, inherited: true, memberConditions: true, objectGrantConditions: true},
	// What MySQL and PostgreSQL write on a membership describes it and does not
	// restrict it. What PostgreSQL writes on a grant on a table is the text of
	// its row policies, which limits rows and is tested with the connector.
	"mysql":    {down: map[string]string{"level": "global"}, steps: true, objectGrantConditions: true, noSchemaGrants: true},
	"mariadb":  {down: map[string]string{"level": "global"}, steps: true, objectGrantConditions: true, noSchemaGrants: true},
	"postgres": {needs: []string{"USAGE", "CONNECT"}},
}

type member struct {
	from, to    int
	inherits    bool
	conditional bool
}

type right struct {
	holder, level int // 0 the object, 1 its schema, 2 its database
	native        string
	deny          bool
	conditional   bool
}

type account struct {
	members []member
	rights  []right
}

const principals = 6 // 0 is the user

func randomAccount(r *rand.Rand, s shape) account {
	var a account
	for from := range principals {
		for to := from + 1; to < principals; to++ {
			if r.IntN(4) == 0 {
				a.members = append(a.members, member{from: from, to: to, inherits: !s.steps || r.IntN(4) != 0, conditional: s.memberConditions && r.IntN(3) == 0})
			}
		}
	}
	for holder := range principals {
		for level := range 3 {
			if r.IntN(5) == 0 && (level == 0 || s.down != nil && (level != 1 || !s.noSchemaGrants)) {
				g := right{holder: holder, level: level, native: "SELECT", conditional: r.IntN(3) == 0 && (level > 0 || s.objectGrantConditions)}
				g.deny = s.denies && r.IntN(5) == 0
				a.rights = append(a.rights, g)
			}
			if level > 0 && len(s.needs) >= level && r.IntN(2) == 0 {
				a.rights = append(a.rights, right{holder: holder, level: level, native: s.needs[level-1], conditional: r.IntN(3) == 0})
			}
			// The right of a schema, granted on the database.
			if s.inherited && level == 2 && r.IntN(4) == 0 {
				a.rights = append(a.rights, right{holder: holder, level: level, native: s.needs[0], conditional: r.IntN(3) == 0})
			}
		}
	}
	return a
}

// held is who the user can be: with certain, only through memberships that
// inherit and have no condition.
func (a account) held(certain bool) map[int]bool {
	out := map[int]bool{0: true}
	for range principals {
		for _, m := range a.members {
			if out[m.from] && (!certain || m.inherits && !m.conditional) {
				out[m.to] = true
			}
		}
	}
	return out
}

func (a account) has(certain bool, keep func(right) bool) bool {
	held := a.held(certain)
	for _, g := range a.rights {
		if held[g.holder] && keep(g) && (!certain || !g.conditional) {
			return true
		}
	}
	return false
}

// answer is "yes" when the right is certain, "maybe" when it depends on a step
// or a condition, and "no".
func (a account) answer(s shape) string {
	data := func(g right) bool { return g.native == "SELECT" && !g.deny }
	usage := func(certain bool) bool {
		for i, word := range s.needs {
			if !a.has(certain, func(g right) bool { return g.native == word && (g.level == i+1 || s.inherited && g.level > i+1) }) {
				return false
			}
		}
		return true
	}
	deny := func(g right) bool { return g.deny }
	switch {
	case !a.has(false, data) || !usage(false) || a.has(true, deny):
		return "no"
	case a.has(true, data) && usage(true) && !a.has(false, deny):
		return "yes"
	}
	return "maybe"
}

// ask puts the same account to the product.
func (a account) ask(kind string, s shape) access.State {
	ps := make([]*access.Principal, principals)
	for i := range ps {
		ps[i] = &access.Principal{ID: ids.New(), Kind: "role", Name: string(rune('a' + i)), Attributes: map[string]string{}}
	}
	ps[0].Kind = "user"
	var es []*access.Edge
	for _, m := range a.members {
		e := &access.Edge{ID: ids.New(), Member: ps[m.from].ID, Group: ps[m.to].ID, Inherits: m.inherits, Attributes: map[string]string{}}
		if m.conditional {
			e.Condition = "only on some days"
		}
		es = append(es, e)
	}
	db := &access.Object{ID: ids.New(), Kind: "database", Name: "d", Path: "d", Attributes: map[string]string{}}
	schema := &access.Object{ID: ids.New(), Kind: "schema", Name: "s", Path: "d/s", Attributes: map[string]string{}, Within: []*access.Object{db}}
	table := &access.Object{ID: ids.New(), Kind: "table", Name: "t", Path: "d/s/t", Attributes: map[string]string{"store_type": "database"}, Within: []*access.Object{schema, db}}
	at := []ids.UUID{table.ID, schema.ID, db.ID}
	var gs []*access.Grant
	for _, r := range a.rights {
		g := &access.Grant{ID: ids.New(), Object: at[r.level], Principal: ps[r.holder].ID, Actions: []string{"read"}, Native: r.native, Deny: r.deny, Attributes: map[string]string{}}
		if r.native != "SELECT" {
			g.Actions = []string{"list"}
		}
		if r.level > 0 && r.native == "SELECT" {
			for k, v := range s.down {
				g.Attributes[k] = v
			}
		}
		if r.conditional {
			g.Condition = "only from some places"
		}
		gs = append(gs, g)
	}
	graph := access.NewGraph(ids.New(), kind, time.Now(), ps, es)
	return access.NewEvaluator(graph, table, "read", gs).For(graph.Principal(ps[0].ID)).State
}

// A source that gets rules of its own is compared too.
func TestEveryRuleSetHasAShape(t *testing.T) {
	for _, kind := range access.RuleKinds() {
		if _, ok := shapes[kind]; !ok {
			t.Errorf("%s has rules and no shape in this test", kind)
		}
	}
}

func TestNoRuleSetIsCertainAboutARightThatRestsOnACondition(t *testing.T) {
	for kind, s := range shapes {
		t.Run(kind, func(t *testing.T) {
			seen := map[string]int{}
			for seed := range uint64(3000) {
				a := randomAccount(rand.New(rand.NewPCG(seed, 5)), s)
				want := a.answer(s)
				state := a.ask(kind, s)
				got := map[access.State]string{access.Allowed: "yes", access.Limited: "yes", access.Possible: "maybe", access.Blocked: "no", access.None: "no"}[state]
				seen[want]++
				if got != want {
					t.Fatalf("seed %d: want %s, datactl says %s\n%+v", seed, want, state, a)
				}
			}
			for _, w := range []string{"yes", "maybe", "no"} {
				if seen[w] < 50 {
					t.Errorf("the random accounts hardly give %q: %v", w, seen)
				}
			}
		})
	}
}
