package redshift

// The documentation disagrees on whether unrestricted system access opens the
// view of grants on tables. So every installation asks its own warehouse:
// HAS_TABLE_PRIVILEGE answers for other users, and its answers for a sample of
// users and tables are compared with what the views give.

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/crypto"
)

const (
	verifyPairs = 200
	verifyBatch = 50

	hiddenGrants = "the warehouse allows reads that the grant views do not show"
	unverified   = "that the grant views show every grant could not be verified with HAS_TABLE_PRIVILEGE"
)

// pair is one user and one table to ask about.
type pair struct {
	user, userID         string
	schema, table, tabID string
}

type verification struct {
	asked int
	// hidden are pairs that the warehouse allows and the views do not show.
	hidden []pair
	// unexplained are pairs that the views show and the warehouse denies.
	unexplained []pair
	// failed says that the warehouse could not be asked.
	failed bool
}

// stable orders names in a way that does not follow the alphabet and does not
// change between readings.
func stable(names []string) []string {
	out := slices.Clone(names)
	slices.SortFunc(out, func(a, b string) int {
		return strings.Compare(crypto.Digest([]byte(a)), crypto.Digest([]byte(b)))
	})
	return out
}

// predicted says what the facts give a user on a table by SELECT on the table,
// on the tables of its schema or database, or ownership. It reports false for
// known when only columns are granted, which the function may answer either
// way.
func predicted(user, public, table, schema, database string, members map[string][]string, grants map[string][]*connector.Grant) (reads, known bool) {
	held := map[string]bool{user: true, public: true}
	queue := []string{user}
	for len(queue) > 0 {
		for _, g := range members[queue[0]] {
			if !held[g] {
				held[g] = true
				queue = append(queue, g)
			}
		}
		queue = queue[1:]
	}
	columns := false
	for _, res := range []string{table, schema, database} {
		for _, g := range grants[res] {
			if !held[g.Principal] || !slices.Contains(g.Actions, "read") || res != table && g.Attributes["scope"] != "tree" {
				continue
			}
			if len(g.Columns) > 0 {
				columns = true
				continue
			}
			return true, true
		}
	}
	return false, !columns
}

// sample chooses the pairs: tables in turn from each schema, users in turn.
func sample(users []pair, tables map[string][]pair) []pair {
	var order []pair
	schemas := make([]string, 0, len(tables))
	for s := range tables {
		schemas = append(schemas, s)
	}
	slices.Sort(schemas)
	for i := 0; len(order) < verifyPairs; i++ {
		added := false
		for _, s := range schemas {
			if i < len(tables[s]) {
				order, added = append(order, tables[s][i]), true
			}
		}
		if !added {
			break
		}
	}
	var out []pair
	for round := 0; round < len(users) && len(out) < verifyPairs; round++ {
		for j, t := range order {
			if len(out) >= verifyPairs {
				break
			}
			u := users[(round+j)%len(users)]
			t.user, t.userID = u.user, u.userID
			out = append(out, t)
		}
	}
	return out
}

func (s *session) verify(ctx context.Context, r runner, c *collector, facts []connector.AccessFact) (*verification, error) {
	members := map[string][]string{}
	grants := map[string][]*connector.Grant{}
	var users []pair
	for _, f := range facts {
		switch {
		case f.Membership != nil:
			members[f.Membership.Member] = append(members[f.Membership.Member], f.Membership.Group)
		case f.Grant != nil:
			grants[f.Grant.Resource] = append(grants[f.Grant.Resource], f.Grant)
		case f.Principal != nil && f.Principal.Kind == "user" && f.Principal.Attributes["superuser"] == "false":
			users = append(users, pair{user: f.Principal.Name, userID: f.Principal.Ref.ID})
		}
	}
	slices.SortFunc(users, func(a, b pair) int {
		return strings.Compare(crypto.Digest([]byte(a.user)), crypto.Digest([]byte(b.user)))
	})
	tables := map[string][]pair{}
	var names []string
	for k := range c.tables {
		names = append(names, k)
	}
	slices.Sort(names)
	for _, k := range stable(names) {
		schema, table, _ := strings.Cut(k, "\x00")
		// External tables have no table privileges of the warehouse.
		if strings.Contains(c.tables[k], "/external/") {
			continue
		}
		tables[schema] = append(tables[schema], pair{schema: schema, table: table, tabID: c.tables[k]})
	}
	v := &verification{}
	pairs := sample(users, tables)
	for part := range slices.Chunk(pairs, verifyBatch) {
		var cols, params []string
		for i, p := range part {
			cols = append(cols, "HAS_TABLE_PRIVILEGE(:p"+strconv.Itoa(2*i+1)+", :p"+strconv.Itoa(2*i+2)+", 'select') AS r"+strconv.Itoa(i))
			params = append(params, p.user, qualified(p.schema, p.table))
		}
		var answers record
		err := each(ctx, r, "SELECT "+strings.Join(cols, ", "), params, func(x record) { answers = x })
		switch {
		case errors.Is(err, ErrThrottled), errors.Is(err, ErrCredential), errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			return nil, err
		case err != nil:
			v.failed = true
			return v, nil
		}
		for i, p := range part {
			value, answered := answers["r"+strconv.Itoa(i)]
			reads, known := predicted(p.userID, s.principalID("public", ""), p.tabID, c.schemas[p.schema], s.databaseID(), members, grants)
			if !answered || !known {
				continue
			}
			v.asked++
			switch has := (record{"v": value}).yes("v"); {
			case has && !reads:
				v.hidden = append(v.hidden, p)
			case !has && reads:
				v.unexplained = append(v.unexplained, p)
			}
		}
	}
	return v, nil
}

// mark records on a user where the warehouse denies what the views give. That
// is a sign of a defect, and never changes an answer.
func (v *verification) mark(facts []connector.AccessFact) {
	count := map[string]int{}
	for _, p := range v.unexplained {
		count[p.userID]++
	}
	for _, f := range facts {
		if f.Principal != nil && count[f.Principal.Ref.ID] > 0 {
			f.Principal.Attributes["warehouse_disagrees"] = "HAS_TABLE_PRIVILEGE denies " + strconv.Itoa(count[f.Principal.Ref.ID]) + " sampled tables that the grant views give; report this"
		}
	}
}

// example names one pair of a list for a message.
func example(p []pair) string {
	return quote(p[0].user) + " on " + qualified(p[0].schema, p[0].table)
}

func (c *collector) gapsOfVerification(rt *rights, schemas []schemaInfo, v *verification) {
	missing := ": the user that reads grants lacks a right to see every grant on tables"
	var reason string
	switch {
	case v.failed:
		reason = unverified + missing
	case len(v.hidden) > 0:
		reason = hiddenGrants + ": " + strconv.Itoa(len(v.hidden)) + " of " + strconv.Itoa(v.asked) + " sampled reads, such as " + example(v.hidden) + missing
		if !rt.systemTables {
			// The holders of roles are not all visible either, which alone
			// would explain it.
			reason += "; or role memberships are hidden: GRANT ACCESS SYSTEM TABLE TO ROLE <role of " + quote(rt.user) + ">"
		}
	default:
		return
	}
	for _, sc := range schemas {
		c.out(connector.AccessFact{Gap: &connector.Gap{Object: c.schemas[sc.name], Reason: reason}})
	}
}
