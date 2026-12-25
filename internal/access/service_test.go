package access_test

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// company is a small estate with the usual mistake: a support group was put
// into a finance group that can read payroll.
type company struct {
	*apitest.Env
	tg     *target
	admin  *apitest.Client
	source ids.UUID
	object map[string]string // path to object ID
	who    map[string]string // role name to principal ID
}

func newCompany(t *testing.T) *company {
	t.Helper()
	c := &company{object: map[string]string{}, who: map[string]string{}}
	c.Env = apitest.New(t, func(e *apitest.Env) []api.Extension { return []api.Extension{&access.Service{DB: e.DB}} })
	c.admin = c.Admin(t)
	c.tg = newTarget(t)
	n := func(role string) string { return q(c.tg.prefix + "_" + role) }
	for _, r := range []string{"hr_analyst", "fin_analyst", "support_person", "ai_agent"} {
		c.tg.roles = append(c.tg.roles, c.tg.prefix+"_"+r)
		c.exec(t, "CREATE ROLE "+n(r)+" LOGIN")
	}
	for _, r := range []string{"g_payroll", "g_finance", "g_support"} {
		c.tg.roles = append(c.tg.roles, c.tg.prefix+"_"+r)
		c.exec(t, "CREATE ROLE "+n(r)+" NOLOGIN")
	}
	c.exec(t, "CREATE TABLE payroll (person text, salary int)", "CREATE TABLE orders (id int)", "CREATE TABLE ledger (id int)",
		"GRANT SELECT ON payroll TO "+n("g_payroll"), "GRANT SELECT ON ledger TO "+n("g_finance"), "GRANT SELECT ON orders TO "+n("g_support"),
		"GRANT "+n("g_payroll")+" TO "+n("hr_analyst")+", "+n("g_finance"),
		"GRANT "+n("g_finance")+" TO "+n("fin_analyst")+", "+n("g_support"), // the second one is the mistake
		"GRANT "+n("g_support")+" TO "+n("support_person")+", "+n("ai_agent"))
	c.scan(t)
	return c
}

func (c *company) exec(t *testing.T, sql ...string) {
	t.Helper()
	for _, x := range sql {
		if _, err := c.tg.super.Exec(context.Background(), x); err != nil {
			t.Fatalf("%s: %v", x, err)
		}
	}
}

// scan collects the current state into a new source and marks payroll as
// restricted, as a classification would.
func (c *company) scan(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	var tenant string
	if err := c.DB.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT id::text FROM datactl.tenant_list() LIMIT 1").Scan(&tenant)
	}); err != nil {
		t.Fatal(err)
	}
	u, err := ids.ParseUUID(tenant)
	if err != nil {
		t.Fatal(err)
	}
	c.source = collect(t, c.Env.Env, u, c.tg)
	if err := c.DB.InTenant(ctx, u, func(ctx context.Context, tx db.Tx) error {
		if _, err := tx.Exec(ctx, "UPDATE objects SET max_tier = CASE name WHEN 'payroll' THEN 'restricted' WHEN 'ledger' THEN 'confidential' ELSE 'internal' END WHERE kind = 'table' AND source_id = $1", c.source.String()); err != nil {
			return err
		}
		for sql, m := range map[string]map[string]string{"SELECT id::text, name FROM objects WHERE source_id = $1 AND kind = 'table'": c.object, "SELECT id::text, name FROM principals WHERE source_id = $1": c.who} {
			prefix := "prn"
			if m["x"] == "" && strings.Contains(sql, "objects") {
				prefix = "obj"
			}
			rows, err := tx.Query(ctx, sql, c.source.String())
			if err != nil {
				return err
			}
			for rows.Next() {
				var id, name string
				if err := rows.Scan(&id, &name); err != nil {
					return err
				}
				x, err := ids.ParseUUID(id)
				if err != nil {
					return err
				}
				m[strings.TrimPrefix(name, c.tg.prefix+"_")] = ids.Format(prefix, x)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func (c *company) readers(t *testing.T, object, query string) (access.ObjectAccess, map[string]access.Reader) {
	t.Helper()
	var out access.ObjectAccess
	c.admin.Must("GET", "/api/v1/objects/"+c.object[object]+"/access"+query, nil, &out)
	by := map[string]access.Reader{}
	for _, r := range out.Items {
		by[strings.TrimPrefix(r.Principal.Name, c.tg.prefix+"_")] = r
	}
	return out, by
}

// TestAgentReadsPayrollThroughNestedGroups walks the way an analyst would: who
// can read payroll, why the agent can, and which single change ends it.
func TestAgentReadsPayrollThroughNestedGroups(t *testing.T) {
	c := newCompany(t)
	list, by := c.readers(t, "payroll", "")
	for _, r := range []string{"hr_analyst", "fin_analyst", "support_person", "ai_agent"} {
		if by[r].State != access.Allowed {
			t.Errorf("%s: %+v", r, by[r])
		}
	}
	if list.CollectedAt == nil || list.Everybody || list.Counts["allowed"] < 5 { // four people and the superuser
		t.Errorf("summary: %+v", list)
	}
	if s := by["ai_agent"].Summary; !strings.Contains(s, "g_support, then") || !strings.Contains(s, "g_finance, then") || !strings.HasSuffix(s, "g_payroll, which has SELECT") {
		t.Errorf("the way is told as %q", s)
	}
	var x access.Explanation
	c.admin.Must("GET", "/api/v1/objects/"+c.object["payroll"]+"/access/"+c.who["ai_agent"], nil, &x)
	if x.State != access.Allowed || len(x.Paths) != 1 || len(x.Paths[0].Steps) != 3 || len(x.Fixes) != 4 {
		t.Fatalf("explanation: %+v", x)
	}
	// Four removals end this access. Each one says what else it changes.
	name := func(p access.PrincipalBrief) string { return strings.TrimPrefix(p.Name, c.tg.prefix+"_") }
	others := map[string]string{}
	for _, f := range x.Fixes {
		if !f.Possible || f.Impact == nil || !f.Impact.Complete {
			t.Errorf("fix %+v", f)
		}
		var lost []string
		for _, o := range f.Others {
			lost = append(lost, name(o))
		}
		var steps []string
		for _, s := range f.Steps {
			steps = append(steps, strings.ReplaceAll(s.Text, c.tg.prefix+"_", ""))
		}
		others[strings.Join(steps, " and ")] = fmt.Sprintf("%v %d", lost, f.Impact.Total)
	}
	want := map[string]string{
		"Remove ai_agent from g_support":          "[] 3",                           // it also loses its orders
		"Remove g_support from g_finance":         "[support_person] 4",             // payroll and ledger for both
		"Remove g_finance from g_payroll":         "[fin_analyst support_person] 3", // the finance analyst loses payroll
		"Remove SELECT on payroll from g_payroll": "[fin_analyst hr_analyst support_person] 4",
	}
	for k, v := range want {
		if others[k] != v {
			t.Errorf("%s: %q, want %q", k, others[k], v)
		}
	}
	// The other direction: what sensitive data the agent reaches.
	var r access.Reach
	c.admin.Must("GET", "/api/v1/principals/"+c.who["ai_agent"]+"/objects", nil, &r)
	var paths []string
	for _, o := range r.Items {
		paths = append(paths, o.Path+" "+o.Tier)
	}
	if !slices.Equal(paths, []string{"public/ledger confidential", "public/payroll restricted"}) || r.Next != "" {
		t.Errorf("reach: %v %q", paths, r.Next)
	}
	c.admin.Must("GET", "/api/v1/principals/"+c.who["ai_agent"]+"/objects?tier=all&limit=1", nil, &r)
	if len(r.Items) != 1 || r.Next == "" {
		t.Fatalf("first page: %+v", r)
	}
	c.admin.Must("GET", "/api/v1/principals/"+c.who["ai_agent"]+"/objects?tier=all&limit=5&after="+r.Next, nil, &r)
	if len(r.Items) != 2 {
		t.Errorf("second page: %+v", r)
	}
	// Somebody whose role covers another source sees nothing of this one.
	outsider := c.admin.Join("lea@halden.example")
	if status, _ := outsider.Do("GET", "/api/v1/objects/"+c.object["payroll"]+"/access", nil, nil); status != http.StatusForbidden && status != http.StatusNotFound {
		t.Errorf("a person without a role got %d", status)
	}
	if status, _ := c.admin.Do("GET", "/api/v1/principals/"+c.who["ai_agent"]+"/objects?after=xyz", nil, nil); status != http.StatusBadRequest {
		t.Errorf("a broken page marker got %d", status)
	}
}

// TestTwoWaysNeedTwoRemovals covers the common case that no single removal
// helps, because somebody also gave the agent a direct grant.
func TestTwoWaysNeedTwoRemovals(t *testing.T) {
	c := newCompany(t)
	n := func(role string) string { return q(c.tg.prefix + "_" + role) }
	c.exec(t, "GRANT SELECT ON payroll TO "+n("ai_agent"))
	c.scan(t)
	var x access.Explanation
	c.admin.Must("GET", "/api/v1/objects/"+c.object["payroll"]+"/access/"+c.who["ai_agent"], nil, &x)
	if len(x.Paths) != 2 || len(x.Fixes) != 4 {
		t.Fatalf("explanation: %+v", x)
	}
	for i, f := range x.Fixes {
		var steps []string
		for _, s := range f.Steps {
			steps = append(steps, strings.ReplaceAll(s.Text, c.tg.prefix+"_", ""))
		}
		if len(steps) != 2 || !slices.Contains(steps, "Remove SELECT on payroll from ai_agent") {
			t.Errorf("proposal %v does not close both ways", steps)
		}
		if i == 0 && (len(f.Others) != 0 || !slices.Contains(steps, "Remove ai_agent from g_support")) {
			t.Errorf("the first proposal should touch nobody else: %v %+v", steps, f.Others)
		}
	}
}

// TestLinkingAccounts connects the database role with the agent behind it.
func TestLinkingAccounts(t *testing.T) {
	c := newCompany(t)
	var d access.PrincipalDetail
	c.admin.Must("PUT", "/api/v1/principals/"+c.who["ai_agent"]+"/identity", map[string]any{"identity_id": "", "kind": "agent", "name": "Support assistant", "email": "", "service_id": ""}, &d)
	if d.IdentityName != "Support assistant" || d.Basis != "confirmed" || len(d.MemberOf) != 1 {
		t.Fatalf("linked: %+v", d)
	}
	var list api.Page[access.Identity]
	c.admin.Must("GET", "/api/v1/identities?kind=agent", nil, &list)
	if len(list.Items) != 1 || list.Items[0].Accounts != 1 {
		t.Fatalf("identities: %+v", list)
	}
	_, by := c.readers(t, "payroll", "")
	if by["ai_agent"].Principal.Identity != list.Items[0].ID {
		t.Errorf("the list of readers does not know the agent: %+v", by["ai_agent"])
	}
	var accounts api.Page[access.PrincipalSummary]
	c.admin.Must("GET", "/api/v1/principals?identity="+list.Items[0].ID, nil, &accounts)
	if len(accounts.Items) != 1 {
		t.Errorf("accounts of the agent: %+v", accounts)
	}
	var after access.PrincipalDetail
	c.admin.Must("PUT", "/api/v1/principals/"+c.who["ai_agent"]+"/identity", map[string]any{"identity_id": "", "kind": "", "name": "", "email": "", "service_id": ""}, &after)
	if after.Identity != "" || after.Basis != "" {
		t.Errorf("the link was not removed: %+v", after)
	}
}
