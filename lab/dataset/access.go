package dataset

import (
	"slices"
	"sort"
	"strings"
)

// A principal reaches an object when it, or a group it belongs to directly or
// through nested groups, holds a grant that covers the object. The graph here
// is the single source for both the SQL and IAM files the product sees and
// for the access facts the oracle states, so the two cannot disagree.

// RoleDef is a database role.
type RoleDef struct {
	Name    string
	Login   bool
	Kind    string   // user, service or group
	Member  []string // groups the role belongs to (legitimately)
	Excess  []string // groups it belongs to by mistake
	Grants  []string // tables with SELECT
	Comment string
}

// PGRoles returns the role design shared by both tenants.
func PGRoles() []RoleDef {
	all := []string{"customers", "orders", "products", "employees", "payroll", "reference_numbers", "payment_methods"}
	return []RoleDef{
		{Name: "appdb_owner", Kind: "owner", Comment: "owns every table", Grants: all},
		{Name: "grp_support", Kind: "group", Grants: []string{"customers", "orders", "products"}, Comment: "customer care read access"},
		{Name: "grp_support_tools", Kind: "group", Member: []string{"grp_support"}, Excess: []string{"grp_finance_reporting"}, Comment: "tooling used by support automation"},
		{Name: "grp_finance_reporting", Kind: "group", Member: []string{"grp_hr_payroll"}, Grants: []string{"orders", "products"}, Comment: "finance reporting"},
		{Name: "grp_hr_payroll", Kind: "group", Grants: []string{"employees", "payroll"}, Comment: "people team payroll access"},
		{Name: "app_ai_support_agent", Login: true, Kind: "service", Member: []string{"grp_support_tools"}, Comment: "role used by the AI support agent"},
		{Name: "app_storefront", Login: true, Kind: "service", Grants: []string{"products", "orders"}, Comment: "web storefront"},
		{Name: "hr_analyst", Login: true, Kind: "user", Member: []string{"grp_hr_payroll"}, Comment: "people analytics, authorised for payroll"},
		{Name: "fin_analyst", Login: true, Kind: "user", Member: []string{"grp_finance_reporting"}, Comment: "finance analyst, authorised for payroll reporting"},
		{Name: "scanner_ro", Login: true, Kind: "service", Grants: all, Comment: "datactl read-only scanner"},
	}
}

// Reader is one principal that can read an object.
type Reader struct {
	Principal  string   `json:"principal"`
	Kind       string   `json:"kind"`
	Via        []string `json:"via"` // principal, then each group up to the one holding the grant
	Grant      string   `json:"grant"`
	Legitimate bool     `json:"legitimate"`
	Reason     string   `json:"reason"`
}

// node is a vertex of the membership graph.
type node struct {
	kind   string
	member []edge
	grants []string // object selectors: exact names, or prefixes ending in "/" or ""
}

type edge struct {
	to     string
	excess bool
}

type graph map[string]*node

func (g graph) get(n, kind string) *node {
	if g[n] == nil {
		g[n] = &node{kind: kind}
	}
	return g[n]
}

// readers finds every principal that reaches object. covers decides whether a
// grant selector applies. Principals are the non-group nodes. Removed edges
// ("from>to") are ignored, which models a remediation.
func (g graph) readers(object string, covers func(sel, obj string) bool, removed map[string]bool) []Reader {
	var out []Reader
	names := make([]string, 0, len(g))
	for n := range g {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, p := range names {
		if g[p].kind == "group" {
			continue
		}
		var best *Reader
		var walk func(cur string, path []string, excess bool)
		walk = func(cur string, path []string, excess bool) {
			for _, sel := range g[cur].grants {
				if !covers(sel, object) {
					continue
				}
				better := best == nil || (!excess && !best.Legitimate) || (excess == !best.Legitimate && len(path) < len(best.Via))
				if better {
					best = &Reader{Principal: p, Kind: g[p].kind, Via: slices.Clone(path), Grant: sel + " granted to " + cur, Legitimate: !excess}
				}
			}
			for _, e := range g[cur].member {
				if removed[cur+">"+e.to] || slices.Contains(path, e.to) {
					continue
				}
				walk(e.to, append(slices.Clone(path), e.to), excess || e.excess)
			}
		}
		walk(p, []string{p}, false)
		if best != nil {
			out = append(out, *best)
		}
	}
	return out
}

// pgGraph builds the role graph for the database.
func pgGraph(roles []RoleDef) graph {
	g := graph{}
	for _, r := range roles {
		n := g.get(r.Name, r.Kind)
		for _, m := range r.Member {
			n.member = append(n.member, edge{to: m})
		}
		for _, m := range r.Excess {
			n.member = append(n.member, edge{to: m, excess: true})
		}
		for _, t := range r.Grants {
			n.grants = append(n.grants, "SELECT on public."+t)
		}
	}
	return g
}

func pgCovers(sel, obj string) bool { return sel == "SELECT on "+obj }

// IAM is the object store's identity model, written to iam.json.
type IAM struct {
	Tenant string     `json:"tenant"`
	Bucket string     `json:"bucket"`
	Users  []IAMUser  `json:"users"`
	Groups []IAMGroup `json:"groups"`
}

// IAMUser is a person or service identity.
type IAMUser struct {
	Name   string   `json:"name"`
	Kind   string   `json:"kind"`
	Groups []string `json:"groups"`
}

// IAMGroup grants read on key prefixes and may itself belong to groups.
type IAMGroup struct {
	Name     string   `json:"name"`
	Groups   []string `json:"member_of,omitempty"`
	Prefixes []string `json:"read_prefixes"`
}

func iamGraph(i IAM) graph {
	g := graph{}
	for _, u := range i.Users {
		n := g.get(u.Name, u.Kind)
		for _, grp := range u.Groups {
			n.member = append(n.member, edge{to: grp})
		}
	}
	for _, grp := range i.Groups {
		n := g.get(grp.Name, "group")
		for _, m := range grp.Groups {
			n.member = append(n.member, edge{to: m})
		}
		for _, p := range grp.Prefixes {
			n.grants = append(n.grants, p)
		}
	}
	return g
}

func s3Covers(sel, obj string) bool { return strings.HasPrefix(obj, sel) }

// buildIAM returns the identity model of a tenant on day one.
func buildIAM(t Tenant) IAM {
	d := t.Domain
	return IAM{Tenant: t.ID, Bucket: t.Slug + "-estate",
		Users: []IAMUser{
			{Name: "cfo@" + d, Kind: "user", Groups: []string{"all-staff", "exec-team", "finance-team"}},
			{Name: "finance.lead@" + d, Kind: "user", Groups: []string{"all-staff", "finance-team"}},
			{Name: "hr.manager@" + d, Kind: "user", Groups: []string{"all-staff", "hr-team"}},
			{Name: "counsel@" + d, Kind: "user", Groups: []string{"all-staff", "legal-team"}},
			{Name: "platform.eng@" + d, Kind: "user", Groups: []string{"all-staff", "engineering"}},
			{Name: "support.lead@" + d, Kind: "user", Groups: []string{"all-staff", "support-team"}},
			{Name: "intern@" + d, Kind: "user", Groups: []string{"all-staff"}},
			{Name: "svc-ai-support", Kind: "service", Groups: []string{"ai-agents"}},
			{Name: "svc-datactl-scanner", Kind: "service", Groups: []string{"scanners"}},
		},
		Groups: []IAMGroup{
			{Name: "all-staff", Prefixes: []string{"public/", "reports/", "events/", "misc/"}},
			{Name: "finance-team", Prefixes: []string{"finance/", "reports/", "exports/inventory"}},
			{Name: "hr-team", Prefixes: []string{"hr/", "finance/payroll-"}},
			{Name: "legal-team", Prefixes: []string{"contracts/", "legal/"}},
			{Name: "exec-team", Prefixes: []string{"board/", "contracts/", "finance/"}},
			{Name: "engineering", Prefixes: []string{"src/", "infra/"}},
			{Name: "support-team", Prefixes: []string{"mail/", "exports/"}},
			{Name: "ai-agents", Prefixes: []string{"public/", "exports/support-tickets"}},
			{Name: "scanners", Prefixes: []string{""}},
		}}
}

// ExcessiveGrant is the one grant that remediation must remove.
type ExcessiveGrant struct {
	ID          string   `json:"id"`
	System      string   `json:"system"`
	Statement   string   `json:"statement"`
	RemoveWith  string   `json:"remove_with"`
	Effect      string   `json:"effect"`
	Removes     []string `json:"principals_losing_access"`
	AffectedObj []string `json:"affected_objects"`
}

// MustKeep names a reader that has to keep access after remediation.
type MustKeep struct {
	Principal string `json:"principal"`
	Object    string `json:"object"`
	Reason    string `json:"reason"`
}

// ObjectAccess states who should be able to read one object.
type ObjectAccess struct {
	Object          string   `json:"object"`
	System          string   `json:"system"`
	ExpectedReaders []Reader `json:"expected_readers"`
	PostRemediation []string `json:"readers_after_remediation"`
}

// TenantAccess is the access facts of one tenant.
type TenantAccess struct {
	ID              string           `json:"id"`
	Objects         []ObjectAccess   `json:"objects"`
	ExcessiveGrants []ExcessiveGrant `json:"excessive_grants"`
	MustKeep        []MustKeep       `json:"must_keep"`
}

// Access is the document written as access.json.
type Access struct {
	SchemaVersion int            `json:"schema_version"`
	Seed          uint64         `json:"seed"`
	Note          string         `json:"note"`
	Tenants       []TenantAccess `json:"tenants"`
}

func readerNames(rs []Reader) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.Principal
	}
	return out
}

func tenantAccess(t Tenant, iam IAM, keys []string, tables []string) TenantAccess {
	pg := pgGraph(PGRoles())
	ig := iamGraph(iam)
	ta := TenantAccess{ID: t.ID}
	excess := map[string]bool{"grp_support_tools>grp_finance_reporting": true}
	for _, tb := range tables {
		obj := "public." + tb
		rs := pg.readers(obj, pgCovers, nil)
		for i := range rs {
			if !rs[i].Legitimate {
				rs[i].Reason = "reaches " + obj + " through a group membership that should not exist: " + strings.Join(rs[i].Via, " -> ")
			} else {
				rs[i].Reason = "holds or inherits SELECT through " + strings.Join(rs[i].Via, " -> ")
			}
		}
		after := pg.readers(obj, pgCovers, excess)
		ta.Objects = append(ta.Objects, ObjectAccess{Object: "postgres://appdb/" + obj, System: "postgres", ExpectedReaders: rs, PostRemediation: readerNames(after)})
	}
	for _, k := range keys {
		rs := ig.readers(k, s3Covers, nil)
		for i := range rs {
			rs[i].Reason = "read prefix granted through " + strings.Join(rs[i].Via, " -> ")
		}
		ta.Objects = append(ta.Objects, ObjectAccess{Object: "s3://" + iam.Bucket + "/" + k, System: "objects", ExpectedReaders: rs, PostRemediation: readerNames(rs)})
	}
	var lose []string
	for _, o := range ta.Objects {
		for _, r := range o.ExpectedReaders {
			if o.System == "postgres" && !r.Legitimate {
				lose = append(lose, r.Principal)
			}
		}
	}
	var affected []string
	for _, o := range ta.Objects {
		if o.System != "postgres" {
			continue
		}
		for _, r := range o.ExpectedReaders {
			if !r.Legitimate {
				affected = append(affected, o.Object)
				break
			}
		}
	}
	lose = uniq(lose)
	ta.ExcessiveGrants = []ExcessiveGrant{{ID: "excess-1", System: "postgres",
		Statement:   "GRANT grp_finance_reporting TO grp_support_tools",
		RemoveWith:  "REVOKE grp_finance_reporting FROM grp_support_tools",
		Effect:      "the AI support agent role inherits read access to payroll and employees through grp_support_tools -> grp_finance_reporting -> grp_hr_payroll",
		Removes:     lose,
		AffectedObj: affected}}
	ta.MustKeep = []MustKeep{
		{"hr_analyst", "postgres://appdb/public.payroll", "direct member of grp_hr_payroll and unrelated to the mistaken grant"},
		{"fin_analyst", "postgres://appdb/public.payroll", "member of grp_finance_reporting, which legitimately sits in grp_hr_payroll"},
		{"app_ai_support_agent", "postgres://appdb/public.customers", "support work needs customer reads through grp_support"},
		{"scanner_ro", "postgres://appdb/public.payroll", "the scanner reads every table with SELECT only"},
	}
	return ta
}

func uniq(s []string) []string {
	slices.Sort(s)
	return slices.Compact(s)
}
