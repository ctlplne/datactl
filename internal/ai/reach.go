package ai

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// Bounds of one reach question.
const (
	maxAccounts  = 50
	shownReached = 200
	maxRemovals  = 200
	refreshMost  = 200
)

// Account is an account through which an AI system reads data.
type Account struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Source string `json:"source_id"`
	Via    string `json:"via" doc:"Why the account counts: its own identity, a declared account, or a tool server or store that it uses"`

	id, source ids.UUID
	sourceName string
}

// Reached is one object that the system can read.
type Reached struct {
	Object     string   `json:"object_id"`
	Source     string   `json:"source_id"`
	Path       string   `json:"path"`
	Tier       string   `json:"tier"`
	Classes    []string `json:"classes"`
	State      string   `json:"state" enum:"allowed,limited,possible"`
	Account    string   `json:"account_id"`
	Via        string   `json:"via"`
	How        string   `json:"how" doc:"The shortest way, in words"`
	Overshared bool     `json:"overshared" doc:"Everybody at the source, or anybody, can read it too"`
}

// Fix lists what to remove at one source so that less flows in. It is the body
// of a proposal in the change contract; a second person approves it.
type Fix struct {
	Source      string   `json:"source_id"`
	Grants      []string `json:"grants"`
	Memberships []string `json:"memberships"`
}

// Destination is a place the system may send data through a gateway.
type Destination struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Trust    string `json:"trust"`
	Locality string `json:"locality"`
	Route    string `json:"route"`
	Approved bool   `json:"approved" doc:"Listed in the approved destinations of this entry"`
}

// Reach is what an AI system can read and where it can send it.
type Reach struct {
	Accounts     []Account      `json:"accounts"`
	Counts       map[string]int `json:"counts" doc:"Objects by tier"`
	Classes      []string       `json:"classes"`
	Items        []Reached      `json:"items"`
	Fixes        []Fix          `json:"changes" doc:"Grants and memberships to remove, ready for a change proposal"`
	Destinations []Destination  `json:"destinations"`
	Complete     bool           `json:"complete" doc:"False: there may be more, see unknown"`
	Unknown      []string       `json:"unknown"`
	Truncated    bool           `json:"truncated"`
}

// accounts finds the accounts through which an entry reads data: its own
// identity, accounts a person declared for it, and those of the tool servers
// and stores it uses.
func accounts(ctx context.Context, tx db.Tx, id, service ids.UUID) ([]Account, []string, error) {
	out, unknown := []Account{}, []string{}
	seen := map[ids.UUID]bool{}
	add := func(sql, via string, args ...any) (int, error) {
		rows, err := tx.Query(ctx, `SELECT p.id::text, p.name, p.source_id::text, s.name FROM principals p JOIN sources s ON s.id = p.source_id WHERE p.ended_at IS NULL AND s.status <> 'retired' AND `+sql+` ORDER BY p.id LIMIT 200`, args...)
		if err != nil {
			return 0, err
		}
		defer rows.Close()
		n := 0
		for rows.Next() {
			var a Account
			var prn, src string
			if err := rows.Scan(&prn, &a.Name, &src, &a.sourceName); err != nil {
				return 0, err
			}
			n++
			var err error
			if a.id, err = ids.ParseUUID(prn); err != nil {
				return 0, err
			}
			if a.source, err = ids.ParseUUID(src); err != nil {
				return 0, err
			}
			if seen[a.id] {
				continue
			}
			seen[a.id] = true
			a.ID, a.Source, a.Via = ids.Format("prn", a.id), ids.Format("src", a.source), via
			out = append(out, a)
		}
		return n, rows.Err()
	}
	declared := func(asset ids.UUID) ([]string, error) {
		rows, err := tx.Query(ctx, "SELECT DISTINCT value FROM ai_facts WHERE asset_id = $1 AND attribute = 'account_id' AND basis = 'declared' LIMIT 100", asset.String())
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var list []string
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err != nil {
				return nil, err
			}
			u, err := ids.Parse("prn", v)
			if err != nil {
				continue
			}
			list = append(list, u.String())
		}
		return list, rows.Err()
	}
	if !service.IsNil() {
		if _, err := add("p.identity_id IN (SELECT i.id FROM identities i WHERE i.service_id = $1)", "its own identity", service.String()); err != nil {
			return nil, nil, err
		}
	}
	own, err := declared(id)
	if err != nil {
		return nil, nil, err
	}
	if len(own) > 0 {
		if _, err := add("p.id = ANY($1::uuid[])", "a declared account", own); err != nil {
			return nil, nil, err
		}
	}
	// What it uses: the server of each tool, and whatever else it is linked to.
	rows, err := tx.Query(ctx, `SELECT DISTINCT COALESCE(o.parent_id, o.id)::text, COALESCE(p.name, o.name), COALESCE(p.kind, o.kind) FROM ai_links l JOIN ai_assets o ON o.id = l.to_id
		LEFT JOIN ai_assets p ON p.id = o.parent_id WHERE l.from_id = $1 AND l.kind IN ('uses','declares') ORDER BY 2 LIMIT 100`, id.String())
	if err != nil {
		return nil, nil, err
	}
	type used struct{ id, name, kind string }
	var list []used
	for rows.Next() {
		var u used
		if err := rows.Scan(&u.id, &u.name, &u.kind); err != nil {
			rows.Close()
			return nil, nil, err
		}
		list = append(list, u)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	for _, u := range list {
		uid, err := ids.ParseUUID(u.id)
		if err != nil {
			return nil, nil, err
		}
		d, err := declared(uid)
		if err != nil {
			return nil, nil, err
		}
		n := 0
		if len(d) > 0 {
			if n, err = add("p.id = ANY($1::uuid[])", "uses "+u.name, d); err != nil {
				return nil, nil, err
			}
		}
		if n == 0 && slices.Contains([]string{"mcp_server", "vector_store", "retrieval_index", "knowledge_source"}, u.kind) {
			unknown = append(unknown, "What "+u.name+" reads is unknown: nobody has declared the account it uses.")
		}
	}
	if len(out) == 0 {
		unknown = append(unknown, "No account is known that it reads data with, so what it can reach is unknown. Link its account to its identity, or declare the account on the entry.")
	}
	if len(out) > maxAccounts {
		out, unknown = out[:maxAccounts], append(unknown, "It has more accounts than are examined at once.")
	}
	return out, unknown, nil
}

// reachQuery narrows a reach question.
type reachQuery struct {
	overshared bool
	visible    func(source, site ids.UUID) bool // nil means everything
}

// reach joins the accounts of an entry with the access graph.
func (s *Service) reach(ctx context.Context, tx db.Tx, id, service ids.UUID, q reachQuery) (*Reach, error) {
	out := &Reach{Counts: map[string]int{}, Classes: []string{}, Items: []Reached{}, Fixes: []Fix{}, Destinations: []Destination{}, Accounts: []Account{}}
	list, unknown, err := accounts(ctx, tx, id, service)
	if err != nil {
		return nil, err
	}
	out.Unknown = unknown
	graphs := map[ids.UUID]*access.Graph{}
	fixes := map[ids.UUID]*Fix{}
	objects := map[ids.UUID]int{} // index into items, or -1
	var all []string
	for _, a := range list {
		var site *string
		var read *time.Time
		if err := tx.QueryRow(ctx, "SELECT site_id::text, access_at FROM sources WHERE id = $1", a.source.String()).Scan(&site, &read); err != nil {
			return nil, err
		}
		var at ids.UUID
		if site != nil {
			if at, err = ids.ParseUUID(*site); err != nil {
				return nil, err
			}
		}
		if q.visible != nil && !q.visible(a.source, at) {
			out.Unknown = append(out.Unknown, "It has an account in a source outside your scope.")
			continue
		}
		out.Accounts = append(out.Accounts, a)
		if read == nil {
			out.Unknown = append(out.Unknown, "The permissions of "+a.sourceName+" were never read, so what it can reach there is unknown.")
			continue
		}
		g := graphs[a.source]
		if g == nil {
			if g, err = access.LoadGraph(ctx, tx, a.source, time.Time{}); err != nil {
				return nil, err
			}
			graphs[a.source] = g
			if !g.Complete {
				out.Unknown = append(out.Unknown, "The permissions of "+a.sourceName+" were not read completely.")
			}
		}
		var broad []ids.UUID
		for _, p := range g.Principals(func(p *access.Principal) bool { return p.Broad() }) {
			broad = append(broad, p.ID)
		}
		complete, err := access.Walk(ctx, tx, g, a.id, "read", []string{"restricted", "confidential"}, func(h access.Hit) {
			over := slices.ContainsFunc(broad, h.Readable)
			if q.overshared && !over {
				return
			}
			fix := fixes[a.source]
			if fix == nil {
				fix = &Fix{Source: a.Source, Grants: []string{}, Memberships: []string{}}
				fixes[a.source] = fix
			}
			// For overshared data the grant to everybody is what has to go;
			// otherwise the ways of this account.
			for _, p := range h.Access.Paths {
				if over && !p.Broad {
					continue
				}
				if len(p.Steps) > 0 && !p.Broad {
					if m := p.Steps[0]; m.ChangeRef != "" {
						addRemoval(&fix.Memberships, ids.Format("mem", m.ID))
					}
				} else if p.Grant != nil && p.Grant.ChangeRef != "" && !p.Grant.Deny {
					addRemoval(&fix.Grants, ids.Format("agr", p.Grant.ID))
				}
			}
			if _, ok := objects[h.Object.ID]; ok {
				return
			}
			out.Counts[h.Tier]++
			all = append(all, h.Object.ID.String())
			if len(out.Items) >= shownReached {
				out.Truncated, objects[h.Object.ID] = true, -1
				return
			}
			objects[h.Object.ID] = len(out.Items)
			out.Items = append(out.Items, Reached{Object: ids.Format("obj", h.Object.ID), Source: a.Source, Path: h.Object.Path, Tier: h.Tier, Classes: []string{}, State: string(h.Access.State),
				Account: a.ID, Via: a.Via, How: h.Words(), Overshared: over})
		})
		if err != nil {
			return nil, err
		}
		if !complete {
			out.Unknown = append(out.Unknown, a.sourceName+" holds more sensitive objects than are examined at once; the numbers are a lower bound.")
		}
	}
	rows, err := tx.Query(ctx, "SELECT DISTINCT object_id::text, class_id FROM findings WHERE object_id = ANY($1::uuid[]) AND status NOT IN ('dismissed','resolved') ORDER BY 1,2", all)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var obj, class string
		if err := rows.Scan(&obj, &class); err != nil {
			rows.Close()
			return nil, err
		}
		u, err := ids.ParseUUID(obj)
		if err != nil {
			rows.Close()
			return nil, err
		}
		if !slices.Contains(out.Classes, class) {
			out.Classes = append(out.Classes, class)
		}
		if i, ok := objects[u]; ok && i >= 0 {
			out.Items[i].Classes = append(out.Items[i].Classes, class)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	slices.Sort(out.Classes)
	for _, f := range fixes {
		if len(f.Grants)+len(f.Memberships) > 0 {
			slices.Sort(f.Grants)
			slices.Sort(f.Memberships)
			out.Fixes = append(out.Fixes, *f)
		}
	}
	slices.SortFunc(out.Fixes, func(a, b Fix) int { return strings.Compare(a.Source, b.Source) })
	if err := destinations(ctx, tx, id, service, out); err != nil {
		return nil, err
	}
	out.Complete = len(out.Unknown) == 0
	return out, nil
}

func addRemoval(list *[]string, id string) {
	if len(*list) < maxRemovals && !slices.Contains(*list, id) {
		*list = append(*list, id)
	}
}

func destinations(ctx context.Context, tx db.Tx, id, service ids.UUID, out *Reach) error {
	if service.IsNil() {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT d.id::text, d.name, d.trust, d.locality, r.name, COALESCE(d.id = ANY(x.approved_destinations), false) FROM agents a
		JOIN gateway_routes r ON r.name = ANY(a.routes) AND r.enabled JOIN destinations d ON d.id = r.destination_id JOIN ai_assets x ON x.id = $2
		WHERE a.service_id = $1 ORDER BY r.name LIMIT 500`, service.String(), id.String())
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var d Destination
		var dst string
		if err := rows.Scan(&dst, &d.Name, &d.Trust, &d.Locality, &d.Route, &d.Approved); err != nil {
			return err
		}
		u, err := ids.ParseUUID(dst)
		if err != nil {
			return err
		}
		d.ID = ids.Format("dst", u)
		out.Destinations = append(out.Destinations, d)
	}
	return rows.Err()
}

func serviceOf(ctx context.Context, tx db.Tx, id ids.UUID) (ids.UUID, error) {
	var service string
	if err := tx.QueryRow(ctx, "SELECT COALESCE(service_id::text,'') FROM ai_assets WHERE id = $1 AND merged_into IS NULL", id.String()).Scan(&service); err != nil {
		if db.IsNoRows(err) {
			return ids.Nil, ErrNotFound
		}
		return ids.Nil, err
	}
	if service == "" {
		return ids.Nil, nil
	}
	return ids.ParseUUID(service)
}

// Reach answers what an entry can reach. Sources outside the caller's scope
// are reported as unknown, not left out silently.
func (s *Service) Reach(ctx context.Context, p *authn.Principal, id ids.UUID, overshared bool) (*Reach, error) {
	if !p.Access.CanSomewhere(authz.AccessRead) {
		return nil, ErrForbidden
	}
	var out *Reach
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		service, err := serviceOf(ctx, tx, id)
		if err != nil {
			return err
		}
		out, err = s.reach(ctx, tx, id, service, reachQuery{overshared: overshared, visible: func(source, site ids.UUID) bool { return p.Access.CanOn(authz.AccessRead, source, site) }})
		return err
	})
	return out, err
}

// RefreshReach counts again what each application and agent can reach, so that
// rules and lists can use it, and opens a review when a new class of data came
// within reach. The longest waiting come first.
func (s *Service) RefreshReach(ctx context.Context, tenant ids.UUID) error {
	var list []string
	if err := s.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text FROM ai_assets WHERE kind IN ('application','assistant','agent') AND merged_into IS NULL AND status <> 'retired' ORDER BY reach_at NULLS FIRST, id LIMIT $1`, refreshMost)
		if err != nil {
			return err
		}
		defer rows.Close()
		list = nil
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			list = append(list, id)
		}
		return rows.Err()
	}); err != nil {
		return err
	}
	for _, raw := range list {
		id, err := ids.ParseUUID(raw)
		if err != nil {
			return err
		}
		if err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error { return s.refresh(ctx, tx, tenant, id) }); err != nil {
			return err
		}
	}
	return s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error { return s.reconsider(ctx, tx, tenant) })
}

func (s *Service) refresh(ctx context.Context, tx db.Tx, tenant, id ids.UUID) error {
	if err := s.lockTenant(ctx, tx, tenant); err != nil {
		return err
	}
	service, err := serviceOf(ctx, tx, id)
	if err != nil {
		return err
	}
	r, err := s.reach(ctx, tx, id, service, reachQuery{})
	if err != nil {
		return err
	}
	k := &known{id: id}
	var reached bool
	if err := tx.QueryRow(ctx, `SELECT reach_at IS NOT NULL, status, ARRAY(SELECT x::text FROM unnest(approved_destinations) x), reach_restricted, reach_confidential FROM ai_assets WHERE id = $1`, id.String()).
		Scan(&reached, &k.status, &k.dests, new(int), new(int)); err != nil {
		return err
	}
	// The first count sets the baseline; only later news is a change.
	k.baseline = reached
	facts := []fact{}
	for _, c := range r.Classes {
		facts = append(facts, fact{"reaches_class", c, Inferred})
	}
	for _, t := range []string{"restricted", "confidential"} {
		if r.Counts[t] > 0 {
			facts = append(facts, fact{"reaches_tier", t, Inferred})
		}
	}
	for _, f := range facts {
		if _, _, err := s.addFact(ctx, tx, tenant, k, f, "access", s.now()); err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, "UPDATE ai_assets SET reach_at = $1, reach_restricted = $2, reach_confidential = $3, reach_complete = $4 WHERE id = $5", s.now(), r.Counts["restricted"], r.Counts["confidential"], r.Complete, id.String())
	return err
}
