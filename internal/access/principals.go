package access

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/inventory"
)

// PrincipalSummary is an account, group or role in a list.
type PrincipalSummary struct {
	PrincipalBrief
	SourceID     string     `json:"source_id"`
	SourceName   string     `json:"source_name"`
	IdentityName string     `json:"identity_name,omitempty"`
	FirstSeen    time.Time  `json:"first_seen"`
	EndedAt      *time.Time `json:"ended_at,omitempty" doc:"When it disappeared from the source"`
}

// PrincipalDetail adds what the provider says and the direct memberships.
type PrincipalDetail struct {
	PrincipalSummary
	Attributes map[string]string `json:"attributes"`
	Basis      string            `json:"identity_basis,omitempty" doc:"Why the account is linked to its identity: email, login or confirmed by a person"`
	// The list of members below hides the word of the same name in the account itself, so it is said again here.
	MembersUnknown bool       `json:"members_unknown,omitempty" doc:"A group or role whose members datactl cannot see: an empty list of members does not mean that it has none"`
	MemberOf       []StepInfo `json:"member_of"`
	Members        []StepInfo `json:"members"`
	MoreGroups     int        `json:"more_groups,omitempty"`
	MoreMember     int        `json:"more_members,omitempty"`
	// Set for a group whose members could not be read again.
	MembersUnconfirmedSince *time.Time `json:"members_unconfirmed_since,omitempty" doc:"The members could not be read since this time; those listed are the ones last known"`
}

// PrincipalFilter narrows the list.
type PrincipalFilter struct {
	Source, Identity, After ids.UUID
	Kind, Query             string
	Ended                   bool
	Limit                   int
}

const principalQuery = `SELECT p.id::text, p.name, p.kind, p.email, p.enabled, COALESCE(p.identity_id::text,''), COALESCE(i.name,''), p.source_id::text, s.name, p.first_seen_at, p.ended_at,
	p.kind IN ('group','role') AND COALESCE(p.attributes->>'members','') = 'unknown', COALESCE(p.attributes->>'outside','') = 'true'
	FROM principals p JOIN sources s ON s.id = p.source_id LEFT JOIN identities i ON i.id = p.identity_id`

func scanPrincipal(row interface{ Scan(...any) error }) (PrincipalSummary, error) {
	var x PrincipalSummary
	var id, identity, source string
	var unknown bool
	if err := row.Scan(&id, &x.Name, &x.Kind, &x.Email, &x.Enabled, &identity, &x.IdentityName, &source, &x.SourceName, &x.FirstSeen, &x.EndedAt, &unknown, &x.Outside); err != nil {
		return x, err
	}
	if unknown {
		x.Members = connector.MembersUnknown
	}
	var err error
	if x.ID, err = format("prn", id); err != nil {
		return x, err
	}
	if x.SourceID, err = format("src", source); err != nil {
		return x, err
	}
	if identity != "" {
		x.Identity, err = format("idn", identity)
	}
	return x, err
}

func format(prefix, id string) (string, error) {
	u, err := ids.ParseUUID(id)
	return ids.Format(prefix, u), err
}

// Principals lists accounts, groups and roles.
func (s *Service) Principals(ctx context.Context, p *authn.Principal, f PrincipalFilter) ([]PrincipalSummary, error) {
	out := []PrincipalSummary{}
	all, sources, sites := p.Access.Filter(authz.AccessRead)
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, principalQuery+` WHERE ($1 OR p.source_id = ANY($2::uuid[]) OR s.site_id = ANY($3::uuid[]))
			AND ($4 = '' OR p.source_id::text = $4) AND ($5 = '' OR p.kind = $5) AND ($6 = '' OR lower(p.name) LIKE '%' || lower($6) || '%' OR p.email LIKE '%' || lower($6) || '%')
			AND ($7 = '' OR p.identity_id::text = $7) AND ($8 = '' OR p.id > $8::uuid) AND ($9 OR p.ended_at IS NULL) ORDER BY p.id LIMIT $10`,
			all, sources, sites, text(f.Source), f.Kind, likeEscape(f.Query), text(f.Identity), text(f.After), f.Ended, f.Limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			x, err := scanPrincipal(rows)
			if err != nil {
				return err
			}
			out = append(out, x)
		}
		return rows.Err()
	})
	return out, err
}

func text(u ids.UUID) string {
	if u.IsNil() {
		return ""
	}
	return u.String()
}

func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// find reads one principal inside the caller's scope.
func (s *Service) find(ctx context.Context, tx db.Tx, p *authn.Principal, id ids.UUID) (PrincipalSummary, ids.UUID, error) {
	all, sources, sites := p.Access.Filter(authz.AccessRead)
	x, err := scanPrincipal(tx.QueryRow(ctx, principalQuery+` WHERE p.id = $4 AND ($1 OR p.source_id = ANY($2::uuid[]) OR s.site_id = ANY($3::uuid[]))`, all, sources, sites, id.String()))
	if db.IsNoRows(err) {
		return x, ids.Nil, ErrNotFound
	}
	if err != nil {
		return x, ids.Nil, err
	}
	src, err := ids.Parse("src", x.SourceID)
	return x, src, err
}

const shownMembers = 200

// Principal shows one account, group or role.
func (s *Service) Principal(ctx context.Context, p *authn.Principal, id ids.UUID) (*PrincipalDetail, error) {
	out := &PrincipalDetail{Attributes: map[string]string{}, MemberOf: []StepInfo{}, Members: []StepInfo{}}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		x, source, err := s.find(ctx, tx, p, id)
		if err != nil {
			return err
		}
		out.PrincipalSummary = x
		var attrs []byte
		if err := tx.QueryRow(ctx, "SELECT attributes, identity_basis FROM principals WHERE id = $1", id.String()).Scan(&attrs, &out.Basis); err != nil {
			return err
		}
		if err := json.Unmarshal(attrs, &out.Attributes); err != nil {
			return err
		}
		g, err := s.graph(ctx, tx, p.Tenant, source, time.Time{})
		if err != nil {
			return err
		}
		steps := func(es []*Edge) (list []StepInfo, more int) {
			list = []StepInfo{}
			for _, e := range es {
				if len(list) == shownMembers {
					return list, len(es) - shownMembers
				}
				list = append(list, StepInfo{ID: ids.Format("mem", e.ID), Member: brief(g.principals[e.Member]), Group: brief(g.principals[e.Group]), Inherits: e.Inherits,
					Condition: e.Condition, Since: e.Since, Removable: e.ChangeRef != ""})
			}
			return list, 0
		}
		out.MemberOf, out.MoreGroups = steps(g.up[id])
		out.MembersUnknown = out.PrincipalBrief.Members != ""
		out.Members, out.MoreMember = steps(g.down[id])
		if since, ok := g.UnreadSince(id); ok {
			out.MembersUnconfirmedSince = &since
		}
		return nil
	})
	return out, err
}

// Reached is one object that an identity can reach.
type Reached struct {
	Object     string   `json:"object_id"`
	Path       string   `json:"path"`
	Kind       string   `json:"kind"`
	Tier       string   `json:"tier"`
	State      State    `json:"state" enum:"allowed,limited,possible,blocked"`
	Summary    string   `json:"summary"`
	Columns    []string `json:"columns,omitempty"`
	Conditions []string `json:"conditions,omitempty"`
	// Set when the answer rests on permissions that could not be read again.
	UnconfirmedSince *time.Time `json:"unconfirmed_since,omitempty"`
}

// Reach is what an identity can reach in its source.
type Reach struct {
	Principal PrincipalBrief `json:"principal"`
	Action    string         `json:"action"`
	Examined  int            `json:"examined" doc:"Objects looked at for this page"`
	Items     []Reached      `json:"items"`
	Limits    []string       `json:"limits"`
	Next      string         `json:"next,omitempty" doc:"Pass as after to continue. A page can be empty and still have a next one"`
}

const (
	reachBatch = 500
	reachMost  = 5000
)

// Reaches lists the objects an identity can act on, sensitive ones by default.
func (s *Service) Reaches(ctx context.Context, p *authn.Principal, id ids.UUID, action, tier, after string, limit int) (*Reach, error) {
	if action == "" {
		action = "read"
	}
	if !slices.Contains(actions, action) {
		return nil, fmt.Errorf("%w: unknown action %q", ErrInvalid, action)
	}
	tiers := []string{"confidential", "restricted"}
	switch tier {
	case "", "sensitive":
	case "all":
		tiers = nil
	default:
		tiers = []string{tier}
	}
	out := &Reach{Action: action, Items: []Reached{}, Limits: []string{}}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		_, source, err := s.find(ctx, tx, p, id)
		if err != nil {
			return err
		}
		g, err := s.graph(ctx, tx, p.Tenant, source, time.Time{})
		if err != nil {
			return err
		}
		who := g.principals[id]
		if who == nil {
			return ErrNotFound
		}
		out.Principal = brief(who)
		if m := rulesFor(g.SourceKind).missing; m != "" {
			out.Limits = append(out.Limits, m)
		}
		if !g.Complete {
			out.Limits = append(out.Limits, "The permissions of this source were never read completely. Run an access scan.")
		}
		unconfirmed := false
		for out.Examined < reachMost {
			objs, levels, err := loadBatch(ctx, tx, source, tiers, after, reachBatch)
			if err != nil {
				return err
			}
			if len(objs) == 0 {
				out.Next = ""
				return nil
			}
			var all []ids.UUID
			seen := map[ids.UUID]bool{}
			for _, o := range objs {
				for _, x := range objectIDs(o) {
					if !seen[x] {
						seen[x] = true
						all = append(all, x)
					}
				}
			}
			grants, err := LoadGrants(ctx, tx, all, time.Time{})
			if err != nil {
				return err
			}
			if err := markObjects(ctx, tx, objs, time.Time{}); err != nil {
				return err
			}
			for i, o := range objs {
				out.Examined++
				after = o.Path + "\x00" + o.ID.String()
				e := NewEvaluator(g, o, action, grants)
				if a := e.For(who); a.State != None {
					r := e.reader(a)
					item := Reached{Object: ids.Format("obj", o.ID), Path: o.Path, Kind: o.Kind, Tier: levels[i], State: a.State, Summary: r.Summary, Columns: a.Columns, Conditions: r.Conditions}
					if since, ok := e.Unconfirmed(); ok {
						item.UnconfirmedSince = &since
						if !unconfirmed {
							unconfirmed = true
							out.Limits = append(out.Limits, "Some of these could not be confirmed, because the source did not let datactl read all of their permissions. They show what was last known.")
						}
					}
					out.Items = append(out.Items, item)
				}
				if len(out.Items) == limit {
					out.Next = after
					return nil
				}
			}
			out.Next = after
			if len(objs) < reachBatch {
				out.Next = ""
				return nil
			}
		}
		return nil
	})
	return out, err
}

// Sum says how much sensitive data an identity can act on.
type Sum struct {
	Restricted   int
	Confidential int
	Own          int       // of them, those not reached only because everybody can
	Approved     int       // left out, because somebody responsible wants it
	Examples     []Reached // the first few, most sensitive first
	Complete     bool      // false when the source was too large to look at everything
}

const (
	sumObjects  = 20000
	sumExamples = 10
)

// SumOf counts the sensitive objects of a source that an identity can act on
// without an approval.
func SumOf(ctx context.Context, tx db.Tx, g *Graph, who ids.UUID, action string, approved *Approvals) (*Sum, error) {
	out := &Sum{Complete: true}
	p := g.principals[who]
	if p == nil {
		return out, nil
	}
	for _, tier := range []string{"restricted", "confidential"} {
		after := ""
		for looked := 0; ; looked += reachBatch {
			if looked >= sumObjects {
				out.Complete = false
				break
			}
			objs, _, err := loadBatch(ctx, tx, g.Source, []string{tier}, after, reachBatch)
			if err != nil {
				return nil, err
			}
			if len(objs) == 0 {
				break
			}
			var list []ids.UUID
			for _, o := range objs {
				list = append(list, o.ID)
				after = o.Path + "\x00" + o.ID.String()
			}
			evs, err := Evaluators(ctx, tx, g, list, action, time.Time{})
			if err != nil {
				return nil, err
			}
			for _, o := range objs {
				e := evs[o.ID]
				a := e.For(p)
				if stateRank[a.State] < stateRank[Possible] {
					continue
				}
				if approved.Of(who, o, action) != nil {
					out.Approved++
					continue
				}
				if slices.ContainsFunc(a.Paths, func(x Path) bool {
					return stateRank[x.State] >= stateRank[Possible] && (!x.Broad || x.Grant.Principal == who)
				}) {
					out.Own++
				}
				if tier == "restricted" {
					out.Restricted++
				} else {
					out.Confidential++
				}
				if len(out.Examples) < sumExamples {
					out.Examples = append(out.Examples, Reached{Object: ids.Format("obj", o.ID), Path: o.Path, Kind: o.Kind, Tier: tier, State: a.State, Summary: e.reader(a).Summary})
				}
			}
			if len(objs) < reachBatch {
				break
			}
		}
	}
	return out, nil
}

// Principals lists the identities of the graph that match, by name.
func (g *Graph) Principals(match func(*Principal) bool) []*Principal {
	var out []*Principal
	for _, p := range g.principals {
		if match(p) {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b *Principal) int { return strings.Compare(a.Name+a.ID.String(), b.Name+b.ID.String()) })
	return out
}

// loadBatch reads the next objects with content, with the containers around
// them.
func loadBatch(ctx context.Context, tx db.Tx, source ids.UUID, tiers []string, after string, limit int) ([]*Object, []string, error) {
	path, id, _ := strings.Cut(after, "\x00")
	if id == "" {
		id = ids.Nil.String()
	} else if _, err := ids.ParseUUID(id); err != nil {
		return nil, nil, fmt.Errorf("%w: the page marker is not valid", ErrInvalid)
	}
	rows, err := tx.Query(ctx, `SELECT id::text FROM objects WHERE source_id = $1 AND removed_at IS NULL AND kind = ANY($2) AND ($3::text[] IS NULL OR max_tier = ANY($3))
		AND (path, id) > ($4, $5::uuid) ORDER BY path, id LIMIT $6`, source.String(), inventory.ContentKinds, tiers, path, id, limit)
	if err != nil {
		return nil, nil, err
	}
	var list []string
	for rows.Next() {
		var x string
		if err := rows.Scan(&x); err != nil {
			rows.Close()
			return nil, nil, err
		}
		list = append(list, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(list) == 0 {
		return nil, nil, err
	}
	return loadObjects(ctx, tx, list)
}

// loadObjects reads objects with the containers around them, in the given
// order, and the tier of each.
func loadObjects(ctx context.Context, tx db.Tx, list []string) ([]*Object, []string, error) {
	known := map[string]*Object{}
	parent, tier := map[string]string{}, map[string]string{}
	// The containers are looked up one by one. Joining them, the database reads
	// every object of the source for every batch, because it cannot know how
	// few containers there are. OFFSET 0 keeps the lookup from being turned back
	// into a join.
	crows, err := tx.Query(ctx, `WITH RECURSIVE up AS (
			SELECT id, parent_id, kind, name, path, attributes, protection, provider_id, columns, max_tier FROM objects WHERE id = ANY($1::uuid[])
			UNION
			SELECT o.* FROM up CROSS JOIN LATERAL (SELECT id, parent_id, kind, name, path, attributes, protection, provider_id, columns, max_tier FROM objects WHERE id = up.parent_id OFFSET 0) o)
		SELECT id::text, COALESCE(parent_id::text, ''), kind, name, path, attributes, protection, provider_id, columns, max_tier FROM up`, list)
	if err != nil {
		return nil, nil, err
	}
	defer crows.Close()
	for crows.Next() {
		o := &Object{}
		var oid, up, provider, level string
		var attrs, protection, cols []byte
		if err := crows.Scan(&oid, &up, &o.Kind, &o.Name, &o.Path, &attrs, &protection, &provider, &cols, &level); err != nil {
			return nil, nil, err
		}
		if o.ID, err = ids.ParseUUID(oid); err != nil {
			return nil, nil, err
		}
		if err := o.fill(attrs, protection, cols, provider); err != nil {
			return nil, nil, err
		}
		known[oid], parent[oid], tier[oid] = o, up, level
	}
	if err := crows.Err(); err != nil {
		return nil, nil, err
	}
	out, levels := make([]*Object, 0, len(list)), make([]string, 0, len(list))
	for _, x := range list {
		if known[x] == nil {
			continue
		}
		o := *known[x]
		for up, n := parent[x], 0; up != "" && known[up] != nil && n < 64; up, n = parent[up], n+1 {
			o.Within = append(o.Within, known[up])
		}
		out, levels = append(out, &o), append(levels, tier[x])
	}
	return out, levels, nil
}

func (o *Object) fill(attrs, protection, cols []byte, provider string) error {
	if err := errors.Join(json.Unmarshal(attrs, &o.Attributes), json.Unmarshal(protection, &o.Protection)); err != nil {
		return err
	}
	if o.Attributes == nil {
		o.Attributes = map[string]string{}
	}
	o.Attributes["provider_id"] = provider
	if len(cols) > 0 && string(cols) != "null" {
		var list []struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(cols, &list); err != nil {
			return err
		}
		for _, c := range list {
			o.Columns = append(o.Columns, c.Name)
		}
	}
	return nil
}

// Identity is a person, service or agent with accounts in several sources.
type Identity struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind" enum:"person,service,agent,shared"`
	Name      string    `json:"name"`
	Email     string    `json:"email,omitempty"`
	UserID    string    `json:"user_id,omitempty" doc:"The datactl account of the person"`
	ServiceID string    `json:"service_id,omitempty" doc:"The registered agent or application"`
	Accounts  int64     `json:"accounts"`
	CreatedAt time.Time `json:"created_at"`
}

const identityQuery = `SELECT i.id::text, i.kind, i.name, i.email, COALESCE(i.user_id::text,''), COALESCE(i.service_id::text,''), i.created_at,
	(SELECT count(*) FROM principals p WHERE p.identity_id = i.id AND p.ended_at IS NULL) FROM identities i`

func scanIdentity(row interface{ Scan(...any) error }) (Identity, error) {
	var x Identity
	var id, user, service string
	if err := row.Scan(&id, &x.Kind, &x.Name, &x.Email, &user, &service, &x.CreatedAt, &x.Accounts); err != nil {
		return x, err
	}
	var err error
	if x.ID, err = format("idn", id); err == nil && user != "" {
		x.UserID, err = format("usr", user)
	}
	if err == nil && service != "" {
		x.ServiceID, err = format("svc", service)
	}
	return x, err
}

// Identities lists people, services and agents.
func (s *Service) Identities(ctx context.Context, p *authn.Principal, kind, query string, after ids.UUID, limit int) ([]Identity, error) {
	out := []Identity{}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, identityQuery+` WHERE ($1 = '' OR i.kind = $1) AND ($2 = '' OR lower(i.name) LIKE '%' || lower($2) || '%' OR i.email LIKE '%' || lower($2) || '%')
			AND ($3 = '' OR i.id > $3::uuid) ORDER BY i.id LIMIT $4`, kind, likeEscape(query), text(after), limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			x, err := scanIdentity(rows)
			if err != nil {
				return err
			}
			out = append(out, x)
		}
		return rows.Err()
	})
	return out, err
}

// LinkInput says which identity an account belongs to. Either ID names an
// existing identity or the other members describe a new one. An empty input
// removes the link.
type LinkInput struct {
	Identity string `json:"identity_id" maxLength:"40"`
	Kind     string `json:"kind" enum:"person,service,agent,shared,"`
	Name     string `json:"name" maxLength:"200"`
	Email    string `json:"email" maxLength:"320"`
	Service  string `json:"service_id" maxLength:"40" doc:"The registered agent this account belongs to"`
}

// Link connects an account to the person, service or agent behind it.
func (s *Service) Link(ctx context.Context, p *authn.Principal, id ids.UUID, in LinkInput) (*PrincipalDetail, error) {
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		x, _, err := s.find(ctx, tx, p, id)
		if err != nil {
			return err
		}
		var identity ids.UUID
		basis := "confirmed"
		switch {
		case in.Identity != "":
			if identity, err = ids.Parse("idn", in.Identity); err != nil {
				return err
			}
			var n int
			if err := tx.QueryRow(ctx, "SELECT count(*) FROM identities WHERE id = $1", identity.String()).Scan(&n); err != nil {
				return err
			}
			if n == 0 {
				return fmt.Errorf("%w: the identity does not exist", ErrInvalid)
			}
		case in.Name != "" || in.Service != "":
			if identity, err = s.newIdentity(ctx, tx, p, in); err != nil {
				return err
			}
		default:
			basis = ""
		}
		if _, err := tx.Exec(ctx, "UPDATE principals SET identity_id = $1, identity_basis = $2, identity_by = $3, identity_at = now() WHERE id = $4",
			nilText(identity), basis, nilText(p.ID), id.String()); err != nil {
			return err
		}
		detail := map[string]any{"account": x.Name, "source": x.SourceID}
		if !identity.IsNil() {
			detail["identity"] = ids.Format("idn", identity)
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "identity.link", Outcome: audit.Success, Target: audit.Target{Type: "principal", ID: ids.Format("prn", id)}, Detail: detail})
	})
	if err != nil {
		return nil, err
	}
	s.forget(p.Tenant)
	return s.Principal(ctx, p, id)
}

func (s *Service) newIdentity(ctx context.Context, tx db.Tx, p *authn.Principal, in LinkInput) (ids.UUID, error) {
	id := ids.New()
	kind, name := in.Kind, strings.TrimSpace(in.Name)
	var service *string
	if in.Service != "" {
		u, err := ids.Parse("svc", in.Service)
		if err != nil {
			return id, err
		}
		var existing *string
		if err := tx.QueryRow(ctx, `SELECT s.name, (SELECT i.id::text FROM identities i WHERE i.service_id = s.id) FROM service_identities s WHERE s.id = $1 AND s.kind IN ('agent','application')`, u.String()).Scan(&name, &existing); err != nil {
			if db.IsNoRows(err) {
				return id, fmt.Errorf("%w: the agent does not exist", ErrInvalid)
			}
			return id, err
		}
		if existing != nil {
			return ids.ParseUUID(*existing)
		}
		t := u.String()
		service, kind = &t, "agent"
	}
	if kind == "" || name == "" {
		return id, fmt.Errorf("%w: a new identity needs a kind and a name", ErrInvalid)
	}
	_, err := tx.Exec(ctx, "INSERT INTO identities (tenant_id, id, kind, name, email, service_id, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7)",
		p.Tenant.String(), id.String(), kind, name, strings.ToLower(strings.TrimSpace(in.Email)), service, nilText(p.ID))
	return id, err
}

func nilText(u ids.UUID) *string {
	if u.IsNil() {
		return nil
	}
	t := u.String()
	return &t
}

// forget drops kept graphs of a tenant after links changed.
func (s *Service) forget(tenant ids.UUID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.order = slices.DeleteFunc(s.order, func(k graphKey) bool {
		if k.tenant == tenant {
			delete(s.graphs, k)
			return true
		}
		return false
	})
}

// LinkByEmail connects accounts of people that share a verified-looking email
// address with an identity. It never overwrites a link that a person made, and
// it links nothing on a similar name.
func LinkByEmail(ctx context.Context, tx db.Tx, tenant, source ids.UUID) (int64, error) {
	if _, err := tx.Exec(ctx, `INSERT INTO identities (tenant_id, id, kind, name, email, user_id)
		SELECT $1, datactl.new_id(), 'person', min(p.name), p.email, (SELECT u.id FROM users u WHERE lower(u.email) = p.email LIMIT 1)
		FROM principals p WHERE p.source_id = $2 AND p.ended_at IS NULL AND p.kind = 'user' AND p.identity_id IS NULL AND p.email LIKE '%_@_%'
			AND NOT EXISTS (SELECT 1 FROM identities i WHERE i.email = p.email) GROUP BY p.email`, tenant.String(), source.String()); err != nil {
		return 0, err
	}
	tag, err := tx.Exec(ctx, `UPDATE principals p SET identity_id = i.id, identity_basis = 'email', identity_at = now() FROM identities i
		WHERE p.source_id = $1 AND p.ended_at IS NULL AND p.kind = 'user' AND p.identity_id IS NULL AND p.email <> '' AND i.email = p.email AND i.kind = 'person'`, source.String())
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// Hit is one object that an identity can act on, with the evaluation that says
// how.
type Hit struct {
	Object    *Object
	Tier      string
	Access    Access
	Evaluator *Evaluator
}

// Walk calls fn for every object of the given tiers that a principal can, or
// possibly can, act on. It reports false when the source was too large to look
// at everything, so that what was found is a lower bound.
func Walk(ctx context.Context, tx db.Tx, g *Graph, who ids.UUID, action string, tiers []string, fn func(Hit)) (bool, error) {
	p := g.principals[who]
	if p == nil {
		return true, nil
	}
	for _, tier := range tiers {
		after := ""
		for looked := 0; ; looked += reachBatch {
			if looked >= sumObjects {
				return false, nil
			}
			objs, _, err := loadBatch(ctx, tx, g.Source, []string{tier}, after, reachBatch)
			if err != nil {
				return false, err
			}
			if len(objs) == 0 {
				break
			}
			var list []ids.UUID
			for _, o := range objs {
				list = append(list, o.ID)
				after = o.Path + "\x00" + o.ID.String()
			}
			evs, err := Evaluators(ctx, tx, g, list, action, time.Time{})
			if err != nil {
				return false, err
			}
			for _, o := range objs {
				e := evs[o.ID]
				if a := e.For(p); stateRank[a.State] >= stateRank[Possible] {
					fn(Hit{Object: o, Tier: tier, Access: a, Evaluator: e})
				}
			}
			if len(objs) < reachBatch {
				break
			}
		}
	}
	return true, nil
}

// Readable reports whether a principal can, or possibly can, act on the
// object of a hit.
func (h Hit) Readable(who ids.UUID) bool {
	p := h.Evaluator.g.principals[who]
	return p != nil && stateRank[h.Evaluator.For(p).State] >= stateRank[Possible]
}

// Words describes the shortest way of a hit.
func (h Hit) Words() string { return h.Evaluator.reader(h.Access).Summary }
