package identity

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// Mapping says that membership in a group means a role.
type Mapping struct {
	Group string `json:"group" minLength:"1" maxLength:"256" doc:"The group as the provider sends it: a name or an identifier"`
	Role  string `json:"role" maxLength:"60" doc:"A built-in role. Platform roles can never come from a provider"`
}

func (s *Service) checkMappings(list []Mapping) error {
	if len(list) > 200 {
		return invalid("at most 200 mappings")
	}
	seen := map[Mapping]bool{}
	for i := range list {
		m := &list[i]
		m.Group = strings.TrimSpace(m.Group)
		r, ok := authz.LookupRole(m.Role)
		switch {
		case m.Group == "" || len(m.Group) > 256 || strings.ContainsAny(m.Group, "\x00\r\n"):
			return invalid("a group name is empty or unusable")
		case !ok:
			return invalid("unknown role %q", m.Role)
		case r.Platform:
			return fmt.Errorf("%w: the role %s can never come from an identity provider", authn.ErrPlatformScope, m.Role)
		case seen[*m]:
			return invalid("the mapping %q to %s is listed twice", m.Group, m.Role)
		}
		seen[*m] = true
	}
	return nil
}

func scopeArg(provider *ids.UUID) *string {
	if provider == nil {
		return nil
	}
	t := provider.String()
	return &t
}

// Mappings lists the mapping of a provider, or of provisioning when provider is nil.
func (s *Service) Mappings(ctx context.Context, p *authn.Principal, provider *ids.UUID) ([]Mapping, error) {
	out := []Mapping{}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if provider != nil {
			if _, err := s.load(ctx, tx, *provider); err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, "SELECT group_value, role FROM idp_role_mappings WHERE provider_id IS NOT DISTINCT FROM $1::uuid ORDER BY group_value, role", scopeArg(provider))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m Mapping
			if err := rows.Scan(&m.Group, &m.Role); err != nil {
				return err
			}
			out = append(out, m)
		}
		return rows.Err()
	})
	return out, err
}

// SetMappings replaces a mapping and recomputes the roles of everybody it touches.
func (s *Service) SetMappings(ctx context.Context, p *authn.Principal, provider *ids.UUID, list []Mapping) ([]Mapping, error) {
	if err := s.checkMappings(list); err != nil {
		return nil, err
	}
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if provider != nil {
			if _, err := s.load(ctx, tx, *provider); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, "DELETE FROM idp_role_mappings WHERE provider_id IS NOT DISTINCT FROM $1::uuid", scopeArg(provider)); err != nil {
			return err
		}
		for _, m := range list {
			if _, err := tx.Exec(ctx, "INSERT INTO idp_role_mappings (tenant_id, id, provider_id, group_value, role, created_by) VALUES ($1,$2,$3,$4,$5,$6)",
				p.Tenant.String(), ids.New().String(), scopeArg(provider), m.Group, m.Role, p.ID.String()); err != nil {
				return err
			}
		}
		target := "scim"
		if provider != nil {
			target = ids.Format("idp", *provider)
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "identity_mapping.change", Outcome: audit.Success,
			Target: audit.Target{Type: "identity_mapping", ID: target}, Detail: map[string]any{"mappings": len(list)}}); err != nil {
			return err
		}
		if err := s.reconcileAll(ctx, tx, p.Tenant); err != nil {
			return err
		}
		return s.Authn.RequireAdministrator(ctx, tx)
	})
	if err != nil {
		return nil, err
	}
	return s.Mappings(ctx, p, provider)
}

// grantsOf computes the roles a person holds because of groups, by origin.
func grantsOf(ctx context.Context, tx db.Tx, user ids.UUID) (map[string]bool, error) {
	rows, err := tx.Query(ctx, `
		SELECT DISTINCT m.role, COALESCE(m.provider_id::text, 'scim')
		FROM idp_role_mappings m
		WHERE (m.provider_id IS NOT NULL AND EXISTS (
		        SELECT 1 FROM external_identities e JOIN identity_providers p ON p.tenant_id = e.tenant_id AND p.id = e.provider_id
		        WHERE e.user_id = $1 AND p.id = m.provider_id AND p.status = 'active' AND p.groups_from = 'claims' AND m.group_value = ANY (e.groups)))
		   OR (m.provider_id IS NULL AND EXISTS (
		        SELECT 1 FROM scim_group_members gm JOIN scim_groups g ON g.tenant_id = gm.tenant_id AND g.id = gm.group_id
		        WHERE gm.user_id = $1 AND (g.display_name = m.group_value OR g.external_id = m.group_value)))`, user.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var role, origin string
		if err := rows.Scan(&role, &origin); err != nil {
			return nil, err
		}
		out[origin+"\x00"+role] = true
	}
	return out, rows.Err()
}

// reconcileUser makes the stored roles of a person equal what the mapping and
// their groups say, and records a change.
func (s *Service) reconcileUser(ctx context.Context, tx db.Tx, tenant, user ids.UUID) error {
	want, err := grantsOf(ctx, tx, user)
	if err != nil {
		return err
	}
	var status string
	if err := tx.QueryRow(ctx, "SELECT status FROM users WHERE id = $1", user.String()).Scan(&status); err != nil {
		return err
	}
	if status != "active" {
		want = map[string]bool{} // a person who cannot sign in holds nothing
	}
	rows, err := tx.Query(ctx, "SELECT origin, role FROM idp_role_grants WHERE user_id = $1", user.String())
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for rows.Next() {
		var o, r string
		if err := rows.Scan(&o, &r); err != nil {
			rows.Close()
			return err
		}
		have[o+"\x00"+r] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var added, removed []string
	for k := range want {
		if !have[k] {
			o, r, _ := strings.Cut(k, "\x00")
			if _, err := tx.Exec(ctx, "INSERT INTO idp_role_grants (tenant_id, user_id, role, origin) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING", tenant.String(), user.String(), r, o); err != nil {
				return err
			}
			added = append(added, r)
		}
	}
	for k := range have {
		if !want[k] {
			o, r, _ := strings.Cut(k, "\x00")
			if _, err := tx.Exec(ctx, "DELETE FROM idp_role_grants WHERE user_id = $1 AND role = $2 AND origin = $3", user.String(), r, o); err != nil {
				return err
			}
			removed = append(removed, r)
		}
	}
	if len(added)+len(removed) == 0 {
		return nil
	}
	slices.Sort(added)
	slices.Sort(removed)
	return audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.System, Action: "role.change", Outcome: audit.Success, Reason: "identity_provider",
		Target: audit.Target{Type: "user", ID: ids.Format("usr", user)}, Detail: map[string]any{"added": added, "removed": removed}})
}

func (s *Service) reconcileAll(ctx context.Context, tx db.Tx, tenant ids.UUID) error {
	rows, err := tx.Query(ctx, `SELECT DISTINCT user_id::text FROM (
		SELECT user_id FROM idp_role_grants UNION SELECT user_id FROM external_identities UNION SELECT user_id FROM scim_group_members) x LIMIT 100000`)
	if err != nil {
		return err
	}
	var users []ids.UUID
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			rows.Close()
			return err
		}
		u, err := ids.ParseUUID(t)
		if err != nil {
			rows.Close()
			return err
		}
		users = append(users, u)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, u := range users {
		if err := s.reconcileUser(ctx, tx, tenant, u); err != nil {
			return err
		}
	}
	return nil
}

// Change is what a mapping would do to one person.
type Change struct {
	User  string   `json:"user"`
	Email string   `json:"email"`
	Gains []string `json:"gains"`
	Loses []string `json:"loses"`
}

// Preview is the effect of a mapping on the people who exist.
type Preview struct {
	People  int      `json:"people_checked"`
	Changed int      `json:"people_changed"`
	Gains   int      `json:"roles_gained"`
	Losses  int      `json:"roles_lost"`
	Locked  bool     `json:"would_lock_out" doc:"The change would leave the tenant without an active administrator"`
	Changes []Change `json:"changes" doc:"At most 200 people; the counts above cover everybody"`
}

// PreviewMappings computes what a mapping would change, without changing it.
func (s *Service) PreviewMappings(ctx context.Context, p *authn.Principal, provider *ids.UUID, list []Mapping) (*Preview, error) {
	if err := s.checkMappings(list); err != nil {
		return nil, err
	}
	out := &Preview{Changes: []Change{}}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if provider != nil {
			if _, err := s.load(ctx, tx, *provider); err != nil {
				return err
			}
		}
		origin := "scim"
		var groupsSQL string
		var args []any
		if provider != nil {
			origin = provider.String()
			args = []any{provider.String()}
			groupsSQL = `SELECT user_id::text, groups FROM external_identities WHERE provider_id = $1::uuid
			             AND EXISTS (SELECT 1 FROM identity_providers p WHERE p.id = $1::uuid AND p.groups_from = 'claims')`
		} else {
			groupsSQL = `SELECT gm.user_id::text, array_agg(g.display_name) || array_remove(array_agg(g.external_id), NULL)
			             FROM scim_group_members gm JOIN scim_groups g ON g.tenant_id = gm.tenant_id AND g.id = gm.group_id GROUP BY gm.user_id`
		}
		groups := map[string][]string{}
		rows, err := tx.Query(ctx, groupsSQL, args...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var u string
			var g []string
			if err := rows.Scan(&u, &g); err != nil {
				rows.Close()
				return err
			}
			groups[u] = append(groups[u], g...)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		current := map[string]map[string]bool{}
		rows, err = tx.Query(ctx, "SELECT user_id::text, role FROM idp_role_grants WHERE origin = $1", origin)
		if err != nil {
			return err
		}
		for rows.Next() {
			var u, r string
			if err := rows.Scan(&u, &r); err != nil {
				rows.Close()
				return err
			}
			if current[u] == nil {
				current[u] = map[string]bool{}
			}
			current[u][r] = true
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		people := map[string]bool{}
		for u := range groups {
			people[u] = true
		}
		for u := range current {
			people[u] = true
		}
		out.People = len(people)
		var emailOf = func(u string) (string, error) {
			var e string
			return e, tx.QueryRow(ctx, "SELECT email FROM users WHERE id = $1::uuid", u).Scan(&e)
		}
		for _, u := range slices.Sorted(maps.Keys(people)) {
			want := map[string]bool{}
			for _, m := range list {
				if slices.Contains(groups[u], m.Group) {
					want[m.Role] = true
				}
			}
			var gains, loses []string
			for r := range want {
				if !current[u][r] {
					gains = append(gains, r)
				}
			}
			for r := range current[u] {
				if !want[r] {
					loses = append(loses, r)
				}
			}
			if len(gains)+len(loses) == 0 {
				continue
			}
			slices.Sort(gains)
			slices.Sort(loses)
			out.Changed++
			out.Gains += len(gains)
			out.Losses += len(loses)
			if len(out.Changes) < 200 {
				e, err := emailOf(u)
				if err != nil {
					return err
				}
				uu, _ := ids.ParseUUID(u)
				out.Changes = append(out.Changes, Change{User: ids.Format("usr", uu), Email: e, Gains: orEmpty(gains), Loses: orEmpty(loses)})
			}
		}
		// Would an administrator remain? Count those who hold the role directly
		// or from another origin, plus those who would gain it here.
		var admins int
		if err := tx.QueryRow(ctx, `SELECT count(DISTINCT u.id) FROM users u WHERE u.status = 'active' AND (
			EXISTS (SELECT 1 FROM role_bindings b WHERE b.principal_type = 'user' AND b.principal_id = u.id AND b.role = 'tenant_admin' AND b.scope_type = 'tenant' AND (b.expires_at IS NULL OR b.expires_at > now()))
			OR EXISTS (SELECT 1 FROM idp_role_grants g WHERE g.user_id = u.id AND g.role = 'tenant_admin' AND g.origin <> $1))`, origin).Scan(&admins); err != nil {
			return err
		}
		for u := range people {
			var active bool
			if err := tx.QueryRow(ctx, "SELECT status = 'active' FROM users WHERE id = $1::uuid", u).Scan(&active); err != nil {
				return err
			}
			if !active {
				continue
			}
			for _, m := range list {
				if m.Role == "tenant_admin" && slices.Contains(groups[u], m.Group) {
					admins++
					break
				}
			}
		}
		out.Locked = admins == 0
		return nil
	})
	return out, err
}

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
