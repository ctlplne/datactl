package identity

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

type groupRow struct {
	id               ids.UUID
	name             string
	external         *string
	rev              int
	created, updated time.Time
}

const groupSQL = `SELECT id::text, display_name, external_id, rev, created_at, updated_at FROM scim_groups`

func scanGroup(r interface{ Scan(...any) error }) (*groupRow, error) {
	var g groupRow
	var id string
	if err := r.Scan(&id, &g.name, &g.external, &g.rev, &g.created, &g.updated); err != nil {
		return nil, err
	}
	var err error
	g.id, err = ids.ParseUUID(id)
	return &g, err
}

func (s *Service) groupJSON(ctx context.Context, tx db.Tx, g *groupRow) (map[string]any, error) {
	rows, err := tx.Query(ctx, "SELECT u.id::text, u.email FROM scim_group_members m JOIN users u ON u.id = m.user_id WHERE m.group_id = $1 ORDER BY u.id LIMIT $2", g.id.String(), maxMembers)
	if err != nil {
		return nil, err
	}
	members := []map[string]any{}
	for rows.Next() {
		var id, email string
		if err := rows.Scan(&id, &email); err != nil {
			rows.Close()
			return nil, err
		}
		u, _ := ids.ParseUUID(id)
		members = append(members, map[string]any{"value": ids.Format("usr", u), "display": email, "$ref": s.base() + "/api/v1/scim/v2/Users/" + ids.Format("usr", u)})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	id := ids.Format("sgr", g.id)
	out := map[string]any{"schemas": []string{scimGroup}, "id": id, "displayName": g.name, "members": members,
		"meta": map[string]any{"resourceType": "Group", "created": g.created.UTC().Format(time.RFC3339), "lastModified": g.updated.UTC().Format(time.RFC3339), "version": etag(g.rev),
			"location": s.base() + "/api/v1/scim/v2/Groups/" + id}}
	if g.external != nil {
		out["externalId"] = *g.external
	}
	return out, nil
}

func (s *Service) scimGroup(ctx context.Context, tx db.Tx, id string, lock bool) (*groupRow, error) {
	u, err := ids.Parse("sgr", id)
	if err != nil {
		return nil, sfail(404, "", "no such group")
	}
	q := groupSQL + " WHERE id = $1"
	if lock {
		q += " FOR UPDATE"
	}
	g, err := scanGroup(tx.QueryRow(ctx, q, u.String()))
	if db.IsNoRows(err) {
		return nil, sfail(404, "", "no such group")
	}
	return g, err
}

type groupInput struct {
	DisplayName *string `json:"displayName"`
	ExternalID  *string `json:"externalId"`
	Members     []struct {
		Value string `json:"value"`
	} `json:"members"`
}

// memberIDs resolves member references to people that provisioning manages.
func (s *Service) memberIDs(ctx context.Context, tx db.Tx, refs []string) ([]ids.UUID, error) {
	if len(refs) > maxMembers {
		return nil, sfail(400, "tooMany", "at most %d members in one message", maxMembers)
	}
	var out []ids.UUID
	for _, r := range refs {
		u, err := ids.Parse("usr", r)
		if err != nil {
			return nil, sfail(400, "invalidValue", "a member is not a person that provisioning created")
		}
		out = append(out, u)
	}
	if len(out) == 0 {
		return nil, nil
	}
	strs := make([]string, len(out))
	for i, u := range out {
		strs[i] = u.String()
	}
	var n int
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM users WHERE source = 'scim' AND id = ANY($1::uuid[])", strs).Scan(&n); err != nil {
		return nil, err
	}
	if n != len(slices.Compact(slices.Sorted(slices.Values(strs)))) {
		return nil, sfail(400, "invalidValue", "a member is not a person that provisioning created")
	}
	return out, nil
}

// setMembers changes membership and recomputes the roles of everybody it touches.
func (s *Service) setMembers(ctx context.Context, tx db.Tx, c *scimCaller, g *groupRow, add, remove []ids.UUID, replace bool) error {
	affected := map[ids.UUID]bool{}
	if replace {
		rows, err := tx.Query(ctx, "SELECT user_id::text FROM scim_group_members WHERE group_id = $1", g.id.String())
		if err != nil {
			return err
		}
		for rows.Next() {
			var t string
			if err := rows.Scan(&t); err != nil {
				rows.Close()
				return err
			}
			u, _ := ids.ParseUUID(t)
			affected[u] = true
		}
		rows.Close()
		if _, err := tx.Exec(ctx, "DELETE FROM scim_group_members WHERE group_id = $1", g.id.String()); err != nil {
			return err
		}
	}
	for _, u := range remove {
		if _, err := tx.Exec(ctx, "DELETE FROM scim_group_members WHERE group_id = $1 AND user_id = $2", g.id.String(), u.String()); err != nil {
			return err
		}
		affected[u] = true
	}
	for _, u := range add {
		if _, err := tx.Exec(ctx, "INSERT INTO scim_group_members (tenant_id, group_id, user_id) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING", c.tenant.String(), g.id.String(), u.String()); err != nil {
			return err
		}
		affected[u] = true
	}
	for u := range affected {
		if err := s.reconcileUser(ctx, tx, c.tenant, u); err != nil {
			return err
		}
	}
	if len(affected) > 0 {
		if err := s.Authn.RequireAdministrator(ctx, tx); err != nil {
			return sfail(409, "mutability", "this would leave the tenant without an active administrator")
		}
	}
	return nil
}

func refsOf(in *groupInput) []string {
	var out []string
	for _, m := range in.Members {
		out = append(out, m.Value)
	}
	return out
}

func (s *Service) scimGroupCreate(ctx context.Context, c *scimCaller, raw []byte) (map[string]any, bool, error) {
	var in groupInput
	if err := json.Unmarshal(raw, &in); err != nil || in.DisplayName == nil || cleanText(*in.DisplayName, 256) == "" {
		return nil, false, sfail(400, "invalidSyntax", "the body is not a group with a displayName")
	}
	name := cleanText(*in.DisplayName, 256)
	var ext *string
	if in.ExternalID != nil && *in.ExternalID != "" {
		e := cleanText(*in.ExternalID, 255)
		if e == "" {
			return nil, false, sfail(400, "invalidValue", "the externalId is not usable")
		}
		ext = &e
	}
	var out map[string]any
	created := false
	err := s.DB.InTenant(ctx, c.tenant, func(ctx context.Context, tx db.Tx) error {
		refs, err := s.memberIDs(ctx, tx, refsOf(&in))
		if err != nil {
			return err
		}
		g, err := scanGroup(tx.QueryRow(ctx, groupSQL+" WHERE display_name = $1 OR ($2::text IS NOT NULL AND external_id = $2) ORDER BY created_at LIMIT 1 FOR UPDATE", name, ext))
		switch {
		case err == nil:
			if g.name != name || ext != nil && g.external != nil && *g.external != *ext {
				return sfail(409, "uniqueness", "another group has this name or external id")
			}
			if err := s.setMembers(ctx, tx, c, g, refs, nil, false); err != nil {
				return err
			}
		case db.IsNoRows(err):
			id := ids.New()
			if _, err := tx.Exec(ctx, "INSERT INTO scim_groups (tenant_id, id, display_name, external_id) VALUES ($1,$2,$3,$4)", c.tenant.String(), id.String(), name, ext); err != nil {
				return err
			}
			created = true
			if g, err = s.scimGroup(ctx, tx, ids.Format("sgr", id), true); err != nil {
				return err
			}
			if err := s.setMembers(ctx, tx, c, g, refs, nil, false); err != nil {
				return err
			}
			if err := audit.Append(ctx, tx, c.tenant, audit.Event{Actor: audit.Actor{Type: "service", ID: "scim"}, Action: "identity_group.create", Outcome: audit.Success, Reason: "scim",
				Target: audit.Target{Type: "identity_group", ID: ids.Format("sgr", id)}, Detail: map[string]any{"members": len(refs)}}); err != nil {
				return err
			}
		default:
			return err
		}
		if g, err = scanGroup(tx.QueryRow(ctx, groupSQL+" WHERE id = $1", g.id.String())); err != nil {
			return err
		}
		out, err = s.groupJSON(ctx, tx, g)
		return err
	})
	return out, created, err
}

var memberPathRE = regexp.MustCompile(`(?i)^members\[\s*value\s+eq\s+"([^"]+)"\s*\]$`)

func (s *Service) scimGroupChange(ctx context.Context, c *scimCaller, id, method, path string, raw []byte, cd conditions) (map[string]any, error) {
	var out map[string]any
	err := s.DB.InTenant(ctx, c.tenant, func(ctx context.Context, tx db.Tx) error {
		g, err := s.scimGroup(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if err := checkMatch(etag(g.rev), cd); err != nil {
			return err
		}
		if dup, err := s.replay(ctx, tx, c.tenant, method, path, cd); err != nil {
			return err
		} else if dup {
			out, err = s.groupJSON(ctx, tx, g)
			return err
		}
		var add, remove []string
		replace := false
		var name *string
		if method == "PUT" {
			var in groupInput
			if err := json.Unmarshal(raw, &in); err != nil || in.DisplayName == nil {
				return sfail(400, "invalidSyntax", "the body is not a group with a displayName")
			}
			name, add, replace = in.DisplayName, refsOf(&in), true
		} else {
			var b patchBody
			if err := json.Unmarshal(raw, &b); err != nil || !slices.Contains(b.Schemas, scimPatchOp) || len(b.Operations) == 0 || len(b.Operations) > 100 {
				return sfail(400, "invalidSyntax", "the body is not a PatchOp with operations")
			}
			for _, op := range b.Operations {
				kind := strings.ToLower(op.Op)
				members := func() ([]string, error) {
					var list []struct {
						Value string `json:"value"`
					}
					if err := json.Unmarshal(op.Value, &list); err != nil {
						var one struct{ Value string }
						if json.Unmarshal(op.Value, &one) != nil || one.Value == "" {
							return nil, sfail(400, "invalidValue", "members must be a list of objects with a value")
						}
						return []string{one.Value}, nil
					}
					var out []string
					for _, m := range list {
						out = append(out, m.Value)
					}
					return out, nil
				}
				switch p := op.Path; {
				case strings.EqualFold(p, "members") && kind == "add":
					m, err := members()
					if err != nil {
						return err
					}
					add = append(add, m...)
				case strings.EqualFold(p, "members") && kind == "remove":
					if len(op.Value) == 0 || string(op.Value) == "null" {
						// remove all members
						replace, add = true, nil
						continue
					}
					m, err := members()
					if err != nil {
						return err
					}
					remove = append(remove, m...)
				case strings.EqualFold(p, "members") && kind == "replace":
					m, err := members()
					if err != nil {
						return err
					}
					replace, add, remove = true, m, nil
				case memberPathRE.MatchString(p) && kind == "remove":
					remove = append(remove, memberPathRE.FindStringSubmatch(p)[1])
				case strings.EqualFold(p, "displayName") && kind != "remove":
					var t string
					if json.Unmarshal(op.Value, &t) != nil || cleanText(t, 256) == "" {
						return sfail(400, "invalidValue", "displayName must be text")
					}
					name = &t
				case p == "":
					var set groupInput
					if json.Unmarshal(op.Value, &set) != nil {
						return sfail(400, "noTarget", "an operation without a path needs an object as value")
					}
					if set.DisplayName != nil {
						name = set.DisplayName
					}
					if set.Members != nil {
						switch kind {
						case "replace":
							replace, add = true, refsOf(&set)
						case "add":
							add = append(add, refsOf(&set)...)
						}
					}
				default:
					// Other attributes are not kept.
				}
			}
		}
		addIDs, err := s.memberIDs(ctx, tx, add)
		if err != nil {
			return err
		}
		remIDs, err := s.memberIDs(ctx, tx, remove)
		if err != nil {
			return err
		}
		if name != nil && cleanText(*name, 256) != "" && cleanText(*name, 256) != g.name {
			if _, err := tx.Exec(ctx, "UPDATE scim_groups SET display_name = $1 WHERE id = $2", cleanText(*name, 256), g.id.String()); err != nil {
				if _, dup := db.IsUnique(err); dup {
					return sfail(409, "uniqueness", "another group has this name")
				}
				return err
			}
		}
		if err := s.setMembers(ctx, tx, c, g, addIDs, remIDs, replace); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE scim_groups SET updated_at = $1, rev = rev + 1 WHERE id = $2", s.now(), g.id.String()); err != nil {
			return err
		}
		if err := audit.Append(ctx, tx, c.tenant, audit.Event{Actor: audit.Actor{Type: "service", ID: "scim"}, Action: "identity_group.update", Outcome: audit.Success, Reason: "scim",
			Target: audit.Target{Type: "identity_group", ID: ids.Format("sgr", g.id)}, Detail: map[string]any{"added": len(addIDs), "removed": len(remIDs), "replaced": replace}}); err != nil {
			return err
		}
		if g, err = scanGroup(tx.QueryRow(ctx, groupSQL+" WHERE id = $1", g.id.String())); err != nil {
			return err
		}
		out, err = s.groupJSON(ctx, tx, g)
		return err
	})
	return out, err
}

func (s *Service) scimGroupDelete(ctx context.Context, c *scimCaller, id string, cd conditions) error {
	return s.DB.InTenant(ctx, c.tenant, func(ctx context.Context, tx db.Tx) error {
		g, err := s.scimGroup(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if err := checkMatch(etag(g.rev), cd); err != nil {
			return err
		}
		if err := s.setMembers(ctx, tx, c, g, nil, nil, true); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM scim_groups WHERE id = $1", g.id.String()); err != nil {
			return err
		}
		return audit.Append(ctx, tx, c.tenant, audit.Event{Actor: audit.Actor{Type: "service", ID: "scim"}, Action: "identity_group.delete", Outcome: audit.Success, Reason: "scim",
			Target: audit.Target{Type: "identity_group", ID: ids.Format("sgr", g.id)}})
	})
}

func (s *Service) scimListGroups(ctx context.Context, c *scimCaller, filter string, start, count int) (map[string]any, error) {
	attr, val, err := parseFilter(filter, "displayName", "externalId", "id")
	if err != nil {
		return nil, err
	}
	if start, count, err = pageArgs(start, count); err != nil {
		return nil, err
	}
	var out map[string]any
	err = s.DB.ReadTenant(ctx, c.tenant, func(ctx context.Context, tx db.Tx) error {
		where, args := "", []any{}
		switch attr {
		case "displayName":
			where, args = " WHERE display_name = $1", []any{val}
		case "externalId":
			where, args = " WHERE external_id = $1", []any{val}
		case "id":
			u, err := ids.Parse("sgr", val)
			if err != nil {
				out = listJSON(nil, 0, start)
				return nil //nolint:nilerr // an identifier that is not ours matches nothing, which is an empty list
			}
			where, args = " WHERE id = $1::uuid", []any{u.String()}
		}
		var total int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM scim_groups"+where, args...).Scan(&total); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, groupSQL+where+fmt.Sprintf(" ORDER BY id OFFSET %d LIMIT %d", start-1, count), args...)
		if err != nil {
			return err
		}
		var list []*groupRow
		for rows.Next() {
			g, err := scanGroup(rows)
			if err != nil {
				rows.Close()
				return err
			}
			list = append(list, g)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		var res []map[string]any
		for _, g := range list {
			j, err := s.groupJSON(ctx, tx, g)
			if err != nil {
				return err
			}
			res = append(res, j)
		}
		out = listJSON(res, total, start)
		return nil
	})
	return out, err
}
