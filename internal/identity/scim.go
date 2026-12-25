package identity

import (
	"context"
	"encoding/json"
	"fmt"
	"net/mail"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// SCIM schema and message identifiers.
const (
	scimUser    = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimGroup   = "urn:ietf:params:scim:schemas:core:2.0:Group"
	scimList    = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	scimError   = "urn:ietf:params:scim:api:messages:2.0:Error"
	scimPatchOp = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	scimToken   = "scm"
	maxMembers  = 5000
)

// Credential is a provisioning credential as administrators see it.
type Credential struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	CreatedAt     time.Time  `json:"created_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	LastUsedAt    *time.Time `json:"last_used_at,omitempty"`
	RevokedAt     *time.Time `json:"revoked_at,omitempty"`
	CanReactivate bool       `json:"can_reactivate" doc:"Provisioning may reopen a person that it closed before. When false, a person that provisioning removed stays closed"`
}

// NewCredential carries the value, which is shown once.
type NewCredential struct {
	Credential
	Value string `json:"value" doc:"The bearer credential; shown only now"`
	URL   string `json:"base_url" doc:"The SCIM base address to enter at the provider"`
}

// CreateCredential issues a bearer credential that can do nothing but SCIM.
func (s *Service) CreateCredential(ctx context.Context, p *authn.Principal, name string, days int, canReactivate bool) (*NewCredential, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 100 {
		return nil, invalid("the name has between 1 and 100 characters")
	}
	if days < 1 || days > 731 {
		return nil, invalid("a credential lives between 1 and 731 days")
	}
	token := crypto.NewToken(scimToken)
	id := ids.New()
	out := &NewCredential{Value: token, URL: s.base() + "/api/v1/scim/v2", Credential: Credential{ID: ids.Format("scm", id), Name: name, CreatedAt: s.now(), ExpiresAt: s.now().AddDate(0, 0, days), CanReactivate: canReactivate}}
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM scim_credentials WHERE revoked_at IS NULL AND expires_at > now()").Scan(&n); err != nil {
			return err
		}
		if n >= 3 {
			return fmt.Errorf("%w: at most three provisioning credentials are active; revoke one first", ErrConflict)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO scim_credentials (tenant_id, id, name, token_hash, created_by, expires_at, can_reactivate) VALUES ($1,$2,$3,$4,$5,$6,$7)",
			p.Tenant.String(), id.String(), name, crypto.HashToken(token), p.ID.String(), out.ExpiresAt, canReactivate); err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "scim_credential.create", Outcome: audit.Success, Target: audit.Target{Type: "scim_credential", ID: out.ID}})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Credentials lists the credentials of the tenant.
func (s *Service) Credentials(ctx context.Context, p *authn.Principal) ([]Credential, error) {
	out := []Credential{}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id::text, name, created_at, expires_at, last_used_at, revoked_at, can_reactivate FROM scim_credentials ORDER BY created_at DESC LIMIT 100")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c Credential
			var id string
			if err := rows.Scan(&id, &c.Name, &c.CreatedAt, &c.ExpiresAt, &c.LastUsedAt, &c.RevokedAt, &c.CanReactivate); err != nil {
				return err
			}
			u, err := ids.ParseUUID(id)
			if err != nil {
				return err
			}
			c.ID = ids.Format("scm", u)
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// RevokeCredential ends a credential at once.
func (s *Service) RevokeCredential(ctx context.Context, p *authn.Principal, id ids.UUID) error {
	return s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE scim_credentials SET revoked_at = $1 WHERE id = $2 AND revoked_at IS NULL", s.now(), id.String())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "scim_credential.revoke", Outcome: audit.Success, Target: audit.Target{Type: "scim_credential", ID: ids.Format("scm", id)}})
	})
}

// scimCaller is who a provisioning request is for.
type scimCaller struct {
	tenant        ids.UUID
	canReactivate bool
}

type scimFailure struct {
	status  int
	scimTyp string
	detail  string
}

func (f *scimFailure) Error() string {
	return fmt.Sprintf("scim %d %s: %s", f.status, f.scimTyp, f.detail)
}

func sfail(status int, typ, format string, a ...any) error {
	return &scimFailure{status, typ, fmt.Sprintf(format, a...)}
}

// scimAuth resolves the bearer credential. It checks the form first, so that a
// token of any other kind never reaches the database, and throttles failures
// by source address.
func (s *Service) scimAuth(ctx context.Context, header, remote string) (*scimCaller, error) {
	scheme, value, _ := strings.Cut(header, " ")
	token := strings.TrimSpace(value)
	if header == "" {
		return nil, sfail(401, "", "a provisioning credential is required")
	}
	if s.Held != nil && s.Held() {
		return nil, sfail(503, "held", "this installation was restored from a backup and waits for an administrator; provisioning changes nothing until then")
	}
	if err := s.Authn.Throttle(ctx, false, "scim", remote); err != nil {
		return nil, sfail(429, "", "too many failed attempts")
	}
	deny := func() error {
		_ = s.Authn.Throttle(ctx, true, "scim", remote)
		return sfail(401, "", "a valid provisioning credential is required")
	}
	if !strings.EqualFold(scheme, "Bearer") || !crypto.ValidToken(scimToken, token) {
		return nil, deny()
	}
	var t, c string
	err := s.DB.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT tenant_id::text, credential_id::text FROM datactl.find_scim_credential($1)", crypto.HashToken(token)).Scan(&t, &c)
	})
	if db.IsNoRows(err) {
		return nil, deny()
	}
	if err != nil {
		return nil, err
	}
	tenant, err := ids.ParseUUID(t)
	if err != nil {
		return nil, err
	}
	out := &scimCaller{tenant: tenant}
	err = s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "UPDATE scim_credentials SET last_used_at = $1 WHERE id = $2 RETURNING can_reactivate", s.now(), c).Scan(&out.canReactivate)
	})
	return out, err
}

// userRow is the stored form of a provisioned person.
type userRow struct {
	id                  ids.UUID
	email, name, status string
	external            *string
	rev                 int
	idpDeparted         bool
	departedAt          *time.Time
	created, updated    time.Time
}

const userSQL = `SELECT id::text, email, display_name, status, external_id, scim_rev, idp_departed, idp_departed_at, created_at, updated_at FROM users WHERE source = 'scim'`

func scanUser(r interface{ Scan(...any) error }) (*userRow, error) {
	var u userRow
	var id string
	if err := r.Scan(&id, &u.email, &u.name, &u.status, &u.external, &u.rev, &u.idpDeparted, &u.departedAt, &u.created, &u.updated); err != nil {
		return nil, err
	}
	var err error
	u.id, err = ids.ParseUUID(id)
	return &u, err
}

func etag(rev int) string { return `W/"` + strconv.Itoa(rev) + `"` }

func (s *Service) userJSON(ctx context.Context, tx db.Tx, u *userRow) (map[string]any, error) {
	rows, err := tx.Query(ctx, "SELECT g.id::text, g.display_name FROM scim_group_members m JOIN scim_groups g ON g.tenant_id = m.tenant_id AND g.id = m.group_id WHERE m.user_id = $1 ORDER BY g.display_name LIMIT 200", u.id.String())
	if err != nil {
		return nil, err
	}
	groups := []map[string]any{}
	for rows.Next() {
		var id, n string
		if err := rows.Scan(&id, &n); err != nil {
			rows.Close()
			return nil, err
		}
		gid, _ := ids.ParseUUID(id)
		groups = append(groups, map[string]any{"value": ids.Format("sgr", gid), "display": n, "$ref": s.base() + "/api/v1/scim/v2/Groups/" + ids.Format("sgr", gid)})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	id := ids.Format("usr", u.id)
	out := map[string]any{"schemas": []string{scimUser}, "id": id, "userName": u.email, "displayName": u.name, "name": map[string]any{"formatted": u.name},
		"emails": []map[string]any{{"value": u.email, "type": "work", "primary": true}}, "active": u.status == "active", "groups": groups,
		"meta": map[string]any{"resourceType": "User", "created": u.created.UTC().Format(time.RFC3339), "lastModified": u.updated.UTC().Format(time.RFC3339), "version": etag(u.rev),
			"location": s.base() + "/api/v1/scim/v2/Users/" + id}}
	if u.external != nil {
		out["externalId"] = *u.external
	}
	return out, nil
}

var filterRE = regexp.MustCompile(`^\s*([A-Za-z][A-Za-z0-9.]*)\s+(?i:eq)\s+"((?:[^"\\]|\\.)*)"\s*$`)

// parseFilter reads the one form of filter that providers send: an attribute
// compared for equality with a string.
func parseFilter(f string, allowed ...string) (attr, value string, err error) {
	if strings.TrimSpace(f) == "" {
		return "", "", nil
	}
	m := filterRE.FindStringSubmatch(f)
	if m == nil {
		return "", "", sfail(400, "invalidFilter", "only filters of the form attribute eq \"value\" are supported")
	}
	for _, a := range allowed {
		if strings.EqualFold(a, m[1]) {
			return a, strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(m[2]), nil
		}
	}
	return "", "", sfail(400, "invalidFilter", "the attribute %q cannot be filtered", m[1])
}

func listJSON(resources []map[string]any, total, start int) map[string]any {
	if resources == nil {
		resources = []map[string]any{}
	}
	return map[string]any{"schemas": []string{scimList}, "totalResults": total, "startIndex": start, "itemsPerPage": len(resources), "Resources": resources}
}

func pageArgs(start, count int) (int, int, error) {
	if start == 0 {
		start = 1
	}
	if count == 0 {
		count = 100
	}
	if start < 1 || count < 0 || start > 1_000_000 {
		return 0, 0, sfail(400, "invalidValue", "startIndex and count are out of range")
	}
	return start, min(count, 200), nil
}

// ListUsers answers GET /Users.
func (s *Service) scimListUsers(ctx context.Context, c *scimCaller, filter string, start, count int) (map[string]any, error) {
	attr, val, err := parseFilter(filter, "userName", "externalId", "id", "emails.value")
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
		case "userName", "emails.value":
			where, args = " AND email_norm = lower($1)", []any{val}
		case "externalId":
			where, args = " AND external_id = $1", []any{val}
		case "id":
			u, err := ids.Parse("usr", val)
			if err != nil {
				out = listJSON(nil, 0, start)
				return nil //nolint:nilerr // an identifier that is not ours matches nothing, which is an empty list
			}
			where, args = " AND id = $1::uuid", []any{u.String()}
		}
		var total int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM users WHERE source = 'scim'"+where, args...).Scan(&total); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, userSQL+where+fmt.Sprintf(" ORDER BY id OFFSET %d LIMIT %d", start-1, count), args...)
		if err != nil {
			return err
		}
		var list []*userRow
		for rows.Next() {
			u, err := scanUser(rows)
			if err != nil {
				rows.Close()
				return err
			}
			list = append(list, u)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		var res []map[string]any
		for _, u := range list {
			j, err := s.userJSON(ctx, tx, u)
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

func (s *Service) scimUser(ctx context.Context, tx db.Tx, id string, lock bool) (*userRow, error) {
	u, err := ids.Parse("usr", id)
	if err != nil {
		return nil, sfail(404, "", "no such user")
	}
	q := userSQL + " AND id = $1"
	if lock {
		q += " FOR UPDATE"
	}
	r, err := scanUser(tx.QueryRow(ctx, q, u.String()))
	if db.IsNoRows(err) {
		return nil, sfail(404, "", "no such user")
	}
	return r, err
}

// userInput is the part of a User resource that is kept.
type userInput struct {
	UserName    *string `json:"userName"`
	ExternalID  *string `json:"externalId"`
	DisplayName *string `json:"displayName"`
	Name        *struct {
		Formatted  string `json:"formatted"`
		GivenName  string `json:"givenName"`
		FamilyName string `json:"familyName"`
	} `json:"name"`
	Emails []struct {
		Value   string `json:"value"`
		Primary bool   `json:"primary"`
		Type    string `json:"type"`
	} `json:"emails"`
	Active json.RawMessage `json:"active"`
}

func asBool(raw json.RawMessage) (bool, bool) {
	var b bool
	if json.Unmarshal(raw, &b) == nil {
		return b, true
	}
	var s string // some providers send "True" and "False"
	if json.Unmarshal(raw, &s) == nil {
		switch strings.ToLower(s) {
		case "true":
			return true, true
		case "false":
			return false, true
		}
	}
	return false, false
}

func (in *userInput) email() string {
	for _, e := range in.Emails {
		if e.Primary {
			return e.Value
		}
	}
	if in.UserName != nil && strings.Contains(*in.UserName, "@") {
		return *in.UserName
	}
	if len(in.Emails) > 0 {
		return in.Emails[0].Value
	}
	return ""
}

func (in *userInput) display() string {
	switch {
	case in.DisplayName != nil && *in.DisplayName != "":
		return *in.DisplayName
	case in.Name != nil && in.Name.Formatted != "":
		return in.Name.Formatted
	case in.Name != nil && strings.TrimSpace(in.Name.GivenName+" "+in.Name.FamilyName) != "":
		return strings.TrimSpace(in.Name.GivenName + " " + in.Name.FamilyName)
	}
	return ""
}

func cleanEmail(v string) (string, error) {
	v = strings.TrimSpace(v)
	a, err := mail.ParseAddress(v)
	if err != nil || a.Address != v || len(v) > 320 || strings.ContainsAny(v, "\r\n\x00<>\"") {
		return "", sfail(400, "invalidValue", "the user name or primary email is not an email address")
	}
	return v, nil
}

func cleanText(v string, max int) string {
	v = strings.TrimSpace(v)
	if len(v) > max || strings.ContainsAny(v, "\r\n\x00") {
		return ""
	}
	return v
}

// scimCreate answers POST /Users. A create that repeats a person who is already
// provisioned answers with that person, so that a retry after a lost answer
// is harmless. An address that belongs to a local account is never taken over.
func (s *Service) scimCreate(ctx context.Context, c *scimCaller, raw []byte) (map[string]any, bool, error) {
	var in userInput
	if err := json.Unmarshal(raw, &in); err != nil || in.UserName == nil {
		return nil, false, sfail(400, "invalidSyntax", "the body is not a user with a userName")
	}
	email, err := cleanEmail(in.email())
	if err != nil {
		return nil, false, err
	}
	name := cleanText(in.display(), 200)
	if name == "" {
		name, _, _ = strings.Cut(email, "@")
	}
	var ext *string
	if in.ExternalID != nil && *in.ExternalID != "" {
		e := cleanText(*in.ExternalID, 255)
		if e == "" {
			return nil, false, sfail(400, "invalidValue", "the externalId is too long or not on one line")
		}
		ext = &e
	}
	active := true
	if in.Active != nil {
		var ok bool
		if active, ok = asBool(in.Active); !ok {
			return nil, false, sfail(400, "invalidValue", "active must be true or false")
		}
	}
	var out map[string]any
	created := false
	err = s.DB.InTenant(ctx, c.tenant, func(ctx context.Context, tx db.Tx) error {
		// Already provisioned? By external id first, then by address, among provisioned people only.
		var existing *userRow
		var err error
		if ext != nil {
			existing, err = scanUser(tx.QueryRow(ctx, userSQL+" AND external_id = $1 FOR UPDATE", *ext))
		}
		if existing == nil || db.IsNoRows(err) {
			existing, err = scanUser(tx.QueryRow(ctx, userSQL+" AND email_norm = lower($1) FOR UPDATE", email))
		}
		if err != nil && !db.IsNoRows(err) {
			return err
		}
		if err == nil {
			if !strings.EqualFold(existing.email, email) || ext != nil && existing.external != nil && *existing.external != *ext {
				return sfail(409, "uniqueness", "another person is provisioned with this external id or address")
			}
			if active && existing.status != "active" {
				if err := s.scimSetActive(ctx, tx, c, existing, true, "scim_create"); err != nil {
					return err
				}
				if existing, err = scanUser(tx.QueryRow(ctx, userSQL+" AND id = $1", existing.id.String())); err != nil {
					return err
				}
			}
			out, err = s.userJSON(ctx, tx, existing)
			return err
		}
		var other bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM users WHERE email_norm = lower($1))", email).Scan(&other); err != nil {
			return err
		}
		if other {
			return sfail(409, "uniqueness", "an account with this address exists and is not managed by provisioning")
		}
		id := ids.New()
		status := "active"
		if !active {
			status = "departed"
		}
		if _, err := tx.Exec(ctx, "INSERT INTO users (tenant_id, id, email, display_name, status, source, external_id, idp_departed, idp_departed_at) VALUES ($1,$2,$3,$4,$5,'scim',$6,$7,$8)",
			c.tenant.String(), id.String(), email, name, status, ext, !active, map[bool]*time.Time{true: nil, false: ptr(s.now())}[active]); err != nil {
			if _, dup := db.IsUnique(err); dup {
				return sfail(409, "uniqueness", "the external id is already used")
			}
			return err
		}
		created = true
		if err := audit.Append(ctx, tx, c.tenant, audit.Event{Actor: audit.Actor{Type: "service", ID: "scim"}, Action: "user.create", Outcome: audit.Success, Reason: "scim",
			Target: audit.Target{Type: "user", ID: ids.Format("usr", id)}}); err != nil {
			return err
		}
		u, err := scanUser(tx.QueryRow(ctx, userSQL+" AND id = $1", id.String()))
		if err != nil {
			return err
		}
		out, err = s.userJSON(ctx, tx, u)
		return err
	})
	return out, created, err
}

func ptr[T any](v T) *T { return &v }

// scimSetActive closes or reopens a person on the word of provisioning. Closing
// is departure: sessions and tokens end, roles and groups go, and what the
// person owned goes through the departure path. Reopening gives back nothing
// that was taken away.
func (s *Service) scimSetActive(ctx context.Context, tx db.Tx, c *scimCaller, u *userRow, active bool, why string) error {
	now := s.now()
	var detail map[string]any
	if !active {
		if u.status == "departed" {
			return nil
		}
		var err error
		if detail, err = s.Authn.EndAccess(ctx, tx, c.tenant, u.id, "departed"); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE users SET status = 'departed', idp_departed = true, idp_departed_at = $1, updated_at = $1, scim_rev = scim_rev + 1 WHERE id = $2", now, u.id.String()); err != nil {
			return err
		}
		if err := s.Authn.RequireAdministrator(ctx, tx); err != nil {
			return sfail(409, "mutability", "this would leave the tenant without an active administrator")
		}
	} else {
		if u.status == "active" {
			return nil
		}
		if !u.idpDeparted {
			return nil // closed by an administrator here; provisioning cannot reopen it
		}
		if !c.canReactivate {
			return sfail(403, "mutability", "this credential may not reopen a person that provisioning closed")
		}
		if _, err := tx.Exec(ctx, "UPDATE users SET status = 'active', idp_departed = false, updated_at = $1, scim_rev = scim_rev + 1 WHERE id = $2", now, u.id.String()); err != nil {
			return err
		}
		if err := s.reconcileUser(ctx, tx, c.tenant, u.id); err != nil {
			return err
		}
		detail = map[string]any{}
	}
	detail["from"], detail["to"] = u.status, map[bool]string{true: "active", false: "departed"}[active]
	if err := s.reconcileUser(ctx, tx, c.tenant, u.id); err != nil {
		return err
	}
	return audit.Append(ctx, tx, c.tenant, audit.Event{Actor: audit.Actor{Type: "service", ID: "scim"}, Action: "user.status", Outcome: audit.Success, Reason: why,
		Target: audit.Target{Type: "user", ID: ids.Format("usr", u.id)}, Detail: detail})
}

// conditions are the preconditions of a write.
type conditions struct {
	IfMatch   string
	RequestID string // an identifier of the message that the provider sent; a repeat is a replay
	Date      time.Time
}

// replay records the identifier of a message and reports whether it was seen.
func (s *Service) replay(ctx context.Context, tx db.Tx, tenant ids.UUID, method, path string, cd conditions) (bool, error) {
	if cd.RequestID == "" {
		return false, nil
	}
	tag, err := tx.Exec(ctx, "INSERT INTO scim_requests (tenant_id, request_key) VALUES ($1,$2) ON CONFLICT DO NOTHING", tenant.String(), crypto.HashToken(method+"\x00"+path+"\x00"+cd.RequestID))
	if err != nil {
		return false, err
	}
	_, _ = tx.Exec(ctx, "DELETE FROM scim_requests WHERE at < now() - interval '7 days'")
	return tag.RowsAffected() == 0, nil
}

func checkMatch(have string, cd conditions) error {
	if cd.IfMatch != "" && cd.IfMatch != "*" && cd.IfMatch != have {
		return sfail(412, "", "the resource changed; fetch it again")
	}
	return nil
}

// scimChange applies a PUT or PATCH to a person.
func (s *Service) scimChange(ctx context.Context, c *scimCaller, id, method, path string, raw []byte, cd conditions) (map[string]any, error) {
	var out map[string]any
	err := s.DB.InTenant(ctx, c.tenant, func(ctx context.Context, tx db.Tx) error {
		u, err := s.scimUser(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if err := checkMatch(etag(u.rev), cd); err != nil {
			return err
		}
		if dup, err := s.replay(ctx, tx, c.tenant, method, path, cd); err != nil {
			return err
		} else if dup {
			out, err = s.userJSON(ctx, tx, u)
			return err
		}
		set := userChange{}
		if method == "PUT" {
			var in userInput
			if err := json.Unmarshal(raw, &in); err != nil || in.UserName == nil {
				return sfail(400, "invalidSyntax", "the body is not a user with a userName")
			}
			set.fromInput(&in, true)
		} else if err := set.fromPatch(raw); err != nil {
			return err
		}
		// A message that was made before the person was closed cannot reopen them.
		if set.active != nil && *set.active && u.status != "active" && !cd.Date.IsZero() && u.departedAt != nil && cd.Date.Before(*u.departedAt) {
			out, err = s.userJSON(ctx, tx, u)
			return err
		}
		changed := false
		if set.email != nil {
			e, err := cleanEmail(*set.email)
			if err != nil {
				return err
			}
			if !strings.EqualFold(e, u.email) {
				if _, err := tx.Exec(ctx, "UPDATE users SET email = $1 WHERE id = $2", e, u.id.String()); err != nil {
					if _, dup := db.IsUnique(err); dup {
						return sfail(409, "uniqueness", "this address belongs to another account")
					}
					return err
				}
				changed = true
			}
		}
		if set.name != nil {
			if n := cleanText(*set.name, 200); n != "" && n != u.name {
				if _, err := tx.Exec(ctx, "UPDATE users SET display_name = $1 WHERE id = $2", n, u.id.String()); err != nil {
					return err
				}
				changed = true
			}
		}
		if set.external != nil {
			var e *string
			if v := cleanText(*set.external, 255); v != "" {
				e = &v
			}
			if _, err := tx.Exec(ctx, "UPDATE users SET external_id = $1 WHERE id = $2", e, u.id.String()); err != nil {
				if _, dup := db.IsUnique(err); dup {
					return sfail(409, "uniqueness", "the external id is already used")
				}
				return err
			}
			changed = true
		}
		if changed {
			if _, err := tx.Exec(ctx, "UPDATE users SET updated_at = $1, scim_rev = scim_rev + 1 WHERE id = $2", s.now(), u.id.String()); err != nil {
				return err
			}
			if err := audit.Append(ctx, tx, c.tenant, audit.Event{Actor: audit.Actor{Type: "service", ID: "scim"}, Action: "user.update", Outcome: audit.Success, Reason: "scim",
				Target: audit.Target{Type: "user", ID: ids.Format("usr", u.id)}}); err != nil {
				return err
			}
		}
		if set.active != nil {
			if err := s.scimSetActive(ctx, tx, c, u, *set.active, "scim"); err != nil {
				return err
			}
		}
		if u, err = scanUser(tx.QueryRow(ctx, userSQL+" AND id = $1", u.id.String())); err != nil {
			return err
		}
		out, err = s.userJSON(ctx, tx, u)
		return err
	})
	return out, err
}

// userChange is what a PUT or PATCH asks for.
type userChange struct {
	email, name, external *string
	active                *bool
}

func (c *userChange) fromInput(in *userInput, full bool) {
	if e := in.email(); e != "" {
		c.email = &e
	}
	if n := in.display(); n != "" {
		c.name = &n
	}
	if in.ExternalID != nil {
		c.external = in.ExternalID
	}
	if in.Active != nil {
		if b, ok := asBool(in.Active); ok {
			c.active = &b
		}
	} else if full {
		t := true // a PUT without active means active, as RFC 7644 treats an absent attribute as unassigned and providers always send it
		c.active = &t
	}
}

type patchOp struct {
	Op    string          `json:"op"`
	Path  string          `json:"path"`
	Value json.RawMessage `json:"value"`
}

type patchBody struct {
	Schemas    []string  `json:"schemas"`
	Operations []patchOp `json:"Operations"`
}

var emailPathRE = regexp.MustCompile(`(?i)^emails(\[.*\])?(\.value)?$`)

// fromPatch reads a PATCH in the forms of Entra ID (capitalised operations,
// paths such as active and emails[type eq "work"].value, values as strings)
// and Okta (no path and a value that is an object).
func (c *userChange) fromPatch(raw []byte) error {
	var b patchBody
	if err := json.Unmarshal(raw, &b); err != nil || !slices.Contains(b.Schemas, scimPatchOp) || len(b.Operations) == 0 || len(b.Operations) > 100 {
		return sfail(400, "invalidSyntax", "the body is not a PatchOp with operations")
	}
	for _, op := range b.Operations {
		kind := strings.ToLower(op.Op)
		if kind != "add" && kind != "replace" && kind != "remove" {
			return sfail(400, "invalidSyntax", "the operation %q is not known", op.Op)
		}
		set := map[string]json.RawMessage{}
		if op.Path == "" {
			if kind == "remove" || json.Unmarshal(op.Value, &set) != nil {
				return sfail(400, "noTarget", "an operation without a path needs an object as value")
			}
		} else {
			set[op.Path] = op.Value
		}
		for path, v := range set {
			if err := c.assign(kind, path, v); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *userChange) assign(kind, path string, v json.RawMessage) error {
	text := func() string {
		var s string
		if json.Unmarshal(v, &s) == nil {
			return s
		}
		return ""
	}
	p := strings.TrimPrefix(path, scimUser+":")
	switch {
	case strings.EqualFold(p, "active"):
		if kind == "remove" {
			return sfail(400, "mutability", "active cannot be removed")
		}
		b, ok := asBool(v)
		if !ok {
			return sfail(400, "invalidValue", "active must be true or false")
		}
		c.active = &b
	case strings.EqualFold(p, "userName"):
		if kind == "remove" || text() == "" {
			return sfail(400, "mutability", "userName cannot be removed or emptied")
		}
		t := text()
		c.email = &t
	case strings.EqualFold(p, "externalId"):
		t := text()
		c.external = &t
	case strings.EqualFold(p, "displayName"), strings.EqualFold(p, "name.formatted"):
		if t := text(); t != "" {
			c.name = &t
		}
	case strings.EqualFold(p, "name"):
		var n struct{ Formatted, GivenName, FamilyName string }
		if json.Unmarshal(v, &n) == nil {
			in := userInput{}
			in.Name = &struct {
				Formatted  string `json:"formatted"`
				GivenName  string `json:"givenName"`
				FamilyName string `json:"familyName"`
			}{n.Formatted, n.GivenName, n.FamilyName}
			if d := in.display(); d != "" {
				c.name = &d
			}
		}
	case emailPathRE.MatchString(p):
		// A work address changes the address of the account only when it is the primary one.
		if strings.Contains(p, "type eq") && !strings.Contains(strings.ToLower(p), `"work"`) {
			return nil
		}
		if t := text(); t != "" {
			c.email = &t
			return nil
		}
		var list []struct {
			Value   string `json:"value"`
			Primary bool   `json:"primary"`
		}
		if json.Unmarshal(v, &list) == nil {
			for _, e := range list {
				if e.Primary || len(list) == 1 {
					c.email = &e.Value
				}
			}
		}
	default:
		// Attributes that datactl does not keep are accepted and ignored, as providers send many.
	}
	return nil
}

// scimDelete closes a person. The record stays, because the audit log and the
// ownership history refer to it; it reads as inactive.
func (s *Service) scimDelete(ctx context.Context, c *scimCaller, id string, cd conditions) error {
	return s.DB.InTenant(ctx, c.tenant, func(ctx context.Context, tx db.Tx) error {
		u, err := s.scimUser(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if err := checkMatch(etag(u.rev), cd); err != nil {
			return err
		}
		return s.scimSetActive(ctx, tx, c, u, false, "scim_delete")
	})
}
