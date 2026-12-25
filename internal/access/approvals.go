package access

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// A right and an intention are two things. The graph says what an identity can
// do. An approval says that somebody responsible wants it to, why, and until
// when. Rules that look for excess leave approved access alone, so that a case
// is about what nobody wants.

// Errors of approvals.
var (
	ErrState   = errors.New("access: not possible in this state")
	ErrOwnWork = errors.New("access: somebody other than the person who asked must decide")
	ErrDenied  = errors.New("access: you may not do this")
)

func init() {
	api.MapError(ErrState, http.StatusConflict, "wrong_state")
	api.MapError(ErrOwnWork, http.StatusForbidden, "own_work")
	api.MapError(ErrDenied, http.StatusForbidden, "forbidden")
}

// Approval is the intention that an identity may act on an object and on
// everything inside it.
type Approval struct {
	ID         string         `json:"id"`
	Source     string         `json:"source_id"`
	Principal  PrincipalBrief `json:"principal"`
	Object     string         `json:"object_id"`
	Path       string         `json:"path"`
	Action     string         `json:"action" enum:"read,write,delete,admin,share,list"`
	Reason     string         `json:"reason"`
	Until      time.Time      `json:"until"`
	State      string         `json:"state" enum:"asked,approved,refused,ended,expired"`
	AskedBy    string         `json:"asked_by"`
	AskedAt    time.Time      `json:"asked_at"`
	DecidedBy  string         `json:"decided_by,omitempty"`
	DecidedAt  *time.Time     `json:"decided_at,omitempty"`
	DecideNote string         `json:"decision_note,omitempty"`
	EndedBy    string         `json:"ended_by,omitempty"`
	EndedAt    *time.Time     `json:"ended_at,omitempty"`
	EndNote    string         `json:"end_note,omitempty"`
}

// ApprovalBrief is what a list of readers shows about an approval.
type ApprovalBrief struct {
	ID     string    `json:"id"`
	Reason string    `json:"reason"`
	Until  time.Time `json:"until"`
	By     string    `json:"approved_by"`
}

// Approvals holds the approvals of a source that are in force.
type Approvals struct {
	m       map[approvalKey]*ApprovalBrief
	objects map[ids.UUID]bool
}

// Names reports whether an approval in force is about this object or container
// itself.
func (a *Approvals) Names(object ids.UUID) bool { return a != nil && a.objects[object] }

type approvalKey struct {
	principal, object ids.UUID
	action            string
}

// Of returns the approval that covers an action on an object, or nil. One on a
// container covers what is inside.
func (a *Approvals) Of(principal ids.UUID, o *Object, action string) *ApprovalBrief {
	if a == nil || len(a.m) == 0 {
		return nil
	}
	for _, x := range o.chain() {
		if b := a.m[approvalKey{principal, x.ID, action}]; b != nil {
			return b
		}
	}
	return nil
}

// LoadApprovals reads the approvals of a source that are in force.
func LoadApprovals(ctx context.Context, tx db.Tx, source ids.UUID, now time.Time) (*Approvals, error) {
	rows, err := tx.Query(ctx, `SELECT a.id::text, a.principal_id::text, a.object_id::text, a.action, a.reason, a.until, COALESCE((SELECT display_name FROM users u WHERE u.id = a.decided_by), '')
		FROM access_approvals a WHERE a.source_id = $1 AND a.state = 'approved' AND a.until > $2 LIMIT 100000`, source.String(), now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := &Approvals{m: map[approvalKey]*ApprovalBrief{}, objects: map[ids.UUID]bool{}}
	for rows.Next() {
		var id, principal, object string
		var k approvalKey
		b := &ApprovalBrief{}
		if err := rows.Scan(&id, &principal, &object, &k.action, &b.Reason, &b.Until, &b.By); err != nil {
			return nil, err
		}
		var u ids.UUID
		if err := parseIDs(map[*ids.UUID]string{&u: id, &k.principal: principal, &k.object: object}); err != nil {
			return nil, err
		}
		b.ID = ids.Format("apa", u)
		out.m[k], out.objects[k.object] = b, true
	}
	return out, rows.Err()
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC().Truncate(time.Microsecond)
	}
	return time.Now().UTC().Truncate(time.Microsecond)
}

func (s *Service) changed(ctx context.Context, tx db.Tx, tenant, source ids.UUID) error {
	if s.Changed == nil {
		return nil
	}
	return s.Changed(ctx, tx, tenant, source)
}

const approvalColumns = `a.id::text, a.source_id::text, a.principal_id::text, p.kind, p.name, p.email, COALESCE(p.attributes->>'members',''), COALESCE(p.attributes->>'outside',''), a.object_id::text, o.path, a.action, a.reason, a.until, a.state,
	COALESCE((SELECT display_name FROM users u WHERE u.id = a.asked_by), ''), a.asked_at, COALESCE((SELECT display_name FROM users u WHERE u.id = a.decided_by), ''), a.decided_at, a.decision_note,
	COALESCE((SELECT display_name FROM users u WHERE u.id = a.ended_by), ''), a.ended_at, a.end_note`

const approvalFrom = ` FROM access_approvals a JOIN principals p ON p.id = a.principal_id JOIN objects o ON o.id = a.object_id JOIN sources s ON s.id = a.source_id `

func scanApproval(r interface{ Scan(...any) error }) (Approval, error) {
	var a Approval
	var id, source, principal, object string
	pr := &Principal{Attributes: map[string]string{}}
	var members, outside string
	if err := r.Scan(&id, &source, &principal, &pr.Kind, &pr.Name, &pr.Email, &members, &outside, &object, &a.Path, &a.Action, &a.Reason, &a.Until, &a.State, &a.AskedBy, &a.AskedAt, &a.DecidedBy, &a.DecidedAt, &a.DecideNote, &a.EndedBy, &a.EndedAt, &a.EndNote); err != nil {
		return a, err
	}
	pr.Attributes["members"], pr.Attributes["outside"] = members, outside
	var u, src, obj ids.UUID
	if err := parseIDs(map[*ids.UUID]string{&u: id, &src: source, &pr.ID: principal, &obj: object}); err != nil {
		return a, err
	}
	a.ID, a.Source, a.Object, a.Principal = ids.Format("apa", u), ids.Format("src", src), ids.Format("obj", obj), brief(pr)
	return a, nil
}

// ApprovalFilter narrows a list of approvals.
type ApprovalFilter struct {
	State     string // a state, or open for those that wait for a decision
	Source    ids.UUID
	Principal ids.UUID
	Object    ids.UUID
	After     ids.UUID
	Limit     int
}

// ListApprovals returns approvals within the caller's scope, newest first.
func (s *Service) ListApprovals(ctx context.Context, p *authn.Principal, f ApprovalFilter) ([]Approval, error) {
	out := []Approval{}
	all, sources, sites := p.Access.Filter(authz.AccessRead)
	opt := func(u ids.UUID) *string {
		if u.IsNil() {
			return nil
		}
		t := u.String()
		return &t
	}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+approvalColumns+approvalFrom+`WHERE ($1 OR s.id = ANY($2::uuid[]) OR s.site_id = ANY($3::uuid[])) AND ($4 = '' OR a.state = $4)
			AND ($5::uuid IS NULL OR a.source_id = $5) AND ($6::uuid IS NULL OR a.principal_id = $6) AND ($7::uuid IS NULL OR a.object_id = $7) AND ($8::uuid IS NULL OR a.id < $8) ORDER BY a.id DESC LIMIT $9`,
			all, sources, sites, f.State, opt(f.Source), opt(f.Principal), opt(f.Object), opt(f.After), f.Limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			a, err := scanApproval(rows)
			if err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

// AskApproval is the input for a new approval.
type AskApproval struct {
	Principal string    `json:"principal_id" maxLength:"40"`
	Object    string    `json:"object_id" maxLength:"40" doc:"An object, or a container such as a schema, bucket or folder; then everything inside is meant"`
	Action    string    `json:"action" enum:"read,write,delete,admin,share,list,"`
	Reason    string    `json:"reason" minLength:"10" maxLength:"2000" doc:"What the identity needs it for"`
	Until     time.Time `json:"until" doc:"At most a year from now"`
}

// may checks a permission at the source of an approval.
func may(ctx context.Context, tx db.Tx, p *authn.Principal, source ids.UUID, perms ...authz.Permission) error {
	var site *string
	if err := tx.QueryRow(ctx, "SELECT site_id::text FROM sources WHERE id = $1", source.String()).Scan(&site); err != nil {
		if db.IsNoRows(err) {
			return ErrNotFound
		}
		return err
	}
	var at ids.UUID
	if site != nil {
		var err error
		if at, err = ids.ParseUUID(*site); err != nil {
			return err
		}
	}
	if slices.ContainsFunc(perms, func(x authz.Permission) bool { return p.Access.CanOn(x, source, at) }) {
		return nil
	}
	if p.Access.CanOn(authz.AccessRead, source, at) {
		return ErrDenied
	}
	return ErrNotFound
}

// Ask proposes to approve an access.
func (s *Service) Ask(ctx context.Context, p *authn.Principal, in AskApproval) (*Approval, error) {
	if in.Action == "" {
		in.Action = "read"
	}
	who, err := ids.Parse("prn", in.Principal)
	if err != nil {
		return nil, err
	}
	object, err := ids.Parse("obj", in.Object)
	if err != nil {
		return nil, err
	}
	now := s.now()
	if !in.Until.After(now) || in.Until.After(now.AddDate(1, 0, 1)) {
		return nil, fmt.Errorf("%w: an approval ends within a year", ErrInvalid)
	}
	id := ids.New()
	return s.withApproval(ctx, p, id, func(ctx context.Context, tx db.Tx) error {
		var source string
		err := tx.QueryRow(ctx, "SELECT o.source_id::text FROM objects o JOIN principals p ON p.source_id = o.source_id WHERE o.id = $1 AND p.id = $2 AND o.removed_at IS NULL AND p.ended_at IS NULL", object.String(), who.String()).Scan(&source)
		if db.IsNoRows(err) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		src, err := ids.ParseUUID(source)
		if err != nil {
			return err
		}
		if err := may(ctx, tx, p, src, authz.ChangesPropose, authz.ChangesApprove, authz.CasesWork); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO access_approvals (tenant_id, id, source_id, principal_id, object_id, action, reason, until, asked_by, asked_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
			p.Tenant.String(), id.String(), source, who.String(), object.String(), in.Action, strings.TrimSpace(in.Reason), in.Until.UTC(), p.ID.String(), now); err != nil {
			if _, dup := db.IsUnique(err); dup {
				return fmt.Errorf("%w: this access is approved already, or somebody has asked for it", ErrState)
			}
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "access_approval.ask", Outcome: audit.Success, Target: audit.Target{Type: "access_approval", ID: ids.Format("apa", id)},
			Detail: map[string]any{"principal": in.Principal, "object": in.Object, "action": in.Action, "until": in.Until.UTC().Format(time.RFC3339)}})
	})
}

func (s *Service) withApproval(ctx context.Context, p *authn.Principal, id ids.UUID, fn func(ctx context.Context, tx db.Tx) error) (*Approval, error) {
	var out Approval
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if err := fn(ctx, tx); err != nil {
			return err
		}
		var err error
		out, err = scanApproval(tx.QueryRow(ctx, "SELECT "+approvalColumns+approvalFrom+"WHERE a.id = $1", id.String()))
		return err
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func lockApproval(ctx context.Context, tx db.Tx, id ids.UUID) (source, asked ids.UUID, state string, until time.Time, err error) {
	var src, by string
	err = tx.QueryRow(ctx, "SELECT source_id::text, asked_by::text, state, until FROM access_approvals WHERE id = $1 FOR UPDATE", id.String()).Scan(&src, &by, &state, &until)
	if db.IsNoRows(err) {
		return source, asked, state, until, ErrNotFound
	}
	if err != nil {
		return source, asked, state, until, err
	}
	err = parseIDs(map[*ids.UUID]string{&source: src, &asked: by})
	return source, asked, state, until, err
}

// Decide approves or refuses what somebody else asked for.
func (s *Service) Decide(ctx context.Context, p *authn.Principal, id ids.UUID, approve bool, note string) (*Approval, error) {
	return s.withApproval(ctx, p, id, func(ctx context.Context, tx db.Tx) error {
		source, asked, state, until, err := lockApproval(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := may(ctx, tx, p, source, authz.ChangesApprove); err != nil {
			return err
		}
		switch {
		case state != "asked":
			return fmt.Errorf("%w: it is %s", ErrState, state)
		case asked == p.ID:
			return ErrOwnWork
		case approve && !until.After(s.now()):
			return fmt.Errorf("%w: the date that was asked for has passed", ErrState)
		}
		to, name := "refused", "access_approval.refuse"
		if approve {
			to, name = "approved", "access_approval.approve"
		}
		if _, err := tx.Exec(ctx, "UPDATE access_approvals SET state = $1, decided_by = $2, decided_at = $3, decision_note = $4 WHERE id = $5", to, p.ID.String(), s.now(), strings.TrimSpace(note), id.String()); err != nil {
			return err
		}
		if err := s.changed(ctx, tx, p.Tenant, source); err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: name, Outcome: audit.Success, Target: audit.Target{Type: "access_approval", ID: ids.Format("apa", id)}})
	})
}

// End takes an approval back. The access itself stays until somebody removes
// it, and the rules look at it again.
func (s *Service) End(ctx context.Context, p *authn.Principal, id ids.UUID, note string) (*Approval, error) {
	return s.withApproval(ctx, p, id, func(ctx context.Context, tx db.Tx) error {
		source, asked, state, _, err := lockApproval(ctx, tx, id)
		if err != nil {
			return err
		}
		if asked != p.ID || state != "asked" {
			if err := may(ctx, tx, p, source, authz.ChangesApprove, authz.ChangesPropose); err != nil {
				return err
			}
		}
		if state != "asked" && state != "approved" {
			return fmt.Errorf("%w: it is %s", ErrState, state)
		}
		if _, err := tx.Exec(ctx, "UPDATE access_approvals SET state = 'ended', ended_by = $1, ended_at = $2, end_note = $3 WHERE id = $4", p.ID.String(), s.now(), strings.TrimSpace(note), id.String()); err != nil {
			return err
		}
		if err := s.changed(ctx, tx, p.Tenant, source); err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "access_approval.end", Outcome: audit.Success, Target: audit.Target{Type: "access_approval", ID: ids.Format("apa", id)}})
	})
}

// Expire ends approvals whose date has passed and has the rules look again.
func (s *Service) Expire(ctx context.Context, tenant ids.UUID) (int, error) {
	n := 0
	err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, "UPDATE access_approvals SET state = 'expired', ended_at = $1 WHERE state IN ('asked','approved') AND until <= $1 RETURNING source_id::text", s.now())
		if err != nil {
			return err
		}
		sources := map[string]bool{}
		n = 0
		for rows.Next() {
			var x string
			if err := rows.Scan(&x); err != nil {
				rows.Close()
				return err
			}
			sources[x] = true
			n++
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for x := range sources {
			u, err := ids.ParseUUID(x)
			if err != nil {
				return err
			}
			if err := s.changed(ctx, tx, tenant, u); err != nil {
				return err
			}
		}
		if n > 0 {
			return audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.System, Action: "access_approval.expire", Outcome: audit.Success, Detail: map[string]any{"count": n}})
		}
		return nil
	})
	return n, err
}

func (s *Service) registerApprovals(a *api.API) {
	const tag = "Access"
	one := func(x *Approval, err error) (*body[Approval], error) {
		if err != nil {
			return nil, err
		}
		return &body[Approval]{*x}, nil
	}
	type listIn struct {
		api.Limit
		After     string `query:"after" maxLength:"40"`
		State     string `query:"state" enum:"asked,approved,refused,ended,expired,"`
		Source    string `query:"source" maxLength:"40"`
		Principal string `query:"principal" maxLength:"40"`
		Object    string `query:"object" maxLength:"40"`
	}
	api.Register(a, api.Op{ID: "list-access-approvals", Method: http.MethodGet, Path: "/api/v1/access-approvals", Tag: tag, Permission: authz.AccessRead, Scoped: true, Summary: "List accesses that somebody responsible wants"},
		func(ctx context.Context, p *authn.Principal, in *listIn) (*body[api.Page[Approval]], error) {
			f := ApprovalFilter{State: in.State, Limit: in.Limit.Limit + 1}
			for _, x := range []struct {
				to           *ids.UUID
				prefix, from string
			}{{&f.After, "apa", in.After}, {&f.Source, "src", in.Source}, {&f.Principal, "prn", in.Principal}, {&f.Object, "obj", in.Object}} {
				var err error
				if *x.to, err = optional(x.prefix, x.from); err != nil {
					return nil, err
				}
			}
			list, err := s.ListApprovals(ctx, p, f)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Approval]]{api.PageOf(list, in.Limit.Limit, func(x Approval) string { return x.ID })}, nil
		})
	type askIn struct{ Body AskApproval }
	api.Register(a, api.Op{ID: "ask-access-approval", Method: http.MethodPost, Path: "/api/v1/access-approvals", Tag: tag, Permission: authz.AccessRead, Scoped: true, Status: http.StatusCreated, Summary: "Ask to approve an access that is intended",
		Description: "Gives nobody any right. It records why an identity needs the access and until when, so that rules for excess access leave it alone. Somebody else who may approve changes to the source decides."},
		func(ctx context.Context, p *authn.Principal, in *askIn) (*body[Approval], error) {
			return one(s.Ask(ctx, p, in.Body))
		})
	type decideIn struct {
		api.PathID
		Body struct {
			Approve bool   `json:"approve"`
			Note    string `json:"note" maxLength:"2000"`
		}
	}
	api.Register(a, api.Op{ID: "decide-access-approval", Method: http.MethodPost, Path: "/api/v1/access-approvals/{id}/decision", Tag: tag, Permission: authz.ChangesApprove, Scoped: true, StepUp: true, Summary: "Approve or refuse an intended access"},
		func(ctx context.Context, p *authn.Principal, in *decideIn) (*body[Approval], error) {
			id, err := ids.Parse("apa", in.ID)
			if err != nil {
				return nil, err
			}
			return one(s.Decide(ctx, p, id, in.Body.Approve, in.Body.Note))
		})
	type endIn struct {
		api.PathID
		Body struct {
			Note string `json:"note" minLength:"3" maxLength:"2000"`
		}
	}
	api.Register(a, api.Op{ID: "end-access-approval", Method: http.MethodPost, Path: "/api/v1/access-approvals/{id}/end", Tag: tag, Permission: authz.AccessRead, Scoped: true, Summary: "Take an approval back", Description: "The access itself stays. Rules for excess access look at it again."},
		func(ctx context.Context, p *authn.Principal, in *endIn) (*body[Approval], error) {
			id, err := ids.Parse("apa", in.ID)
			if err != nil {
				return nil, err
			}
			return one(s.End(ctx, p, id, in.Body.Note))
		})
}
