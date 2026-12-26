package reviews

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// TakesAway says what a removal would end.
type TakesAway struct {
	Steps    []string `json:"steps" doc:"The removals, in words"`
	Possible bool     `json:"possible" doc:"datactl knows how to make them"`
	Others   int      `json:"others" doc:"Other identities that would lose access to this object"`
	Losses   []string `json:"losses" doc:"The first accesses that would end, as who and what"`
	Total    int      `json:"total" doc:"All accesses that would end"`
	Problem  string   `json:"problem,omitempty"`
}

// Item is one access that somebody is asked about.
type Item struct {
	ID            string                `json:"id"`
	Campaign      string                `json:"campaign_id"`
	Source        string                `json:"source_id"`
	Object        string                `json:"object_id"`
	Path          string                `json:"path"`
	Tier          string                `json:"tier"`
	Principal     access.PrincipalBrief `json:"principal"`
	AccessState   string                `json:"access_state" enum:"allowed,limited,possible"`
	Way           string                `json:"way" doc:"Through what"`
	Since         time.Time             `json:"since"`
	ApprovedBy    string                `json:"approved_by,omitempty"`
	ApprovedUntil *time.Time            `json:"approved_until,omitempty"`
	LastUsed      *time.Time            `json:"last_used,omitempty"`
	UsageKnown    bool                  `json:"usage_known" doc:"False means that datactl cannot tell, not that it was never used"`
	Unconfirmed   *time.Time            `json:"unconfirmed_since,omitempty" doc:"The permissions behind this access could not be read since this time; it is shown as last known"`
	AskedAs       string                `json:"asked_as,omitempty" enum:"owner,deputy,fallback"`
	Reviewer      string                `json:"reviewer_id,omitempty" doc:"Empty: nobody who may decide"`
	State         string                `json:"state" enum:"open,keep,remove,gone"`
	DecidedBy     string                `json:"decided_by,omitempty"`
	DecidedAt     *time.Time            `json:"decided_at,omitempty"`
	Reason        string                `json:"reason,omitempty"`
	KeepUntil     *time.Time            `json:"keep_until,omitempty"`
	Change        string                `json:"change_id,omitempty"`
	Blocked       string                `json:"blocked,omitempty" doc:"Why the removal is not part of a change"`
	Result        string                `json:"result,omitempty" enum:"removed,still_there,not_verified,"`
	TakesAway     *TakesAway            `json:"takes_away,omitempty" doc:"Worked out from the permissions as they are now"`
}

const itemColumns = `i.id::text, i.campaign_id::text, i.source_id::text, i.object_id::text, COALESCE(o.path, ''), i.tier,
	i.principal_id::text, COALESCE(p.kind, ''), COALESCE(p.name, ''), COALESCE(p.email, ''), i.access_state, i.way, i.since, i.approved_by, i.approved_until, i.last_used, i.usage_known, i.asked_as,
	COALESCE(i.reviewer_id::text, ''), i.state, COALESCE((SELECT display_name FROM users u WHERE u.id = i.decided_by), ''), i.decided_at, i.reason, i.keep_until, COALESCE(i.change_id::text, ''), i.blocked, i.result, i.unconfirmed_since`

const itemFrom = " FROM review_items i LEFT JOIN objects o ON o.id = i.object_id LEFT JOIN principals p ON p.id = i.principal_id "

func scanItem(r interface{ Scan(...any) error }) (*Item, error) {
	x := &Item{}
	var id, campaign, source, object, principal, reviewer, change string
	if err := r.Scan(&id, &campaign, &source, &object, &x.Path, &x.Tier, &principal, &x.Principal.Kind, &x.Principal.Name, &x.Principal.Email, &x.AccessState, &x.Way, &x.Since,
		&x.ApprovedBy, &x.ApprovedUntil, &x.LastUsed, &x.UsageKnown, &x.AskedAs, &reviewer, &x.State, &x.DecidedBy, &x.DecidedAt, &x.Reason, &x.KeepUntil, &change, &x.Blocked, &x.Result, &x.Unconfirmed); err != nil {
		return nil, err
	}
	for _, f := range []struct {
		to     *string
		prefix string
		from   string
	}{{&x.ID, "rvi", id}, {&x.Campaign, "rvc", campaign}, {&x.Source, "src", source}, {&x.Object, "obj", object}, {&x.Principal.ID, "prn", principal}, {&x.Reviewer, "usr", reviewer}, {&x.Change, "chg", change}} {
		if f.from == "" {
			continue
		}
		u, err := ids.ParseUUID(f.from)
		if err != nil {
			return nil, err
		}
		*f.to = ids.Format(f.prefix, u)
	}
	return x, nil
}

// person refuses tokens and services: a review is a judgement of somebody.
func person(p *authn.Principal) error {
	if p.Session.IsNil() {
		return fmt.Errorf("%w: a signed-in person reviews access, not a token or a service", ErrDenied)
	}
	return nil
}

// ItemFilter narrows a list of items.
type ItemFilter struct {
	Campaign, After ids.UUID
	State           string
	Mine            bool
	Limit           int
}

// Items lists the accesses of a campaign, or those that the caller is asked
// about. A reviewer never sees the items of somebody else.
func (s *Service) Items(ctx context.Context, p *authn.Principal, f ItemFilter) ([]Item, error) {
	if f.Mine {
		if err := person(p); err != nil {
			return nil, err
		}
	} else if !mayRead(p) {
		return nil, ErrDenied
	}
	out := []Item{}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		// The personal queue must agree with Decide even before the next
		// scheduler tick. Keep undecided items in historical campaign counts.
		rows, err := tx.Query(ctx, "SELECT "+itemColumns+itemFrom+`JOIN review_campaigns c ON c.id = i.campaign_id
			WHERE c.state IN ('open','closed') AND ($1::uuid IS NULL OR i.campaign_id = $1) AND ($2 = '' OR i.state = $2) AND (NOT $3 OR i.reviewer_id = $4)
			AND (NOT $3 OR $2 <> 'open' OR (c.state = 'open' AND c.deadline >= $7))
			AND ($5::uuid IS NULL OR i.id > $5) ORDER BY i.id LIMIT $6`, text(f.Campaign), f.State, f.Mine, p.ID.String(), text(f.After), f.Limit, s.now())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			x, err := scanItem(rows)
			if err != nil {
				return err
			}
			out = append(out, *x)
		}
		return rows.Err()
	})
	return out, err
}

// Item shows one access with what a removal would take away now. Somebody who
// is not asked about it and may not read campaigns does not learn that it
// exists.
func (s *Service) Item(ctx context.Context, p *authn.Principal, id ids.UUID) (*Item, error) {
	var out *Item
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
		out, err = scanItem(tx.QueryRow(ctx, "SELECT "+itemColumns+itemFrom+"JOIN review_campaigns c ON c.id = i.campaign_id WHERE i.id = $1 AND c.state IN ('open','closed') AND ($2 OR i.reviewer_id = $3)",
			id.String(), mayRead(p), p.ID.String()))
		if db.IsNoRows(err) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		out.TakesAway, err = takesAway(ctx, tx, out)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func takesAway(ctx context.Context, tx db.Tx, x *Item) (*TakesAway, error) {
	object, err := ids.Parse("obj", x.Object)
	if err != nil {
		return nil, err
	}
	who, err := ids.Parse("prn", x.Principal.ID)
	if err != nil {
		return nil, err
	}
	source, err := ids.Parse("src", x.Source)
	if err != nil {
		return nil, err
	}
	out := &TakesAway{Steps: []string{}, Losses: []string{}}
	e, err := access.LoadEvaluator(ctx, tx, object, "read", time.Time{})
	if errors.Is(err, access.ErrNotFound) || errors.Is(err, access.ErrTooLarge) {
		out.Problem = "The permissions cannot be evaluated now."
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	fix, err := e.FixFor(who)
	switch {
	case errors.Is(err, access.ErrState) || errors.Is(err, access.ErrNotFound):
		out.Problem = "This access is gone."
		return out, nil
	case errors.Is(err, access.ErrNoFix):
		out.Problem = "datactl cannot end this access at the source. Somebody has to do it there."
		return out, nil
	case err != nil:
		return nil, err
	}
	for _, step := range fix.Steps {
		out.Steps = append(out.Steps, step.Text)
	}
	out.Possible, out.Others = fix.Possible, len(fix.Others)
	g, err := access.LoadGraph(ctx, tx, source, time.Time{})
	if err != nil {
		return nil, err
	}
	impact, err := access.ImpactOf(ctx, tx, g, "read", fix.Removal())
	if err != nil {
		return nil, err
	}
	out.Total = impact.Total
	for _, l := range impact.Losses[:min(len(impact.Losses), 20)] {
		out.Losses = append(out.Losses, l.Principal.Name+" would lose "+l.Path)
	}
	return out, nil
}

// Decision is what a reviewer says about one access.
type Decision struct {
	Decision string     `json:"decision" enum:"keep,remove,not_mine"`
	Reason   string     `json:"reason,omitempty" maxLength:"2000"`
	Until    *time.Time `json:"until,omitempty" doc:"For keep: at most a year from now"`
}

// itemAudit records that datactl saw something change about one access.
func itemAudit(action string, item, campaign ids.UUID) audit.Event {
	return audit.Event{Actor: audit.System, Action: action, Outcome: audit.Success, Target: audit.Target{Type: "review_item", ID: ids.Format("rvi", item)},
		Detail: map[string]any{"campaign": ids.Format("rvc", campaign)}}
}

type itemRow struct {
	id, campaign, source, object, principal ids.UUID
	state, askedAs                          string
}

// Decide records the answer of the person who is asked.
func (s *Service) Decide(ctx context.Context, p *authn.Principal, id ids.UUID, in Decision) (*Item, error) {
	if err := person(p); err != nil {
		return nil, err
	}
	now := s.now()
	in.Reason = strings.TrimSpace(in.Reason)
	switch in.Decision {
	case "keep":
		if len(in.Reason) < 10 || in.Until == nil || !in.Until.After(now) || in.Until.After(now.AddDate(1, 0, 1)) {
			return nil, fmt.Errorf("%w: to keep an access say why it is needed, and until when, at most a year", ErrInvalid)
		}
	case "remove", "not_mine":
		in.Until = nil
	default:
		return nil, fmt.Errorf("%w: decide keep, remove or not_mine", ErrInvalid)
	}
	gone := false
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		// The row lock puts two answers at the same moment in a row; the second
		// one finds the first.
		x := itemRow{id: id}
		var campaign, source, object, principal, reviewer string
		err := tx.QueryRow(ctx, "SELECT campaign_id::text, source_id::text, object_id::text, principal_id::text, COALESCE(reviewer_id::text,''), state, asked_as FROM review_items WHERE id = $1 FOR UPDATE", id.String()).
			Scan(&campaign, &source, &object, &principal, &reviewer, &x.state, &x.askedAs)
		if db.IsNoRows(err) || err == nil && reviewer != p.ID.String() {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		for _, f := range []struct {
			to   *ids.UUID
			from string
		}{{&x.campaign, campaign}, {&x.source, source}, {&x.object, object}, {&x.principal, principal}} {
			if *f.to, err = ids.ParseUUID(f.from); err != nil {
				return err
			}
		}
		var state, fallback, creator string
		var deadline time.Time
		if err := tx.QueryRow(ctx, "SELECT state, fallback_id::text, created_by::text, deadline FROM review_campaigns WHERE id = $1 FOR SHARE", campaign).Scan(&state, &fallback, &creator, &deadline); err != nil {
			return err
		}
		switch {
		case state != "open" || now.After(deadline):
			return fmt.Errorf("%w: the review is over", ErrState)
		case x.state != "open":
			return fmt.Errorf("%w: it is decided already: %s", ErrState, x.state)
		}
		mine, err := own(ctx, tx, p.ID, x.principal)
		if err != nil {
			return err
		}
		if mine && in.Decision != "not_mine" {
			return fmt.Errorf("%w: this is your own access. Say that it is not yours to decide", ErrDenied)
		}
		e, err := access.LoadEvaluator(ctx, tx, x.object, "read", time.Time{})
		if err != nil && !errors.Is(err, access.ErrNotFound) {
			return err
		}
		unread := false
		if err == nil {
			_, unread = e.Unconfirmed()
		}
		// What cannot be read is never said to be gone.
		if err != nil || !holds(e.StateByID(x.principal)) && !unread {
			gone = true
			if _, err := tx.Exec(ctx, "UPDATE review_items SET state = 'gone' WHERE id = $1", id.String()); err != nil {
				return err
			}
			if err := s.event(ctx, tx, p.Tenant, x.campaign, id, ids.Nil, "gone", ""); err != nil {
				return err
			}
			return audit.Append(ctx, tx, p.Tenant, itemAudit("review.gone", id, x.campaign))
		}
		name := in.Decision
		switch in.Decision {
		case "not_mine":
			if x.askedAs == "fallback" {
				return fmt.Errorf("%w: you are the fallback, so nobody is left to ask. Leave it open if you cannot decide", ErrState)
			}
			f, err := ids.ParseUUID(fallback)
			if err != nil {
				return err
			}
			next, as, err := s.fallbackFor(ctx, tx, x.principal, f)
			if err != nil {
				return err
			}
			if next == p.ID {
				next = ids.Nil
			}
			if _, err := tx.Exec(ctx, "UPDATE review_items SET reviewer_id = $1, asked_as = $2 WHERE id = $3", text(next), as, id.String()); err != nil {
				return err
			}
		default:
			approval := ids.Nil
			if in.Decision == "keep" {
				creatorID, err := ids.ParseUUID(creator)
				if err != nil {
					return err
				}
				if approval, err = s.approve(ctx, tx, p, x, creatorID, in, now); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(ctx, "UPDATE review_items SET state = $1, decided_by = $2, decided_at = $3, reason = $4, keep_until = $5, approval_id = $6 WHERE id = $7",
				in.Decision, p.ID.String(), now, in.Reason, in.Until, text(approval), id.String()); err != nil {
				return err
			}
		}
		if err := s.event(ctx, tx, p.Tenant, x.campaign, id, p.ID, name, in.Reason); err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "review.decide", Outcome: audit.Success, Target: audit.Target{Type: "review_item", ID: ids.Format("rvi", id)},
			Detail: map[string]any{"campaign": ids.Format("rvc", x.campaign), "decision": in.Decision}})
	})
	if err != nil {
		return nil, err
	}
	if gone {
		return nil, fmt.Errorf("%w: this access is gone already; there is nothing to decide", ErrState)
	}
	var out *Item
	err = s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
		out, err = scanItem(tx.QueryRow(ctx, "SELECT "+itemColumns+itemFrom+"WHERE i.id = $1", id.String()))
		return err
	})
	return out, err
}

// approve records that somebody responsible wants the access, so that rules for
// excess leave it alone until the date. It needs the right to approve changes
// at the source and a second person: whoever started the campaign asked.
func (s *Service) approve(ctx context.Context, tx db.Tx, p *authn.Principal, x itemRow, creator ids.UUID, in Decision, now time.Time) (ids.UUID, error) {
	var site *string
	if err := tx.QueryRow(ctx, "SELECT site_id::text FROM sources WHERE id = $1", x.source.String()).Scan(&site); err != nil {
		return ids.Nil, err
	}
	var at ids.UUID
	if site != nil {
		var err error
		if at, err = ids.ParseUUID(*site); err != nil {
			return ids.Nil, err
		}
	}
	if creator == p.ID || !p.Access.CanOn(authz.ChangesApprove, x.source, at) {
		return ids.Nil, nil
	}
	id := ids.New()
	tag, err := tx.Exec(ctx, `INSERT INTO access_approvals (tenant_id, id, source_id, principal_id, object_id, action, reason, until, state, asked_by, asked_at, decided_by, decided_at, decision_note)
		VALUES ($1,$2,$3,$4,$5,'read',$6,$7,'approved',$8,$9,$10,$9,'kept in an access review') ON CONFLICT DO NOTHING`,
		p.Tenant.String(), id.String(), x.source.String(), x.principal.String(), x.object.String(), in.Reason, in.Until.UTC(), creator.String(), now, p.ID.String())
	if err != nil || tag.RowsAffected() == 0 {
		return ids.Nil, err
	}
	if s.Changed != nil {
		if err := s.Changed(ctx, tx, p.Tenant, x.source); err != nil {
			return ids.Nil, err
		}
	}
	return id, audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "access_approval.approve", Outcome: audit.Success, Target: audit.Target{Type: "access_approval", ID: ids.Format("apa", id)},
		Detail: map[string]any{"review_item": ids.Format("rvi", x.id)}})
}
