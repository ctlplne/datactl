package reviews

import (
	"context"
	"time"

	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/evidence"
)

// Evidence adds access review campaigns to evidence bundles: the scope at the
// start, every decision, what was not decided and what was removed and seen to
// be gone.
type Evidence struct{}

// Name implements evidence.Section.
func (Evidence) Name() string { return "reviews" }

// Contribute implements evidence.Section.
func (Evidence) Contribute(ctx context.Context, tx db.Tx, c *evidence.Contribution) error {
	within := "c.created_at < $1::timestamptz + interval '1 minute' AND COALESCE(c.closed_at, 'infinity') >= COALESCE($2::timestamptz, '-infinity') - interval '1 minute'"
	args := []any{c.Scope.To, c.Scope.From}
	if c.Scope.Kind == "changes" {
		within = "EXISTS (SELECT 1 FROM review_items x WHERE x.campaign_id = c.id AND x.change_id::text = ANY($1::text[]))"
		args = []any{c.Changes}
	}
	if _, err := c.File("reviews.jsonl", "datactl.access-review/v1", c.Limits.Approvals); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT c.id::text, c.name, c.state, c.deadline, c.created_by::text, c.created_at, c.closed_at, c.fallback_id::text, c.scope::text, c.items, jsonb_array_length(c.limits), c.appeared,
		(SELECT count(*) FROM review_items i WHERE i.campaign_id = c.id AND i.state = 'open') FROM review_campaigns c WHERE `+within+` ORDER BY c.id`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, name, state, by, fallback, scope string
		var deadline, created time.Time
		var closed *time.Time
		var items, limits, undecided int
		var appeared *int
		if err := rows.Scan(&id, &name, &state, &deadline, &by, &created, &closed, &fallback, &scope, &items, &limits, &appeared, &undecided); err != nil {
			return err
		}
		rec := map[string]any{"schema": "datactl.access-review/v1", "record": "campaign", "state": state, "items": items, "not_decided": undecided, "limits": limits}
		if appeared != nil {
			rec["appeared_and_not_reviewed"] = *appeared
		}
		for k, v := range map[string]any{"id": evidence.Ref{Prefix: "rvc", ID: id}, "name_digest": evidence.Text(name), "scope_digest": evidence.Text(scope), "deadline": deadline,
			"created_by": evidence.Ref{Prefix: "usr", ID: by}, "created_at": created, "closed_at": closed, "fallback": evidence.Ref{Prefix: "usr", ID: fallback}} {
			c.Set(rec, k, v)
		}
		if more, err := c.Write(rec); err != nil || !more {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	seen := c.Sees("i.source_id", len(args)+1)
	args = append(args, c.SeesArgs()...)
	var hidden int
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM review_items i JOIN review_campaigns c ON c.id = i.campaign_id WHERE "+within+" AND NOT "+seen, args...).Scan(&hidden); err != nil {
		return err
	}
	c.Outside("reviews", hidden)
	rows, err = tx.Query(ctx, `SELECT i.id::text, i.campaign_id::text, i.source_id::text, i.object_id::text, i.principal_id::text, i.tier, i.access_state, i.since, i.state, i.asked_as, COALESCE(i.reviewer_id::text,''),
		COALESCE(i.decided_by::text,''), i.decided_at, i.reason, i.keep_until, COALESCE(i.approval_id::text,''), COALESCE(i.change_id::text,''), i.blocked <> '', i.result, i.verified_at
		FROM review_items i JOIN review_campaigns c ON c.id = i.campaign_id WHERE `+within+` AND `+seen+` ORDER BY i.id`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, campaign, source, object, principal, tier, accessState, state, askedAs, reviewer, by, reason, approval, change, result string
		var since time.Time
		var decided, until, verified *time.Time
		var blocked bool
		if err := rows.Scan(&id, &campaign, &source, &object, &principal, &tier, &accessState, &since, &state, &askedAs, &reviewer, &by, &decided, &reason, &until, &approval, &change, &blocked, &result, &verified); err != nil {
			return err
		}
		rec := map[string]any{"schema": "datactl.access-review/v1", "record": "access", "tier": tier, "access_state": accessState, "decision": state, "asked_as": askedAs, "result": result, "not_part_of_a_change": blocked}
		for k, v := range map[string]any{"id": evidence.Ref{Prefix: "rvi", ID: id}, "campaign": evidence.Ref{Prefix: "rvc", ID: campaign}, "source": evidence.Ref{Prefix: "src", ID: source},
			"object": evidence.Ref{Prefix: "obj", ID: object}, "principal": evidence.Ref{Prefix: "prn", ID: principal}, "since": since, "reviewer": evidence.Ref{Prefix: "usr", ID: reviewer},
			"decided_by": evidence.Ref{Prefix: "usr", ID: by}, "decided_at": decided, "reason_digest": evidence.Text(reason), "keep_until": until, "approval": evidence.Ref{Prefix: "apa", ID: approval},
			"change": evidence.Ref{Prefix: "chg", ID: change}, "verified_at": verified} {
			c.Set(rec, k, v)
		}
		if more, err := c.Write(rec); err != nil || !more {
			return err
		}
	}
	return rows.Err()
}
