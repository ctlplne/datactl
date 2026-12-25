package access

import (
	"context"
	"time"

	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/evidence"
	"github.com/ctlplne/datactl/internal/ids"
)

// Evidence adds intended accesses to evidence bundles: what was approved, for
// how long, and which two people did it.
type Evidence struct{}

// Name implements evidence.Section.
func (Evidence) Name() string { return "approvals" }

// Contribute implements evidence.Section.
func (Evidence) Contribute(ctx context.Context, tx db.Tx, c *evidence.Contribution) error {
	if _, err := c.File("approvals.jsonl", "datactl.access-approval/v1", c.Limits.Approvals); err != nil {
		return err
	}
	within := `a.asked_at < $1::timestamptz + interval '1 minute' AND COALESCE(a.ended_at, CASE a.state WHEN 'refused' THEN a.decided_at WHEN 'expired' THEN a.until END, 'infinity') >= COALESCE($2::timestamptz, '-infinity') - interval '1 minute'`
	args := []any{c.Scope.To, c.Scope.From}
	if c.Scope.Kind == "changes" {
		// Whatever was approved for the data that a change was about, or for an
		// identity that it touched, directly or through a group.
		var goals []string
		rows, err := tx.Query(ctx, `SELECT DISTINCT v FROM changes x, LATERAL (VALUES (x.plan #>> '{goal,principal_id}'), (x.plan #>> '{goal,object_id}')) AS g(v) WHERE x.id::text = ANY($1::text[]) AND v IS NOT NULL`, c.Changes)
		if err != nil {
			return err
		}
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				rows.Close()
				return err
			}
			for _, prefix := range []string{"prn", "obj"} {
				if u, err := ids.Parse(prefix, s); err == nil {
					goals = append(goals, u.String())
				}
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		within = `a.source_id IN (SELECT x.source_id FROM changes x WHERE x.id::text = ANY($1::text[])) AND (a.object_id::text = ANY($2::text[])
			OR a.object_id IN (SELECT g.object_id FROM change_items i JOIN grants g ON g.id = i.target_id WHERE i.target_type = 'grant' AND i.change_id::text = ANY($1::text[]))
			OR a.principal_id IN (WITH RECURSIVE who(id) AS (
				SELECT p.id FROM principals p WHERE p.id::text = ANY($2::text[])
				UNION SELECT g.principal_id FROM change_items i JOIN grants g ON g.id = i.target_id WHERE i.target_type = 'grant' AND i.change_id::text = ANY($1::text[])
				UNION SELECT m.member_id FROM change_items i JOIN memberships m ON m.id = i.target_id WHERE i.target_type = 'membership' AND i.change_id::text = ANY($1::text[])
				UNION SELECT m.member_id FROM who JOIN memberships m ON m.group_id = who.id WHERE m.ended_at IS NULL) SELECT id FROM who))`
		args = []any{c.Changes, goals}
	}
	args = append(args, c.SeesArgs()...)
	var hidden int
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM access_approvals a WHERE "+within+" AND NOT "+c.Sees("a.source_id", 3), args...).Scan(&hidden); err != nil {
		return err
	}
	c.Outside("approvals", hidden)
	rows, err := tx.Query(ctx, `SELECT a.id::text, a.source_id::text, a.principal_id::text, a.object_id::text, a.action, a.reason, a.until, a.state, a.asked_by::text, a.asked_at, COALESCE(a.decided_by::text,''), a.decided_at,
		a.decision_note, COALESCE(a.ended_by::text,''), a.ended_at, a.end_note FROM access_approvals a WHERE `+within+` AND `+c.Sees("a.source_id", 3)+` ORDER BY a.id`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, source, principal, object, action, reason, state, askedBy, decidedBy, decisionNote, endedBy, endNote string
		var until, askedAt time.Time
		var decidedAt, endedAt *time.Time
		if err := rows.Scan(&id, &source, &principal, &object, &action, &reason, &until, &state, &askedBy, &askedAt, &decidedBy, &decidedAt, &decisionNote, &endedBy, &endedAt, &endNote); err != nil {
			return err
		}
		rec := map[string]any{"schema": "datactl.access-approval/v1", "action": action, "state": state}
		for k, v := range map[string]any{"id": evidence.Ref{Prefix: "apa", ID: id}, "source": evidence.Ref{Prefix: "src", ID: source}, "principal": evidence.Ref{Prefix: "prn", ID: principal},
			"object": evidence.Ref{Prefix: "obj", ID: object}, "reason_digest": evidence.Text(reason), "until": until, "asked_by": evidence.Ref{Prefix: "usr", ID: askedBy}, "asked_at": askedAt,
			"decided_by": evidence.Ref{Prefix: "usr", ID: decidedBy}, "decided_at": decidedAt, "decision_note_digest": evidence.Text(decisionNote), "ended_by": evidence.Ref{Prefix: "usr", ID: endedBy},
			"ended_at": endedAt, "end_note_digest": evidence.Text(endNote)} {
			c.Set(rec, k, v)
		}
		if more, err := c.Write(rec); err != nil || !more {
			return err
		}
	}
	return rows.Err()
}
