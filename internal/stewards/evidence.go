package stewards

import (
	"context"
	"time"

	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/evidence"
	"github.com/ctlplne/datactl/internal/ids"
)

// Evidence adds to evidence bundles who was responsible for what, and when that
// person accepted it.
type Evidence struct{}

// Name implements evidence.Section.
func (Evidence) Name() string { return "ownership" }

// Contribute implements evidence.Section.
func (Evidence) Contribute(ctx context.Context, tx db.Tx, c *evidence.Contribution) error {
	if _, err := c.File("ownership.jsonl", "datactl.ownership/v1", c.Limits.Owners); err != nil {
		return err
	}
	within := `w.proposed_at < $1::timestamptz + interval '1 minute' AND COALESCE(w.ended_at, CASE WHEN w.status = 'declined' THEN w.responded_at END, 'infinity') >= COALESCE($2::timestamptz, '-infinity') - interval '1 minute'`
	args := []any{c.Scope.To, c.Scope.From}
	if c.Scope.Kind == "changes" {
		// The source of a change, the data it is about and what contains it.
		within = `(w.target_type = 'source' AND w.target_id IN (SELECT x.source_id FROM changes x WHERE x.id::text = ANY($1::text[]))
			OR w.target_type = 'object' AND w.target_id IN (
				WITH RECURSIVE up(id) AS (SELECT g.object_id FROM change_items i JOIN grants g ON g.id = i.target_id WHERE i.target_type = 'grant' AND i.change_id::text = ANY($1::text[])
					UNION SELECT o.id FROM objects o WHERE $2::text[] IS NOT NULL AND o.id::text = ANY($2::text[])
					UNION SELECT o.parent_id FROM up JOIN objects o ON o.id = up.id WHERE o.parent_id IS NOT NULL) SELECT id FROM up))`
		goals, err := goalObjects(ctx, tx, c.Changes)
		if err != nil {
			return err
		}
		args = []any{c.Changes, goals}
	}
	args = append(args, c.SeesArgs()...)
	source := "(CASE w.target_type WHEN 'source' THEN w.target_id WHEN 'object' THEN (SELECT o.source_id FROM objects o WHERE o.id = w.target_id) END)"
	var hidden int
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM stewardships w WHERE "+within+" AND NOT "+c.Sees(source, 3), args...).Scan(&hidden); err != nil {
		return err
	}
	c.Outside("ownership", hidden)
	rows, err := tx.Query(ctx, `SELECT w.id::text, w.target_type, w.target_id::text, w.role, w.user_id::text, w.status, w.evidence, COALESCE(w.proposed_by::text,''), w.proposed_at, w.respond_by, w.responded_at,
		w.attest_by, w.attested_at, w.ended_at, COALESCE(w.ended_by::text,''), w.end_reason, w.note
		FROM stewardships w WHERE `+within+` AND `+c.Sees(source, 3)+` ORDER BY w.id`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, typ, target, role, user, status, why, proposedBy, endedBy, endReason, note string
		var proposedAt time.Time
		var respondBy, respondedAt, attestBy, attestedAt, endedAt *time.Time
		if err := rows.Scan(&id, &typ, &target, &role, &user, &status, &why, &proposedBy, &proposedAt, &respondBy, &respondedAt, &attestBy, &attestedAt, &endedAt, &endedBy, &endReason, &note); err != nil {
			return err
		}
		rec := map[string]any{"schema": "datactl.ownership/v1", "target_type": typ, "role": role, "status": status}
		if endReason != "" {
			rec["end_reason"] = endReason
		}
		for k, v := range map[string]any{"id": evidence.Ref{Prefix: "stw", ID: id}, "target": evidence.Ref{Prefix: prefixes[typ], ID: target}, "user": evidence.Ref{Prefix: "usr", ID: user},
			"evidence_digest": evidence.Text(why), "note_digest": evidence.Text(note), "proposed_by": evidence.Ref{Prefix: "usr", ID: proposedBy}, "proposed_at": proposedAt,
			"answer_by": respondBy, "answered_at": respondedAt, "confirm_by": attestBy, "confirmed_at": attestedAt, "ended_at": endedAt, "ended_by": evidence.Ref{Prefix: "usr", ID: endedBy}} {
			c.Set(rec, k, v)
		}
		if more, err := c.Write(rec); err != nil || !more {
			return err
		}
	}
	return rows.Err()
}

// goalObjects are the objects whose access the changes were about.
func goalObjects(ctx context.Context, tx db.Tx, changes []string) ([]string, error) {
	rows, err := tx.Query(ctx, "SELECT DISTINCT plan #>> '{goal,object_id}' FROM changes WHERE id::text = ANY($1::text[]) AND plan #>> '{goal,object_id}' IS NOT NULL", changes)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		if u, err := ids.Parse("obj", s); err == nil {
			out = append(out, u.String())
		}
	}
	return out, rows.Err()
}
