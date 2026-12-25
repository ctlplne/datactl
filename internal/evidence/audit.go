package evidence

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/ctlplne/datactl/internal/canon"
	"github.com/ctlplne/datactl/internal/db"
)

// auditSection writes the audit chain: one line for every sequence number of a
// contiguous run, either the exact event or, for what the requester may not
// see, a withheld record that keeps the chain checkable.
func (r *run) auditSection(ctx context.Context, tx db.Tx) error {
	e, err := r.z.create("audit.jsonl", "datactl.audit/v1")
	if err != nil {
		return err
	}
	defer e.finish()
	rec := &Records{e: e}
	first, last, head, err := r.auditBounds(ctx, tx)
	if err != nil {
		return err
	}
	if first == 0 {
		if head > 0 {
			r.gap("audit.outside_range", fmt.Sprintf("No audit event falls into the requested scope. The tenant has %d events in all, none of them included.", head), map[string]any{"count": head})
		}
		r.audit = auditRun{firstPrev: ""}
		return nil
	}
	limit := int64(r.Limits.AuditEvents)
	truncated := false
	if last-first+1 > limit {
		last, truncated = first+limit-1, true
	}
	if !truncated && last < head {
		// Finish on a signed checkpoint, so that the end of the run is anchored.
		var next *int64
		if err := tx.QueryRow(ctx, "SELECT min(seq) FROM audit_checkpoints WHERE seq >= $1 AND seq <= $2", last, last+int64(r.Limits.Extend)).Scan(&next); err != nil {
			return err
		}
		if next != nil && *next > last && *next-first+1 <= limit {
			last = *next
		}
	}
	rows, err := tx.Query(ctx, `SELECT seq, canonical, encode(prev_hash,'hex'), encode(hash,'hex'), target_type, target_id FROM audit_events
		WHERE seq >= $1 AND seq <= $2 ORDER BY seq`, first, last)
	if err != nil {
		return err
	}
	defer rows.Close()
	counted := map[string]int64{}
	seq := first
	for rows.Next() {
		var n int64
		var canonical, prev, hash, targetType, targetID string
		if err := rows.Scan(&n, &canonical, &prev, &hash, &targetType, &targetID); err != nil {
			return err
		}
		if r.audit.events == 0 {
			r.audit.firstPrev = prev
		}
		reason := r.withheldReason(canonical, targetType, targetID)
		if targetType == "installation" {
			if back := restoreOf(canonical); back != nil {
				// It tells every reader where the trail has a hole, and names
				// nothing but times.
				reason = ""
				r.restores = append(r.restores, back)
			}
		}
		var line []byte
		if reason != "" {
			line, err = canon.Marshal(map[string]any{"schema": schemaWithheld, "seq": n, "prev": prev, "hash": hash, "reason": reason})
			if err != nil {
				return err
			}
		} else {
			line = []byte(canonical)
			if r.req.IncludeNames {
				r.mentionActors(line)
			}
		}
		if err := rec.addLine(line); err != nil {
			if !errors.Is(err, ErrLimit) {
				return err
			}
			// The file is full. Stop here and say so.
			truncated, limit = true, r.audit.events
			break
		}
		r.audit.events++
		seq = n
		if withheldNow := reason != ""; withheldNow {
			counted[reason]++
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if r.audit.events == 0 {
		r.audit = auditRun{}
		r.gap("audit.outside_range", "The audit records did not fit into the bundle.", map[string]any{"count": head})
		return nil
	}
	r.audit.firstSeq, r.audit.lastSeq = first, seq
	if first > 1 {
		r.gap("audit.before_range", fmt.Sprintf("%d earlier audit events are not included.", first-1), map[string]any{"count": first - 1})
	}
	if seq < head {
		r.gap("audit.after_range", fmt.Sprintf("Audit events from sequence %d on exist and are not included.", seq+1), map[string]any{"from_seq": seq + 1})
	}
	for _, back := range r.restores {
		if n, _ := back["seq"].(int64); n > seq {
			continue
		}
		r.gap("audit.restored", fmt.Sprintf("The installation was restored from a backup at %v. Whatever happened between the backup (%v) and then was lost with the old installation and is not in the trail.", back["restored_at"], back["snapshot_at"]), back)
	}
	if truncated {
		r.gap("audit.truncated", fmt.Sprintf("The run was cut after %d events, the limit of a bundle.", limit), map[string]any{"limit": limit, "after_seq": seq})
	}
	for _, reason := range []string{"scope", "unrelated", "personal"} {
		if n := counted[reason]; n > 0 {
			r.gap("audit.withheld", withheldText[reason](n), map[string]any{"reason": reason, "count": n})
		}
	}
	return nil
}

// restoreOf reads the record of a restore, or returns nil for another record.
func restoreOf(canonical string) map[string]any {
	var ev struct {
		Action string `json:"action"`
		Seq    int64  `json:"seq"`
		At     string `json:"at"`
		Detail struct {
			SnapshotAt string `json:"snapshot_at"`
			KnownSeq   int64  `json:"known_seq"`
		} `json:"detail"`
	}
	if json.Unmarshal([]byte(canonical), &ev) != nil || ev.Action != "installation.restore" {
		return nil
	}
	out := map[string]any{"seq": ev.Seq, "restored_at": ev.At, "snapshot_at": ev.Detail.SnapshotAt}
	if ev.Detail.KnownSeq > 0 {
		out["known_seq"] = ev.Detail.KnownSeq
	}
	return out
}

var withheldText = map[string]func(int64) string{
	"scope": func(n int64) string {
		return fmt.Sprintf("%d audit records are outside what the requester may see. Their place in the chain is kept; their content is not included.", n)
	},
	"unrelated": func(n int64) string {
		return fmt.Sprintf("%d audit records do not concern the requested changes. Their place in the chain is kept; their content is not included.", n)
	},
	"personal": func(n int64) string {
		return fmt.Sprintf("%d audit records contain what looks like an email address, which a minimised bundle never carries. Their place in the chain is kept.", n)
	},
}

// auditBounds finds the first and last sequence number to include and the head
// of the chain. first is 0 when nothing qualifies.
func (r *run) auditBounds(ctx context.Context, tx db.Tx) (first, last, head int64, err error) {
	if err = tx.QueryRow(ctx, "SELECT COALESCE(max(seq),0) FROM audit_events").Scan(&head); err != nil {
		return
	}
	var lo, hi *int64
	if r.scope.Kind == "changes" {
		ids := append(r.requestedChanges(), r.related...)
		err = tx.QueryRow(ctx, "SELECT min(seq), max(seq) FROM audit_events WHERE target_type = 'change' AND target_id = ANY($1)", ids).Scan(&lo, &hi)
	} else {
		err = tx.QueryRow(ctx, "SELECT min(seq), max(seq) FROM audit_events WHERE ($1::timestamptz IS NULL OR at >= $1) AND at < $2", r.scope.From, r.scope.To).Scan(&lo, &hi)
	}
	if err != nil || lo == nil || hi == nil {
		return 0, 0, head, err
	}
	return *lo, *hi, head, nil
}

// withheldReason says why an event is not shown, or "" when it is.
func (r *run) withheldReason(canonical, targetType, targetID string) string {
	v := r.req.Visibility
	if r.scope.Kind == "changes" {
		if targetType != "change" || !r.changeSet[targetID] {
			return "unrelated"
		}
	} else if !v.All || !v.Audit {
		visible := targetType == "change" && r.changeSet[targetID] || targetType == "source" && r.sourceSet[targetID]
		if !visible {
			return "scope"
		}
	}
	if emailLike.MatchString(canonical) {
		return "personal"
	}
	return ""
}

// mentionActors notes the people who acted, for people.json.
func (r *run) mentionActors(line []byte) {
	var ev struct {
		Actor struct {
			ID string `json:"id"`
		} `json:"actor"`
		OnBehalfOf string `json:"on_behalf_of"`
	}
	if json.Unmarshal(line, &ev) == nil {
		r.mention(ev.Actor.ID)
		r.mention(ev.OnBehalfOf)
	}
}

// checkpointSection writes the signed checkpoints that lie inside the run.
func (r *run) checkpointSection(ctx context.Context, tx db.Tx) error {
	e, err := r.z.create("checkpoints.jsonl", schemaCheckpoint)
	if err != nil {
		return err
	}
	defer e.finish()
	rec := &Records{e: e}
	var latest int64
	if r.audit.events > 0 {
		limit := r.Limits.Checkpoints
		rows, err := tx.Query(ctx, `SELECT seq, statement, encode(signature,'base64') FROM audit_checkpoints WHERE seq >= $1 AND seq <= $2 ORDER BY seq LIMIT $3`,
			r.audit.firstSeq, r.audit.lastSeq, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		n := 0
		for rows.Next() {
			var seq int64
			var statement, sig string
			if err := rows.Scan(&seq, &statement, &sig); err != nil {
				return err
			}
			if n++; n > limit {
				r.gap("checkpoints.truncated", fmt.Sprintf("Only the first %d checkpoints are included.", limit), map[string]any{"limit": limit})
				break
			}
			if err := rec.Add(map[string]any{"schema": schemaCheckpoint, "seq": seq, "statement": statement, "signature": strings.ReplaceAll(sig, "\n", "")}); err != nil {
				if errors.Is(err, ErrLimit) {
					r.gap("checkpoints.truncated", fmt.Sprintf("Only the first %d checkpoints are included.", rec.Count()), map[string]any{"limit": rec.Count()})
					break
				}
				return err
			}
			latest = seq
		}
		if err := rows.Err(); err != nil {
			return err
		}
	}
	if r.audit.events > 0 {
		from, count := r.audit.firstSeq, r.audit.lastSeq-r.audit.firstSeq+1
		if latest > 0 {
			from, count = latest+1, r.audit.lastSeq-latest
		}
		if count > 0 {
			r.gap("audit.unanchored", fmt.Sprintf("%d audit records from sequence %d on are linked by the hash chain but not covered by an included signed checkpoint.", count, from),
				map[string]any{"from_seq": from, "count": count})
		}
	}
	return nil
}
