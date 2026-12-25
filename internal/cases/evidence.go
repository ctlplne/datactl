package cases

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/evidence"
	"github.com/ctlplne/datactl/internal/ids"
)

// Evidence adds cases to evidence bundles, so that an auditor can follow a
// problem from the look that found it to the look that showed it gone. Titles,
// summaries and notes can name people and things and stay out, except for a
// digest.
type Evidence struct{}

const (
	evidenceEvents = 2000 // of one case; the newest are kept
	evidencePage   = 500
)

// Name implements evidence.Section.
func (Evidence) Name() string { return "cases" }

// Contribute implements evidence.Section.
func (Evidence) Contribute(ctx context.Context, tx db.Tx, c *evidence.Contribution) error {
	if _, err := c.File("cases.jsonl", "datactl.case/v1", c.Limits.Cases); err != nil {
		return err
	}
	// In a range, a case belongs to it when it was open at any time in it, or
	// when something was still added to it. A minute more at both ends makes up
	// for the two clocks that cases and audit events are dated by.
	within := `c.opened_at < $1::timestamptz + interval '1 minute' AND (c.closed_at IS NULL OR c.closed_at >= COALESCE($2::timestamptz, '-infinity') - interval '1 minute'
		OR EXISTS (SELECT 1 FROM case_events e WHERE e.case_id = c.id AND e.at >= COALESCE($2::timestamptz, '-infinity') - interval '1 minute' AND e.at < $1::timestamptz + interval '1 minute'))`
	args := []any{c.Scope.To, c.Scope.From}
	if c.Scope.Kind == "changes" {
		var refs, keys []string
		for _, id := range c.Changes {
			u, err := ids.ParseUUID(id)
			if err != nil {
				return err
			}
			refs, keys = append(refs, ids.Format("chg", u)), append(keys, ruleChange+"/"+id)
		}
		within, args = "(c.signal_key = ANY($1::text[]) OR EXISTS (SELECT 1 FROM case_links l WHERE l.case_id = c.id AND l.type = 'change' AND l.ref = ANY($2::text[])))", []any{keys, refs}
	}
	args = append(args, c.SeesArgs()...)
	var hidden int
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM cases c WHERE "+within+" AND NOT "+c.Sees("c.source_id", 3), args...).Scan(&hidden); err != nil {
		return err
	}
	c.Outside("cases", hidden)
	last := ids.Nil.String()
	for {
		page, err := evidenceCases(ctx, tx, c, within, append(slices.Clone(args), last, evidencePage))
		if err != nil || len(page) == 0 {
			return err
		}
		if err := evidenceParts(ctx, tx, c, page); err != nil {
			return err
		}
		for _, x := range page {
			if more, err := c.Write(x.rec); err != nil || !more {
				return err
			}
		}
		last = page[len(page)-1].id
	}
}

type evidenceCase struct {
	id  string
	rec map[string]any
}

func evidenceCases(ctx context.Context, tx db.Tx, c *evidence.Contribution, within string, args []any) ([]evidenceCase, error) {
	rows, err := tx.Query(ctx, `SELECT c.id::text, c.number, c.kind, c.severity, c.state, c.present, c.rule, COALESCE(c.source_id::text,''), c.title, c.summary, c.facts, c.goal,
		c.first_seen_at, c.last_seen_at, c.checked_at, c.opened_at, COALESCE(c.opened_by::text,''), COALESCE(c.assignee::text,''), c.asked_role, c.answer_by, c.fix_by,
		COALESCE(c.taken_by::text,''), c.taken_at, COALESCE(c.fixed_by::text,''), c.fixed_at, c.exception_until, c.exception_reason, COALESCE(c.exception_asked::text,''), COALESCE(c.exception_by::text,''),
		c.reopened, COALESCE(c.closed_by::text,''), c.closed_at, c.close_note
		FROM cases c WHERE `+within+` AND `+c.Sees("c.source_id", 3)+` AND c.id > $6::uuid ORDER BY c.id LIMIT $7`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []evidenceCase
	for rows.Next() {
		var id, kind, severity, state, rule, source, title, summary, openedBy, assignee, role, takenBy, fixedBy, exceptionReason, exceptionAsked, exceptionBy, closedBy, closeNote string
		var number int64
		var present bool
		var facts, goal []byte
		var reopened int
		var firstSeen, lastSeen, openedAt time.Time
		var checkedAt, answerBy, fixBy, takenAt, fixedAt, exceptionUntil, closedAt *time.Time
		if err := rows.Scan(&id, &number, &kind, &severity, &state, &present, &rule, &source, &title, &summary, &facts, &goal, &firstSeen, &lastSeen, &checkedAt, &openedAt, &openedBy, &assignee, &role,
			&answerBy, &fixBy, &takenBy, &takenAt, &fixedBy, &fixedAt, &exceptionUntil, &exceptionReason, &exceptionAsked, &exceptionBy, &reopened, &closedBy, &closedAt, &closeNote); err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return nil, err
		}
		rec := map[string]any{"schema": "datactl.case/v1", "id": ids.Format("cas", u), "name": fmt.Sprintf("C-%d", number), "kind": kind, "severity": severity, "state": state, "present": present, "reopened": reopened}
		for k, v := range map[string]string{"rule": rule, "asked_as": role} {
			if v != "" {
				rec[k] = v
			}
		}
		for k, v := range map[string]any{"source": evidence.Ref{Prefix: "src", ID: source}, "title_digest": evidence.Text(title), "summary_digest": evidence.Text(summary),
			"first_seen_at": firstSeen, "last_seen_at": lastSeen, "checked_at": checkedAt, "opened_at": openedAt, "opened_by": evidence.Ref{Prefix: "usr", ID: openedBy},
			"assignee": evidence.Ref{Prefix: "usr", ID: assignee}, "answer_by": answerBy, "fix_by": fixBy, "taken_by": evidence.Ref{Prefix: "usr", ID: takenBy}, "taken_at": takenAt,
			"fixed_by": evidence.Ref{Prefix: "usr", ID: fixedBy}, "fixed_at": fixedAt, "closed_by": evidence.Ref{Prefix: "usr", ID: closedBy}, "closed_at": closedAt, "close_note_digest": evidence.Text(closeNote)} {
			c.Set(rec, k, v)
		}
		var f Facts
		if err := json.Unmarshal(facts, &f); err != nil {
			return nil, err
		}
		classes := f.Classes
		if classes == nil {
			classes = []string{}
		}
		rec["facts"] = map[string]any{"objects": f.Objects, "restricted": f.Restricted, "identities": f.Identities, "classes": classes, "at_least": f.AtLeast}
		if len(goal) > 0 {
			var g Goal
			if err := json.Unmarshal(goal, &g); err != nil {
				return nil, err
			}
			rec["goal"] = map[string]any{"principal": g.Principal, "object": g.Object, "action": g.Action}
		}
		if exceptionAsked != "" && exceptionUntil != nil {
			x := map[string]any{}
			c.Set(x, "until", exceptionUntil)
			c.Set(x, "asked_by", evidence.Ref{Prefix: "usr", ID: exceptionAsked})
			c.Set(x, "approved_by", evidence.Ref{Prefix: "usr", ID: exceptionBy})
			c.Set(x, "reason_digest", evidence.Text(exceptionReason))
			rec["exception"] = x
		}
		rec["asked"], rec["links"], rec["events"] = []any{}, []any{}, []any{}
		out = append(out, evidenceCase{id, rec})
	}
	return out, rows.Err()
}

// safeDetail are the members of a case event that hold identifiers, codes,
// counts or times. Everything else stays out.
var safeDetail = []string{"rule", "severity", "step", "people", "role", "answer_by", "to", "until", "type", "ref", "user"}

func evidenceParts(ctx context.Context, tx db.Tx, c *evidence.Contribution, page []evidenceCase) error {
	list := make([]string, 0, len(page))
	at := map[string]map[string]any{}
	for _, x := range page {
		list, at[x.id] = append(list, x.id), x.rec
	}
	add := func(id, key string, v map[string]any) {
		at[id][key] = append(at[id][key].([]any), v)
	}
	read := func(sql string, each func(scan func(...any) error) error, args ...any) error {
		rows, err := tx.Query(ctx, sql, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if err := each(rows.Scan); err != nil {
				return err
			}
		}
		return rows.Err()
	}
	// Only how many channels were used: their names are free text.
	if err := read(`SELECT case_id::text, user_id::text, role, step, round, at, cardinality(channels), cardinality(failed) FROM case_asked
		WHERE case_id = ANY($1::uuid[]) ORDER BY case_id, round, at, step, user_id`, func(scan func(...any) error) error {
		var id, user, role string
		var step, round, channels, failed int
		var when time.Time
		if err := scan(&id, &user, &role, &step, &round, &when, &channels, &failed); err != nil {
			return err
		}
		x := map[string]any{"role": role, "step": step + 1, "round": round, "channels": channels, "failed": failed}
		c.Set(x, "user", evidence.Ref{Prefix: "usr", ID: user})
		c.Set(x, "at", when)
		add(id, "asked", x)
		return nil
	}, list); err != nil {
		return err
	}
	if err := read(`SELECT case_id::text, type, ref, COALESCE(added_by::text,''), added_at FROM case_links WHERE case_id = ANY($1::uuid[]) ORDER BY case_id, added_at, type, ref`, func(scan func(...any) error) error {
		var id, typ, ref, by string
		var when time.Time
		if err := scan(&id, &typ, &ref, &by, &when); err != nil {
			return err
		}
		x := map[string]any{"type": typ}
		if typ == "external" {
			c.Set(x, "ref_digest", evidence.Text(ref))
		} else {
			x["ref"] = ref
		}
		c.Set(x, "by", evidence.Ref{Prefix: "usr", ID: by})
		c.Set(x, "at", when)
		add(id, "links", x)
		return nil
	}, list); err != nil {
		return err
	}
	return read(`SELECT case_id::text, at, by, event, note, detail, n FROM (
		SELECT case_id, id, at, COALESCE(user_id::text,'') AS by, event, note, detail, count(*) OVER (PARTITION BY case_id) AS n, row_number() OVER (PARTITION BY case_id ORDER BY at DESC, id DESC) AS back
		FROM case_events WHERE case_id = ANY($1::uuid[])) e WHERE back <= $2 ORDER BY case_id, at, id`, func(scan func(...any) error) error {
		var id, by, event, note string
		var when time.Time
		var raw []byte
		var n int
		if err := scan(&id, &when, &by, &event, &note, &raw, &n); err != nil {
			return err
		}
		if n > evidenceEvents {
			at[id]["events_omitted"] = n - evidenceEvents
		}
		var detail map[string]any
		if err := json.Unmarshal(raw, &detail); err != nil {
			return err
		}
		x := map[string]any{"event": event}
		c.Set(x, "at", when)
		c.Set(x, "by", evidence.Ref{Prefix: "usr", ID: by})
		c.Set(x, "note_digest", evidence.Text(note))
		kept := map[string]any{}
		for _, k := range safeDetail {
			if v, ok := detail[k]; ok && (k != "ref" || detail["type"] != "external") {
				kept[k] = v
			}
		}
		if len(kept) > 0 {
			x["detail"] = kept
		}
		add(id, "events", x)
		return nil
	}, list, evidenceEvents)
}
