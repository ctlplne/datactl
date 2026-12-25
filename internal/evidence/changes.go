package evidence

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// changeIDs lists the changes in scope that the requester may see, oldest
// first, and counts the ones they may not.
func (r *run) changeIDs(ctx context.Context, tx db.Tx) (list []string, hidden int, err error) {
	v := r.req.Visibility
	limit := r.Limits.Changes
	var rows interface {
		Next() bool
		Scan(...any) error
		Err() error
		Close()
	}
	if r.scope.Kind == "changes" {
		want := make([]string, 0, len(r.scope.Changes))
		for _, c := range r.scope.Changes {
			u, err := ids.Parse("chg", c)
			if err != nil {
				return nil, 0, fmt.Errorf("%w: %w", ErrInvalid, err)
			}
			want = append(want, u.String())
		}
		// Add the changes that reverse a requested one or are reversed by it.
		for range 10 {
			var more []string
			q, err := tx.Query(ctx, `SELECT c.id::text FROM changes c WHERE NOT (c.id::text = ANY($1)) AND
				(c.reverses::text = ANY($1) OR c.id IN (SELECT x.reverses FROM changes x WHERE x.id::text = ANY($1) AND x.reverses IS NOT NULL))`, want)
			if err != nil {
				return nil, 0, err
			}
			for q.Next() {
				var s string
				if err := q.Scan(&s); err != nil {
					q.Close()
					return nil, 0, err
				}
				more = append(more, s)
			}
			q.Close()
			if q.Err() != nil {
				return nil, 0, q.Err()
			}
			if len(more) == 0 || len(want)+len(more) > 200 {
				break
			}
			want = append(want, more...)
		}
		asked := map[string]bool{}
		for _, c := range r.scope.Changes {
			u, _ := ids.Parse("chg", c)
			asked[u.String()] = true
		}
		r.related = r.related[:0]
		for _, w := range want {
			if !asked[w] {
				u, err := ids.ParseUUID(w)
				if err != nil {
					return nil, 0, err
				}
				r.related = append(r.related, ids.Format("chg", u))
			}
		}
		sort.Strings(r.related)
		rows, err = tx.Query(ctx, `SELECT c.id::text, (`+vis(2)+`) FROM changes c JOIN sources s ON s.id = c.source_id WHERE c.id::text = ANY($1) ORDER BY c.id LIMIT $5`,
			want, v.All, v.Sources, v.Sites, limit+1)
	} else {
		rows, err = tx.Query(ctx, `SELECT c.id::text, (`+vis(1)+`) FROM changes c JOIN sources s ON s.id = c.source_id
			WHERE c.proposed_at < $4::timestamptz + interval '1 minute' AND COALESCE(c.closed_at, 'infinity') >= COALESCE($5::timestamptz, '-infinity') - interval '1 minute' ORDER BY c.id LIMIT $6`,
			v.All, v.Sources, v.Sites, r.scope.To, r.scope.From, limit+1)
	}
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var ok bool
		if err := rows.Scan(&id, &ok); err != nil {
			return nil, 0, err
		}
		if !ok {
			hidden++
			continue
		}
		list = append(list, id)
	}
	return list, hidden, rows.Err()
}

type changeRow struct {
	id, source, sourceKind, kind, state, title, reason, digest, reverses, reversedBy string
	plan                                                                             json.RawMessage
	proposedBy, decidedBy, executedBy, closedBy, decisionNote                        string
	proposedAt                                                                       time.Time
	decidedAt, executeBy, executedAt, appliedAt, verifiedAt, closedAt                *time.Time
	observed                                                                         json.RawMessage
}

func (r *run) changesSection(ctx context.Context, tx db.Tx) error {
	// Resolved first, because the audit section needs the set. It is called
	// again here only to read the rows.
	e, err := r.z.create("changes.jsonl", schemaChange)
	if err != nil {
		return err
	}
	defer e.finish()
	rec := &Records{e: e}
	list, hidden, err := r.changeSetList(ctx, tx)
	if err != nil {
		return err
	}
	if hidden > 0 {
		r.gap("changes.outside_scope", fmt.Sprintf("%d changes in the scope are outside what the requester may see and are left out.", hidden), map[string]any{"count": hidden})
	}
	if len(list) > r.Limits.Changes {
		list = list[:r.Limits.Changes]
		r.gap("changes.truncated", fmt.Sprintf("Only the first %d changes are included.", r.Limits.Changes), map[string]any{"limit": r.Limits.Changes})
	}
	for _, id := range list {
		line, facts, err := r.changeRecord(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := rec.Add(line); err != nil {
			if errors.Is(err, ErrLimit) {
				r.gap("changes.truncated", fmt.Sprintf("Only the first %d changes are included.", rec.Count()), map[string]any{"limit": rec.Count()})
				break
			}
			return err
		}
		// The gaps describe what is in the file, so they count only what was written.
		if facts.summarised {
			r.summarised++
		}
		if facts.unobserved != "" {
			r.unobserved = append(r.unobserved, facts.unobserved)
		}
	}
	sort.Strings(r.unobserved)
	if len(r.unobserved) > 0 {
		r.gap("changes.unobserved", fmt.Sprintf("%d changes were carried out and the result at the provider was never observed afterwards.", len(r.unobserved)), map[string]any{"changes": r.unobserved})
	}
	if r.summarised > 0 {
		r.gap("changes.plan_summarised", fmt.Sprintf("%d changes carry a summary of the plan, not the plan itself, because names were not asked for. Their plan digests are included.", r.summarised), map[string]any{"count": r.summarised})
	}
	return nil
}

// changeSetList computes the list once and keeps the public identifiers.
func (r *run) changeSetList(ctx context.Context, tx db.Tx) ([]string, int, error) {
	if r.changeList != nil {
		return r.changeList, r.changeHidden, nil
	}
	list, hidden, err := r.changeIDs(ctx, tx)
	if err != nil {
		return nil, 0, err
	}
	// Records are ordered by the public identifier, which is what a reader sees.
	type pair struct{ uuid, public string }
	pairs := make([]pair, 0, len(list))
	for _, id := range list {
		u, err := ids.ParseUUID(id)
		if err != nil {
			return nil, 0, err
		}
		pairs = append(pairs, pair{id, ids.Format("chg", u)})
		r.changeSet[ids.Format("chg", u)] = true
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].public < pairs[j].public })
	list = list[:0]
	for _, p := range pairs {
		list = append(list, p.uuid)
	}
	r.changeList, r.changeHidden = list, hidden
	return list, hidden, nil
}

type changeFacts struct {
	summarised bool
	unobserved string
}

func (r *run) changeRecord(ctx context.Context, tx db.Tx, id string) (map[string]any, changeFacts, error) {
	var facts changeFacts
	var c changeRow
	err := tx.QueryRow(ctx, `SELECT c.id::text, c.source_id::text, s.kind, c.kind, c.state, c.title, c.reason, c.plan_digest, c.plan,
		COALESCE(c.reverses::text,''), COALESCE((SELECT x.id::text FROM changes x WHERE x.reverses = c.id AND x.state NOT IN ('refused','cancelled','expired','failed') LIMIT 1),''),
		c.proposed_by::text, c.proposed_at, COALESCE(c.decided_by::text,''), c.decided_at, c.decision_note, c.execute_by, COALESCE(c.executed_by::text,''), c.executed_at,
		c.applied_at, c.verified_at, c.observed, c.closed_at, COALESCE(c.closed_by::text,'')
		FROM changes c JOIN sources s ON s.id = c.source_id WHERE c.id = $1`, id).Scan(&c.id, &c.source, &c.sourceKind, &c.kind, &c.state, &c.title, &c.reason, &c.digest, &c.plan,
		&c.reverses, &c.reversedBy, &c.proposedBy, &c.proposedAt, &c.decidedBy, &c.decidedAt, &c.decisionNote, &c.executeBy, &c.executedBy, &c.executedAt,
		&c.appliedAt, &c.verifiedAt, &c.observed, &c.closedAt, &c.closedBy)
	if err != nil {
		return nil, facts, err
	}
	pub := func(prefix, s string) string {
		if s == "" {
			return ""
		}
		u, err := ids.ParseUUID(s)
		if err != nil {
			return ""
		}
		return ids.Format(prefix, u)
	}
	user := func(s string) string {
		p := pub("usr", s)
		if p != "" {
			r.mention(p)
		}
		return p
	}
	rec := map[string]any{"schema": schemaChange, "id": pub("chg", c.id), "source": pub("src", c.source), "source_kind": c.sourceKind, "kind": c.kind, "state": c.state,
		"title_digest": crypto.Digest([]byte(c.title)), "reason_digest": crypto.Digest([]byte(c.reason)), "proposed_by": user(c.proposedBy), "proposed_at": timeText(c.proposedAt),
		"plan_digest": c.digest}
	if x := pub("chg", c.reverses); x != "" {
		rec["reverses"] = x
	}
	if x := pub("chg", c.reversedBy); x != "" {
		rec["reversed_by"] = x
	}
	rec["decision"] = nil
	if c.decidedAt != nil {
		result := "approved"
		if c.state == "refused" {
			result = "refused"
		}
		rec["decision"] = map[string]any{"by": user(c.decidedBy), "at": timeText(*c.decidedAt), "result": result, "note_digest": crypto.Digest([]byte(c.decisionNote))}
	}
	for _, x := range []struct {
		name string
		t    *time.Time
	}{{"execute_by", c.executeBy}, {"executed_at", c.executedAt}, {"applied_at", c.appliedAt}, {"verified_at", c.verifiedAt}, {"closed_at", c.closedAt}} {
		if x.t != nil {
			rec[x.name] = timeText(*x.t)
		}
	}
	if x := user(c.executedBy); x != "" {
		rec["executed_by"] = x
	}
	if x := user(c.closedBy); x != "" {
		rec["closed_by"] = x
	}
	// The plan names the accounts it touches. It is included only with names,
	// and only when it is exactly what the digest covers.
	full := r.req.IncludeNames && c.digest != ""
	if full {
		rec["plan_form"], rec["plan"] = "full", c.plan
	} else {
		rec["plan_form"], rec["plan"] = "summary", planSummary(c.plan)
		facts.summarised = true
	}
	items, err := r.itemRecords(ctx, tx, id)
	if err != nil {
		return nil, facts, err
	}
	done := 0
	for _, it := range items {
		if s := it["state"]; s == "done" || s == "already" {
			done++
		}
	}
	rec["steps"], rec["steps_done"], rec["items"] = len(items), done, items
	rec["observation"] = r.observation(c.observed, full)
	if rec["observation"] == nil && c.executedAt != nil {
		facts.unobserved = pub("chg", c.id)
	}
	events, err := r.eventRecords(ctx, tx, id, user)
	if err != nil {
		return nil, facts, err
	}
	rec["events"] = events
	return rec, facts, nil
}

// planSummary keeps counts of a plan and nothing that names an account.
func planSummary(raw json.RawMessage) map[string]any {
	var p struct {
		Kind  string `json:"kind"`
		Items []any  `json:"items"`
		Keeps []any  `json:"keeps"`
	}
	_ = json.Unmarshal(raw, &p)
	out := map[string]any{"items": len(p.Items), "keeps": len(p.Keeps), "kind": p.Kind, "losses": 0}
	var imp struct {
		Impact *struct {
			Total int `json:"total"`
		} `json:"impact"`
	}
	if json.Unmarshal(raw, &imp) == nil && imp.Impact != nil {
		out["losses"] = imp.Impact.Total
	}
	return out
}

func (r *run) observation(raw json.RawMessage, full bool) any {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var o struct {
		At         time.Time `json:"at"`
		GoalState  string    `json:"goal_state"`
		Ended      int       `json:"ended"`
		Kept       int       `json:"kept"`
		StillThere []string  `json:"still_there"`
		Lost       []string  `json:"lost"`
	}
	if json.Unmarshal(raw, &o) != nil {
		return nil
	}
	out := map[string]any{"at": timeText(o.At), "goal_state": o.GoalState, "ended": o.Ended, "kept": o.Kept}
	if full {
		out["still_there"], out["lost"] = nz(o.StillThere), nz(o.Lost)
	} else {
		out["still_there"], out["lost"] = len(o.StillThere), len(o.Lost)
	}
	return out
}

func nz(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (r *run) itemRecords(ctx context.Context, tx db.Tx, change string) ([]map[string]any, error) {
	rows, err := tx.Query(ctx, `SELECT seq, target_type, target_id::text, state, observed, attempts, sent_at, finished_at FROM change_items WHERE change_id = $1 ORDER BY seq`, change)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var seq, attempts int
		var kind, target, state, observed string
		var sent, finished *time.Time
		if err := rows.Scan(&seq, &kind, &target, &state, &observed, &attempts, &sent, &finished); err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(target)
		if err != nil {
			return nil, err
		}
		it := map[string]any{"seq": seq, "type": kind, "id": ids.Format(map[string]string{"membership": "mem", "grant": "agr"}[kind], u), "state": state, "observed": observed, "attempts": attempts}
		if sent != nil {
			it["sent_at"] = timeText(*sent)
		}
		if finished != nil {
			it["finished_at"] = timeText(*finished)
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

func (r *run) eventRecords(ctx context.Context, tx db.Tx, change string, user func(string) string) ([]map[string]any, error) {
	rows, err := tx.Query(ctx, `SELECT at, COALESCE(user_id::text,''), event FROM change_events WHERE change_id = $1 ORDER BY at, id LIMIT 500`, change)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var at time.Time
		var by, event string
		if err := rows.Scan(&at, &by, &event); err != nil {
			return nil, err
		}
		e := map[string]any{"at": timeText(at), "event": event}
		if by != "" {
			e["by"] = user(by)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
