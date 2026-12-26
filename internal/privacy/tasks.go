package privacy

import (
	"context"
	"slices"
	"time"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

func taskKind(request string) string {
	switch request {
	case "deletion":
		return "delete"
	case "correction":
		return "correct"
	case "restriction":
		return "restrict"
	case "objection":
		return "stop_processing"
	}
	return "disclose"
}

// Task is the work for one system.
type Task struct {
	ID         string     `json:"id"`
	Request    string     `json:"request_id"`
	Name       string     `json:"request_name"`
	Source     string     `json:"source_id"`
	SourceName string     `json:"source_name"`
	Kind       string     `json:"kind" enum:"search,disclose,delete,correct,restrict,stop_processing"`
	State      string     `json:"state" enum:"open,done,blocked,cancelled" doc:"blocked: a legal hold covers every record"`
	Reason     string     `json:"reason,omitempty" doc:"Why it is open or blocked: unavailable, denied, not_searched, still_present, data_came_back, legal_hold, hold_released, new_records"`
	Records    int        `json:"records" doc:"Approved records of this source"`
	Held       int        `json:"held"`
	Due        *time.Time `json:"due_at,omitempty"`
	Assignee   string     `json:"assignee_name,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	DoneBy     string     `json:"done_by,omitempty"`
	DoneAt     *time.Time `json:"done_at,omitempty"`
	Proof      string     `json:"proof,omitempty" doc:"What the person who did it wrote; only in the answer about one request"`
	Reopened   int        `json:"reopened"`
}

// TaskFilter narrows a list of tasks.
type TaskFilter struct {
	State   string
	Request ids.UUID
	After   ids.UUID
	Limit   int
}

// Tasks lists the work that is to be done.
func (s *Service) Tasks(ctx context.Context, p *authn.Principal, f TaskFilter) ([]Task, error) {
	out := []Task{}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		k, err := s.keysOf(ctx, tx, p.Tenant)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT t.id::text, t.request_id::text, q.number, t.source_id::text, s.name, t.kind, t.state, t.reason,
			(SELECT count(*) FROM privacy_records r WHERE r.request_id = t.request_id AND r.source_id = t.source_id AND r.approved AND r.state <> 'rejected'),
			(SELECT count(*) FROM privacy_records r WHERE r.request_id = t.request_id AND r.source_id = t.source_id AND r.disposition = 'held'),
			q.due_at, COALESCE((SELECT display_name FROM users u WHERE u.id = t.assignee),''), t.created_at, COALESCE((SELECT display_name FROM users u WHERE u.id = t.done_by),''), t.done_at, t.proof, t.reopened
			FROM privacy_tasks t JOIN privacy_requests q ON q.id = t.request_id JOIN sources s ON s.id = t.source_id
			WHERE ($1 = '' OR t.state = $1) AND ($2::uuid IS NULL OR t.request_id = $2) AND ($3::uuid IS NULL OR t.id > $3) ORDER BY t.id LIMIT $4`,
			f.State, nilText(f.Request), nilText(f.After), f.Limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var x Task
			var id, request, source string
			var number int64
			var proof []byte
			if err := rows.Scan(&id, &request, &number, &source, &x.SourceName, &x.Kind, &x.State, &x.Reason, &x.Records, &x.Held, &x.Due, &x.Assignee, &x.CreatedAt, &x.DoneBy, &x.DoneAt, &proof, &x.Reopened); err != nil {
				return err
			}
			u, err := ids.ParseUUID(id)
			if err != nil {
				return err
			}
			if !f.Request.IsNil() {
				if err := k.open(proof, "task", u, &x.Proof); err != nil {
					return err
				}
			}
			x.ID, x.Name = ids.Format("ptk", u), (&row{number: number}).name()
			if x.Request, err = public("prq", request); err != nil {
				return err
			}
			if x.Source, err = public("src", source); err != nil {
				return err
			}
			out = append(out, x)
		}
		return rows.Err()
	})
	return out, err
}

// openTask creates the task of one source or opens it again.
func (s *Service) openTask(ctx context.Context, tx db.Tx, k sealer, request, source ids.UUID, kind, reason string) (bool, error) {
	tag, err := tx.Exec(ctx, `INSERT INTO privacy_tasks AS t (tenant_id, id, request_id, source_id, kind, state, reason, created_at) VALUES ($1,$2,$3,$4,$5,'open',$6,$7)
		ON CONFLICT (tenant_id, request_id, source_id, kind) DO UPDATE SET state = 'open', reason = $6, done_by = NULL, done_at = NULL,
		reopened = t.reopened + CASE WHEN t.state = 'open' THEN 0 ELSE 1 END WHERE t.state <> 'open' OR t.reason <> $6`,
		k.tenant.String(), ids.New().String(), request.String(), source.String(), kind, reason, s.now())
	return tag.RowsAffected() > 0, err
}

// searchTask keeps the task to search a source by hand in step with what
// datactl could search itself.
func (s *Service) searchTask(ctx context.Context, tx db.Tx, k sealer, r *row, source ids.UUID, state string) error {
	switch state {
	case "unavailable", "denied", "not_searched":
		_, err := s.openTask(ctx, tx, k, r.id, source, "search", state)
		return err
	case "searched", "partial":
		_, err := tx.Exec(ctx, "UPDATE privacy_tasks SET state = 'done', reason = 'searched', done_at = $1 WHERE request_id = $2 AND source_id = $3 AND kind = 'search' AND state = 'open'",
			s.now(), r.id.String(), source.String())
		return err
	}
	return nil
}

// reopen puts a source back to work because its data is still or again there.
func (s *Service) reopen(ctx context.Context, tx db.Tx, k sealer, r *row, source ids.UUID, reason string) error {
	opened, err := s.openTask(ctx, tx, k, r.id, source, "delete", reason)
	if err != nil || !opened {
		return err
	}
	switch r.state {
	case "completed":
		if _, err := tx.Exec(ctx, `UPDATE privacy_requests SET state = 'fulfilling', ended_at = NULL, ended_by = NULL, purge_after = NULL, reopened = reopened + 1 WHERE id = $1`, r.id.String()); err != nil {
			return err
		}
		r.state, r.ended = "fulfilling", nil
	case "verifying":
		if _, err := tx.Exec(ctx, "UPDATE privacy_requests SET state = 'fulfilling' WHERE id = $1", r.id.String()); err != nil {
			return err
		}
		r.state = "fulfilling"
	}
	return s.note(ctx, tx, nil, k, r.id, "reopen", "", map[string]any{"source_id": ids.Format("src", source), "reason": reason})
}

// RecordResult is what became of one record.
type RecordResult struct {
	Record   string     `json:"record_id" maxLength:"40"`
	Result   string     `json:"result" enum:"deleted,restricted,pending_expiry,unverified,done"`
	ExpiryAt *time.Time `json:"expiry_at,omitempty" doc:"Needed for pending_expiry: when a backup or log that still holds it runs out"`
	ByHand   bool       `json:"checked_by_hand,omitempty" doc:"You looked at the source yourself and it is gone; for sources that datactl cannot read back"`
}

// Completion reports the work of a task.
type Completion struct {
	Result  string         `json:"result,omitempty" enum:"deleted,restricted,pending_expiry,unverified,done," doc:"For every record of the task that is not listed"`
	Records []RecordResult `json:"records,omitempty" maxItems:"500"`
	Proof   string         `json:"proof" minLength:"3" maxLength:"4000" doc:"What was done: a ticket, a statement, a reference. Sealed, and deleted with the request's personal data"`
}

// results that a task of a kind can report.
var results = map[string][]string{
	"delete": {"deleted", "pending_expiry", "unverified"}, "restrict": {"restricted", "unverified"}, "correct": {"done", "unverified"},
	"stop_processing": {"done", "unverified"}, "disclose": {"done"}, "search": {"done"},
}

// Complete records that a task was done, and for a deletion has the source
// looked at again.
func (s *Service) Complete(ctx context.Context, p *authn.Principal, task ids.UUID, in Completion) error {
	proof, err := bounded("proof", in.Proof, 3, 4000)
	if err != nil {
		return err
	}
	var request ids.UUID
	if err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		var text string
		err := tx.QueryRow(ctx, "SELECT request_id::text FROM privacy_tasks WHERE id = $1", task.String()).Scan(&text)
		if db.IsNoRows(err) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		request, err = ids.ParseUUID(text)
		return err
	}); err != nil {
		return err
	}
	return s.change(ctx, p, request, func(ctx context.Context, tx db.Tx, k sealer, r *row) error {
		if err := r.in(working...); err != nil {
			return err
		}
		var kind, state, sourceText string
		if err := tx.QueryRow(ctx, "SELECT kind, state, source_id::text FROM privacy_tasks WHERE id = $1 FOR UPDATE", task.String()).Scan(&kind, &state, &sourceText); err != nil {
			return err
		}
		source, err := ids.ParseUUID(sourceText)
		if err != nil {
			return err
		}
		if state == "blocked" {
			return ErrHeld
		}
		if state != "open" {
			return ErrState
		}
		// Holds are looked at again at the moment of the report.
		if err := s.applyHolds(ctx, tx, k, request); err != nil {
			return err
		}
		if kind == "search" {
			if _, err := tx.Exec(ctx, "UPDATE privacy_searches SET state = 'by_hand', reason = '', next_try_at = NULL, searched_at = $1 WHERE request_id = $2 AND source_id = $3",
				s.now(), request.String(), source.String()); err != nil {
				return err
			}
		} else {
			records, err := loadRecords(ctx, tx, s.now(), request, ids.Nil)
			if err != nil {
				return err
			}
			records = slices.DeleteFunc(records, func(x Record) bool { return x.source != source || !x.Approved || x.State == "rejected" })
			given := map[string]RecordResult{}
			for _, x := range in.Records {
				i := slices.IndexFunc(records, func(v Record) bool { return v.ID == x.Record })
				if i < 0 {
					return invalid("a listed record does not belong to this task")
				}
				if records[i].Disposition == "held" || (kind == "delete" || kind == "correct") && len(records[i].Holds) > 0 {
					return ErrHeld
				}
				given[x.Record] = x
			}
			for _, x := range records {
				if x.Disposition == "held" || x.VerifiedAt != nil {
					continue
				}
				res, ok := given[x.ID]
				if !ok {
					res = RecordResult{Record: x.ID, Result: in.Result}
				}
				if !slices.Contains(results[kind], res.Result) {
					return invalid("every record of a %s task needs one of the results %v", kind, results[kind])
				}
				var expiry, verified *time.Time
				if res.Result == "pending_expiry" {
					if res.ExpiryAt == nil || !res.ExpiryAt.After(s.now()) {
						return invalid("pending_expiry needs a time in the future")
					}
					expiry = res.ExpiryAt
				}
				if res.Result == "deleted" && res.ByHand {
					t := s.now()
					verified = &t
				}
				if _, err := tx.Exec(ctx, "UPDATE privacy_records SET disposition = $1, expiry_at = $2, verified_at = $3 WHERE id = $4", res.Result, expiry, verified, x.id.String()); err != nil {
					return err
				}
			}
		}
		id := task
		sealed, err := k.seal(proof, "task", id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE privacy_tasks SET state = 'done', reason = '', done_by = $1, done_at = $2, proof = $3 WHERE id = $4", p.ID.String(), s.now(), sealed, task.String()); err != nil {
			return err
		}
		if err := s.note(ctx, tx, p, k, request, "task_done", "", map[string]any{"task_id": ids.Format("ptk", task), "kind": kind, "source_id": ids.Format("src", source)}); err != nil {
			return err
		}
		if kind == "delete" {
			if err := enqueueSearch(ctx, tx, k.tenant, request, source); err != nil {
				return err
			}
		}
		return s.progress(ctx, tx, k, request)
	})
}

// progress moves an approved request on when nothing is left to do.
func (s *Service) progress(ctx context.Context, tx db.Tx, k sealer, request ids.UUID) error {
	r, err := loadRow(ctx, tx, request, true)
	if err != nil {
		return err
	}
	if r.state != "fulfilling" && r.state != "verifying" {
		return nil
	}
	var tasks, unapproved, unsearched, unsettled, records, handed int
	if err := tx.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM privacy_tasks WHERE request_id = $1 AND state = 'open'),
		(SELECT count(*) FROM privacy_records WHERE request_id = $1 AND NOT approved AND state <> 'rejected'),
		(SELECT count(*) FROM privacy_searches WHERE request_id = $1 AND state IN ('pending','unavailable','denied')),
		(SELECT count(*) FROM privacy_records WHERE request_id = $1 AND approved AND state <> 'rejected' AND verified_at IS NULL AND disposition NOT IN ('held','restricted')),
		(SELECT count(*) FROM privacy_records WHERE request_id = $1 AND state <> 'rejected'),
		(SELECT count(*) FROM privacy_packages WHERE request_id = $1 AND state = 'downloaded')`, request.String()).
		Scan(&tasks, &unapproved, &unsearched, &unsettled, &records, &handed); err != nil {
		return err
	}
	var state string
	switch {
	case tasks > 0 || unapproved > 0 || unsearched > 0:
		state = "fulfilling"
	case r.kind == "deletion" && unsettled > 0:
		state = "verifying"
	case disclosing(r.kind) && records == 0 && handed == 0:
		// Even "we found nothing" has to reach the person.
		state = "fulfilling"
	default:
		if err := s.end(ctx, tx, request, "completed", nil); err != nil {
			return err
		}
		return s.note(ctx, tx, nil, k, request, "complete", "", nil)
	}
	if state == r.state {
		return nil
	}
	_, err = tx.Exec(ctx, "UPDATE privacy_requests SET state = $1 WHERE id = $2", state, request.String())
	return err
}
