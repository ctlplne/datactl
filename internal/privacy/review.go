package privacy

// Review: deciding what belongs to the person, what is blacked out, and the
// approval of exactly that.

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// Record is something in a source that may be about the person. Its values are
// not stored; they are read from the source when somebody looks.
type Record struct {
	ID          string     `json:"id"`
	Source      string     `json:"source_id"`
	SourceName  string     `json:"source_name"`
	Object      string     `json:"object_id"`
	Path        string     `json:"object_path"`
	ObjectKind  string     `json:"object_kind"`
	Strength    string     `json:"strength" enum:"strong,ambiguous" doc:"Strong: the address or customer number is the same and nothing speaks against it"`
	State       string     `json:"state" enum:"matched,undecided,confirmed,rejected" doc:"Only matched and confirmed records are disclosed or worked on"`
	For         []string   `json:"evidence_for" nullable:"false" doc:"same_email, same_customer_number, same_phone, same_name, same_birth_date"`
	Against     []string   `json:"evidence_against" nullable:"false" doc:"different_…, or claimed_by_another_request"`
	Holds       []string   `json:"holds,omitempty" doc:"Legal holds that cover this record, such as H-2"`
	Approved    bool       `json:"approved"`
	Disposition string     `json:"disposition,omitempty" enum:"deleted,restricted,held,pending_expiry,reappeared,unverified,done,"`
	ExpiryAt    *time.Time `json:"expiry_at,omitempty"`
	VerifiedAt  *time.Time `json:"verified_at,omitempty" doc:"When a fresh look at the source showed that the record is gone"`
	FirstFound  time.Time  `json:"first_found_at"`
	LastSeen    time.Time  `json:"last_seen_at"`

	id, object, source ids.UUID
	print              []byte
}

func loadRecords(ctx context.Context, tx db.Tx, at time.Time, request, only ids.UUID) ([]Record, error) {
	rows, err := tx.Query(ctx, `SELECT r.id::text, r.source_id::text, s.name, r.object_id::text, COALESCE(o.path,''), COALESCE(o.kind,''), r.strength, r.state, r.evidence_for, r.evidence_against,
		r.approved, r.disposition, r.expiry_at, r.verified_at, r.first_found_at, r.last_seen_at, r.fingerprint
		FROM privacy_records r JOIN sources s ON s.id = r.source_id LEFT JOIN objects o ON o.id = r.object_id
		WHERE r.request_id = $1 AND ($2::uuid IS NULL OR r.id = $2) ORDER BY s.name, s.id, o.path, r.id LIMIT 5000`, request.String(), nilText(only))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Record{}
	for rows.Next() {
		var x Record
		var id, source, object string
		if err := rows.Scan(&id, &source, &x.SourceName, &object, &x.Path, &x.ObjectKind, &x.Strength, &x.State, &x.For, &x.Against,
			&x.Approved, &x.Disposition, &x.ExpiryAt, &x.VerifiedAt, &x.FirstFound, &x.LastSeen, &x.print); err != nil {
			return nil, err
		}
		for _, v := range []struct {
			u      *ids.UUID
			to     *string
			prefix string
			from   string
		}{{&x.id, &x.ID, "prr", id}, {&x.source, &x.Source, "src", source}, {&x.object, &x.Object, "obj", object}} {
			if *v.u, err = ids.ParseUUID(v.from); err != nil {
				return nil, err
			}
			*v.to = ids.Format(v.prefix, *v.u)
		}
		x.For, x.Against = nonNil(x.For), nonNil(x.Against)
		out = append(out, x)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	held, err := heldRecords(ctx, tx, request, at)
	if err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Holds = held[out[i].id]
	}
	return out, nil
}

// Records lists what was found, without values.
func (s *Service) Records(ctx context.Context, p *authn.Principal, id ids.UUID) ([]Record, error) {
	var out []Record
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
		if _, err := loadRow(ctx, tx, id, false); err != nil {
			return err
		}
		out, err = loadRecords(ctx, tx, s.now(), id, ids.Nil)
		return err
	})
	return out, err
}

// Decide says whether a record is the person's.
func (s *Service) Decide(ctx context.Context, p *authn.Principal, id, record ids.UUID, decision, reason string) ([]Record, error) {
	if err := oneOf("decision", decision, "confirm", "reject"); err != nil {
		return nil, err
	}
	reason, err := bounded("reason", reason, 0, 1000)
	if err != nil {
		return nil, err
	}
	err = s.change(ctx, p, id, func(ctx context.Context, tx db.Tx, k sealer, r *row) error {
		if err := r.in(working...); err != nil {
			return err
		}
		state := map[string]string{"confirm": "confirmed", "reject": "rejected"}[decision]
		tag, err := tx.Exec(ctx, `UPDATE privacy_records SET state = $1, approved = approved AND state = $1, decided_by = $2, decided_at = $3 WHERE id = $4 AND request_id = $5`,
			state, p.ID.String(), s.now(), record.String(), id.String())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		if err := worked(ctx, tx, p, id); err != nil {
			return err
		}
		if err := s.note(ctx, tx, p, k, id, "decide", reason, map[string]any{"record_id": ids.Format("prr", record), "decision": decision}); err != nil {
			return err
		}
		return s.progress(ctx, tx, k, id)
	})
	if err != nil {
		return nil, err
	}
	return s.Records(ctx, p, id)
}

// Gap is a source that may hold more than what was found.
type Gap struct {
	Source string `json:"source_id"`
	Name   string `json:"source_name"`
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
}

// Review is what an approver sees and approves.
type Review struct {
	Records []Record `json:"records"`
	Gaps    []Gap    `json:"gaps" nullable:"false" doc:"Sources that may hold more; they are part of what is approved"`
	Content *Content `json:"content,omitempty" doc:"For access and export: exactly what will be handed over, after blacking out"`
	Digest  string   `json:"digest" doc:"Send this to approve. It changes when anything above changes"`
}

// disclosing reports whether a kind of request hands data to the person.
func disclosing(kind string) bool { return kind == "access" || kind == "export" }

// included are the records that a person or the evidence put to the request.
func included(records []Record) []Record {
	return slices.DeleteFunc(slices.Clone(records), func(r Record) bool { return r.State != "matched" && r.State != "confirmed" })
}

func (s *Service) review(ctx context.Context, tenant, id ids.UUID) (*Review, error) {
	out := &Review{Gaps: []Gap{}}
	var r *row
	var checksPassed []string
	err := s.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) (err error) {
		if r, err = loadRow(ctx, tx, id, false); err != nil {
			return err
		}
		if out.Records, err = loadRecords(ctx, tx, s.now(), id, ids.Nil); err != nil {
			return err
		}
		sources, err := searched(ctx, tx, id)
		if err != nil {
			return err
		}
		for _, x := range sources {
			if x.State != "searched" && x.State != "by_hand" {
				out.Gaps = append(out.Gaps, Gap{Source: x.Source, Name: x.Name, State: x.State, Reason: x.Reason})
			}
		}
		rows, err := tx.Query(ctx, "SELECT id::text FROM privacy_checks WHERE request_id = $1 AND state = 'passed' ORDER BY id", id.String())
		if err != nil {
			return err
		}
		checksPassed, err = collect(rows)
		return err
	})
	if err != nil {
		return nil, err
	}
	content := ""
	if disclosing(r.kind) {
		if out.Content, err = s.content(ctx, tenant, id, r, included(out.Records), out.Gaps); err != nil {
			return nil, err
		}
		if content, err = digestOf(out.Content); err != nil {
			return nil, err
		}
	}
	var lines []string
	for _, x := range out.Records {
		lines = append(lines, strings.Join([]string{x.ID, x.State, hexes(x.print), strings.Join(x.Holds, ",")}, " "))
	}
	slices.Sort(lines)
	gaps := []string{}
	for _, g := range out.Gaps {
		gaps = append(gaps, g.Source+" "+g.State)
	}
	slices.Sort(gaps)
	out.Digest, err = digestOf(map[string]any{"request": id.String(), "kind": r.kind, "checks": checksPassed, "records": lines, "gaps": gaps, "content": content})
	return out, err
}

// Review returns what there is to approve.
func (s *Service) Review(ctx context.Context, p *authn.Principal, id ids.UUID) (*Review, error) {
	out, err := s.review(ctx, p.Tenant, id)
	if err != nil {
		return nil, err
	}
	err = s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		return s.record(ctx, tx, p, "privacy.request.review_read", "privacy_request", ids.Format("prq", id), map[string]any{"records": len(out.Records), "digest": out.Digest})
	})
	return out, err
}

// Submit hands a request to an approver.
func (s *Service) Submit(ctx context.Context, p *authn.Principal, id ids.UUID, acceptIncomplete bool) (*Request, error) {
	review, err := s.review(ctx, p.Tenant, id)
	if err != nil {
		return nil, err
	}
	err = s.change(ctx, p, id, func(ctx context.Context, tx db.Tx, k sealer, r *row) error {
		if err := r.in("open", "fulfilling", "verifying"); err != nil {
			return err
		}
		settings, _, err := loadSettings(ctx, tx)
		if err != nil {
			return err
		}
		var passed, undecided, sources, pending int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM privacy_checks WHERE request_id = $1 AND state = 'passed'", id.String()).Scan(&passed); err != nil {
			return err
		}
		if settings.RequireIdentity && passed == 0 {
			return ErrIdentity
		}
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM privacy_records WHERE request_id = $1 AND state = 'undecided'", id.String()).Scan(&undecided); err != nil {
			return err
		}
		if undecided > 0 {
			return ErrUndecided
		}
		if r.kind != "appeal" {
			if err := tx.QueryRow(ctx, "SELECT count(*), count(*) FILTER (WHERE state = 'pending') FROM privacy_searches WHERE request_id = $1", id.String()).Scan(&sources, &pending); err != nil {
				return err
			}
			if sources == 0 || pending > 0 || len(review.Gaps) > 0 && !acceptIncomplete {
				return ErrIncomplete
			}
		}
		if _, err := tx.Exec(ctx, "UPDATE privacy_requests SET state = 'awaiting_approval', submitted_digest = $1, submitted_by = $2, submitted_at = $3 WHERE id = $4",
			review.Digest, p.ID.String(), s.now(), id.String()); err != nil {
			return err
		}
		if err := worked(ctx, tx, p, id); err != nil {
			return err
		}
		return s.note(ctx, tx, p, k, id, "submit", "", map[string]any{"digest": review.Digest, "records": len(included(review.Records)), "gaps": len(review.Gaps)})
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, p, id)
}

// Return sends a submitted request back to the people who work on it.
func (s *Service) Return(ctx context.Context, p *authn.Principal, id ids.UUID, reason string) (*Request, error) {
	reason, err := bounded("reason", reason, 3, 1000)
	if err != nil {
		return nil, err
	}
	err = s.change(ctx, p, id, func(ctx context.Context, tx db.Tx, k sealer, r *row) error {
		if err := r.in("awaiting_approval"); err != nil {
			return err
		}
		state := "open"
		if r.approved != "" {
			state = "fulfilling"
		}
		if _, err := tx.Exec(ctx, "UPDATE privacy_requests SET state = $1 WHERE id = $2", state, id.String()); err != nil {
			return err
		}
		return s.note(ctx, tx, p, k, id, "return", reason, nil)
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, p, id)
}

// Approve releases exactly what the approver was shown. Somebody who worked on
// the request cannot.
func (s *Service) Approve(ctx context.Context, p *authn.Principal, id ids.UUID, digest string) (*Request, error) {
	review, err := s.review(ctx, p.Tenant, id)
	if err != nil {
		return nil, err
	}
	err = s.change(ctx, p, id, func(ctx context.Context, tx db.Tx, k sealer, r *row) error {
		if err := r.in("awaiting_approval"); err != nil {
			return err
		}
		own, err := didWork(ctx, tx, id, p.ID)
		if err != nil {
			return err
		}
		if own || r.submittedBy == p.ID.String() {
			return ErrOwnWork
		}
		if digest != review.Digest || digest != r.submitted {
			return ErrStale
		}
		// A decision that was made after the review was computed changes what
		// would be approved.
		now, err := loadRecords(ctx, tx, s.now(), id, ids.Nil)
		if err != nil {
			return err
		}
		if !slices.EqualFunc(now, review.Records, func(a, b Record) bool {
			return a.id == b.id && a.State == b.State && bytes.Equal(a.print, b.print) && slices.Equal(a.Holds, b.Holds)
		}) {
			return ErrStale
		}
		if _, err := tx.Exec(ctx, "UPDATE privacy_requests SET state = 'fulfilling', approved_digest = $1, approved_by = $2, approved_at = $3 WHERE id = $4",
			digest, p.ID.String(), s.now(), id.String()); err != nil {
			return err
		}
		if err := s.note(ctx, tx, p, k, id, "approve", "", map[string]any{"digest": digest, "records": len(included(review.Records))}); err != nil {
			return err
		}
		if r.kind == "appeal" {
			return s.end(ctx, tx, id, "completed", p)
		}
		sources := map[ids.UUID]bool{}
		for _, x := range included(review.Records) {
			if x.Approved {
				continue
			}
			if _, err := tx.Exec(ctx, "UPDATE privacy_records SET approved = true WHERE id = $1", x.id.String()); err != nil {
				return err
			}
			sources[x.source] = true
		}
		for source := range sources {
			if _, err := s.openTask(ctx, tx, k, id, source, taskKind(r.kind), ""); err != nil {
				return err
			}
		}
		if err := s.applyHolds(ctx, tx, k, id); err != nil {
			return err
		}
		return s.progress(ctx, tx, k, id)
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, p, id)
}
