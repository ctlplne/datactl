package privacy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/scan"
)

// JobSearch looks into one source for one request.
const (
	JobSearch = "privacy.search"
	// JobWatch looks into one source for every deletion that is watched.
	JobWatch = "privacy.watch"
)

const retryAfter = 15 * time.Minute

type searchJob struct {
	Request string `json:"request"`
	Source  string `json:"source"`
}

// Handlers are the background jobs of this package.
func (s *Service) Handlers() map[string]jobs.Handler {
	return map[string]jobs.Handler{JobSearch: s.handleSearch, JobWatch: s.handleWatch}
}

// Searched says what became of the look into one source.
type Searched struct {
	Source     string     `json:"source_id"`
	Name       string     `json:"source_name"`
	State      string     `json:"state" enum:"pending,searched,partial,unavailable,denied,not_searched,by_hand" doc:"Anything but searched and by_hand means that the source may hold more"`
	Reason     string     `json:"reason,omitempty"`
	Objects    int        `json:"objects"`
	Unread     int        `json:"unread_objects"`
	Records    int64      `json:"records_read"`
	ListedAt   *time.Time `json:"listed_at,omitempty" doc:"What the source gained after this listing was not looked at"`
	SearchedAt *time.Time `json:"searched_at,omitempty"`
	NextTryAt  *time.Time `json:"next_try_at,omitempty"`
}

func searched(ctx context.Context, tx db.Tx, request ids.UUID) ([]Searched, error) {
	rows, err := tx.Query(ctx, `SELECT x.source_id::text, s.name, x.state, x.reason, x.objects, x.unread, x.units, x.listed_at, x.searched_at, x.next_try_at
		FROM privacy_searches x JOIN sources s ON s.id = x.source_id WHERE x.request_id = $1 ORDER BY s.name, s.id`, request.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Searched{}
	for rows.Next() {
		var x Searched
		if err := rows.Scan(&x.Source, &x.Name, &x.State, &x.Reason, &x.Objects, &x.Unread, &x.Records, &x.ListedAt, &x.SearchedAt, &x.NextTryAt); err != nil {
			return nil, err
		}
		if x.Source, err = public("src", x.Source); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// Search asks every source directly for the person of a request.
func (s *Service) Search(ctx context.Context, p *authn.Principal, id ids.UUID) (*Request, error) {
	err := s.change(ctx, p, id, func(ctx context.Context, tx db.Tx, k sealer, r *row) error {
		if err := r.in(working...); err != nil {
			return err
		}
		var usable int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM privacy_identifiers WHERE request_id = $1 AND kind <> 'birth_date'", id.String()).Scan(&usable); err != nil {
			return err
		}
		if usable == 0 {
			return invalid("enter a name, an address, a number or a phone number first")
		}
		rows, err := tx.Query(ctx, "SELECT id::text || ' ' || status FROM sources ORDER BY id")
		if err != nil {
			return err
		}
		found, err := collect(rows)
		if err != nil {
			return err
		}
		if len(found) == 0 {
			return invalid("no source is connected")
		}
		for _, text := range found {
			source, err := ids.ParseUUID(text[:36])
			if err != nil {
				return err
			}
			state, reason := "pending", ""
			if text[37:] != "active" {
				state, reason = "not_searched", "source_"+text[37:]
			}
			if _, err := tx.Exec(ctx, `INSERT INTO privacy_searches (tenant_id, request_id, source_id, state, reason) VALUES ($1,$2,$3,$4,$5)
				ON CONFLICT (tenant_id, request_id, source_id) DO UPDATE SET state = $4, reason = $5, next_try_at = NULL`,
				k.tenant.String(), id.String(), source.String(), state, reason); err != nil {
				return err
			}
			if state == "pending" {
				if err := enqueueSearch(ctx, tx, k.tenant, id, source); err != nil {
					return err
				}
			} else if err := s.searchTask(ctx, tx, k, r, source, state); err != nil {
				return err
			}
		}
		if err := worked(ctx, tx, p, id); err != nil {
			return err
		}
		return s.note(ctx, tx, p, k, id, "search", "", map[string]any{"sources": len(found)})
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, p, id)
}

func enqueueSearch(ctx context.Context, tx db.Tx, tenant, request, source ids.UUID) error {
	_, _, err := jobs.Enqueue(ctx, tx, tenant, jobs.Spec{Kind: JobSearch, DedupeKey: request.String() + "/" + source.String(),
		Payload: searchJob{Request: request.String(), Source: source.String()}})
	return err
}

// profileOf reads the identifiers of a request. Names are only there while the
// values have not been deleted.
func (s *Service) profileOf(ctx context.Context, tx db.Tx, k sealer, request ids.UUID) (profile, error) {
	p := profile{k: k, hashes: map[string][][]byte{}}
	rows, err := tx.Query(ctx, "SELECT id::text, kind, hash, sealed FROM privacy_identifiers WHERE request_id = $1 ORDER BY id", request.String())
	if err != nil {
		return p, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, kind string
		var hash, sealed []byte
		if err := rows.Scan(&id, &kind, &hash, &sealed); err != nil {
			return p, err
		}
		p.hashes[hashKind(kind)] = append(p.hashes[hashKind(kind)], hash)
		if hashKind(kind) == "name" && sealed != nil {
			u, err := ids.ParseUUID(id)
			if err != nil {
				return p, err
			}
			var value string
			if err := k.open(sealed, "identifier", u, &value); err != nil {
				return p, err
			}
			p.names = append(p.names, normalise("name", value))
		}
	}
	return p, rows.Err()
}

// found is one record that may be about the person.
type found struct {
	object ids.UUID
	print  []byte
	judgement
}

// recordObjects are the objects of a source that hold records of any request.
func recordObjects(ctx context.Context, tx db.Tx, source ids.UUID) (map[ids.UUID]bool, error) {
	rows, err := tx.Query(ctx, "SELECT DISTINCT object_id::text FROM privacy_records WHERE source_id = $1 LIMIT 20000", source.String())
	if err != nil {
		return nil, err
	}
	found, err := collect(rows)
	if err != nil {
		return nil, err
	}
	out := map[ids.UUID]bool{}
	for _, text := range found {
		u, err := ids.ParseUUID(text)
		if err != nil {
			return nil, err
		}
		out[u] = true
	}
	return out, nil
}

// outcome of the look into one source.
type outcome struct {
	state, reason string
	objects       int
	unread        int
	units         int64
	listed        *time.Time
	found         []found
	// whole are the objects that were read to the end, so that a record that
	// was not seen in them is not there.
	whole map[ids.UUID]bool
}

// look reads a source once and compares it with the identifiers of each
// profile. It answers in the order of the profiles.
func (s *Service) look(ctx context.Context, tenant, source ids.UUID, profiles ...profile) ([]outcome, error) {
	all := outcome{state: "searched", whole: map[ids.UUID]bool{}}
	each := make([]outcome, len(profiles))
	answer := func() []outcome {
		for i := range each {
			found, partial := each[i].found, each[i].reason
			each[i] = all
			if all.state == "searched" || all.state == "partial" {
				each[i].found = found
				if partial != "" {
					each[i].state, each[i].reason = "partial", partial
				}
			}
		}
		return each
	}
	src := scan.Source{ID: source}
	var objects []object
	var more bool
	err := s.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		var status string
		if err := tx.QueryRow(ctx, "SELECT status, discovered_at FROM sources WHERE id = $1", source.String()).Scan(&status, &all.listed); err != nil {
			return err
		}
		if status != "active" {
			all.state, all.reason = "not_searched", "source_"+status
			return nil
		}
		if all.listed == nil {
			all.state, all.reason = "not_searched", "never_listed"
			return nil
		}
		if err := scan.LoadSource(ctx, tx, &src); err != nil {
			return err
		}
		if src.Away {
			// Workers read this source and never send content, so somebody at the
			// site has to look.
			all.state, all.reason = "not_searched", "content_stays_at_site"
			return nil
		}
		// Objects where a request already found something are always read
		// again, so that "gone" is something that was seen.
		must, err := recordObjects(ctx, tx, source)
		if err != nil {
			return err
		}
		if objects, all.unread, more, err = objectsOf(ctx, tx, source, ids.Nil, must); err != nil {
			return err
		}
		// Objects that the source no longer has hold nothing.
		rows, err := tx.Query(ctx, "SELECT id::text FROM objects WHERE source_id = $1 AND removed_at IS NOT NULL LIMIT 20000", source.String())
		if err != nil {
			return err
		}
		gone, err := collect(rows)
		if err != nil {
			return err
		}
		for _, g := range gone {
			u, err := ids.ParseUUID(g)
			if err != nil {
				return err
			}
			all.whole[u] = true
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if all.state != "searched" {
		return answer(), nil
	}
	fail := func(err error) ([]outcome, error) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// What a source says in an error can hold values; only the code stays.
		all.state, all.reason = "unavailable", "source_did_not_answer"
		var coded *jobs.Coded
		if errors.As(err, &coded) {
			all.reason = coded.Code
			if coded.Code == "access_denied" {
				all.state = "denied"
			}
		}
		all.whole = map[ids.UUID]bool{}
		return answer(), nil
	}
	sess, err := s.Exec.Connect(ctx, tenant, src)
	if err != nil {
		return fail(err)
	}
	defer sess.Close()
	seen := map[string]bool{}
	failed := 0
	var last error
	for _, o := range objects {
		complete, err := s.readObject(ctx, sess, o, func(u unit) {
			all.units++
			for i, p := range profiles {
				j, ok := p.judge(values(u.fields, p))
				if !ok {
					continue
				}
				fp := p.print(u)
				key := strconv.Itoa(i) + o.id.String() + string(fp)
				if seen[key] {
					continue
				}
				if len(each[i].found) == maxFound {
					each[i].reason = "more_than_one_search_reads"
					continue
				}
				seen[key] = true
				each[i].found = append(each[i].found, found{object: o.id, print: fp, judgement: j})
			}
		})
		all.objects++
		if err != nil {
			failed, last = failed+1, err
			all.unread++
			continue
		}
		if complete {
			all.whole[o.id] = true
		} else {
			all.unread++
		}
	}
	if failed > 0 && failed == len(objects) {
		return fail(last)
	}
	switch {
	case more:
		all.state, all.reason = "partial", "more_than_one_search_reads"
	case all.unread > 0:
		all.state, all.reason = "partial", "objects_not_read"
	}
	return answer(), nil
}

func (s *Service) handleSearch(ctx context.Context, j *jobs.Job) (any, error) {
	var in searchJob
	if err := json.Unmarshal(j.Payload, &in); err != nil {
		return nil, jobs.Permanent(err)
	}
	request, err := ids.ParseUUID(in.Request)
	if err != nil {
		return nil, jobs.Permanent(err)
	}
	source, err := ids.ParseUUID(in.Source)
	if err != nil {
		return nil, jobs.Permanent(err)
	}
	var prof profile
	stop := false
	if err := s.DB.InTenant(ctx, j.Tenant, func(ctx context.Context, tx db.Tx) error {
		r, err := loadRow(ctx, tx, request, false)
		if errors.Is(err, ErrNotFound) {
			stop = true
			return nil
		}
		if err != nil {
			return err
		}
		if r.state == "refused" || r.state == "withdrawn" || r.state == "completed" && (r.watch == nil || !r.watch.After(s.now())) {
			stop = true
			return nil
		}
		k, err := s.keysOf(ctx, tx, j.Tenant)
		if err != nil {
			return err
		}
		prof, err = s.profileOf(ctx, tx, k, request)
		return err
	}); err != nil || stop {
		return nil, err
	}
	results, err := s.look(ctx, j.Tenant, source, prof)
	if err != nil {
		return nil, err
	}
	res := results[0]
	err = s.DB.InTenant(ctx, j.Tenant, func(ctx context.Context, tx db.Tx) error {
		r, err := loadRow(ctx, tx, request, true)
		if err != nil {
			return err
		}
		if r.state == "refused" || r.state == "withdrawn" {
			return nil
		}
		return s.apply(ctx, tx, prof, r, source, res)
	})
	return map[string]any{"state": res.state, "records": len(res.found)}, err
}

type stored struct {
	id                 ids.UUID
	object             ids.UUID
	print              []byte
	state, disposition string
	approved           bool
	verified, expiry   *time.Time
}

func recordsOf(ctx context.Context, tx db.Tx, request, source ids.UUID) ([]stored, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, object_id::text, fingerprint, state, disposition, approved, verified_at, expiry_at
		FROM privacy_records WHERE request_id = $1 AND ($2::uuid IS NULL OR source_id = $2) ORDER BY id`, request.String(), nilText(source))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []stored
	for rows.Next() {
		var x stored
		var id, object string
		if err := rows.Scan(&id, &object, &x.print, &x.state, &x.disposition, &x.approved, &x.verified, &x.expiry); err != nil {
			return nil, err
		}
		if x.id, err = ids.ParseUUID(id); err != nil {
			return nil, err
		}
		if x.object, err = ids.ParseUUID(object); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// claimed reports whether an unfinished request of somebody else holds the same
// record. Two people with one name must not receive each other's data, so such
// a record is nobody's until a person decided.
func claimed(ctx context.Context, tx db.Tx, request, object ids.UUID, print []byte) (bool, error) {
	var yes bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM privacy_records r JOIN privacy_requests q ON q.id = r.request_id
		WHERE r.object_id = $1 AND r.fingerprint = $2 AND r.request_id <> $3 AND r.state IN ('matched','confirmed') AND q.ended_at IS NULL
		AND NOT EXISTS (SELECT 1 FROM privacy_identifiers a JOIN privacy_identifiers b ON b.kind = a.kind AND b.hash = a.hash
			WHERE a.request_id = $3 AND b.request_id = r.request_id AND a.kind IN ('email','customer_number')))`,
		object.String(), print, request.String()).Scan(&yes)
	return yes, err
}

// apply stores what one look into a source found, and draws what follows.
func (s *Service) apply(ctx context.Context, tx db.Tx, p profile, r *row, source ids.UUID, res outcome) error {
	k, now := p.k, s.now()
	var next *time.Time
	if res.state == "unavailable" || res.state == "denied" {
		t := now.Add(retryAfter)
		next = &t
	}
	if r.ended == nil {
		// A search that a person had recorded by hand is replaced only by one
		// that saw the source.
		if _, err := tx.Exec(ctx, `UPDATE privacy_searches SET state = $1, reason = $2, objects = $3, unread = $4, units = $5, listed_at = $6, searched_at = $7, next_try_at = $8
			WHERE request_id = $9 AND source_id = $10 AND NOT (state = 'by_hand' AND $1 IN ('unavailable','denied'))`,
			res.state, res.reason, res.objects, res.unread, res.units, res.listed, now, next, r.id.String(), source.String()); err != nil {
			return err
		}
		if err := s.searchTask(ctx, tx, k, r, source, res.state); err != nil {
			return err
		}
	}
	before, err := recordsOf(ctx, tx, r.id, source)
	if err != nil {
		return err
	}
	added := 0
	for _, f := range res.found {
		i := slices.IndexFunc(before, func(x stored) bool { return x.object == f.object && bytes.Equal(x.print, f.print) })
		state := "undecided"
		if f.Strong {
			state = "matched"
		}
		other, err := claimed(ctx, tx, r.id, f.object, f.print)
		if err != nil {
			return err
		}
		if other {
			state, f.Against = "undecided", append(f.Against, "claimed_by_another_request")
		}
		if i < 0 {
			// After the end only what certainly is this person comes up again.
			if r.ended != nil && (state != "matched" || r.kind != "deletion") {
				continue
			}
			disposition := ""
			if r.kind == "deletion" && (r.state == "completed" || r.state == "verifying") {
				disposition = "reappeared"
			}
			if _, err := tx.Exec(ctx, `INSERT INTO privacy_records (tenant_id, id, request_id, source_id, object_id, fingerprint, strength, state, evidence_for, evidence_against, disposition, first_found_at, last_seen_at)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$12)`,
				k.tenant.String(), ids.New().String(), r.id.String(), source.String(), f.object.String(), f.print,
				map[bool]string{true: "strong", false: "ambiguous"}[f.Strong], state, f.For, nonNil(f.Against), disposition, now); err != nil {
				return err
			}
			added++
			if disposition == "reappeared" {
				if err := s.reopen(ctx, tx, k, r, source, "data_came_back"); err != nil {
					return err
				}
			}
			continue
		}
		x := before[i]
		if x.state == "matched" || x.state == "undecided" {
			if r.ended == nil {
				if _, err := tx.Exec(ctx, `UPDATE privacy_records SET state = $1, strength = $2, evidence_for = $3, evidence_against = $4, approved = approved AND $1 = 'matched', last_seen_at = $5 WHERE id = $6`,
					state, map[bool]string{true: "strong", false: "ambiguous"}[f.Strong], f.For, nonNil(f.Against), now, x.id.String()); err != nil {
					return err
				}
			}
		} else if _, err := tx.Exec(ctx, "UPDATE privacy_records SET last_seen_at = $1 WHERE id = $2", now, x.id.String()); err != nil {
			return err
		}
		if r.kind != "deletion" || !x.approved || x.state == "rejected" {
			continue
		}
		// Still there, or there again.
		reason := ""
		switch {
		case x.disposition == "deleted" && x.verified != nil:
			reason = "data_came_back"
		case x.disposition == "deleted", x.disposition == "unverified":
			reason = "still_present"
		case x.disposition == "pending_expiry" && x.expiry != nil && !x.expiry.After(now):
			reason = "still_present"
		}
		if reason != "" {
			disposition := ""
			if reason == "data_came_back" {
				disposition = "reappeared"
			}
			if _, err := tx.Exec(ctx, "UPDATE privacy_records SET disposition = $1, verified_at = NULL, expiry_at = NULL WHERE id = $2", disposition, x.id.String()); err != nil {
				return err
			}
			if err := s.reopen(ctx, tx, k, r, source, reason); err != nil {
				return err
			}
		}
	}
	// What was not seen in an object that was read to the end is not there.
	for _, x := range before {
		if !res.whole[x.object] || slices.ContainsFunc(res.found, func(f found) bool { return f.object == x.object && bytes.Equal(x.print, f.print) }) {
			continue
		}
		switch {
		case r.kind == "deletion" && x.approved && x.state != "rejected" && x.disposition != "held" && x.disposition != "restricted":
			if _, err := tx.Exec(ctx, "UPDATE privacy_records SET disposition = 'deleted', verified_at = $1, expiry_at = NULL WHERE id = $2 AND verified_at IS NULL", now, x.id.String()); err != nil {
				return err
			}
		case !x.approved && (x.state == "matched" || x.state == "undecided") && r.ended == nil:
			if _, err := tx.Exec(ctx, "DELETE FROM privacy_records WHERE id = $1", x.id.String()); err != nil {
				return err
			}
		}
	}
	if added > 0 || r.ended == nil && res.state != "searched" {
		if err := s.note(ctx, tx, nil, k, r.id, "searched", "", map[string]any{"source_id": ids.Format("src", source), "state": res.state, "reason": res.reason, "new_records": added}); err != nil {
			return err
		}
	}
	return s.progress(ctx, tx, k, r.id)
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
