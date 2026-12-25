package activity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/cases"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/scan"
)

// Jobs of this package.
const (
	JobCollect = "activity.collect"
	JobDetect  = "activity.detect"
)

const (
	maxSkew    = 5 * time.Minute // a time further ahead of this server is reported as a wrong clock
	lateAfter  = time.Hour       // older than what was already known by this much is late
	runRecords = 500_000         // records of one run; more are read by the next
)

type feedPayload struct {
	Feed string `json:"feed"`
}

type sourcePayload struct {
	Source string `json:"source"`
}

// EnqueueCollect asks for a feed to be read.
func EnqueueCollect(ctx context.Context, tx db.Tx, tenant, feed ids.UUID) error {
	_, _, err := jobs.Enqueue(ctx, tx, tenant, jobs.Spec{Kind: JobCollect, Payload: feedPayload{ids.Format("afd", feed)}, DedupeKey: feed.String(), Priority: 60, MaxAttempts: 3})
	return err
}

func enqueueDetect(ctx context.Context, tx db.Tx, tenant, source ids.UUID) error {
	_, _, err := jobs.Enqueue(ctx, tx, tenant, jobs.Spec{Kind: JobDetect, Payload: sourcePayload{ids.Format("src", source)}, DedupeKey: source.String(), Priority: 60, MaxAttempts: 4})
	return err
}

// Handlers are the jobs of this package.
func (s *Service) Handlers() map[string]jobs.Handler {
	return map[string]jobs.Handler{
		JobCollect: func(ctx context.Context, j *jobs.Job) (any, error) {
			var p feedPayload
			if err := json.Unmarshal(j.Payload, &p); err != nil {
				return nil, jobs.Permanent(err)
			}
			id, err := ids.Parse("afd", p.Feed)
			if err != nil {
				return nil, jobs.Permanent(err)
			}
			return s.Collect(ctx, j.Tenant, id, j)
		},
		JobDetect: func(ctx context.Context, j *jobs.Job) (any, error) {
			var p sourcePayload
			if err := json.Unmarshal(j.Payload, &p); err != nil {
				return nil, jobs.Permanent(err)
			}
			id, err := ids.Parse("src", p.Source)
			if err != nil {
				return nil, jobs.Permanent(err)
			}
			return s.Detect(ctx, j.Tenant, id)
		},
	}
}

// feed is a feed as the collector needs it.
type feed struct {
	id, source   ids.UUID
	sourceKind   string
	sourceStatus string
	Kind         string
	Settings     FeedSettings
	enabled      bool
	state        string
	knownThrough *time.Time
	createdAt    time.Time
}

func (f *feed) kind() feedKind { return kinds[f.Kind] }

func loadFeed(ctx context.Context, tx db.Tx, id ids.UUID) (*feed, error) {
	f := &feed{id: id}
	var source string
	var settings []byte
	err := tx.QueryRow(ctx, `SELECT f.source_id::text, s.kind, s.status, f.kind, f.settings, f.enabled, f.state, f.known_through, f.created_at FROM activity_feeds f JOIN sources s ON s.id = f.source_id WHERE f.id = $1`, id.String()).
		Scan(&source, &f.sourceKind, &f.sourceStatus, &f.Kind, &settings, &f.enabled, &f.state, &f.knownThrough, &f.createdAt)
	if db.IsNoRows(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if f.source, err = ids.ParseUUID(source); err != nil {
		return nil, err
	}
	return f, json.Unmarshal(settings, &f.Settings)
}

// CollectResult says what one run did.
type CollectResult struct {
	Records    int    `json:"records"`
	Stored     int    `json:"stored"`
	Unresolved int    `json:"unresolved"`
	Unreadable int    `json:"unreadable"`
	State      string `json:"state"`
	Code       string `json:"code,omitempty"`
	More       bool   `json:"more,omitempty"`
}

// lockSource keeps the writers of one source in turn: its readers and its
// detection.
func lockSource(ctx context.Context, tx db.Tx, source ids.UUID) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('activity/' || $1, 0))", source.String())
	return err
}

type run struct {
	s      *Service
	tenant ids.UUID
	feed   *feed
	job    *jobs.Job
	res    CollectResult
	start  time.Time
	cutoff time.Time
}

// Collect reads what is new in a feed and stores it. A run that cannot read
// records why and leaves what it knew; it never calls that "no events".
func (s *Service) Collect(ctx context.Context, tenant, feedID ids.UUID, job *jobs.Job) (*CollectResult, error) {
	r := &run{s: s, tenant: tenant, job: job, start: s.now()}
	err := s.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		f, err := loadFeed(ctx, tx, feedID)
		if err != nil {
			return err
		}
		set, err := loadSettings(ctx, tx)
		r.feed, r.cutoff = f, r.start.AddDate(0, 0, -set.RetentionDays)
		return err
	})
	if errors.Is(err, ErrNotFound) {
		return nil, jobs.Permanent(&jobs.Coded{Code: "feed_gone", Text: "the feed no longer exists"})
	}
	if err != nil {
		return nil, err
	}
	f := r.feed
	if !f.enabled || f.sourceStatus == "retired" {
		return &r.res, nil
	}
	var readErr error
	switch f.kind().origin {
	case fromFolder, fromBucket:
		readErr = r.files(ctx)
	case fromConnector:
		readErr = r.counters(ctx)
	case fromEvents:
		readErr = r.reported(ctx)
	case fromPush:
	}
	var cant *cannotRead
	if readErr != nil && !errors.As(readErr, &cant) {
		return nil, readErr
	}
	err = s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		if err := r.hold(ctx, tx); err != nil {
			return err
		}
		return r.settle(ctx, tx, cant)
	})
	return &r.res, err
}

// hold keeps a reader whose lease moved from writing.
func (r *run) hold(ctx context.Context, tx db.Tx) error {
	if r.job == nil {
		return nil
	}
	return r.job.Hold(ctx, tx)
}

// settle writes how the run ended and asks for the looks that follow.
func (r *run) settle(ctx context.Context, tx db.Tx, cant *cannotRead) error {
	now := r.s.now()
	f := r.feed
	var through *time.Time
	if err := tx.QueryRow(ctx, "SELECT known_through, state FROM activity_feeds WHERE id = $1 FOR UPDATE", f.id.String()).Scan(&through, &f.state); err != nil {
		return err
	}
	state, code, detail := "ok", "", ""
	quiet := f.Settings.quiet(f.kind())
	switch {
	case cant != nil:
		state, code, detail = "blind", cant.code, cant.detail
	case through == nil && now.Sub(f.createdAt) > quiet:
		state, code, detail = "quiet", "nothing_received", "No record has ever arrived."
	case through == nil:
		state = "never"
	case now.Sub(*through) > quiet:
		state, code, detail = "quiet", "silent", "No record is newer than "+through.UTC().Format(time.RFC3339)+"."
	}
	if _, err := tx.Exec(ctx, `UPDATE activity_feeds SET state = $2, state_code = $3, state_detail = $4, checked_at = $5,
		failures = CASE WHEN $2 = 'blind' THEN failures + 1 ELSE 0 END, ok_at = CASE WHEN $2 = 'blind' THEN ok_at ELSE $5 END WHERE id = $1`,
		f.id.String(), state, code, detail, now); err != nil {
		return err
	}
	r.res.State, r.res.Code = state, code
	if r.res.Stored > 0 {
		if err := enqueueDetect(ctx, tx, r.tenant, f.source); err != nil {
			return err
		}
	}
	if r.res.More {
		if _, _, err := jobs.Enqueue(ctx, tx, r.tenant, jobs.Spec{Kind: JobCollect, Payload: feedPayload{ids.Format("afd", f.id)}, DedupeKey: f.id.String() + "/more", Priority: 70}); err != nil {
			return err
		}
	}
	// A feed that broke or came back is what a case is about.
	return cases.Enqueue(ctx, tx, r.tenant, f.source, false)
}

func (r *run) dir(ctx context.Context) (logDir, error) {
	f := r.feed
	if f.kind().origin == fromFolder {
		var place = r.s.Exec.Secrets
		if err := r.s.DB.ReadTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) (err error) {
			place, err = place.ForTenant(ctx, tx)
			return err
		}); err != nil {
			return nil, err
		}
		pattern := f.Settings.Pattern
		if pattern == "" {
			pattern = f.kind().pattern
		}
		return openFolder(place, f.Settings.Folder, pattern)
	}
	src := scan.Source{ID: f.source}
	if err := r.s.DB.ReadTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) error { return scan.LoadSource(ctx, tx, &src) }); err != nil {
		return nil, err
	}
	sess, err := r.s.Exec.Connect(ctx, r.tenant, src)
	if err != nil {
		var c *jobs.Coded
		if errors.As(err, &c) {
			return nil, &cannotRead{c.Code, clip(c.Text, 300)}
		}
		return nil, &cannotRead{"unreachable", "the source could not be opened"}
	}
	store, ok := sess.(connector.LogStore)
	if !ok {
		_ = sess.Close()
		return nil, &cannotRead{"unsupported", "this source cannot read log files from a bucket"}
	}
	return &bucketDir{store: store, session: sess, bucket: f.Settings.Bucket, prefix: f.Settings.Prefix}, nil
}

// position is where reading a file stopped.
type position struct {
	id       ids.UUID
	name     string
	headLen  int
	head     []byte
	position int64
	size     int64
	done     bool
	lastAt   *time.Time
	matched  bool
}

func (r *run) positions(ctx context.Context) ([]*position, error) {
	var out []*position
	err := r.s.DB.ReadTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) error {
		out = nil
		rows, err := tx.Query(ctx, "SELECT id::text, name, head_len, head, position, size, done, last_at FROM activity_positions WHERE feed_id = $1 ORDER BY id", r.feed.id.String())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			p := &position{}
			var id string
			if err := rows.Scan(&id, &p.name, &p.headLen, &p.head, &p.position, &p.size, &p.done, &p.lastAt); err != nil {
				return err
			}
			if p.id, err = ids.ParseUUID(id); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

// head identifies a growing file by how it begins, which stays the same while
// it grows and when it is renamed.
func (r *run) head(ctx context.Context, d logDir, name string) ([]byte, error) {
	f, err := d.open(ctx, name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, headBytes))
	if err != nil {
		return nil, &cannotRead{"unreadable", "a log file could not be read"}
	}
	return b, nil
}

// identifying is the part of a head that names a file: its first complete
// lines. Too little of it could belong to any file.
func identifying(head []byte) []byte {
	end, lines := 0, 0
	for i, c := range head {
		if c == '\n' {
			end = i + 1
			if lines++; lines == 3 {
				break
			}
		}
	}
	if end == 0 && len(head) == headBytes {
		end = headBytes
	}
	if end < 16 {
		return nil
	}
	return head[:end]
}

func (r *run) files(ctx context.Context) error {
	d, err := r.dir(ctx)
	if err != nil {
		return err
	}
	defer d.close()
	files, more, err := d.list(ctx)
	if err != nil {
		return err
	}
	known, err := r.positions(ctx)
	if err != nil {
		return err
	}
	read := map[string]*position{}
	for _, k := range known {
		if k.headLen == 0 {
			read[k.name+"\x00"+string(k.head)] = k
		}
	}
	for _, file := range files {
		if r.res.Records >= runRecords {
			r.res.More = true
			return nil
		}
		var p *position
		if d.whole(file.Name) {
			mark := crypto.HashBytes([]byte(file.Version + "/" + strconv.FormatInt(file.Size, 10)))
			p = read[file.Name+"\x00"+string(mark)]
			if p == nil {
				p = &position{id: ids.New(), name: file.Name, head: mark}
			}
			p.matched = true
			p.size = file.Size
			if p.done {
				continue
			}
			if err := r.read(ctx, d, p, true); err != nil {
				return err
			}
			continue
		}
		head, err := r.head(ctx, d, file.Name)
		if err != nil {
			return err
		}
		for _, k := range known {
			if !k.matched && k.headLen > 0 && len(head) >= k.headLen && bytes.Equal(crypto.HashBytes(head[:k.headLen]), k.head) && (p == nil || k.headLen > p.headLen) {
				p = k
			}
		}
		if p == nil {
			id := identifying(head)
			if id == nil {
				continue // too young to be told apart; the next run reads it
			}
			p = &position{id: ids.New(), headLen: len(id), head: crypto.HashBytes(id)}
			known = append(known, p)
		}
		p.matched, p.name = true, file.Name
		if file.Size < p.position {
			if err := r.gap(ctx, "truncated", p.lastAt, "A log file became shorter than what was read of it."); err != nil {
				return err
			}
			p.position = 0
		}
		p.size, p.done = file.Size, false
		if file.Size == p.position {
			if err := r.keep(ctx, p); err != nil {
				return err
			}
			continue
		}
		if err := r.read(ctx, d, p, false); err != nil {
			return err
		}
	}
	if more {
		r.res.More = true
		return r.gap(ctx, "too_many_files", r.feed.knownThrough, "The listing has more files than one run reads. Remove old log files with a lifecycle rule.")
	}
	// What was being read and is gone took records with it.
	for _, k := range known {
		if k.matched || k.done {
			continue
		}
		if k.position < k.size {
			if err := r.gap(ctx, "rotated_away", k.lastAt, "A log file disappeared before all of it was read."); err != nil {
				return err
			}
		}
		k.done = true
		if err := r.keep(ctx, k); err != nil {
			return err
		}
	}
	return nil
}

func (r *run) keep(ctx context.Context, p *position) error {
	return r.s.DB.InTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) error {
		if err := r.hold(ctx, tx); err != nil {
			return err
		}
		return r.savePosition(ctx, tx, p)
	})
}

func (r *run) savePosition(ctx context.Context, tx db.Tx, p *position) error {
	_, err := tx.Exec(ctx, `INSERT INTO activity_positions (tenant_id, feed_id, id, name, head_len, head, position, size, done, last_at, seen_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		ON CONFLICT (tenant_id, feed_id, id) DO UPDATE SET name = EXCLUDED.name, position = EXCLUDED.position, size = EXCLUDED.size, done = EXCLUDED.done, last_at = EXCLUDED.last_at, seen_at = EXCLUDED.seen_at`,
		r.tenant.String(), r.feed.id.String(), p.id.String(), p.name, p.headLen, p.head, p.position, max(p.size, p.position), p.done, p.lastAt, r.s.now())
	return err
}

// gap records that evidence is lost from a time until now.
func (r *run) gap(ctx context.Context, reason string, from *time.Time, detail string) error {
	return r.s.DB.InTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) error {
		if err := r.hold(ctx, tx); err != nil {
			return err
		}
		start := r.start
		if from != nil {
			start = *from
		} else if r.feed.knownThrough != nil {
			start = *r.feed.knownThrough
		}
		return saveGap(ctx, tx, r.tenant, r.feed.id, gap{reason: reason, lost: true, from: start, to: r.start, detail: detail, count: 1}, r.s.now())
	})
}

type gap struct {
	reason, detail string
	lost           bool
	from, to       time.Time
	count          int64
}

func saveGap(ctx context.Context, tx db.Tx, tenant, feed ids.UUID, g gap, now time.Time) error {
	if g.to.Before(g.from) {
		g.from, g.to = g.to, g.from
	}
	_, err := tx.Exec(ctx, `INSERT INTO activity_gaps (tenant_id, id, feed_id, reason, lost, from_at, to_at, detail, count, found_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		ON CONFLICT (tenant_id, feed_id, reason, from_at) DO UPDATE SET to_at = GREATEST(activity_gaps.to_at, EXCLUDED.to_at), count = activity_gaps.count + EXCLUDED.count, found_at = EXCLUDED.found_at`,
		tenant.String(), ids.New().String(), feed.String(), g.reason, g.lost, g.from, g.to, g.detail, g.count, now)
	return err
}

// batch is what was read since the last commit.
type batch struct {
	events                         []Event
	records, late, skewed, expired int
	bad                            []gap
	first, last                    time.Time
	unreadable                     int
}

// accept takes the events of one record into a batch. It refuses a record
// whose time no log could hold.
func (r *run) accept(b *batch, pr Parsed) bool {
	now := r.s.now()
	// A time that no log of this century could hold is a broken record, not a
	// wrong clock.
	if pr.At.After(now.AddDate(10, 0, 0)) {
		b.unreadable++
		return false
	}
	if !pr.At.IsZero() {
		at := pr.At
		if at.After(now.Add(maxSkew)) {
			b.skewed++
			at = now
		}
		if at.Before(r.cutoff) {
			b.expired += len(pr.Events)
			return true
		}
		if t := r.feed.knownThrough; t != nil && len(pr.Events) > 0 && at.Before(t.Add(-lateAfter)) {
			b.late++
		}
		if b.first.IsZero() || at.Before(b.first) {
			b.first = at
		}
		if at.After(b.last) {
			b.last = at
		}
	}
	b.events = append(b.events, pr.Events...)
	return true
}

// commit stores a batch with the position after it, in one transaction, so that
// a reader that stops in between reads nothing twice and loses nothing.
func (r *run) commit(ctx context.Context, b *batch, p *position) error {
	st := &storing{feed: r.feed}
	err := r.s.DB.InTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) error {
		if err := r.hold(ctx, tx); err != nil {
			return err
		}
		if err := lockSource(ctx, tx, r.feed.source); err != nil {
			return err
		}
		st.events, st.stored, st.unresolved = append([]Event(nil), b.events...), 0, 0
		if err := r.s.store(ctx, tx, r.tenant, st); err != nil {
			return err
		}
		for _, g := range b.bad {
			if err := saveGap(ctx, tx, r.tenant, r.feed.id, g, r.s.now()); err != nil {
				return err
			}
		}
		if b.skewed > 0 {
			if err := saveGap(ctx, tx, r.tenant, r.feed.id, gap{reason: "clock_skew", from: r.start, to: r.start, detail: "Records are dated ahead of the clock of this server. Check the clocks of both.", count: int64(b.skewed)}, r.s.now()); err != nil {
				return err
			}
		}
		if err := advance(ctx, tx, r.feed.id, b, st.stored, r.s.now()); err != nil {
			return err
		}
		if p != nil {
			return r.savePosition(ctx, tx, p)
		}
		return nil
	})
	if err != nil {
		return err
	}
	r.res.Records += b.records
	r.res.Stored += st.stored
	r.res.Unresolved += st.unresolved
	r.res.Unreadable += b.unreadable
	*b = batch{}
	if r.s.Interrupt != nil {
		return r.s.Interrupt()
	}
	return nil
}

func advance(ctx context.Context, tx db.Tx, feed ids.UUID, b *batch, stored int, now time.Time) error {
	var first, last *time.Time
	if !b.first.IsZero() {
		first, last = &b.first, &b.last
	}
	_, err := tx.Exec(ctx, `UPDATE activity_feeds SET events = events + $2, late = late + $3, skewed = skewed + $4, unreadable = unreadable + $5, expired = expired + $6,
		known_from = LEAST(known_from, $7::timestamptz), known_through = GREATEST(known_through, $8::timestamptz), updated_at = $9 WHERE id = $1`,
		feed.String(), stored, b.late, b.skewed, b.unreadable, b.expired, first, last, now)
	return err
}

func problemGap(p RecordProblem) (string, string) {
	if p == ProblemTimeZone {
		return "time_zone", "The log writes times with a zone name that names no single offset. Set log_timezone to UTC."
	}
	return "unreadable", "Records could not be read and were skipped."
}

// read consumes one file from the position where it stopped.
func (r *run) read(ctx context.Context, d logDir, p *position, whole bool) error {
	f, err := d.open(ctx, p.name)
	if err != nil {
		return err
	}
	defer f.Close()
	var in io.Reader = f
	offset, skip := p.position, int64(0)
	if whole {
		// The position of a whole file counts records.
		if in, err = expanded(p.name, f); err != nil {
			p.done = true
			if err := r.gap(ctx, "unreadable", p.lastAt, "A compressed file could not be opened."); err != nil {
				return err
			}
			return r.keep(ctx, p)
		}
		offset, skip = 0, p.position
	} else if offset > 0 {
		s, ok := f.(io.Seeker)
		if !ok {
			return &cannotRead{"unreadable", "a log file cannot be continued"}
		}
		if _, err := s.Seek(offset, io.SeekStart); err != nil {
			return &cannotRead{"unreadable", "a log file cannot be continued"}
		}
	}
	kind := r.feed.Kind
	parse := r.feed.Settings.parser(kind)
	framing := r.feed.kind().framing
	// CloudTrail files hold one object with an array of records.
	trail := kind == FeedCloudTrail
	sp := newSplitter(in, framing, offset, whole)
	var b batch
	var count int64
	var badFrom *time.Time
	handle := func(data []byte, problem RecordProblem) {
		count++
		b.records++
		var pr Parsed
		var err error = problem
		if problem == "" {
			pr, err = parse(data)
		}
		var prob RecordProblem
		if errors.As(err, &prob) && prob != "" {
			b.unreadable++
			reason, detail := problemGap(prob)
			from := r.start
			if p.lastAt != nil {
				from = *p.lastAt
			} else if r.feed.knownThrough != nil {
				from = *r.feed.knownThrough
			}
			if badFrom == nil || len(b.bad) == 0 || b.bad[len(b.bad)-1].reason != reason {
				badFrom = &from
				b.bad = append(b.bad, gap{reason: reason, lost: true, from: from, to: from, detail: detail})
			}
			b.bad[len(b.bad)-1].count++
			return
		}
		if !pr.At.IsZero() {
			if badFrom != nil && len(b.bad) > 0 {
				b.bad[len(b.bad)-1].to = pr.At
				badFrom = nil
			}
			at := pr.At
			p.lastAt = &at
		}
		r.accept(&b, pr)
	}
	for {
		rec, err := sp.next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return &cannotRead{"unreadable", "a log file could not be read to its end"}
		}
		records := [][]byte{rec.data}
		if trail && rec.problem == ProblemTooLarge {
			// The whole document is one object and larger than a record may be.
			return r.trailFile(ctx, d, p)
		}
		if trail && rec.problem == "" {
			if records, err = trailRecords(rec.data); err != nil {
				records, rec.problem = [][]byte{nil}, ProblemMalformed
			}
		}
		for _, data := range records {
			if count < skip {
				count++
				continue
			}
			if rec.problem == "" && len(data) == 0 {
				continue
			}
			handle(data, rec.problem)
		}
		if whole {
			p.position = count
		} else {
			p.position = rec.end
		}
		if len(b.events) >= r.s.batch() || b.records >= 5*r.s.batch() {
			if err := r.commit(ctx, &b, p); err != nil {
				return err
			}
			badFrom = nil
			if r.res.Records >= runRecords {
				r.res.More = true
				return nil
			}
		}
	}
	p.done = whole
	return r.commit(ctx, &b, p)
}

// trailRecords cuts the array out of a CloudTrail document.
func trailRecords(doc []byte) ([][]byte, error) {
	var x struct {
		Records []json.RawMessage `json:"Records"`
	}
	if err := json.Unmarshal(doc, &x); err != nil {
		return nil, ProblemMalformed
	}
	out := make([][]byte, len(x.Records))
	for i, r := range x.Records {
		out[i] = r
	}
	return out, nil
}

// trailFile streams a large CloudTrail document record by record.
func (r *run) trailFile(ctx context.Context, d logDir, p *position) error {
	f, err := d.open(ctx, p.name)
	if err != nil {
		return err
	}
	defer f.Close()
	in, err := expanded(p.name, f)
	bad := func() error {
		p.done = true
		if err := r.gap(ctx, "unreadable", p.lastAt, "A CloudTrail file is not the document that CloudTrail writes."); err != nil {
			return err
		}
		r.res.Unreadable++
		return r.keep(ctx, p)
	}
	if err != nil {
		return bad()
	}
	dec := json.NewDecoder(in)
	for _, want := range []string{"{", "Records", "["} {
		t, err := dec.Token()
		if err != nil {
			return bad()
		}
		if s, ok := t.(string); ok && s != want {
			return bad()
		}
		if delim, ok := t.(json.Delim); ok && string(delim) != want {
			return bad()
		}
	}
	var b batch
	var count int64
	for dec.More() {
		var raw json.RawMessage
		if dec.Decode(&raw) != nil {
			if err := r.commit(ctx, &b, p); err != nil {
				return err
			}
			return bad()
		}
		if count++; count <= p.position {
			continue
		}
		b.records++
		if pr, err := parseCloudTrail(raw); err != nil || len(raw) > MaxRecord {
			b.unreadable++
		} else {
			at := pr.At
			p.lastAt = &at
			r.accept(&b, pr)
		}
		p.position = count
		if len(b.events) >= r.s.batch() {
			if err := r.commit(ctx, &b, p); err != nil {
				return err
			}
		}
	}
	p.done = true
	return r.commit(ctx, &b, p)
}

// counters reads the cumulative statement counters of a connector. Only a
// growth since the last read is an event.
func (r *run) counters(ctx context.Context) error {
	src := scan.Source{ID: r.feed.source}
	if err := r.s.DB.ReadTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) error { return scan.LoadSource(ctx, tx, &src) }); err != nil {
		return err
	}
	sess, err := r.s.Exec.Connect(ctx, r.tenant, src)
	if err != nil {
		return &cannotRead{"unreachable", "the source could not be opened"}
	}
	defer sess.Close()
	reader, ok := connector.As[connector.ActivityReader](sess)
	if !ok {
		return &cannotRead{"unsupported", "this source reports no counters"}
	}
	var seen []connector.Activity
	if _, err := reader.ReadActivity(ctx, time.Time{}, func(a connector.Activity) error {
		if len(seen) < 100_000 {
			seen = append(seen, a)
		}
		return nil
	}); err != nil {
		// The text can hold names of the server; it says what is missing.
		return &cannotRead{"unavailable", clip(strings.TrimSpace(err.Error()), 300)}
	}
	known, err := r.positions(ctx)
	if err != nil {
		return err
	}
	byName := map[string]*position{}
	for _, k := range known {
		byName[k.name] = k
	}
	var b batch
	var changed []*position
	for _, a := range seen {
		calls, _ := strconv.ParseInt(a.Attributes["calls"], 10, 64)
		key := a.Attributes["queryid"] + "/" + a.Principal + "/" + a.Resource + "/" + a.Native
		p := byName[key]
		if p == nil {
			// The first reading is the starting point, not use since the last one.
			p = &position{id: ids.New(), name: key, position: calls, size: a.Volume}
			byName[key] = p
			changed = append(changed, p)
			continue
		}
		delta, rows := calls-p.position, a.Volume-p.size
		if delta == 0 {
			continue
		}
		if delta < 0 { // the statistics were reset
			delta, rows = calls, a.Volume
		}
		p.position, p.size = calls, a.Volume
		changed = append(changed, p)
		at := r.s.now()
		r.accept(&b, Parsed{At: at, Events: []Event{{At: at, Key: "stat/" + key + "/" + strconv.FormatInt(calls, 10), Ref: clip("queryid "+a.Attributes["queryid"], 100),
			Who: Who{IDs: []string{a.Principal}}, What: What{IDs: []string{a.Resource}}, Action: a.Action, Outcome: OutcomeSuccess, Native: a.Native,
			Volume: max(rows, 0), Unit: UnitRows, Attrs: map[string]string{"calls": strconv.FormatInt(delta, 10), "time": "of the reading, not of the statements"}}}})
		b.records++
	}
	now := r.s.now()
	b.first, b.last = now, now
	if err := r.commit(ctx, &b, nil); err != nil {
		return err
	}
	return r.s.DB.InTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) error {
		if err := r.hold(ctx, tx); err != nil {
			return err
		}
		for _, p := range changed {
			if err := r.savePosition(ctx, tx, p); err != nil {
				return err
			}
		}
		return nil
	})
}

// historyFirst is how far back the first reading of an event history goes.
const historyFirst = 7 * 24 * time.Hour

// reported reads the events that a connector reports from its provider's
// history. It goes on from where the last reading ended, a little behind it for
// late rows; an event that is there already is not stored again. The feed is
// known through the end of what was read, which stays behind the clock by the
// provider's delay, so that coverage shows that delay.
func (r *run) reported(ctx context.Context) error {
	src := scan.Source{ID: r.feed.source}
	if err := r.s.DB.ReadTenant(ctx, r.tenant, func(ctx context.Context, tx db.Tx) error { return scan.LoadSource(ctx, tx, &src) }); err != nil {
		return err
	}
	sess, err := r.s.Exec.Connect(ctx, r.tenant, src)
	if err != nil {
		return &cannotRead{"unreachable", "the source could not be opened"}
	}
	defer sess.Close()
	reader, ok := sess.(connector.ActivityReader)
	if !ok {
		return &cannotRead{"unsupported", "this source reports no history"}
	}
	known, err := r.positions(ctx)
	if err != nil {
		return err
	}
	p := &position{id: ids.New(), name: "history"}
	since := r.start.Add(-historyFirst)
	for _, k := range known {
		if k.name == p.name && k.lastAt != nil {
			p, since = k, *k.lastAt
			// A reading that stopped with more waiting goes on where it was.
			if k.done {
				since = since.Add(-r.feed.kind().overlap)
			}
		}
	}
	var b batch
	nameless := 0
	through, rerr := reader.ReadActivity(ctx, since, func(a connector.Activity) error {
		id := a.Attributes["event_id"]
		if id == "" || a.At.IsZero() {
			nameless++
			return nil
		}
		b.records++
		if a.At.Before(r.cutoff) {
			b.expired++
			return nil
		}
		at := a.At
		if at.After(r.s.now().Add(maxSkew)) {
			b.skewed++
			at = r.s.now()
		}
		b.events = append(b.events, Event{At: at, Key: "history/" + id, Ref: clip(id, 200), Who: Who{IDs: []string{a.Principal}}, What: What{IDs: []string{a.Resource}},
			Action: a.Action, Outcome: a.Outcome, Native: a.Native, Client: a.Client, Address: a.Address})
		if len(b.events) < r.s.batch() {
			return nil
		}
		return r.commit(ctx, &b, nil)
	})
	more := errors.Is(rerr, connector.ErrIncomplete)
	if rerr != nil && !more {
		var c *jobs.Coded
		if errors.As(rerr, &c) {
			return rerr
		}
		// The text can hold names of the server; it says what is missing.
		return &cannotRead{"unavailable", clip(strings.TrimSpace(rerr.Error()), 300)}
	}
	b.unreadable += nameless
	if nameless > 0 {
		b.bad = append(b.bad, gap{reason: "unreadable", lost: true, from: since, to: through, detail: "Events without an identity or a time were not stored.", count: int64(nameless)})
	}
	if !through.After(since) {
		return r.commit(ctx, &b, nil)
	}
	// The whole span was read, also where nothing happened in it.
	b.first, b.last = since, through
	p.lastAt, p.done = &through, !more
	r.res.More = more
	return r.commit(ctx, &b, p)
}
