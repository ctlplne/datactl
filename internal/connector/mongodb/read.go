package mongodb

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/ctlplne/datactl/internal/connector"
)

// Reading.
//
// A complete read pages by _id. Every batch is a separate find that starts at
// the _id of the last document emitted (the index bound "min", which is not
// limited to one BSON type, unlike a $gt filter, so collections with _id
// values of several types are read completely) and ends after batchDocs
// documents. A batch that fails because the member went away is asked again
// from the same position on whichever member serves it next, and a resume
// token carries the position between runs.
//
// What that guarantees, and what it cannot: a document that exists from the
// start of the read to its end, with an _id after the start position, is
// emitted exactly once. A document inserted with an _id below the position of
// the read is missed, which for ObjectId and other increasing keys means only
// documents that were written with an old key. A document that is deleted
// before the read reaches it is not emitted; one deleted after is. A document
// whose _id is changed by delete and insert may be emitted twice or not at
// all. MongoDB offers no stable snapshot across batches without holding a
// cursor open for the whole read, and a cursor does not survive a restart or a
// failover, which is what a resumable read must survive.

// ReadTable emits the documents of a collection as rows.
func (s *session) ReadTable(ctx context.Context, ref connector.Ref, plan connector.ReadPlan, emit func(connector.Row) error) (connector.ReadStats, error) {
	var stats connector.ReadStats
	e, err := s.resolve(ctx, ref)
	if err != nil {
		return stats, err
	}
	ps, _, err := s.privileges(ctx)
	if err != nil {
		return stats, err
	}
	if !ps.can("find", e.db, e.name) {
		return stats, newErr(ErrPermission, codeUnauthorized, connector.ErrDenied, "the account holds no find privilege on %s.%s", e.db, e.name)
	}
	cols := plan.Columns
	if len(cols) == 0 {
		st := s.collStats(ctx, e)
		sc, _, err := s.inferSchema(ctx, e, st)
		if err != nil {
			return stats, err
		}
		for _, c := range func() []connector.Column { c, _ := sc.columns(); return c }() {
			cols = append(cols, c.Name)
		}
	}
	r := &reader{s: s, e: e, plan: plan, rb: newRowBuilder(cols), emit: emit}
	// Decide between a full pass and a random sample.
	sample := false
	if plan.MaxRows > 0 && plan.Mode == "sample" {
		st := s.collStats(ctx, e)
		sample = !st.known || st.count > plan.MaxRows
	}
	switch {
	case sample:
		err = r.sample(ctx)
	case e.typ == "view" || e.typ == "timeseries":
		err = r.stream(ctx, "the view or time series collection has no _id index to page by")
	default:
		err = r.paged(ctx)
	}
	r.finish(&stats)
	if err != nil {
		return stats, unwrapCallback(err)
	}
	return stats, nil
}

// resolve finds the collection a Ref names now. The UUID wins over the name,
// so a renamed collection is still found; a dropped and recreated one is not.
func (s *session) resolve(ctx context.Context, ref connector.Ref) (collEntry, error) {
	db, name, ok := parseCollectionRef(ref.Path)
	if !ok {
		return collEntry{}, newErr(ErrNotFound, 0, connector.ErrNotFound, "the reference %q is not a collection of this connector", ref.Path)
	}
	find := func(filter bson.D) (*collEntry, error) {
		var got *collEntry
		err := s.each(ctx, db, bson.D{{Key: "listCollections", Value: 1}, {Key: "filter", Value: filter}}, func(d bson.Raw) error {
			c := collEntry{db: db, name: str(d, "name"), typ: str(d, "type")}
			if o, err := d.LookupErr("options"); err == nil {
				c.options, _ = o.DocumentOK()
			}
			if info, err := d.LookupErr("info"); err == nil {
				id := info.Document()
				c.readOnly = b(id, "readOnly")
				if u, err := id.LookupErr("uuid"); err == nil {
					c.uuid = uuidText(u)
				}
			}
			got = &c
			return nil
		})
		return got, unwrapCallback(err)
	}
	wantUUID, hasUUID := strings.CutPrefix(ref.ID, "mdb:col:")
	if hasUUID {
		data, err := hex.DecodeString(strings.ReplaceAll(wantUUID, "-", ""))
		if err == nil && len(data) == 16 {
			if c, err := find(bson.D{{Key: "info.uuid", Value: bson.Binary{Subtype: bson.TypeBinaryUUID, Data: data}}}); err != nil {
				return collEntry{}, err
			} else if c != nil {
				return *c, nil
			}
		}
		return collEntry{}, newErr(ErrNotFound, codeNamespaceNotFound, connector.ErrNotFound, "no collection has the identity of %s.%s any more: it was dropped or recreated", db, name)
	}
	c, err := find(bson.D{{Key: "name", Value: name}})
	if err != nil {
		return collEntry{}, err
	}
	if c == nil {
		return collEntry{}, newErr(ErrNotFound, codeNamespaceNotFound, connector.ErrNotFound, "%s.%s no longer exists", db, name)
	}
	return *c, nil
}

// rowBuilder turns documents into rows of the planned columns.
type rowBuilder struct {
	idx   map[string]int
	n     int
	fs    flatStats
	parts [][]string

	docsWithUnlisted int64
	unlisted         map[string]bool
	cellsCut         int64
}

func newRowBuilder(cols []string) *rowBuilder {
	rb := &rowBuilder{idx: make(map[string]int, len(cols)), n: len(cols), unlisted: map[string]bool{}}
	for i, c := range cols {
		rb.idx[c] = i
	}
	rb.parts = make([][]string, rb.n)
	return rb
}

// build returns the values of one document and the bytes of text they hold.
func (rb *rowBuilder) build(doc bson.Raw) []*string {
	for i := range rb.parts {
		rb.parts[i] = rb.parts[i][:0]
	}
	rb.fs.docs++
	unlisted := false
	flatten(doc, &rb.fs, func(l leaf) {
		if l.skip != skipNone {
			if _, ok := rb.idx[l.path]; !ok && l.skip != skipNull && l.skip != skipEmpty {
				unlisted = true
				if len(rb.unlisted) < 200 {
					rb.unlisted[l.path] = true
				}
			}
			return
		}
		i, ok := rb.idx[l.path]
		if !ok {
			unlisted = true
			if len(rb.unlisted) < 200 {
				rb.unlisted[l.path] = true
			}
			return
		}
		rb.parts[i] = append(rb.parts[i], l.text)
	})
	if unlisted {
		rb.docsWithUnlisted++
	}
	vals := make([]*string, rb.n)
	for i, p := range rb.parts {
		if len(p) == 0 {
			continue
		}
		s := p[0]
		if len(p) > 1 {
			s = strings.Join(p, "\n")
		}
		if len(s) > maxCellText {
			rb.cellsCut++
			s = strings.ToValidUTF8(s[:maxCellText], "")
		}
		vals[i] = &s
	}
	return vals
}

type reader struct {
	s    *session
	e    collEntry
	plan connector.ReadPlan
	rb   *rowBuilder
	emit func(connector.Row) error

	rows, bytes int64
	number      int64
	last        bson.RawValue // _id of the last emitted document
	haveLast    bool
	method      string
	complete    bool
	notes       []string
	resumable   bool
}

func (r *reader) finish(st *connector.ReadStats) {
	st.Method = r.method
	st.Rows, st.Bytes = r.rows, r.bytes
	fs := r.rb.fs
	unlisted := r.rb.docsWithUnlisted
	r.complete = r.complete && unlisted == 0 && fs.docsCut == 0
	st.Complete = r.complete
	if unlisted > 0 {
		r.notes = append(r.notes, fmt.Sprintf("%d documents had %d or more field paths that are not columns of the collection (schema was sampled); those values were not read", unlisted, len(r.rb.unlisted)))
	}
	if fs.docsCut > 0 {
		r.notes = append(r.notes, fmt.Sprintf("%d documents were cut at the limits of %d values or %d MiB of text", fs.docsCut, maxLeaves, maxDocText>>20))
	}
	if fs.encrypted > 0 {
		r.notes = append(r.notes, fmt.Sprintf("%d encrypted values were not read", fs.encrypted))
	}
	if fs.binary > 0 {
		r.notes = append(r.notes, fmt.Sprintf("%d binary values were not read as text", fs.binary))
	}
	if fs.invalidUTF8 > 0 {
		r.notes = append(r.notes, fmt.Sprintf("%d values held bytes that are not valid UTF-8 and were repaired", fs.invalidUTF8))
	}
	if n := fs.truncated + r.rb.cellsCut; n > 0 {
		r.notes = append(r.notes, fmt.Sprintf("%d values were cut at %d KiB", n, maxCellText>>10))
	}
	if fs.deep > 0 {
		r.notes = append(r.notes, fmt.Sprintf("%d subtrees below depth %d were kept as one text value", fs.deep, maxDepth))
	}
	st.Note = strings.Join(r.notes, "; ")
	if r.resumable && r.haveLast {
		st.Resume = r.token()
	}
}

// resumeToken records the _id of the last document emitted.
type resumeToken struct {
	Version int    `json:"v"`
	Coll    string `json:"c"`
	Key     string `json:"k"`
	Rows    int64  `json:"n"`
}

func (r *reader) token() string {
	raw, err := bson.Marshal(bson.D{{Key: "_id", Value: r.last}})
	if err != nil {
		return ""
	}
	b, _ := json.Marshal(resumeToken{Version: 1, Coll: r.e.id(), Key: base64.RawURLEncoding.EncodeToString(raw), Rows: r.number})
	return base64.RawURLEncoding.EncodeToString(b)
}

// parseToken returns the position, or ok false when the token belongs to
// another collection or generation.
func (r *reader) parseToken(s string) (key bson.RawValue, rows int64, ok bool, err error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return key, 0, false, errors.New("mongodb: Since is not a resume token of this connector")
	}
	var t resumeToken
	if err := json.Unmarshal(b, &t); err != nil || t.Version != 1 {
		return key, 0, false, errors.New("mongodb: Since is not a resume token of this connector")
	}
	if t.Coll != r.e.id() {
		return key, 0, false, nil
	}
	kb, err := base64.RawURLEncoding.DecodeString(t.Key)
	if err != nil {
		return key, 0, false, errors.New("mongodb: the resume token is not valid")
	}
	v, err := bson.Raw(kb).LookupErr("_id")
	if err != nil {
		return key, 0, false, errors.New("mongodb: the resume token is not valid")
	}
	return v, t.Rows, true, nil
}

// deliver emits one document and reports whether the read must stop.
func (r *reader) deliver(doc bson.Raw) (stop bool, err error) {
	vals := r.rb.build(doc)
	r.number++
	r.rows++
	r.bytes += int64(len(doc))
	if id, err := doc.LookupErr("_id"); err == nil {
		r.last = bson.RawValue{Type: id.Type, Value: append([]byte(nil), id.Value...)}
		r.haveLast = true
	}
	if err := r.emit(connector.Row{Number: r.number, Values: vals}); err != nil {
		return true, err
	}
	if (r.plan.MaxRows > 0 && r.rows >= r.plan.MaxRows) || (r.plan.MaxBytes > 0 && r.bytes >= r.plan.MaxBytes) {
		return true, nil
	}
	return false, nil
}

// paged reads by _id in batches.
func (r *reader) paged(ctx context.Context) error {
	r.method, r.resumable = "find by _id in batches of "+fmt.Sprint(batchDocs)+" (resumable)", true
	if r.plan.Since != "" {
		key, rows, ok, err := r.parseToken(r.plan.Since)
		if err != nil {
			return err
		}
		if ok {
			r.last, r.haveLast, r.number = key, true, rows
			r.notes = append(r.notes, "continued after the document named by the resume token; documents before it were not read in this run")
		} else {
			r.notes = append(r.notes, "the resume token belongs to another collection or generation and was ignored; the read starts at the beginning")
		}
	}
	wait, attempts := retryBackoff, 0
	for {
		progressed, stopped, err := r.batch(ctx)
		if err != nil {
			err = unwrapCallback(err)
			if isHintFailure(err) && r.rows == 0 {
				return r.stream(ctx, "the collection cannot be read through its _id index")
			}
			if progressed {
				attempts = 0
			}
			if !retryable(err) || attempts+1 >= r.s.attemptLimit(err) || ctx.Err() != nil {
				return err
			}
			attempts++
			if retryObserver != nil {
				retryObserver(attempts, err)
			}
			if e := sleep(ctx, wait); e != nil {
				return err
			}
			wait = min(wait*2, retryBackoffMax)
			continue
		}
		if stopped {
			r.notes = append(r.notes, "stopped at the row or byte limit; the resume token continues the read")
			return nil
		}
		if !progressed {
			r.complete = true
			return nil
		}
	}
}

func isHintFailure(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Kind == ErrServer && (e.Code == codeBadHint || e.Code == 66 || e.Code == 166)
}

// batch fetches the next batch after r.last. progressed is true when it
// emitted a document; the read is over when a batch emits none.
func (r *reader) batch(ctx context.Context) (progressed, stopped bool, err error) {
	limit := batchDocs
	cmd := bson.D{{Key: "find", Value: r.e.name}, {Key: "filter", Value: bson.D{}}, {Key: "sort", Value: bson.D{{Key: "_id", Value: 1}}}, {Key: "hint", Value: bson.D{{Key: "_id", Value: 1}}}}
	if r.haveLast {
		cmd = append(cmd, bson.E{Key: "min", Value: bson.D{{Key: "_id", Value: r.last}}})
		limit++ // the first document is the last one again, when it still exists
	}
	cmd = append(cmd, bson.E{Key: "limit", Value: limit}, bson.E{Key: "batchSize", Value: limit})
	prev := r.last
	hadPrev := r.haveLast
	first := true
	err = r.s.once(ctx, r.e.db, cmd, func(doc bson.Raw) error {
		if first {
			first = false
			if hadPrev {
				if id, e := doc.LookupErr("_id"); e == nil && id.Type == prev.Type && bytes.Equal(id.Value, prev.Value) {
					return nil
				}
			}
		}
		progressed = true
		st, err := r.deliver(doc)
		if err != nil {
			return err
		}
		if st {
			stopped = true
			return errStop
		}
		return nil
	})
	if errors.Is(err, errStop) {
		return progressed, stopped, nil
	}
	return progressed, stopped, err
}

// errStop ends a cursor early without being a failure.
var errStop = errors.New("stop")

// stream reads in natural order with one cursor. It cannot resume.
func (r *reader) stream(ctx context.Context, why string) error {
	r.method, r.resumable = "find in natural order, one cursor (not resumable)", false
	r.notes = append(r.notes, why+"; the read cannot resume and is restarted when it fails")
	cmd := bson.D{{Key: "find", Value: r.e.name}, {Key: "filter", Value: bson.D{}}, {Key: "batchSize", Value: 500}}
	if r.plan.MaxRows > 0 {
		cmd = append(cmd, bson.E{Key: "limit", Value: r.plan.MaxRows})
	}
	stopped := false
	err := r.s.once(ctx, r.e.db, cmd, func(doc bson.Raw) error {
		st, err := r.deliver(doc)
		if err != nil {
			return err
		}
		if st {
			stopped = true
			return errStop
		}
		return nil
	})
	if err != nil && !errors.Is(err, errStop) {
		return err
	}
	r.complete = !stopped && (r.plan.MaxRows == 0 || r.rows < r.plan.MaxRows)
	return nil
}

// sample reads a random sample of plan.MaxRows documents.
func (r *reader) sample(ctx context.Context) error {
	r.method, r.resumable = fmt.Sprintf("$sample of %d documents (random, not repeatable)", r.plan.MaxRows), false
	r.notes = append(r.notes, "a uniform random sample; documents are drawn without regard to their position and a sample of the same size can differ from run to run")
	seen := map[string]bool{}
	cmd := bson.D{{Key: "aggregate", Value: r.e.name}, {Key: "pipeline", Value: bson.A{bson.D{{Key: "$sample", Value: bson.D{{Key: "size", Value: r.plan.MaxRows}}}}}},
		{Key: "cursor", Value: bson.D{{Key: "batchSize", Value: 200}}}, {Key: "allowDiskUse", Value: true}}
	started := time.Now()
	for attempt := 1; ; attempt++ {
		err := r.s.once(ctx, r.e.db, cmd, func(doc bson.Raw) error {
			if id, e := doc.LookupErr("_id"); e == nil {
				k := string(id.Value) + string(rune(id.Type))
				if seen[k] {
					return nil // $sample can return a document twice
				}
				seen[k] = true
			}
			st, err := r.deliver(doc)
			if err != nil {
				return err
			}
			if st {
				return errStop
			}
			return nil
		})
		if err == nil || errors.Is(err, errStop) {
			break
		}
		err = unwrapCallback(err)
		if r.rows > 0 || !retryable(err) || attempt >= maxAttempts || ctx.Err() != nil {
			return err
		}
		if e := sleep(ctx, min(retryBackoff<<attempt, retryBackoffMax)); e != nil {
			return err
		}
	}
	_ = started
	return nil
}
