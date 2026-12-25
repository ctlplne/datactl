package reader

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/parse"
)

// Parser turns bytes into segments. Production uses the sandboxed child.
type Parser func(ctx context.Context, name string, r io.Reader, lim parse.Limits, sink parse.Sink) (parse.Result, error)

// Item is one object whose content is to be looked at.
type Item struct {
	ID       string             `json:"id"` // of datactl, not of the source
	Ref      connector.Ref      `json:"ref"`
	Name     string             `json:"name"`
	Size     int64              `json:"size,omitempty"`
	Columns  []connector.Column `json:"columns,omitempty"`
	Revision string             `json:"revision,omitempty"`
}

// Result says what was found in one object. It never holds a value of it.
type Result struct {
	ID       string          `json:"id"`
	Revision string          `json:"revision,omitempty"` // that was looked at
	State    string          `json:"state"`              // complete, sampled, partial, unsupported, encrypted, corrupt, denied, throttled, failed or empty
	Reason   string          `json:"reason,omitempty"`
	Detail   map[string]any  `json:"detail,omitempty"`
	Report   classify.Report `json:"report"`
	Engine   string          `json:"engine"` // version of the rules and detectors
	Rows     int64           `json:"rows,omitempty"`
	Bytes    int64           `json:"bytes,omitempty"`
	// Exact is a digest of the whole content, and Similar tells documents that
	// share most of their text. Whoever stores them mixes in a secret first, so
	// that nobody can test a guess against the database.
	Exact   string   `json:"exact,omitempty"`
	Similar [][]byte `json:"similar,omitempty"`
}

// Inspector looks at content with the rules of one organisation.
type Inspector struct {
	Engine *classify.Engine
	Parse  Parser
	Limits parse.Limits
}

// Sample limits. A full read removes the row and byte caps.
const (
	sampleRows      = 1000
	sampleBytes     = 8 << 20
	maxValueBytes   = 256 << 10
	inspectDeadline = 10 * time.Minute
)

// InspectAll inspects the items, as many at once as the session and its budget
// allow, and hands each result to emit on the caller's goroutine, in the order
// in which they are ready. See InParallel for what happens after an error.
func (r Inspector) InspectAll(ctx context.Context, s connector.Session, mode string, items []Item, emit func(Result) error) error {
	return InParallel(ctx, Width(s), items, func(ctx context.Context, it Item) (Result, error) {
		return r.Inspect(ctx, s, mode, it)
	}, emit)
}

// Inspect reads and classifies one object. A failure of one object becomes its
// state; only cancellation and loss of the whole source stop the scan.
func (r Inspector) Inspect(ctx context.Context, s connector.Session, mode string, it Item) (Result, error) {
	ctx, cancel := context.WithTimeout(ctx, inspectDeadline)
	defer cancel()
	out := Result{ID: it.ID, Revision: it.Revision, Engine: r.Engine.Version(), Detail: map[string]any{}}
	plan := connector.ReadPlan{Mode: mode}
	if mode == "sample" {
		plan.MaxRows, plan.MaxBytes = sampleRows, sampleBytes
	}
	plan.Seed = seed(it.ID)
	sim := newSimilarity()
	var err error
	switch {
	case len(it.Columns) > 0:
		err = r.table(ctx, s, it, plan, sim, &out)
	default:
		err = r.object(ctx, s, it, plan, sim, &out)
	}
	if err == nil {
		out.Similar = sim.bands()
		return out, nil
	}
	if cause := context.Cause(ctx); cause != nil && !errors.Is(cause, context.DeadlineExceeded) {
		return out, cause
	}
	switch {
	case errors.Is(err, connector.ErrDenied):
		out.State, out.Reason = "denied", "permission_denied"
	case errors.Is(err, connector.ErrNotFound):
		out.State, out.Reason = "failed", "gone_before_inspection"
	case errors.Is(err, context.DeadlineExceeded):
		out.State, out.Reason = "failed", "timeout"
	default:
		var c *jobs.Coded
		if errors.As(err, &c) {
			return out, err
		}
		out.State, out.Reason = "failed", "read_error"
		out.Detail["error"] = Clip(err.Error(), 200)
	}
	return out, nil
}

func (r Inspector) table(ctx context.Context, s connector.Session, it Item, plan connector.ReadPlan, sim *similarity, out *Result) error {
	tr, ok := s.(connector.TableReader)
	if !ok {
		out.State, out.Reason = "unsupported", "connector_reads_metadata_only"
		return nil
	}
	names := make([]string, len(it.Columns))
	for i, c := range it.Columns {
		names[i] = c.Name
	}
	insp := r.Engine.Inspect(it.Name, names)
	// Rows come back in the order of the discovered columns. A connector whose
	// columns are not fixed by a schema, such as a document store, needs the
	// list to build them the same way.
	plan.Columns = names
	var nested int64
	stats, err := tr.ReadTable(ctx, it.Ref, plan, func(row connector.Row) error {
		for i, v := range row.Values {
			if v == nil || i >= len(names) {
				continue
			}
			text := *v
			if len(text) > maxValueBytes {
				text = strings.ToValidUTF8(text[:maxValueBytes], "")
				out.Detail["long_values_cut"] = true
			}
			sim.add(text)
			if looksNested(text) {
				if n, err := nestedValue(ctx, insp, names[i], row.Number, text); err != nil {
					return err
				} else if n > 0 {
					nested++
					continue
				}
			}
			insp.Segment(parse.Segment{Kind: parse.KindCell, Field: names[i], Text: text, Record: row.Number, Loc: parse.Location{Row: row.Number}})
		}
		return ctx.Err()
	})
	if err != nil {
		return err
	}
	out.Rows, out.Bytes = stats.Rows, stats.Bytes
	out.Detail["method"], out.Detail["rows"], out.Detail["bytes"] = stats.Method, stats.Rows, stats.Bytes
	if stats.Note != "" {
		out.Detail["note"] = stats.Note
	}
	if nested > 0 {
		out.Detail["nested_values"] = nested
	}
	out.Report = insp.Report()
	// What a policy hides from this reader was not inspected, so the table is
	// never reported as read, let alone as empty.
	var masked []string
	for _, c := range it.Columns {
		if c.Masked != "" {
			masked = append(masked, c.Name)
		}
	}
	switch {
	case len(masked) > 0:
		out.State, out.Reason = "masked", "masked_columns"
		out.Detail["masked"] = masked
	case stats.Rows == 0 && stats.Complete:
		out.State = "empty"
	case stats.Complete:
		out.State = "complete"
	default:
		out.State, out.Reason = "sampled", "row_sample"
	}
	return nil
}

func looksNested(s string) bool {
	return len(s) > 2 && (s[0] == '{' && s[len(s)-1] == '}' || s[0] == '[' && s[len(s)-1] == ']')
}

// nestedValue reads a JSON value inside a column, so that a personal field in a
// document column is found under its own path. It reports how many fields it
// read; none means that the value is to be classified as one piece of text.
func nestedValue(ctx context.Context, insp *classify.Inspection, column string, record int64, text string) (int64, error) {
	var segments []parse.Segment
	res, ok, err := parse.JSONValue(ctx, text, func(seg parse.Segment) error {
		if seg.Kind == parse.KindHeader {
			return nil
		}
		seg.Kind, seg.Record, seg.Loc.Row = parse.KindField, record, record
		if seg.Field == "" {
			seg.Field = column
		} else {
			seg.Field = column + "." + seg.Field
		}
		segments = append(segments, seg)
		return nil
	})
	// What was not read to the end is classified as text, and as nothing else,
	// so that no value counts twice.
	if err != nil || !ok || res.Status != parse.StatusComplete {
		return 0, err
	}
	for _, seg := range segments {
		insp.Segment(seg)
	}
	return int64(len(segments)), nil
}

func (r Inspector) object(ctx context.Context, s connector.Session, it Item, plan connector.ReadPlan, sim *similarity, out *Result) error {
	or, ok := s.(connector.ObjectReader)
	if !ok {
		out.State, out.Reason = "unsupported", "connector_reads_metadata_only"
		return nil
	}
	body, ver, err := or.OpenObject(ctx, it.Ref, plan)
	if err != nil {
		return err
	}
	defer body.Close()
	digest := crypto.NewDigest()
	counted := &countReader{r: io.TeeReader(body, digest)}
	insp := r.Engine.Inspect(it.Name, nil)
	res, err := r.Parse(ctx, it.Name, counted, r.Limits, func(seg parse.Segment) error {
		sim.add(seg.Text)
		insp.Segment(seg)
		return nil
	})
	if err != nil {
		return err
	}
	// Whatever the parser left unread still counts toward the exact digest.
	if _, err := io.Copy(io.Discard, io.LimitReader(counted, r.Limits.MaxInputBytes)); err != nil {
		return err
	}
	out.Bytes = counted.n
	if ver.Revision != "" {
		out.Revision = ver.Revision
	}
	size := ver.Size
	if size == 0 {
		size = it.Size
	}
	truncated := plan.MaxBytes > 0 && size > plan.MaxBytes && counted.n >= plan.MaxBytes || counted.n < size
	out.Detail["media_type"], out.Detail["bytes"], out.Detail["segments"] = res.MediaType, counted.n, res.Segments
	if res.Entries > 0 {
		out.Detail["entries"] = res.Entries
	}
	if len(res.Reasons) > 0 {
		out.Detail["reasons"] = res.Reasons
	}
	if v := res.Properties["isolation"]; v != "" {
		out.Detail["isolation"] = v
	}
	out.Report = insp.Report()
	out.State = string(res.Status)
	if len(res.Reasons) > 0 {
		out.Reason = res.Reasons[0].Code
	}
	if truncated && (res.Status == parse.StatusComplete || res.Status == parse.StatusPartial) {
		out.State, out.Reason = "sampled", "byte_sample"
		out.Detail["size"] = size
	}
	if !truncated && counted.n > 0 {
		out.Exact = crypto.FormatDigest(digest.Sum(nil))
	}
	return nil
}

type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// seed makes the sample of an object repeatable.
func seed(id string) int64 {
	u, err := ids.ParseUUID(id)
	if err != nil {
		return 1
	}
	return int64(binary.BigEndian.Uint64(u[8:]) & math.MaxInt64)
}
