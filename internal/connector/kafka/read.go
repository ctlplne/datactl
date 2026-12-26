package kafka

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/ctlplne/datactl/internal/connector"
)

// Bounds of reading records.
const (
	sampleRows = 1000
	maxFetch   = 4 << 20
	maxValue   = 64 << 10
	maxColumns = 2000
	maxDepth   = 20
	// idle ends a read when no record arrives any more: what is left before
	// the end offset are control records or records that compaction removed.
	idle = 3 * time.Second
)

// The columns that every topic has.
var fixedColumns = []string{"_partition", "_offset", "_timestamp", "_key", "_headers", "_value"}

type span struct{ from, to int64 } // offsets [from, to)

// fetch reads the records of spans of partitions, without a consumer group.
func (s *session) fetch(ctx context.Context, name string, spans map[int32]span, record func(*kgo.Record) (more bool, err error)) error {
	at := map[int32]kgo.Offset{}
	left := map[int32]int64{}
	for p, x := range spans {
		if x.to > x.from {
			at[p], left[p] = kgo.NewOffset().At(x.from), x.to
		}
	}
	if len(at) == 0 {
		return nil
	}
	c, err := kgo.NewClient(append(slices.Clone(s.opts), kgo.ConsumePartitions(map[string]map[int32]kgo.Offset{name: at}),
		kgo.FetchMaxBytes(maxFetch), kgo.FetchMaxPartitionBytes(1<<20), kgo.FetchMaxWait(500*time.Millisecond),
		kgo.FetchIsolationLevel(kgo.ReadCommitted()), kgo.KeepControlRecords(),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()))...)
	if err != nil {
		return fail("open a reader", err)
	}
	defer c.Close()
	last := time.Now()
	for len(left) > 0 {
		wait, cancel := context.WithTimeout(ctx, idle)
		fetches := c.PollFetches(wait)
		cancel()
		if err := ctx.Err(); err != nil {
			return err
		}
		for _, e := range fetches.Errors() {
			if errors.Is(e.Err, context.DeadlineExceeded) {
				continue
			}
			return fail("fetch records", e.Err)
		}
		for _, r := range fetches.Records() {
			end, ok := left[r.Partition]
			if !ok || r.Offset >= end {
				delete(left, r.Partition)
				continue
			}
			last = time.Now()
			if r.Offset == end-1 {
				delete(left, r.Partition)
			}
			if r.Attrs.IsControl() {
				continue
			}
			more, err := record(r)
			if err != nil || !more {
				return err
			}
		}
		if time.Since(last) >= idle {
			return nil
		}
	}
	return nil
}

// row is one record under its column names.
func (s *session) row(ctx context.Context, r *kgo.Record) (map[string]string, map[string]string, error) {
	out := map[string]string{"_partition": strconv.Itoa(int(r.Partition)), "_offset": strconv.FormatInt(r.Offset, 10)}
	types := map[string]string{}
	if !r.Timestamp.IsZero() {
		out["_timestamp"] = r.Timestamp.UTC().Format(time.RFC3339Nano)
	}
	if len(r.Headers) > 0 {
		h := map[string]string{}
		for _, x := range r.Headers {
			if utf8.Valid(x.Value) {
				h[x.Key] = clip(string(x.Value))
			} else {
				h[x.Key] = ""
			}
		}
		b, err := json.Marshal(h)
		if err != nil {
			return nil, nil, errors.New("kafka: headers cannot be encoded")
		}
		out["_headers"] = clip(string(b))
	}
	key, err := s.decode(ctx, r.Key)
	if err != nil {
		return nil, nil, err
	}
	switch k := key.(type) {
	case nil:
	case string:
		out["_key"] = clip(k)
	default:
		out["_key"] = text(k)
	}
	value, err := s.decode(ctx, r.Value)
	if err != nil {
		return nil, nil, err
	}
	switch v := value.(type) {
	case nil:
	case string:
		out["_value"] = clip(v)
	case map[string]any:
		leaves := map[string][]any{}
		flatten("", v, leaves, 0)
		for path, values := range leaves {
			var x any = values
			if len(values) == 1 {
				x = values[0]
			}
			out[path], types[path] = text(x), typeName(values[0])
		}
	default:
		out["_value"] = text(v)
	}
	return out, types, nil
}

func clip(s string) string {
	if len(s) > maxValue {
		s = s[:maxValue]
	}
	return strings.ToValidUTF8(s, "")
}

func text(v any) string {
	if s, ok := v.(string); ok {
		return clip(s)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return clip(string(b))
}

func typeName(v any) string {
	switch v.(type) {
	case string:
		return "string"
	case bool:
		return "boolean"
	case nil:
		return "null"
	case []any, map[string]any:
		return "json"
	}
	return "number"
}

func flatten(prefix string, v any, out map[string][]any, depth int) {
	switch x := v.(type) {
	case map[string]any:
		if depth < maxDepth {
			for k, sub := range x {
				if prefix != "" {
					k = prefix + "." + k
				}
				flatten(k, sub, out, depth+1)
			}
			return
		}
	case []any:
		if depth < maxDepth {
			for _, sub := range x {
				flatten(prefix+"[]", sub, out, depth+1)
			}
			return
		}
	case nil:
		return
	}
	out[prefix] = append(out[prefix], v)
}

// ends are the oldest and newest records of each partition: the seed moves
// nothing, so that a sample is the same until the topic changes.
func ends(partitions []int32, start, end map[int32]int64, rows int64) (oldest, newest map[int32]span) {
	oldest, newest = map[int32]span{}, map[int32]span{}
	each := max(rows/int64(max(2*len(partitions), 1)), 1)
	for _, p := range partitions {
		head := min(start[p]+each, end[p])
		oldest[p] = span{start[p], head}
		newest[p] = span{max(end[p]-each, head), end[p]}
	}
	return oldest, newest
}

// columns are the fixed ones and the fields that the newest and oldest records
// show.
func (s *session) columns(ctx context.Context, t topic, start, end map[int32]int64) ([]connector.Column, error) {
	seen := map[string]string{}
	var err error
	if n := int64(s.set.schemaRecords); n > 0 {
		oldest, newest := ends(t.partitions, start, end, n)
		left := n + int64(2*len(t.partitions))
		add := func(r *kgo.Record) (bool, error) {
			_, types, err := s.row(ctx, r)
			for path, kind := range types {
				if len(seen) < maxColumns {
					seen[path] = kind
				}
			}
			left--
			return left > 0, err
		}
		if err = s.fetch(ctx, t.name, newest, add); err == nil && left > 0 {
			err = s.fetch(ctx, t.name, oldest, add)
		}
	}
	var out []connector.Column
	for _, n := range fixedColumns {
		kind := "string"
		if n == "_partition" || n == "_offset" {
			kind = "number"
		}
		out = append(out, connector.Column{Name: n, Type: kind, Nullable: true})
	}
	names := make([]string, 0, len(seen))
	for n := range seen {
		if !slices.Contains(fixedColumns, n) {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	for _, n := range names {
		out = append(out, connector.Column{Name: n, Type: seen[n], Nullable: true})
	}
	return out, err
}

// position is where a full read goes on: the next offset of every partition and
// the end that it reads up to.
type position struct {
	Next map[int32]int64 `json:"next"`
	End  map[int32]int64 `json:"end"`
}

// ReadTable implements connector.TableReader. A record whose value has fields
// that no column names keeps them in the column _value.
func (s *session) ReadTable(ctx context.Context, ref connector.Ref, plan connector.ReadPlan, emit func(connector.Row) error) (connector.ReadStats, error) {
	var stats connector.ReadStats
	name := ref.ID[strings.LastIndexByte(ref.ID, '/')+1:]
	if ref.ID != s.topicID(name) {
		return stats, connector.ErrNotFound
	}
	topics, err := s.listTopics(ctx, connector.Scope{})
	if err != nil {
		return stats, err
	}
	i := slices.IndexFunc(topics, func(t topic) bool { return t.name == name })
	if i < 0 {
		return stats, connector.ErrNotFound
	}
	t := topics[i]
	start, err := s.offsets(ctx, t, -2)
	if err != nil {
		return stats, err
	}
	end, err := s.offsets(ctx, t, -1)
	if err != nil {
		return stats, err
	}
	columns := plan.Columns
	if len(columns) == 0 {
		cols, err := s.columns(ctx, t, start, end)
		if err != nil {
			return stats, err
		}
		for _, c := range cols {
			columns = append(columns, c.Name)
		}
	}
	full := plan.Mode == "full"
	pos := position{Next: map[int32]int64{}, End: end}
	for _, p := range t.partitions {
		pos.Next[p] = start[p]
	}
	if full && plan.Since != "" {
		var old position
		if err := json.Unmarshal([]byte(plan.Since), &old); err != nil {
			return stats, errors.New("kafka: the position to resume from cannot be read")
		}
		for p, n := range old.Next {
			pos.Next[p] = max(n, start[p])
		}
		pos.End = old.End
	}
	bounded := false
	record := func(r *kgo.Record) (bool, error) {
		if plan.MaxRows > 0 && stats.Rows >= plan.MaxRows || plan.MaxBytes > 0 && stats.Bytes >= plan.MaxBytes {
			bounded = true
			return false, nil
		}
		values, _, err := s.row(ctx, r)
		if err != nil {
			return false, err
		}
		// Fields that the field list does not have stay readable.
		rest := map[string]string{}
		for path, v := range values {
			if !slices.Contains(columns, path) && !slices.Contains(fixedColumns, path) {
				rest[path] = v
			}
		}
		if len(rest) > 0 {
			values["_value"] = text(rest)
		}
		row := make([]*string, len(columns))
		for i, c := range columns {
			if v, ok := values[c]; ok {
				row[i] = &v
				stats.Bytes += int64(len(v))
			}
		}
		stats.Rows++
		pos.Next[r.Partition] = r.Offset + 1
		return true, emit(connector.Row{Number: stats.Rows, Values: row})
	}
	if full {
		stats.Method = "every partition from the oldest record, without a consumer group"
		spans := map[int32]span{}
		for _, p := range t.partitions {
			spans[p] = span{pos.Next[p], pos.End[p]}
		}
		if err := s.fetch(ctx, name, spans, record); err != nil {
			return stats, err
		}
		if stats.Complete = !bounded; bounded {
			b, err := json.Marshal(pos)
			if err != nil {
				return stats, errors.New("kafka: the position cannot be written")
			}
			stats.Resume = string(b)
		}
		return stats, nil
	}
	stats.Method = "the oldest and newest records of every partition, without a consumer group"
	rows := plan.MaxRows
	if rows <= 0 {
		rows = sampleRows
	}
	oldest, newest := ends(t.partitions, start, end, rows)
	for _, spans := range []map[int32]span{newest, oldest} {
		if err := s.fetch(ctx, name, spans, record); err != nil {
			return stats, err
		}
		if bounded {
			break
		}
	}
	var held int64
	for _, p := range t.partitions {
		held += max(end[p]-start[p], 0)
	}
	stats.Complete = !bounded && stats.Rows == held
	return stats, nil
}
