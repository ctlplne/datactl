package opensearch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/crypto"
)

// Bounds of reading documents.
const (
	pageSize      = 500
	sampleRows    = 1000
	maxSample     = 10000 // the result window of a search
	maxUnmapped   = 4 << 10
	maxValue      = 64 << 10
	keepAlive     = "5m"
	defaultSeed   = 1
	maxRowsInPage = pageSize
)

type hit struct {
	ID     string          `json:"_id"`
	Source map[string]any  `json:"_source"`
	Sort   json.RawMessage `json:"sort"`
}

type searchAnswer struct {
	PITID string `json:"pit_id"`
	Hits  struct {
		Hits []hit `json:"hits"`
	} `json:"hits"`
}

func (s *session) search(ctx context.Context, index string, body map[string]any) (*searchAnswer, error) {
	path := "/_search"
	if index != "" {
		path = "/" + url.PathEscape(index) + "/_search"
	}
	var out searchAnswer
	if err := s.c.do(ctx, http.MethodPost, path, nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// openPIT takes a point in time and returns how to close it.
func (s *session) openPIT(ctx context.Context, index string) (string, func(), error) {
	var out struct {
		ID    string `json:"id"`
		PITID string `json:"pit_id"`
	}
	path, closePath := "/"+url.PathEscape(index)+"/_search/point_in_time", "/_search/point_in_time"
	if s.elastic {
		path, closePath = "/"+url.PathEscape(index)+"/_pit", "/_pit"
	}
	if err := s.c.do(ctx, http.MethodPost, path, url.Values{"keep_alive": {keepAlive}}, nil, &out); err != nil {
		return "", nil, err
	}
	id := out.PITID
	if s.elastic {
		id = out.ID
	}
	if id == "" {
		return "", nil, errors.New("opensearch: the cluster returned no point in time")
	}
	return id, func() {
		body := map[string]any{"pit_id": []string{id}}
		if s.elastic {
			body = map[string]any{"id": id}
		}
		// It expires by itself; closing only frees it earlier.
		_ = s.c.do(context.WithoutCancel(ctx), http.MethodDelete, closePath, nil, body, nil)
	}, nil
}

// ReadTable implements connector.TableReader.
func (s *session) ReadTable(ctx context.Context, ref connector.Ref, plan connector.ReadPlan, emit func(connector.Row) error) (connector.ReadStats, error) {
	var stats connector.ReadStats
	name := ref.ID[strings.LastIndexByte(ref.ID, '/')+1:]
	if ref.ID != s.indexID(name) && ref.ID != s.streamID(name) {
		return stats, connector.ErrNotFound
	}
	m, err := s.readMapping(ctx, name)
	if err != nil {
		return stats, err
	}
	var columns []string
	for _, c := range m.columns() {
		columns = append(columns, c.Name)
	}
	if len(plan.Columns) > 0 {
		columns = plan.Columns
	}
	source := any(true)
	if !slices.Contains(columns, columnUnmapped) {
		include := slices.DeleteFunc(slices.Clone(columns), func(c string) bool { return c == columnID })
		source = map[string]any{"includes": include}
	}
	row := func(h hit) error {
		values := rowOf(h, columns, m)
		for _, v := range values {
			if v != nil {
				stats.Bytes += int64(len(*v))
			}
		}
		stats.Rows++
		return emit(connector.Row{Number: stats.Rows, Values: values})
	}
	full := func() bool {
		return plan.MaxRows > 0 && stats.Rows >= plan.MaxRows || plan.MaxBytes > 0 && stats.Bytes >= plan.MaxBytes
	}
	if plan.Mode != "full" {
		n := plan.MaxRows
		if n <= 0 {
			n = sampleRows
		}
		n = min(n, maxSample)
		seed := plan.Seed
		if seed == 0 {
			seed = defaultSeed
		}
		a, err := s.search(ctx, name, map[string]any{"size": n, "_source": source, "track_total_hits": false,
			"query": map[string]any{"function_score": map[string]any{"random_score": map[string]any{"seed": seed, "field": "_seq_no"}, "boost_mode": "replace"}}})
		if err != nil {
			return stats, err
		}
		for _, h := range a.Hits.Hits {
			if full() {
				break
			}
			if err := row(h); err != nil {
				return stats, err
			}
		}
		stats.Method = "random sample with a fixed seed"
		stats.Complete = int64(len(a.Hits.Hits)) < n && stats.Rows == int64(len(a.Hits.Hits))
		return stats, nil
	}
	pit, done, err := s.openPIT(ctx, name)
	if err != nil {
		return stats, fmt.Errorf("open a point in time: %w", err)
	}
	defer done()
	stats.Method = "point in time and search_after"
	order := []any{map[string]any{"_shard_doc": "asc"}}
	var after json.RawMessage
	for {
		body := map[string]any{"size": maxRowsInPage, "_source": source, "track_total_hits": false,
			"pit": map[string]any{"id": pit, "keep_alive": keepAlive}, "sort": order}
		if after != nil {
			body["search_after"] = after
		}
		a, err := s.search(ctx, "", body)
		// OpenSearch knows _shard_doc from 3.3 on.
		if status(err) == http.StatusBadRequest && !s.elastic && after == nil && len(order) == 1 {
			order = []any{map[string]any{"_seq_no": "asc"}, map[string]any{"_id": "asc"}}
			continue
		}
		if err != nil {
			return stats, err
		}
		if a.PITID != "" {
			pit = a.PITID
		}
		if len(a.Hits.Hits) == 0 {
			stats.Complete = true
			return stats, nil
		}
		for _, h := range a.Hits.Hits {
			if full() {
				return stats, nil
			}
			if err := row(h); err != nil {
				return stats, err
			}
		}
		next := a.Hits.Hits[len(a.Hits.Hits)-1].Sort
		if len(next) == 0 || string(next) == string(after) {
			return stats, errors.New("opensearch: the pages of the search do not advance")
		}
		after = next
	}
}

// flatten collects the leaves of a document under their field paths. An array
// puts all of its values under one path.
func flatten(prefix string, v any, out map[string]any, depth int) {
	switch x := v.(type) {
	case map[string]any:
		if depth <= maxDepth {
			for k, sub := range x {
				flatten(join(prefix, k), sub, out, depth+1)
			}
			return
		}
	case []any:
		if depth <= maxDepth {
			for _, sub := range x {
				flatten(prefix, sub, out, depth+1)
			}
			return
		}
	case nil:
		return
	}
	switch old := out[prefix].(type) {
	case nil:
		out[prefix] = v
	case many:
		out[prefix] = append(old, v)
	default:
		out[prefix] = many{old, v}
	}
}

type many []any

func join(prefix, k string) string {
	if prefix == "" {
		return k
	}
	return prefix + "." + k
}

func text(v any) string {
	var out string
	switch x := v.(type) {
	case string:
		out = x
	case json.Number:
		out = x.String()
	case bool:
		out = strconv.FormatBool(x)
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return ""
		}
		out = string(b)
	}
	if len(out) > maxValue {
		out = strings.ToValidUTF8(out[:maxValue], "")
	}
	return out
}

// Field types whose values are not text.
var opaqueTypes = []string{"binary", "dense_vector", "sparse_vector", "knn_vector", "rank_vectors"}

func rowOf(h hit, columns []string, m *mapping) []*string {
	leaves := map[string]any{}
	flatten("", h.Source, leaves, 0)
	out := make([]*string, len(columns))
	for i, c := range columns {
		var v string
		switch c {
		case columnID:
			v = h.ID
		case columnUnmapped:
			// What no column covers: a leaf whose path, or a path above it, the
			// mapping does not name.
			rest := map[string]any{}
			for path, leaf := range leaves {
				if !named(m, path) {
					rest[path] = leaf
				}
			}
			if len(rest) == 0 {
				continue
			}
			v = text(rest)
			if len(v) > maxUnmapped {
				v = strings.ToValidUTF8(v[:maxUnmapped], "")
			}
		default:
			if slices.Contains(opaqueTypes, m.types[c]) {
				continue
			}
			leaf, ok := leaves[c]
			if !ok {
				// A field of type flattened or flat_object holds an object.
				under := map[string]any{}
				for path, x := range leaves {
					if strings.HasPrefix(path, c+".") {
						under[path[len(c)+1:]] = x
					}
				}
				if len(under) == 0 {
					continue
				}
				leaf = under
			}
			v = text(leaf)
		}
		out[i] = &v
	}
	return out
}

func named(m *mapping, path string) bool {
	for {
		if _, ok := m.types[path]; ok {
			return true
		}
		i := strings.LastIndexByte(path, '.')
		if i < 0 {
			return false
		}
		path = path[:i]
	}
}

// digest is a stable short name for a set of values.
func digest(parts ...string) string {
	return strings.TrimPrefix(crypto.Digest([]byte(strings.Join(parts, "\x00"))), "sha256:")[:32]
}

// glob matches a pattern in which * stands for any text.
func glob(pattern, name string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == name
	}
	if !strings.HasPrefix(name, parts[0]) {
		return false
	}
	name = name[len(parts[0]):]
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(name, p)
		if i < 0 {
			return false
		}
		name = name[i+len(p):]
	}
	return strings.HasSuffix(name, parts[len(parts)-1])
}
