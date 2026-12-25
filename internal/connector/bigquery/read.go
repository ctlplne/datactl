package bigquery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/ids"
)

const (
	defaultRows  = 1000
	defaultBytes = 8 << 20
	fullRows     = 1_000_000
	fullBytes    = 256 << 20
	pageRows     = 1000
)

type cell struct {
	V json.RawMessage `json:"v"`
}

type dataRow struct {
	F []cell `json:"f"`
}

// value turns the {"f":[{"v":...}]} form into plain JSON values, so that
// records and arrays reach the classifier with the names of their fields.
func value(f field, raw json.RawMessage, depth int) (any, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, true
	}
	if depth > 15 {
		return nil, false
	}
	if f.Mode == "REPEATED" {
		var items []cell
		if json.Unmarshal(raw, &items) != nil {
			return nil, false
		}
		one := f
		one.Mode = ""
		out := make([]any, 0, len(items))
		for _, it := range items {
			v, ok := value(one, it.V, depth+1)
			if !ok {
				return nil, false
			}
			out = append(out, v)
		}
		return out, true
	}
	if f.Type == "RECORD" || f.Type == "STRUCT" {
		var r dataRow
		if json.Unmarshal(raw, &r) != nil || len(r.F) != len(f.Fields) {
			return nil, false
		}
		out := map[string]any{}
		for i, c := range f.Fields {
			v, ok := value(c, r.F[i].V, depth+1)
			if !ok {
				return nil, false
			}
			out[c.Name] = v
		}
		return out, true
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return nil, false
	}
	switch f.Type {
	case "TIMESTAMP":
		// Seconds since 1970 as a number (tabledata/list).
		if n, err := strconv.ParseFloat(s, 64); err == nil && math.Abs(n) < 1e11 {
			return time.UnixMicro(int64(n * 1e6)).UTC().Format(time.RFC3339Nano), true
		}
	case "JSON":
		if json.Valid([]byte(s)) {
			return json.RawMessage(s), true
		}
	}
	return s, true
}

func text(f field, raw json.RawMessage) (*string, bool) {
	v, ok := value(f, raw, 0)
	if !ok || v == nil {
		return nil, ok
	}
	if s, is := v.(string); is {
		return &s, true
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, false
	}
	s := string(b)
	return &s, true
}

// quote writes a name as a quoted identifier of GoogleSQL: in backticks, with
// backslash and backtick escaped.
func quote(name string) string {
	return "`" + strings.ReplaceAll(strings.ReplaceAll(name, `\`, `\\`), "`", "\\`") + "`"
}

// rowPolicies lists the row access policies of a table.
func (s *session) rowPolicies(ctx context.Context, d, t string) ([]string, error) {
	var out []string
	err := pages(func(token string) (string, error) {
		q := url.Values{}
		if token != "" {
			q.Set("pageToken", token)
		}
		var page struct {
			Policies []struct {
				Ref struct {
					PolicyID string `json:"policyId"`
				} `json:"rowAccessPolicyReference"`
			} `json:"rowAccessPolicies"`
			Next string `json:"nextPageToken"`
		}
		if err := s.get(ctx, s.tablePath(d, t)+"/rowAccessPolicies", q, &page); err != nil {
			return "", err
		}
		for _, p := range page.Policies {
			out = append(out, p.Ref.PolicyID)
		}
		return page.Next, nil
	})
	return out, err
}

type reading struct {
	want   []string
	fields []field // the fields that were asked for, in the order of the answer
	at     []int   // position in want of each
	limit  int64
	bytes  int64
	stats  connector.ReadStats
	stop   bool
	broken int
	emit   func(connector.Row) error
}

func (r *reading) row(d dataRow) error {
	if r.stop || r.stats.Rows >= r.limit || r.stats.Bytes >= r.bytes {
		r.stop = true
		return nil
	}
	if len(d.F) != len(r.fields) {
		return errors.New("bigquery: a row does not match the schema of the table")
	}
	out := connector.Row{Number: r.stats.Rows + 1, Values: make([]*string, len(r.want))}
	for i, f := range r.fields {
		v, ok := text(f, d.F[i].V)
		if !ok {
			r.broken++
			continue
		}
		if v != nil {
			r.stats.Bytes += int64(len(*v))
		}
		out.Values[r.at[i]] = v
	}
	r.stats.Rows++
	return r.emit(out)
}

// ReadTable samples rows. A table and a snapshot are listed with
// tabledata.list, which runs no query. Columns with policy tags are not asked
// for: datactl cannot tell whether it would see them, or a masked form of them.
func (s *session) ReadTable(ctx context.Context, ref connector.Ref, plan connector.ReadPlan, emit func(connector.Row) error) (connector.ReadStats, error) {
	names := pathNames(ref.Path)
	if len(names) != 2 || ref.ID != s.tableID(names[0], names[1]) {
		return connector.ReadStats{}, fmt.Errorf("%w: not a table of this project", connector.ErrNotFound)
	}
	t, err := s.table(ctx, names[0], names[1])
	if err != nil {
		return connector.ReadStats{}, err
	}
	want := plan.Columns
	if len(want) == 0 {
		for _, f := range t.Schema.Fields {
			want = append(want, f.Name)
		}
	}
	full := plan.Mode == "full"
	r := &reading{want: want, limit: plan.MaxRows, bytes: plan.MaxBytes, emit: emit, stats: connector.ReadStats{Method: "none"}}
	if r.limit <= 0 {
		r.limit = defaultRows
		if full {
			r.limit = fullRows
		}
	}
	if r.bytes <= 0 {
		r.bytes = defaultBytes
		if full {
			r.bytes = fullBytes
		}
	}
	var tagged, gone []string
	for i, c := range want {
		found := false
		for _, f := range t.Schema.Fields {
			if f.Name != c {
				continue
			}
			found = true
			if f.tagged(0) != "" {
				tagged = append(tagged, c)
			} else {
				r.fields, r.at = append(r.fields, f), append(r.at, i)
			}
		}
		if !found {
			gone = append(gone, c)
		}
	}
	var notes []string
	if len(tagged) > 0 {
		notes = append(notes, "columns with a policy tag were not read: "+strings.Join(tagged, ", "))
	}
	if len(gone) > 0 {
		notes = append(notes, "columns no longer in the table: "+strings.Join(gone, ", "))
	}
	policies, perr := s.rowPolicies(ctx, names[0], names[1])
	switch {
	case errors.Is(perr, connector.ErrDenied):
		notes = append(notes, "the row access policies cannot be read, so rows may be hidden")
	case perr != nil:
		return r.stats, perr
	case len(policies) > 0:
		notes = append(notes, "a row access policy decides which rows are returned")
	}
	if len(r.fields) == 0 {
		r.stats.Note = strings.Join(notes, "; ")
		return r.stats, nil
	}
	var sampled bool
	switch t.Type {
	case "TABLE", "SNAPSHOT":
		sampled, err = s.listRows(ctx, names[0], names[1], t, full, plan.Seed, r)
	case "VIEW", "MATERIALIZED_VIEW", "EXTERNAL":
		if !s.set.queryViews {
			return r.stats, fmt.Errorf("%w: this kind of table is read only with a query; set query_views", errUnsupported)
		}
		err = s.queryRows(ctx, names[0], names[1], r)
		sampled = true
	default:
		return r.stats, fmt.Errorf("%w: a type of table that this connector does not know", errUnsupported)
	}
	if err != nil {
		return r.stats, err
	}
	if r.broken > 0 {
		notes = append(notes, strconv.Itoa(r.broken)+" values did not match the schema and were not read")
	}
	r.stats.Complete = !sampled && !r.stop && perr == nil && len(policies) == 0 && len(tagged)+len(gone) == 0 && r.broken == 0 &&
		(t.Type == "TABLE" || t.Type == "SNAPSHOT")
	r.stats.Note = strings.Join(notes, "; ")
	return r.stats, nil
}

// errUnsupported marks a table that the connector cannot read as configured.
var errUnsupported = errors.New("bigquery: not supported")

// listRows pages through tabledata.list. It reports whether rows were left out.
func (s *session) listRows(ctx context.Context, d, name string, t tableJSON, full bool, seed int64, r *reading) (bool, error) {
	var selected []string
	for _, f := range r.fields {
		selected = append(selected, f.Name)
	}
	start := int64(0)
	// A sample begins at a place that the seed decides, so that it is not
	// always the first rows.
	if rows := number(t.NumRows); !full && rows > r.limit {
		start = (seed & math.MaxInt64) % (rows - r.limit + 1)
	}
	token, got := "", int64(0)
	for range maxPages {
		q := url.Values{"maxResults": {strconv.FormatInt(min(pageRows, r.limit-got), 10)}, "selectedFields": {strings.Join(selected, ",")}}
		if token != "" {
			q.Set("pageToken", token)
		} else if start > 0 {
			q.Set("startIndex", strconv.FormatInt(start, 10))
		}
		var page struct {
			TotalRows string    `json:"totalRows"`
			PageToken string    `json:"pageToken"`
			Rows      []dataRow `json:"rows"`
		}
		if err := s.get(ctx, s.tablePath(d, name)+"/data", q, &page); err != nil {
			return false, err
		}
		r.stats.Method = "tabledata.list"
		for _, row := range page.Rows {
			if err := r.row(row); err != nil {
				return false, err
			}
		}
		got += int64(len(page.Rows))
		if page.PageToken == "" {
			return start > 0 || got < number(page.TotalRows), nil
		}
		if got >= r.limit || r.stop || page.PageToken == token {
			return true, nil
		}
		token = page.PageToken
	}
	return true, nil
}

type queryAnswer struct {
	JobComplete bool `json:"jobComplete"`
	Job         struct {
		ID       string `json:"jobId"`
		Location string `json:"location"`
	} `json:"jobReference"`
	PageToken string    `json:"pageToken"`
	Rows      []dataRow `json:"rows"`
}

// query runs one query with a cap on the bytes it may bill and hands over the
// rows of all its pages until each returns false.
func (s *session) query(ctx context.Context, sql, location string, params []string, dryRun bool, each func(dataRow) (bool, error)) error {
	body := map[string]any{"query": sql, "useLegacySql": false, "maximumBytesBilled": strconv.FormatInt(s.set.maxBilled, 10),
		"timeoutMs": 30000, "jobTimeoutMs": strconv.Itoa(defaultTimeoutSec * 1000), "requestId": ids.New().String(), "labels": map[string]string{"datactl": "scan"}}
	if location != "" {
		body["location"] = location
	}
	if dryRun {
		body["dryRun"] = true
	}
	if len(params) > 0 {
		var ps []any
		for _, p := range params {
			ps = append(ps, map[string]any{"parameterType": map[string]string{"type": "STRING"}, "parameterValue": map[string]string{"value": p}})
		}
		body["parameterMode"], body["queryParameters"] = "POSITIONAL", ps
	}
	var a queryAnswer
	if err := s.do(ctx, call{method: http.MethodPost, base: s.set.api, path: s.projectPath() + "/queries", body: body}, &a); err != nil || dryRun {
		return err
	}
	ctx, stop := context.WithTimeout(ctx, (defaultTimeoutSec+30)*time.Second)
	defer stop()
	job := a.Job
	token := ""
	for n := range maxPages {
		if a.JobComplete {
			for _, row := range a.Rows {
				more, err := each(row)
				if err != nil || !more {
					return err
				}
			}
			if a.PageToken == "" || a.PageToken == token {
				return nil
			}
			token = a.PageToken
		} else if n > 200 {
			break
		}
		if job.ID == "" {
			return errors.New("bigquery: a query has no job to ask for its result")
		}
		q := url.Values{"timeoutMs": {"10000"}}
		if job.Location != "" {
			q.Set("location", job.Location)
		}
		if token != "" {
			q.Set("pageToken", token)
		}
		a = queryAnswer{}
		if err := s.get(ctx, s.projectPath()+"/queries/"+url.PathEscape(job.ID), q, &a); err != nil {
			return err
		}
	}
	return fmt.Errorf("%w: a query did not finish", context.DeadlineExceeded)
}

// queryRows samples what cannot be listed. LIMIT does not lower the bytes
// billed, so maximumBytesBilled is what bounds the cost.
func (s *session) queryRows(ctx context.Context, d, name string, r *reading) error {
	cols := make([]string, len(r.fields))
	for i, f := range r.fields {
		cols[i] = quote(f.Name)
	}
	sql := "SELECT " + strings.Join(cols, ", ") + " FROM " + quote(s.set.project) + "." + quote(d) + "." + quote(name) + " LIMIT " + strconv.FormatInt(r.limit, 10)
	r.stats.Method = "query with LIMIT"
	return s.query(ctx, sql, "", nil, false, func(row dataRow) (bool, error) {
		return !r.stop, r.row(row)
	})
}
