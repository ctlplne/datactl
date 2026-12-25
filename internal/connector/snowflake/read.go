package snowflake

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

const (
	defaultRows  = 1000
	defaultBytes = 8 << 20
	fullRows     = 1_000_000
	fullBytes    = 256 << 20
	// valueChars cuts a long value in the statement, so that it is not sent.
	valueChars = 65536
	// blockSampleAbove is the number of rows above which whole blocks are
	// sampled. A sample of a fixed number of rows would read the whole table.
	blockSampleAbove = 100_000
)

func revisionPart(rev, name string) string {
	for _, p := range strings.Split(rev, ";") {
		if v, ok := strings.CutPrefix(p, name+":"); ok {
			return v
		}
	}
	return ""
}

// selectColumn writes the expression of one column. Dates and times are turned
// into text by the server: the SQL API would send them as numbers.
func selectColumn(name, typ string, full bool) string {
	q := quote(name)
	t := strings.ToUpper(typ)
	switch {
	case strings.HasPrefix(t, "DATE"), strings.HasPrefix(t, "TIME"):
		return "TO_VARCHAR(" + q + ") AS " + q
	case !full && (strings.HasPrefix(t, "TEXT") || strings.HasPrefix(t, "VARCHAR")):
		return "LEFT(" + q + ", " + strconv.Itoa(valueChars) + ") AS " + q
	}
	return q
}

// sampleStatement builds the one statement that reads a table. Its text depends
// only on the plan, the columns and the size that the catalogue reported.
func sampleStatement(names []string, exprs []string, kind string, rows, limit int64, full bool, seed int64) (sql, method string) {
	sql = "SELECT " + strings.Join(exprs, ", ") + " FROM " + qualified(names...)
	switch {
	case full:
		return sql + " LIMIT " + strconv.FormatInt(limit, 10), "all rows up to the limit"
	case kind != "table":
		// SAMPLE on a view reads all of it first, and seeds are refused.
		return sql + " LIMIT " + strconv.FormatInt(limit, 10), "first rows (LIMIT)"
	case rows > blockSampleAbove:
		percent := math.Min(100, math.Max(0.000001, 100*float64(limit)*20/float64(rows)))
		p := strconv.FormatFloat(percent, 'f', 6, 64)
		sql += " SAMPLE SYSTEM (" + p + ")"
		if seed != 0 {
			sql += " SEED (" + strconv.FormatInt(seed&math.MaxInt32, 10) + ")"
		}
		return sql + " LIMIT " + strconv.FormatInt(limit, 10), "SAMPLE SYSTEM (" + p + ")"
	}
	return sql + " SAMPLE ROW (" + strconv.FormatInt(limit, 10) + " ROWS)", "SAMPLE ROW (" + strconv.FormatInt(limit, 10) + " ROWS)"
}

// ReadTable samples rows. Columns under a masking policy are not selected: what
// the policy returns says nothing about the data, and a masked column is never
// reported as clean.
func (s *session) ReadTable(ctx context.Context, ref connector.Ref, plan connector.ReadPlan, emit func(connector.Row) error) (connector.ReadStats, error) {
	names := pathNames(ref.Path)
	id, ok := strings.CutPrefix(ref.ID, s.id("table", ""))
	if _, err := strconv.ParseInt(id, 10, 64); !ok || err != nil || len(names) != 3 {
		return connector.ReadStats{}, fmt.Errorf("%w: not a table of this account", connector.ErrNotFound)
	}
	p, err := s.loadPolicies(ctx)
	if err != nil {
		return connector.ReadStats{}, err
	}
	types := map[string]string{}
	var all []string
	if err := s.all(ctx, statement{sql: qColumnsOfTable, args: []string{id}}, func(r row) error {
		types[r.str("column_name")] = r.str("data_type")
		all = append(all, r.str("column_name"))
		return nil
	}); err != nil {
		return connector.ReadStats{}, err
	}
	want := plan.Columns
	if len(want) == 0 {
		want = all
	}
	full := plan.Mode == "full"
	var exprs []string
	var at []int // position in want of each selected column
	var masked, binary, gone []string
	for i, c := range want {
		t, known := types[c]
		switch {
		case !known:
			gone = append(gone, c)
		case p.known && p.mask(names[0], names[1], names[2], c) != "":
			masked = append(masked, c)
		case strings.HasPrefix(strings.ToUpper(t), "BINARY"):
			binary = append(binary, c)
		default:
			exprs, at = append(exprs, selectColumn(c, t, full)), append(at, i)
		}
	}
	var notes []string
	for _, n := range []struct {
		what string
		cols []string
	}{{"masked by a policy and not read", masked}, {"binary and not read", binary}, {"no longer in the catalogue", gone}} {
		if len(n.cols) > 0 {
			notes = append(notes, "columns "+n.what+": "+strings.Join(n.cols, ", "))
		}
	}
	stats := connector.ReadStats{Method: "none"}
	if len(exprs) == 0 {
		if len(all) == 0 {
			return stats, fmt.Errorf("%w: the catalogue lists no columns for this table", connector.ErrNotFound)
		}
		stats.Note = strings.Join(notes, "; ")
		return stats, nil
	}
	limit, bytes := plan.MaxRows, plan.MaxBytes
	if limit <= 0 {
		limit = defaultRows
		if full {
			limit = fullRows
		}
	}
	if bytes <= 0 {
		bytes = defaultBytes
		if full {
			bytes = fullBytes
		}
	}
	rows, _ := strconv.ParseInt(revisionPart(ref.Revision, "rows"), 10, 64)
	kind := revisionPart(ref.Revision, "type")
	sql, method := sampleStatement(names, exprs, kind, rows, limit, full, plan.Seed)
	stats.Method = method
	var n, size int64
	stop := false
	res, err := s.run(ctx, statement{sql: sql, maxBytes: bytes}, func(r row) error {
		if stop || n >= limit || size >= bytes {
			stop = true
			return nil
		}
		out := connector.Row{Number: n + 1, Values: make([]*string, len(want))}
		for i, v := range r.vals {
			if i < len(at) && v != nil {
				out.Values[at[i]] = v
				size += int64(len(*v))
			}
		}
		n++
		return emit(out)
	})
	if err != nil {
		var refused *apiError
		if errors.As(err, &refused) && (refused.code == "002003" || refused.sqlState == "42S02") {
			err = fmt.Errorf("%w: the table does not exist or the role may not read it: %w", connector.ErrDenied, err)
		}
		return stats, err
	}
	stats.Rows, stats.Bytes = n, size
	switch {
	case !p.known:
		notes = append(notes, "the masking and row access policies cannot be read, so values may be masked and rows hidden")
	case p.rowAccess[key(names[0], names[1], names[2])] != "":
		notes = append(notes, "a row access policy decides which rows this role sees")
	}
	// Everything was read only when nothing could have been held back and the
	// statement was not a sample that stopped or skipped. A view is never
	// complete: its definition, and the policies of the tables beneath it, can
	// hide rows and values from this role.
	stats.Complete = p.known && p.rowAccess[key(names[0], names[1], names[2])] == "" && len(masked)+len(binary)+len(gone) == 0 &&
		!stop && !res.truncated && n < limit && !strings.HasPrefix(method, "SAMPLE SYSTEM") && (n > 0 || rows == 0) && kind == "table"
	stats.Note = strings.Join(notes, "; ")
	return stats, nil
}
