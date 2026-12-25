package redshift

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

const (
	defaultRows  = 1000
	defaultBytes = 8 << 20
	fullRows     = 100_000
	fullBytes    = 64 << 20
)

// ReadTable reads the first rows of a table with a LIMIT, which lets Redshift
// stop early. It has no sampling clause, and a random order would read the
// whole table. Masked columns are not selected.
func (s *session) ReadTable(ctx context.Context, ref connector.Ref, plan connector.ReadPlan, emit func(connector.Row) error) (connector.ReadStats, error) {
	names := pathNames(ref.Path)
	if len(names) != 3 || names[0] != s.set.database || !strings.HasPrefix(ref.ID, "redshift://"+s.set.target+"/") {
		return connector.ReadStats{}, fmt.Errorf("%w: not a table of this database", connector.ErrNotFound)
	}
	schema, table := names[1], names[2]
	p, err := s.loadPolicies(ctx)
	if err != nil {
		return connector.ReadStats{}, err
	}
	types := map[string]string{}
	var all []string
	if err := each(ctx, s.scan, qColumnsOfTable, []string{schema, table}, func(v record) {
		types[v["column_name"]] = v["data_type"]
		all = append(all, v["column_name"])
	}); err != nil {
		return connector.ReadStats{}, err
	}
	want := plan.Columns
	if len(want) == 0 {
		want = all
	}
	var exprs, masked, skipped []string
	var at []int
	for i, c := range want {
		t, known := types[c]
		if !known && len(all) > 0 {
			skipped = append(skipped, c)
			continue
		}
		switch t = strings.ToLower(t); {
		case p.known && p.masks[key(schema, table)][c] != "":
			masked = append(masked, c)
		case strings.HasPrefix(t, "varbyte") || strings.HasPrefix(t, "binary"):
			skipped = append(skipped, c)
		default:
			exprs, at = append(exprs, quote(c)), append(at, i)
		}
	}
	var notes []string
	if len(masked) > 0 {
		notes = append(notes, "columns masked by a policy and not read: "+strings.Join(masked, ", "))
	}
	if len(skipped) > 0 {
		notes = append(notes, "columns not read: "+strings.Join(skipped, ", "))
	}
	stats := connector.ReadStats{Method: "none"}
	if len(exprs) == 0 {
		stats.Note = strings.Join(notes, "; ")
		return stats, nil
	}
	limit, bytes := plan.MaxRows, plan.MaxBytes
	if limit <= 0 {
		limit = defaultRows
		if plan.Mode == "full" {
			limit = fullRows
		}
	}
	limit = min(limit, fullRows)
	if bytes <= 0 {
		bytes = defaultBytes
		if plan.Mode == "full" {
			bytes = fullBytes
		}
	}
	stats.Method = "LIMIT " + strconv.FormatInt(limit, 10)
	var n, size int64
	cut := false
	err = s.scan.query(ctx, "SELECT "+strings.Join(exprs, ", ")+" FROM "+qualified(schema, table)+" "+stats.Method, nil, func(_ record, values []*string) error {
		if cut || size >= bytes {
			cut = true
			return nil
		}
		row := connector.Row{Number: n + 1, Values: make([]*string, len(want))}
		for i, v := range values {
			if i < len(at) && v != nil {
				row.Values[at[i]] = v
				size += int64(len(*v))
			}
		}
		n++
		return emit(row)
	})
	if err != nil {
		return stats, err
	}
	stats.Rows, stats.Bytes = n, size
	kind := ""
	for _, part := range strings.Split(ref.Revision, ";") {
		if v, ok := strings.CutPrefix(part, "kind:"); ok {
			kind = v
		}
	}
	protected := p.on[key(schema, table)]
	switch {
	case protected:
		notes = append(notes, "row-level security decides which rows this user sees")
	case !p.known:
		notes = append(notes, "whether row-level security hides rows or a masking policy changes values is unknown")
	}
	stats.Complete = p.known && !protected && len(masked)+len(skipped) == 0 && !cut && n < limit && kind == "table"
	stats.Note = strings.Join(notes, "; ")
	return stats, nil
}
