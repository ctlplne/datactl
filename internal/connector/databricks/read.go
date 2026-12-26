package databricks

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

const (
	defaultRows  = 1000
	defaultBytes = 8 << 20
	maxBytes     = 25 << 20 // of one inline result
	fullRows     = 1_000_000
	valueChars   = 65536
	objectBytes  = 64 << 20
)

// names takes the parts of an ID apart again.
func (s *session) names(kind, id string) ([]string, bool) {
	rest, ok := strings.CutPrefix(id, s.id(kind)+"/")
	if !ok {
		return nil, false
	}
	parts := strings.Split(rest, "/")
	for i, p := range parts {
		n, err := url.PathUnescape(p)
		if err != nil || n == "" || n == "." || n == ".." || strings.Contains(n, "/") {
			return nil, false
		}
		parts[i] = n
	}
	return parts, true
}

func selectColumn(name, typ string) string {
	q := quote(name)
	switch t := strings.ToLower(typ); {
	case strings.HasPrefix(t, "struct"), strings.HasPrefix(t, "array"), strings.HasPrefix(t, "map"):
		return "to_json(" + q + ") AS " + q
	case strings.HasPrefix(t, "string"), strings.HasPrefix(t, "varchar"):
		return "left(" + q + ", " + strconv.Itoa(valueChars) + ") AS " + q
	}
	return q
}

// ReadTable reads the first rows of a table. Its description and policies are
// asked for again at the time of reading, and masked columns are not selected:
// what a mask returns says nothing about the data.
func (s *session) ReadTable(ctx context.Context, ref connector.Ref, plan connector.ReadPlan, emit func(connector.Row) error) (connector.ReadStats, error) {
	stats := connector.ReadStats{Method: "none"}
	n, ok := s.names("table", ref.ID)
	if !ok || len(n) != 3 {
		return stats, fmt.Errorf("%w: not a table of this workspace", connector.ErrNotFound)
	}
	var t table
	if err := s.c.get(ctx, uc+"tables/"+escapePath(strings.Join(n, ".")), nil, &t); err != nil {
		return stats, err
	}
	me, err := s.me(ctx)
	if err != nil {
		return stats, err
	}
	pol, err := s.policies(ctx, "table", n...)
	if err != nil {
		return stats, err
	}
	o := s.tableObject(catalog{Name: n[0]}, "", n, t, pol, me)
	if o.State != connector.StatePresent {
		return stats, fmt.Errorf("%w: %s", connector.ErrDenied, o.StateNote)
	}
	columns := map[string]connector.Column{}
	var all []string
	for _, c := range o.Columns {
		columns[c.Name] = c
		all = append(all, c.Name)
	}
	want := plan.Columns
	if len(want) == 0 {
		want = all
	}
	var exprs []string
	var at []int
	var masked, binary, gone []string
	for i, w := range want {
		c, known := columns[w]
		switch {
		case !known:
			gone = append(gone, w)
		case c.Masked != "":
			masked = append(masked, w)
		case strings.HasPrefix(strings.ToLower(c.Type), "binary"):
			binary = append(binary, w)
		default:
			exprs, at = append(exprs, selectColumn(w, c.Type)), append(at, i)
		}
	}
	var notes []string
	for _, x := range []struct {
		what string
		cols []string
	}{{"masked and not read", masked}, {"binary and not read", binary}, {"no longer there", gone}} {
		if len(x.cols) > 0 {
			notes = append(notes, "columns "+x.what+": "+strings.Join(x.cols, ", "))
		}
	}
	if len(exprs) == 0 {
		if len(all) == 0 {
			return stats, fmt.Errorf("%w: the table lists no columns", connector.ErrNotFound)
		}
		stats.Note = strings.Join(notes, "; ")
		return stats, nil
	}
	full := plan.Mode == "full"
	limit, size := plan.MaxRows, plan.MaxBytes
	if limit <= 0 {
		limit = defaultRows
		if full {
			limit = fullRows
		}
	}
	if size <= 0 {
		size = defaultBytes
	}
	size = min(size, maxBytes)
	stats.Method = "first rows (LIMIT)"
	if full {
		stats.Method = "all rows up to the limit"
	}
	var rows, got int64
	stop := false
	truncated, err := s.c.run(ctx, statement{sql: "SELECT " + strings.Join(exprs, ", ") + " FROM " + qualified(n...) + " LIMIT " + strconv.FormatInt(limit, 10), rows: limit, maxBytes: size}, func(r []*string) error {
		if stop || rows >= limit || got >= size {
			stop = true
			return nil
		}
		out := connector.Row{Number: rows + 1, Values: make([]*string, len(want))}
		for i, v := range r {
			if i < len(at) && v != nil {
				out.Values[at[i]] = v
				got += int64(len(*v))
			}
		}
		rows++
		return emit(out)
	})
	if err != nil {
		return stats, err
	}
	stats.Rows, stats.Bytes = rows, got
	// "unknown" as well: then the policies could not be listed.
	hidden := o.Protection["row_level_security"] != ""
	if hidden {
		notes = append(notes, "a row filter decides, or may decide, which rows this identity sees")
	}
	// A view is never complete: what is beneath it can hide rows and values.
	stats.Complete = !hidden && len(masked)+len(binary)+len(gone) == 0 && !stop && !truncated && rows < limit && rows > 0 && o.Kind == "table"
	stats.Note = strings.Join(notes, "; ")
	return stats, nil
}

type limited struct {
	io.Reader
	io.Closer
}

// OpenObject reads the start of a file of a volume, if it has not changed since
// it was listed.
func (s *session) OpenObject(ctx context.Context, ref connector.Ref, plan connector.ReadPlan) (io.ReadCloser, connector.ObjectVersion, error) {
	var v connector.ObjectVersion
	n, ok := s.names("file", ref.ID)
	if !ok || len(n) < 4 {
		return nil, v, fmt.Errorf("%w: not a file of this workspace", connector.ErrNotFound)
	}
	most := plan.MaxBytes
	if most <= 0 || most > objectBytes {
		most = objectBytes
	}
	header := http.Header{"Range": {"bytes=0-" + strconv.FormatInt(most-1, 10)}}
	var modified, size int64
	for _, p := range strings.Split(ref.Revision, ";") {
		if x, ok := strings.CutPrefix(p, "modified:"); ok {
			modified, _ = strconv.ParseInt(x, 10, 64)
		}
		if x, ok := strings.CutPrefix(p, "size:"); ok {
			size, _ = strconv.ParseInt(x, 10, 64)
		}
	}
	if modified > 0 {
		// The header holds whole seconds, so the time is rounded up.
		header.Set("If-Unmodified-Since", time.UnixMilli(modified+999).UTC().Format(http.TimeFormat))
	}
	if size == 0 && ref.Revision != "" {
		// A range of an empty file cannot be asked for.
		header.Del("Range")
	}
	resp, err := s.c.send(ctx, http.MethodGet, "/api/2.0/fs/files"+escapePath("/Volumes/"+strings.Join(n, "/")), nil, nil, header) //nolint:bodyclose // the caller closes the reader that wraps it
	if err != nil {
		var refused *apiError
		if errors.As(err, &refused) && refused.status == http.StatusPreconditionFailed {
			err = fmt.Errorf("%w: the file changed since it was listed", connector.ErrNotFound)
		}
		return nil, v, err
	}
	v = connector.ObjectVersion{Revision: ref.Revision, Size: size, MediaType: resp.Header.Get("Content-Type")}
	return limited{io.LimitReader(resp.Body, most), resp.Body}, v, nil
}
