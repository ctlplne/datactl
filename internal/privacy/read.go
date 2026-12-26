package privacy

// Reading a source for one person. Everything here works in memory: values are
// compared and shown, never stored.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/parse"
)

const (
	maxObjects = 2_000    // objects of one source that one search reads
	maxUnits   = 200_000  // rows or lines of one object
	maxBytes   = 16 << 20 // bytes of one file
	maxFound   = 500      // records of one source that a request can hold
	maxValue   = 16 << 10 // bytes of one value that is looked at
	maxShown   = 64       // fields of one record
)

// unit is one row of a table, one record of a file or one line of text.
type unit struct{ fields []field }

// object is what the inventory knows about something to read.
type object struct {
	id      ids.UUID
	ref     connector.Ref
	kind    string
	columns []connector.Column
}

// containers hold other objects and no records of their own.
var containers = []string{"database", "schema", "bucket", "folder", "dataset", "site", "drive", "container", "namespace", "server", "account", "share", "library", "mailbox", "project", "catalog"}

// objectsOf lists what in a source can hold identifiers. An object is left out
// only when its whole present content was inspected and held nothing personal
// and no column is named like an identifier. Sampled, unread and changed
// content is unknown and is read.
func objectsOf(ctx context.Context, tx db.Tx, source, only ids.UUID, must map[ids.UUID]bool) (out []object, unread int, more bool, err error) {
	rows, err := tx.Query(ctx, `SELECT o.id::text, o.provider_id, o.namespace, o.path, o.kind, o.columns, o.state,
		o.content_state = 'complete' AND o.content_revision = o.revision AND NOT EXISTS (SELECT 1 FROM findings f WHERE f.object_id = o.id AND f.class_id LIKE 'personal.%' AND f.status <> 'dismissed')
		FROM objects o WHERE o.source_id = $1 AND o.removed_at IS NULL AND ($2::uuid IS NULL OR o.id = $2) ORDER BY o.id LIMIT $3`, source.String(), nilText(only), 20_001)
	if err != nil {
		return nil, 0, false, err
	}
	defer rows.Close()
	seen := 0
	for rows.Next() {
		var o object
		var id, state string
		var columns []byte
		var empty bool
		if err := rows.Scan(&id, &o.ref.ID, &o.ref.Namespace, &o.ref.Path, &o.kind, &columns, &state, &empty); err != nil {
			return nil, 0, false, err
		}
		seen++
		if slices.Contains(containers, o.kind) {
			continue
		}
		if o.id, err = ids.ParseUUID(id); err != nil {
			return nil, 0, false, err
		}
		if len(columns) > 0 {
			if err := json.Unmarshal(columns, &o.columns); err != nil {
				return nil, 0, false, err
			}
		}
		if empty && !must[o.id] && only.IsNil() && !slices.ContainsFunc(o.columns, func(c connector.Column) bool { return role(c.Name) != "" }) {
			continue
		}
		if state != string(connector.StatePresent) {
			unread++
			continue
		}
		if len(out) == maxObjects {
			more = true
			continue
		}
		out = append(out, o)
	}
	return out, unread, more || seen > 20_000, rows.Err()
}

var errEnough = errors.New("privacy: enough")

// readObject gives every unit of an object to fn. complete is false when a part
// could not be read, so that nothing may be concluded from what was not seen.
func (s *Service) readObject(ctx context.Context, sess connector.Session, o object, fn func(u unit)) (complete bool, err error) {
	n := 0
	give := func(u unit) error {
		if n++; n > maxUnits {
			return errEnough
		}
		fn(u)
		return nil
	}
	clip := func(v string) string {
		if len(v) > maxValue {
			return strings.ToValidUTF8(v[:maxValue], "")
		}
		return v
	}
	if len(o.columns) > 0 {
		tr, ok := sess.(connector.TableReader)
		if !ok {
			return false, nil
		}
		names := make([]string, len(o.columns))
		for i, c := range o.columns {
			names[i] = c.Name
		}
		stats, err := tr.ReadTable(ctx, o.ref, connector.ReadPlan{Mode: "full", Columns: names}, func(r connector.Row) error {
			u := unit{}
			for i, v := range r.Values {
				if v != nil && i < len(names) {
					u.fields = append(u.fields, field{names[i], clip(*v)})
				}
			}
			return give(u)
		})
		switch {
		case errors.Is(err, errEnough):
			return false, nil
		case errors.Is(err, connector.ErrNotFound):
			return true, nil // gone: it holds nothing
		case err != nil:
			return false, err
		}
		return stats.Complete, nil
	}
	or, ok := sess.(connector.ObjectReader)
	if !ok {
		return false, nil
	}
	body, _, err := or.OpenObject(ctx, o.ref, connector.ReadPlan{Mode: "full", MaxBytes: maxBytes})
	switch {
	case errors.Is(err, connector.ErrNotFound):
		return true, nil
	case err != nil:
		return false, err
	}
	defer body.Close()
	counted := &counter{r: body}
	var record int64
	var open unit
	flush := func() error {
		if len(open.fields) == 0 {
			return nil
		}
		u := open
		open, record = unit{}, 0
		return give(u)
	}
	res, err := s.Exec.Parse(ctx, o.ref.Path, counted, s.Exec.Limits, func(seg parse.Segment) error {
		if seg.Kind == parse.KindHeader || seg.Text == "" {
			return nil
		}
		if seg.Record != 0 {
			if seg.Record != record {
				if err := flush(); err != nil {
					return err
				}
				record = seg.Record
			}
			if len(open.fields) < maxShown {
				open.fields = append(open.fields, field{seg.Field, clip(seg.Text)})
			}
			return nil
		}
		if err := flush(); err != nil {
			return err
		}
		if seg.Field != "" {
			return give(unit{[]field{{seg.Field, clip(seg.Text)}}})
		}
		for line := range strings.SplitSeq(seg.Text, "\n") {
			if line = strings.TrimSpace(line); line != "" {
				if err := give(unit{[]field{{"", clip(line)}}}); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err == nil {
		err = flush()
	}
	switch {
	case errors.Is(err, errEnough):
		return false, nil
	case err != nil:
		return false, err
	}
	return res.Status == parse.StatusComplete && counted.n < maxBytes, nil
}

type counter struct {
	r io.Reader
	n int64
}

func (c *counter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// print is the keyed hash of what makes a record this record: its identifiers
// and its keys when it has some, and everything it says when it has none.
func (p profile) print(u unit) []byte {
	var keyed, all []string
	for _, f := range u.fields {
		pair := f.Name + "\x1f" + f.Value
		all = append(all, pair)
		name := strings.ToLower(f.Name)
		if name == "id" || strings.HasSuffix(name, "_id") || role(f.Name) == "customer_number" {
			keyed = append(keyed, pair)
		}
	}
	if len(keyed) == 0 {
		keyed = all
	} else {
		for _, f := range u.fields {
			if r := role(f.Name); r != "" && r != "customer_number" {
				keyed = append(keyed, f.Name+"\x1f"+f.Value)
			}
		}
	}
	slices.Sort(keyed)
	return p.k.hash("record", strings.Join(slices.Compact(keyed), "\x1e"))
}
