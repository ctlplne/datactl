package databricks

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

const (
	cursorPrefix = "dbx1:"
	maxFiles     = 100000
	maxDepth     = 16
)

var errCursor = errors.New("databricks: unreadable discovery cursor; start a full listing")

// Estimate counts the schemas; anything finer needs the listings themselves.
func (s *session) Estimate(ctx context.Context, scope connector.Scope) (connector.Estimate, error) {
	cats, err := s.catalogs(ctx, scope)
	if err != nil {
		return connector.Estimate{}, err
	}
	n := 0
	for _, c := range cats {
		if c.Name == hive {
			continue
		}
		l, err := s.schemas(ctx, scope, c.Name)
		if err != nil && !errors.Is(err, connector.ErrDenied) {
			return connector.Estimate{}, err
		}
		n += len(l)
	}
	return connector.Estimate{Requests: int64(1 + len(cats) + 4*n)}, nil
}

// Discover lists the metastore, its catalogs and schemas in name order with
// what they hold, and then what is beside them. The cursor is the last schema
// that was listed whole.
func (s *session) Discover(ctx context.Context, scope connector.Scope, cur string, emit func(connector.Object) error, checkpoint func(string) error) error {
	after, ok := strings.CutPrefix(cur, cursorPrefix)
	if cur != "" && !ok {
		return errCursor
	}
	var afterCat, afterSchema string
	if after != "" {
		if afterCat, afterSchema, ok = strings.Cut(after, "/"); !ok {
			return errCursor
		}
	}
	m, err := s.metastore(ctx)
	if err != nil {
		return err
	}
	me, err := s.me(ctx)
	if err != nil {
		return err
	}
	root := s.id("metastore", m.ID)
	if cur == "" {
		if err := emit(connector.Object{Ref: connector.Ref{Account: s.set.host, ID: root, Path: ""}, Kind: "account", Name: "metastore " + m.Name, State: connector.StatePresent,
			Attributes: map[string]string{"cloud": m.Cloud, "region": m.Area}}); err != nil {
			return err
		}
	}
	send := func(o connector.Object) error {
		if ok, _ := scope.Match(o.Ref.Path); !ok && !scope.MayContain(o.Ref.Path) {
			return nil
		}
		return emit(o)
	}
	cats, err := s.catalogs(ctx, scope)
	if err != nil {
		return err
	}
	for _, c := range cats {
		if c.Name < afterCat {
			continue
		}
		co := connector.Object{Ref: s.ref(s.id("catalog", c.Name), c.Name), Parent: root, Kind: "database", Name: c.Name, Owner: c.Owner, State: connector.StatePresent,
			Attributes: map[string]string{"type": c.Type, "isolation_mode": c.Isolation}}
		if c.Name == hive {
			co.State, co.StateNote = connector.StateUnsupported, "the legacy Hive metastore: its tables and their table access control are not read, so what they hold and who reads it is unknown"
			if err := send(co); err != nil {
				return err
			}
			continue
		}
		schemas, err := s.schemas(ctx, scope, c.Name)
		if errors.Is(err, connector.ErrDenied) {
			co.State, co.StateNote = connector.StateDenied, "the schemas of this catalog may not be listed"
		} else if err != nil {
			return err
		}
		if c.Name != afterCat {
			if err := send(co); err != nil {
				return err
			}
		}
		for _, sc := range schemas {
			if c.Name == afterCat && sc.Name <= afterSchema {
				continue
			}
			if err := s.discoverSchema(ctx, c, sc, me, send); err != nil {
				return err
			}
			if err := checkpoint(cursorPrefix + c.Name + "/" + sc.Name); err != nil {
				return err
			}
		}
	}
	return s.discoverBeside(ctx, root, send)
}

func millis(ms int64) time.Time {
	if ms <= 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms).UTC()
}

func (s *session) discoverSchema(ctx context.Context, c catalog, sc schema, me []string, send func(connector.Object) error) error {
	names := func(n ...string) []string { return append([]string{c.Name, sc.Name}, n...) }
	so := connector.Object{Ref: s.ref(s.id("schema", names()...), names()...), Parent: s.id("catalog", c.Name), Kind: "schema", Name: sc.Name, Owner: sc.Owner,
		State: connector.StatePresent, Attributes: map[string]string{}}
	in, err := s.contents(ctx, c.Name, sc.Name)
	if err != nil {
		return err
	}
	if len(in.denied) > 0 {
		so.State, so.StateNote = connector.StateDenied, "not everything in this schema may be listed: "+strings.Join(in.denied, ", ")
	}
	if err := send(so); err != nil {
		return err
	}
	pol, err := s.policies(ctx, "schema", names()...)
	if err != nil {
		return err
	}
	for _, t := range in.tables {
		tp := pol
		// A table can have policies of its own besides those above it.
		if tableTypes[t.Type] != "view" {
			if tp, err = s.policies(ctx, "table", names(t.Name)...); err != nil {
				return err
			}
		}
		o := s.tableObject(c, so.Ref.ID, names(t.Name), t, tp, me)
		if err := send(o); err != nil {
			return err
		}
	}
	for _, v := range in.volumes {
		o := connector.Object{Ref: s.ref(s.id("volume", names(v.Name)...), names(v.Name)...), Parent: so.Ref.ID, Kind: "folder", Name: v.Name, Owner: v.Owner, State: connector.StatePresent,
			Attributes: map[string]string{"volume_type": v.Type, "location": v.Location}}
		if v.Browse {
			o.State, o.StateNote = connector.StateDenied, "this volume may be seen and not read"
			if err := send(o); err != nil {
				return err
			}
			continue
		}
		if err := s.discoverFiles(ctx, names(v.Name), o, send); err != nil {
			return err
		}
	}
	for _, group := range []struct {
		kind string
		l    []named
	}{{"function", in.functions}, {"model", in.models}} {
		for _, f := range group.l {
			if err := send(connector.Object{Ref: s.ref(s.id(group.kind, names(f.Name)...), names(f.Name)...), Parent: so.Ref.ID, Kind: group.kind, Name: f.Name, Owner: f.Owner,
				State: connector.StateUnsupported, StateNote: "listed for who may use it; its content is not read"}); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *session) tableObject(c catalog, parent string, names []string, t table, pol policies, me []string) connector.Object {
	kind, known := tableTypes[t.Type]
	o := connector.Object{Ref: s.ref(s.id("table", names...), names...), Parent: parent, Kind: kind, Name: t.Name, Owner: t.Owner, State: connector.StatePresent,
		Modified:   millis(t.Updated),
		Attributes: map[string]string{"table_type": t.Type, "table_id": t.ID, "comment": t.Comment, "location": t.Location}, Protection: map[string]string{}}
	switch {
	case !known:
		o.Kind, o.State, o.StateNote = "table", connector.StateUnsupported, "a kind of table that this connector does not know"
	case t.Browse:
		o.State, o.StateNote = connector.StateDenied, "this table may be seen and not read"
	case c.Type == "FOREIGN_CATALOG" || t.Type == "FOREIGN":
		o.State, o.StateNote = connector.StateUnsupported, "a foreign table: reading it would query another system"
	}
	slices.SortStableFunc(t.Columns, func(a, b struct {
		Name     string `json:"name"`
		Type     string `json:"type_text"`
		Nullable bool   `json:"nullable"`
		Comment  string `json:"comment"`
		Position int    `json:"position"`
		Mask     *struct {
			Function string `json:"function_name"`
		} `json:"mask"`
	}) int {
		return a.Position - b.Position
	})
	// A mask of a policy names columns by their tags, which are not read. When
	// it may apply to this identity, every column may come back changed.
	abac := pol.applies("POLICY_TYPE_COLUMN_MASK", me)
	for _, col := range t.Columns {
		x := connector.Column{Name: col.Name, Type: col.Type, Nullable: col.Nullable, Comment: col.Comment}
		switch {
		case col.Mask != nil:
			x.Masked = col.Mask.Function
		case abac != "":
			x.Masked = "policy " + abac
		}
		o.Columns = append(o.Columns, x)
	}
	if t.Filter != nil {
		o.Protection["row_level_security"] = "enabled"
		o.Protection["row_access_policy"] = t.Filter.Function
	}
	if l := pol.named("POLICY_TYPE_ROW_FILTER"); len(l) > 0 {
		o.Protection["row_level_security"] = "enabled"
		o.Protection["row_access_policy"] = strings.TrimPrefix(o.Protection["row_access_policy"]+", policy "+strings.Join(l, ", "), ", ")
	}
	if l := pol.named("POLICY_TYPE_DENY"); len(l) > 0 {
		o.Protection["deny_policy"] = strings.Join(l, ", ")
	}
	if !pol.known {
		o.Protection["policies"] = "unknown: attribute-based policies may not be listed"
		if o.Protection["row_level_security"] == "" {
			o.Protection["row_level_security"] = "unknown"
		}
	}
	if c.Isolation == "ISOLATED" {
		o.Protection["workspace_binding"] = "isolated"
	}
	o.Ref.Revision = "type:" + t.Type + ";updated:" + strconv.FormatInt(t.Updated, 10) + ";columns:" + strconv.Itoa(len(o.Columns))
	return o
}

type entry struct {
	Name      string `json:"name"`
	Path      string `json:"path"`
	Directory bool   `json:"is_directory"`
	Size      int64  `json:"file_size"`
	Modified  int64  `json:"last_modified"`
}

// discoverFiles lists a volume and what is in it, directory by directory.
func (s *session) discoverFiles(ctx context.Context, names []string, volume connector.Object, send func(connector.Object) error) error {
	root := "/Volumes/" + strings.Join(names, "/")
	var files []connector.Object
	queue, depth, seen := []string{root}, map[string]int{root: 0}, 0
	var trouble []string
	for len(queue) > 0 {
		dir := queue[0]
		queue = queue[1:]
		err := list(ctx, s.c, "/api/2.0/fs/directories"+escapePath(dir), nil, "contents", func(e entry) error {
			// An entry is believed only when it is directly below what was asked.
			p := strings.TrimSuffix(e.Path, "/")
			rest, ok := strings.CutPrefix(p, dir+"/")
			if !ok || rest == "" || rest == "." || rest == ".." || strings.Contains(rest, "/") {
				return errors.New("databricks: a directory lists something that is not in it")
			}
			if seen++; seen > maxFiles {
				return fmt.Errorf("%w: a volume has more than %d entries", connector.ErrIncomplete, maxFiles)
			}
			if e.Directory {
				if depth[dir] >= maxDepth {
					trouble = append(trouble, "directories deeper than "+strconv.Itoa(maxDepth)+" are not listed")
					return nil
				}
				depth[p] = depth[dir] + 1
				queue = append(queue, p)
				return nil
			}
			parts := append(slices.Clone(names), strings.Split(strings.TrimPrefix(p, root+"/"), "/")...)
			files = append(files, connector.Object{Ref: s.ref(s.id("file", parts...), parts...), Parent: volume.Ref.ID, Kind: "file", Name: rest,
				Size: e.Size, Modified: millis(e.Modified), State: connector.StatePresent})
			files[len(files)-1].Ref.Revision = "modified:" + strconv.FormatInt(e.Modified, 10) + ";size:" + strconv.FormatInt(e.Size, 10)
			return nil
		})
		switch {
		case errors.Is(err, connector.ErrDenied):
			trouble = append(trouble, "a directory may not be listed")
		case errors.Is(err, connector.ErrIncomplete):
			trouble = append(trouble, "it holds more than is listed at once")
			queue = nil
		case errors.Is(err, connector.ErrNotFound):
			if dir == root {
				trouble = append(trouble, "its directory was not found")
			} // otherwise removed while listing
		case err != nil:
			return err
		}
	}
	if len(trouble) > 0 {
		slices.Sort(trouble)
		volume.State, volume.StateNote = connector.StateUnreadable, strings.Join(slices.Compact(trouble), "; ")
	}
	if err := send(volume); err != nil {
		return err
	}
	for _, f := range files {
		if err := send(f); err != nil {
			return err
		}
	}
	return nil
}

// share is a Delta Sharing share with what it holds.
type share struct {
	Name    string `json:"name"`
	Owner   string `json:"owner"`
	Objects []struct {
		Name       string `json:"name"`
		Type       string `json:"data_object_type"`
		Partitions []any  `json:"partitions"`
	} `json:"objects"`
}

func (s *session) shares(ctx context.Context) ([]share, []string, error) {
	var names []string
	var out []share
	var unknown []string
	err := list(ctx, s.c, uc+"shares", paged(), "shares", func(n named) error { names = append(names, n.Name); return nil })
	if errors.Is(err, connector.ErrDenied) {
		return nil, []string{"shares may not be listed, so what is shared outside is unknown"}, nil
	}
	if err != nil {
		return nil, nil, err
	}
	slices.Sort(names)
	for _, n := range names {
		var sh share
		err := s.c.get(ctx, uc+"shares/"+escapePath(n), map[string][]string{"include_shared_data": {"true"}}, &sh)
		if errors.Is(err, connector.ErrDenied) {
			unknown = append(unknown, "what the share "+n+" holds may not be read")
		} else if err != nil {
			return nil, nil, err
		}
		sh.Name = n
		out = append(out, sh)
	}
	return out, unknown, nil
}

// discoverBeside lists external locations, storage credentials by name, shares.
func (s *session) discoverBeside(ctx context.Context, root string, send func(connector.Object) error) error {
	simple := func(kind, path, field string, q map[string][]string, attrs func(named) map[string]string) error {
		var out []named
		err := list(ctx, s.c, uc+path, q, field, func(n named) error { out = append(out, n); return nil })
		if errors.Is(err, connector.ErrDenied) {
			return send(connector.Object{Ref: s.ref(s.id(kind), "~"+kind), Parent: root, Kind: kind, Name: field + " that may not be listed", State: connector.StateDenied})
		}
		if err != nil {
			return err
		}
		for _, n := range out {
			if err := send(connector.Object{Ref: s.ref(s.id(kind, n.Name), "~"+kind, n.Name), Parent: root, Kind: kind, Name: n.Name, Owner: n.Owner, State: connector.StatePresent, Attributes: attrs(n)}); err != nil {
				return err
			}
		}
		return nil
	}
	if err := simple("location", "external-locations", "external_locations", paged("include_browse", "true"), func(n named) map[string]string {
		return map[string]string{"url": n.URL, "credential": n.Credential}
	}); err != nil {
		return err
	}
	if err := simple("credential", "storage-credentials", "storage_credentials", paged(), func(named) map[string]string { return nil }); err != nil {
		return err
	}
	shares, unknown, err := s.shares(ctx)
	if err != nil {
		return err
	}
	for _, sh := range shares {
		if err := send(connector.Object{Ref: s.ref(s.id("share", sh.Name), "~share", sh.Name), Parent: root, Kind: "share", Name: sh.Name, Owner: sh.Owner, State: connector.StatePresent,
			Attributes: map[string]string{"objects": strconv.Itoa(len(sh.Objects))}}); err != nil {
			return err
		}
	}
	if len(unknown) > 0 {
		return send(connector.Object{Ref: s.ref(s.id("share"), "~share"), Parent: root, Kind: "share", Name: "shares that may not be read", State: connector.StateDenied, StateNote: strings.Join(unknown, "; ")})
	}
	return nil
}
