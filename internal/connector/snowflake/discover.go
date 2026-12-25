package snowflake

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

const (
	cursorPrefix = "sf1:"
	// maxStageFiles bounds the files listed for one stage.
	maxStageFiles = 10000
)

type cursor struct {
	Database int64 `json:"d,omitempty"`
	// After is the last table that was delivered of the database.
	After  int64 `json:"a,omitempty"`
	Inside bool  `json:"i,omitempty"` // the database itself and its schemas are delivered
	Done   bool  `json:"f,omitempty"`
}

var errCursor = errors.New("snowflake: unreadable discovery cursor; start a full listing")

func parseCursor(c string) (cursor, error) {
	var cur cursor
	if c == "" {
		return cur, nil
	}
	body, ok := strings.CutPrefix(c, cursorPrefix)
	if !ok || len(body) > 1000 {
		return cursor{}, errCursor
	}
	b, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil || json.Unmarshal(b, &cur) != nil {
		return cursor{}, errCursor
	}
	return cur, nil
}

func (c cursor) String() string {
	b, _ := json.Marshal(c)
	return cursorPrefix + base64.RawURLEncoding.EncodeToString(b)
}

func (s *session) id(kind string, parts ...string) string {
	return "snowflake://" + s.set.accountID + "/" + kind + "/" + strings.Join(parts, "/")
}

func (s *session) idn(kind string, n int64) string { return s.id(kind, strconv.FormatInt(n, 10)) }

func millis(r row, col string) time.Time {
	if n := r.num(col); n > 0 {
		return time.UnixMilli(n).UTC()
	}
	return time.Time{}
}

func (s *session) ref(namespace, id string, names ...string) connector.Ref {
	return connector.Ref{Account: s.set.accountID, Namespace: namespace, ID: id, Path: objectPath(names...)}
}

// wanted says whether a database is read at all.
func (s *session) wanted(scope connector.Scope, db string) bool {
	if len(s.set.databases) > 0 && !slices.Contains(s.set.databases, db) {
		return false
	}
	return scope.MayContain(objectPath(db))
}

type database struct {
	id   int64
	name string
	obj  connector.Object
	// inside says that datactl lists what the database holds.
	inside bool
}

func (s *session) databaseObject(r row) database {
	d := database{id: r.num("database_id"), name: r.str("database_name"), inside: true}
	o := connector.Object{Ref: s.ref(d.name, s.idn("database", d.id), d.name), Kind: "database", Name: d.name, Owner: r.str("database_owner"),
		Created: millis(r, "created_ms"), Modified: millis(r, "altered_ms"), State: connector.StatePresent,
		Attributes: map[string]string{"type": r.str("type"), "comment": r.str("comment")},
		Protection: map[string]string{"time_travel": retention(r)}}
	switch upperWords(r.str("type")) {
	case "IMPORTED_DATABASE":
		d.inside = false
		o.State, o.StateNote = connector.StateUnsupported, "a database created from a share: its objects are not listed by this connector"
		o.Attributes["shared_in"] = "true"
	case "APPLICATION", "APPLICATION_PACKAGE":
		d.inside = false
		o.State, o.StateNote = connector.StateUnsupported, "an application: what it holds is not listed by this connector"
	}
	d.obj = o
	return d
}

func retention(r row) string {
	n := r.str("retention_time")
	switch n {
	case "":
		return "unknown: not reported"
	case "0":
		return "none"
	}
	return n + " days: earlier and dropped versions can still be read or restored"
}

func (s *session) schemaObject(r row) connector.Object {
	db, name := r.str("catalog_name"), r.str("schema_name")
	return connector.Object{Ref: s.ref(db, s.idn("schema", r.num("schema_id")), db, name), Kind: "schema", Name: name, Owner: r.str("schema_owner"),
		Created: millis(r, "created_ms"), Modified: millis(r, "altered_ms"), State: connector.StatePresent,
		Attributes: map[string]string{"managed_access": strconv.FormatBool(upperWords(r.str("is_managed_access")) == "YES"), "comment": r.str("comment")},
		Protection: map[string]string{"time_travel": retention(r)}}
}

var tableKinds = map[string]string{"BASE_TABLE": "table", "VIEW": "view", "MATERIALIZED_VIEW": "materialized_view", "EXTERNAL_TABLE": "external_table", "EVENT_TABLE": "table"}

func yes(v string) bool { v = strings.ToUpper(v); return v == "YES" || v == "TRUE" }

func (s *session) tableObject(r row, p *policies, parent string) (connector.Object, bool) {
	db, schema, name := r.str("table_catalog"), r.str("table_schema"), r.str("table_name")
	kind, ok := tableKinds[upperWords(r.str("table_type"))]
	if !ok {
		return connector.Object{}, false // temporary tables live in one session
	}
	id := r.num("table_id")
	o := connector.Object{Ref: s.ref(db, s.idn("table", id), db, schema, name), Parent: parent, Kind: kind, Name: name, Owner: r.str("table_owner"),
		Rows: r.num("row_count"), Size: r.num("bytes"), Created: millis(r, "created_ms"), Modified: millis(r, "altered_ms"), State: connector.StatePresent,
		Attributes: map[string]string{"comment": r.str("comment")}, Protection: map[string]string{"time_travel": retention(r)}}
	o.Ref.Revision = "altered:" + r.str("altered_ms") + ";rows:" + r.str("row_count") + ";type:" + kind
	for col, attr := range map[string]string{"is_transient": "transient", "is_iceberg": "iceberg", "is_dynamic": "dynamic_table", "is_hybrid": "hybrid"} {
		if yes(r.str(col)) {
			o.Attributes[attr] = "true"
		}
	}
	switch {
	case !p.known:
		o.Protection["row_level_security"] = "unknown"
		o.Protection["masking"] = "unknown: the policies cannot be read"
	case p.rowAccess[key(db, schema, name)] != "":
		o.Protection["row_level_security"] = "enabled"
		o.Protection["row_access_policy"] = p.rowAccess[key(db, schema, name)]
	}
	if p.known {
		if t := p.tagText(key("table", db, schema, name)); t != "" {
			o.Attributes["tags"] = t
		}
	}
	return o, true
}

func column(r row, p *policies, db, schema, table string) connector.Column {
	name := r.str("column_name")
	c := connector.Column{Name: name, Type: r.str("data_type"), Nullable: yes(r.str("is_nullable")), Comment: r.str("comment")}
	if p.known {
		c.Masked = p.mask(db, schema, table, name)
	}
	return c
}

func (s *session) stageObject(r row, parent string) connector.Object {
	db, schema, name := r.str("stage_catalog"), r.str("stage_schema"), r.str("stage_name")
	o := connector.Object{Ref: s.ref(db, s.idn("stage", r.num("stage_id")), db, schema, name), Parent: parent, Kind: "stage", Name: name, Owner: r.str("stage_owner"),
		Created: millis(r, "created_ms"), Modified: millis(r, "altered_ms"), State: connector.StatePresent,
		Attributes: map[string]string{"stage_type": r.str("stage_type"), "comment": r.str("comment")}}
	for _, k := range []string{"stage_url", "stage_region", "storage_integration"} {
		if v := r.str(k); v != "" {
			o.Attributes[k] = stripURL(v)
		}
	}
	return o
}

// stripURL removes a query from a stage location, which can carry a signature.
func stripURL(v string) string {
	v, _, _ = strings.Cut(v, "?")
	return v
}

// Estimate counts tables and their bytes from the catalogue.
func (s *session) Estimate(ctx context.Context, scope connector.Scope) (connector.Estimate, error) {
	var e connector.Estimate
	err := s.all(ctx, statement{sql: qTablesAll}, func(r row) error {
		if s.wanted(scope, r.str("table_catalog")) {
			e.Objects++
			e.Bytes += r.num("bytes")
		}
		return nil
	})
	if err != nil {
		return connector.Estimate{}, err
	}
	e.ObjectsKnown, e.BytesKnown, e.Requests = true, true, 1
	return e, nil
}

// Discover lists databases in the order of their identifiers with their
// schemas, stages and tables, then shares and streams.
func (s *session) Discover(ctx context.Context, scope connector.Scope, cur string, emit func(connector.Object) error, checkpoint func(string) error) error {
	start, err := parseCursor(cur)
	if err != nil {
		return err
	}
	p, err := s.loadPolicies(ctx)
	if err != nil {
		return err
	}
	var dbs []database
	if err := s.all(ctx, statement{sql: qDatabases}, func(r row) error {
		if d := s.databaseObject(r); s.wanted(scope, d.name) {
			if p.known {
				if t := p.tagText(key("database", d.name)); t != "" {
					d.obj.Attributes["tags"] = t
				}
			}
			dbs = append(dbs, d)
		}
		return nil
	}); err != nil {
		return err
	}
	slices.SortFunc(dbs, func(a, b database) int { return int(a.id - b.id) })
	send := func(o connector.Object) error {
		if ok, _ := scope.Match(o.Ref.Path); !ok && !scope.MayContain(o.Ref.Path) {
			return nil
		}
		return emit(o)
	}
	for _, d := range dbs {
		if d.id < start.Database || d.id == start.Database && start.Done {
			continue
		}
		cc := cursor{Database: d.id}
		if d.id == start.Database {
			cc = start
		}
		if err := s.discoverDatabase(ctx, d, p, cc, send, checkpoint); err != nil {
			return err
		}
		if err := checkpoint(cursor{Database: d.id, Done: true}.String()); err != nil {
			return err
		}
	}
	if err := s.discoverShares(ctx, scope, send); err != nil {
		return err
	}
	if s.set.streams {
		return s.discoverStreams(ctx, scope, send)
	}
	return nil
}

func (s *session) discoverDatabase(ctx context.Context, d database, p *policies, cc cursor, send func(connector.Object) error, checkpoint func(string) error) error {
	if !d.inside {
		return send(d.obj)
	}
	schemas := map[string]string{}
	var objs []connector.Object
	if err := s.all(ctx, statement{sql: qSchemas, args: []string{d.name}}, func(r row) error {
		o := s.schemaObject(r)
		o.Parent = d.obj.Ref.ID
		if p.known {
			if t := p.tagText(key("schema", d.name, o.Name)); t != "" {
				o.Attributes["tags"] = t
			}
		}
		schemas[o.Name] = o.Ref.ID
		objs = append(objs, o)
		return nil
	}); err != nil {
		return err
	}
	if !cc.Inside {
		if err := send(d.obj); err != nil {
			return err
		}
		for _, o := range objs {
			if err := send(o); err != nil {
				return err
			}
		}
		if err := s.discoverStages(ctx, d, schemas, send); err != nil {
			return err
		}
		cc.Inside = true
		if err := checkpoint(cc.String()); err != nil {
			return err
		}
	}
	for {
		var page []connector.Object
		var ids []int64
		if err := s.all(ctx, statement{sql: qTables, args: []string{d.name, strconv.FormatInt(cc.After, 10)}}, func(r row) error {
			id := r.num("table_id")
			if id <= cc.After {
				return errors.New("snowflake: the listing of tables went backwards")
			}
			ids = append(ids, id)
			if o, ok := s.tableObject(r, p, schemas[r.str("table_schema")]); ok {
				page = append(page, o)
			}
			return nil
		}); err != nil {
			return err
		}
		if len(ids) == 0 {
			return nil
		}
		cols := map[string][]connector.Column{}
		if err := s.all(ctx, statement{sql: qColumns, args: []string{d.name, strconv.FormatInt(ids[0], 10), strconv.FormatInt(ids[len(ids)-1], 10)}}, func(r row) error {
			cols[s.idn("table", r.num("table_id"))] = append(cols[s.idn("table", r.num("table_id"))], column(r, p, "", "", ""))
			return nil
		}); err != nil {
			return err
		}
		for _, o := range page {
			names := pathNames(o.Ref.Path)
			o.Columns = cols[o.Ref.ID]
			if p.known {
				for i := range o.Columns {
					o.Columns[i].Masked = p.mask(names[0], names[1], names[2], o.Columns[i].Name)
				}
			}
			if err := send(o); err != nil {
				return err
			}
		}
		cc.After = ids[len(ids)-1]
		if err := checkpoint(cc.String()); err != nil {
			return err
		}
	}
}

func (s *session) discoverStages(ctx context.Context, d database, schemas map[string]string, send func(connector.Object) error) error {
	var stages []connector.Object
	if err := s.all(ctx, statement{sql: qStages, args: []string{d.name}}, func(r row) error {
		stages = append(stages, s.stageObject(r, schemas[r.str("stage_schema")]))
		return nil
	}); err != nil {
		return err
	}
	for _, st := range stages {
		var files []connector.Object
		if s.set.stageFiles {
			var err error
			if files, err = s.stageFiles(ctx, &st); err != nil {
				return err
			}
		}
		if err := send(st); err != nil {
			return err
		}
		for _, f := range files {
			if err := send(f); err != nil {
				return err
			}
		}
	}
	return nil
}

// stageFiles lists the files of a named stage. A refusal becomes the state of
// the stage, so that a stage that cannot be listed never looks empty.
func (s *session) stageFiles(ctx context.Context, st *connector.Object) ([]connector.Object, error) {
	names := pathNames(st.Ref.Path)
	var out []connector.Object
	res, err := s.run(ctx, statement{sql: "LIST @" + qualified(names...), maxBytes: 16 << 20}, func(r row) error {
		if len(out) >= maxStageFiles {
			return nil
		}
		name := r.str("name")
		f := connector.Object{Ref: connector.Ref{Account: s.set.accountID, Namespace: st.Ref.Namespace, ID: st.Ref.ID + "/file/" + objectPath(name), Path: st.Ref.Path + "/" + objectPath(name)},
			Parent: st.Ref.ID, Kind: "file", Name: name, Size: r.num("size"), State: connector.StatePresent,
			Attributes: map[string]string{"content": "not read: the SQL API does not download stage files"}}
		if v := r.str("md5"); v != "" {
			f.Digest, f.Ref.Revision = "stage-md5:"+v, "stage-md5:"+v
		}
		if t, err := time.Parse(time.RFC1123, r.str("last_modified")); err == nil {
			f.Modified = t.UTC()
		}
		out = append(out, f)
		return nil
	})
	switch {
	case errors.Is(err, connector.ErrDenied):
		st.State, st.StateNote = connector.StateDenied, "listing the files of this stage is not allowed for the role"
		return nil, nil
	case err != nil:
		return nil, err
	}
	if res.truncated || res.rows > maxStageFiles {
		st.Attributes["files_listed"] = "partial: the stage holds more than " + strconv.Itoa(maxStageFiles) + " files"
	}
	return out, nil
}

func (s *session) discoverShares(ctx context.Context, scope connector.Scope, send func(connector.Object) error) error {
	var out []connector.Object
	err := s.all(ctx, statement{sql: qShares}, func(r row) error {
		name, db := r.str("name"), r.str("database_name")
		if db != "" && !s.wanted(scope, db) {
			return nil
		}
		o := connector.Object{Ref: s.ref("shares", s.id("share", objectPath(name)), "shares", name), Kind: "share", Name: name, Owner: r.str("owner"),
			Created: millis(r, "created_ms"), State: connector.StatePresent,
			Attributes: map[string]string{"direction": "outbound", "database": db, "target_accounts": r.str("target_accounts"), "secure_objects_only": r.str("secure_objects_only")}}
		if l := r.str("listing_global_name"); l != "" {
			o.Attributes["listing"] = l
		}
		out = append(out, o)
		return nil
	})
	if errors.Is(err, connector.ErrDenied) {
		out = []connector.Object{{Ref: s.ref("shares", s.id("share", "*"), "shares"), Kind: "share", Name: "shares", State: connector.StateDenied,
			StateNote: "the role cannot read ACCOUNT_USAGE.SHARES, so what is shared with other accounts is unknown"}}
		err = nil
	}
	if err != nil {
		return err
	}
	for _, o := range out {
		if err := send(o); err != nil {
			return err
		}
	}
	return nil
}

func (s *session) discoverStreams(ctx context.Context, scope connector.Scope, send func(connector.Object) error) error {
	var out []connector.Object
	n := 0
	if _, err := s.run(ctx, statement{sql: qShowStreams, noWarehouse: true}, func(r row) error {
		n++
		db, schema, name := r.str("database_name"), r.str("schema_name"), r.str("name")
		if !s.wanted(scope, db) {
			return nil
		}
		out = append(out, connector.Object{Ref: s.ref(db, s.id("stream", objectPath(db, schema, name)), db, schema, name), Kind: "stream", Name: name,
			Owner: r.str("owner"), State: connector.StatePresent,
			Attributes: map[string]string{"of": r.str("table_name"), "source_type": r.str("source_type"), "mode": r.str("mode"), "stale": r.str("stale"), "comment": r.str("comment")}})
		return nil
	}); err != nil {
		return err
	}
	if n >= 10000 {
		out = append(out, connector.Object{Ref: s.ref("streams", s.id("stream", "*"), "streams"), Kind: "stream", Name: "streams", State: connector.StateUnsupported,
			StateNote: "the account has 10000 streams or more; only the first 10000 are listed"})
	}
	for _, o := range out {
		if err := send(o); err != nil {
			return err
		}
	}
	return nil
}
