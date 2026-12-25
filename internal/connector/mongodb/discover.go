package mongodb

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/crypto"
)

// dbEntry is a database as the server listed it.
type dbEntry struct {
	name       string
	sizeOnDisk int64
	hasSize    bool
	empty      bool
	// notVisible is set for a database that the configuration names and the
	// server did not list: absent, or the account holds no privilege on it.
	notVisible bool
}

// collEntry is a collection as listCollections returned it.
type collEntry struct {
	db, name string
	typ      string // collection, view or timeseries
	uuid     string // empty when the server did not show one
	options  bson.Raw
	readOnly bool
	namedBy  bool // the listing carried names only
}

func uuidText(v bson.RawValue) string {
	sub, data, ok := v.BinaryOK()
	if !ok || sub != bson.TypeBinaryUUID || len(data) != 16 {
		return ""
	}
	return fmt.Sprintf("%x-%x-%x-%x-%x", data[0:4], data[4:6], data[6:8], data[8:10], data[10:16])
}

// privileges reads what the connected identity may do. A server without access
// control reports no identity and is treated as open.
func (s *session) privileges(ctx context.Context) (privilegeSet, []string, error) {
	raw, err := s.run(ctx, "admin", bson.D{{Key: "connectionStatus", Value: 1}, {Key: "showPrivileges", Value: true}})
	if err != nil {
		return privilegeSet{}, nil, err
	}
	ai, err := raw.LookupErr("authInfo")
	if err != nil {
		return privilegeSet{}, nil, newErr(ErrServer, 0, nil, "connectionStatus returned no authInfo")
	}
	doc := ai.Document()
	var users []string
	if au, err := doc.LookupErr("authenticatedUsers"); err == nil {
		vals, _ := au.Array().Values()
		for _, v := range vals {
			d := v.Document()
			users = append(users, str(d, "db")+"."+str(d, "user"))
		}
	}
	if len(users) == 0 {
		return privilegeSet{open: true}, nil, nil
	}
	var ps privilegeSet
	if p, err := doc.LookupErr("authenticatedUserPrivileges"); err == nil {
		ps.list = parsePrivileges(p)
	}
	return ps, users, nil
}

// databases lists the databases to look at and says whether the list may be
// incomplete because the account cannot list databases.
func (s *session) databases(ctx context.Context) (out []dbEntry, partial bool, err error) {
	cmd := bson.D{{Key: "listDatabases", Value: 1}}
	raw, err := s.run(ctx, "admin", cmd)
	if KindOf(err) == ErrPermission {
		partial = true
		raw, err = s.run(ctx, "admin", bson.D{{Key: "listDatabases", Value: 1}, {Key: "authorizedDatabases", Value: true}})
	}
	if err != nil {
		return nil, false, err
	}
	listed := map[string]dbEntry{}
	if dv, err := raw.LookupErr("databases"); err == nil {
		vals, _ := dv.Array().Values()
		for _, v := range vals {
			d := v.Document()
			name := str(d, "name")
			if isSystemDatabase(name) {
				continue
			}
			e := dbEntry{name: name, sizeOnDisk: i64(d, "sizeOnDisk"), hasSize: true, empty: b(d, "empty")}
			listed[name] = e
		}
	}
	if s.st.all {
		for _, e := range listed {
			out = append(out, e)
		}
	} else {
		for _, n := range s.st.databases {
			if e, ok := listed[n]; ok {
				out = append(out, e)
			} else {
				out = append(out, dbEntry{name: n, notVisible: true})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out, partial, nil
}

// collections lists a database. A reader that holds privileges on single
// collections only may not run listCollections; then the names come from the
// authorized listing and carry no UUIDs.
func (s *session) collections(ctx context.Context, db string) ([]collEntry, error) {
	out, _, err := s.listCollections(ctx, db)
	return out, err
}

// listCollections also says whether the list is whole. An account that may not
// list a database is shown the collections that it has a right on.
func (s *session) listCollections(ctx context.Context, db string) ([]collEntry, bool, error) {
	var out []collEntry
	whole := true
	err := s.each(ctx, db, bson.D{{Key: "listCollections", Value: 1}}, func(d bson.Raw) error {
		e := collEntry{db: db, name: str(d, "name"), typ: str(d, "type")}
		if o, err := d.LookupErr("options"); err == nil {
			e.options, _ = o.DocumentOK()
		}
		if info, err := d.LookupErr("info"); err == nil {
			id := info.Document()
			e.readOnly = b(id, "readOnly")
			if u, err := id.LookupErr("uuid"); err == nil {
				e.uuid = uuidText(u)
			}
		}
		out = append(out, e)
		return nil
	})
	err = unwrapCallback(err)
	if KindOf(err) == ErrPermission {
		out, whole = nil, false
		err = s.each(ctx, db, bson.D{{Key: "listCollections", Value: 1}, {Key: "nameOnly", Value: true}, {Key: "authorizedCollections", Value: true}}, func(d bson.Raw) error {
			out = append(out, collEntry{db: db, name: str(d, "name"), typ: str(d, "type"), namedBy: true})
			return nil
		})
		err = unwrapCallback(err)
	}
	if err != nil {
		return nil, false, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out, whole, nil
}

func (e collEntry) id() string {
	switch {
	case e.uuid != "":
		return collID(e.uuid)
	case e.typ == "view":
		return viewID(e.db, e.name)
	}
	return "mdb:named:" + idEscaper.Replace(e.db) + "/" + idEscaper.Replace(e.name)
}

// unsupportedReason says why a collection is listed but never read.
func (e collEntry) unsupportedReason() string {
	switch {
	case strings.HasPrefix(e.name, "system."):
		return "a system collection of the server (profiler output, view definitions or time series storage); never read"
	case strings.HasPrefix(e.name, "enxcol_."):
		return "internal state of Queryable Encryption: encrypted tokens, not data; never read"
	}
	return ""
}

// stats is what $collStats returned.
type collStats struct {
	known     bool
	count     int64
	size      int64
	storage   int64
	indexes   int64
	writes    int64
	reads     int64
	sizeKnown bool
	capped    bool
	err       error
}

func (s *session) collStats(ctx context.Context, e collEntry) collStats {
	if e.typ == "view" {
		return collStats{}
	}
	spec := bson.D{{Key: "count", Value: bson.D{}}, {Key: "latencyStats", Value: bson.D{}}}
	if !s.st.countsOnly {
		spec = append(spec, bson.E{Key: "storageStats", Value: bson.D{}})
	}
	pipeline := bson.A{bson.D{{Key: "$collStats", Value: spec}}}
	if !s.st.countsOnly {
		pipeline = append(pipeline, bson.D{{Key: "$project", Value: bson.D{{Key: "storageStats.wiredTiger", Value: 0}, {Key: "storageStats.indexDetails", Value: 0}, {Key: "storageStats.indexSizes", Value: 0}}}})
	}
	var st collStats
	err := s.each(ctx, e.db, bson.D{{Key: "aggregate", Value: e.name}, {Key: "pipeline", Value: pipeline}, {Key: "cursor", Value: bson.D{}}}, func(d bson.Raw) error {
		// A sharded collection returns one document per shard: add them up.
		st.known = true
		st.count += i64(d, "count")
		if sv, err := d.LookupErr("storageStats"); err == nil {
			sd := sv.Document()
			st.sizeKnown = true
			st.size += i64(sd, "size")
			st.storage += i64(sd, "storageSize")
			st.indexes += i64(sd, "totalIndexSize")
			st.capped = b(sd, "capped")
		}
		if lv, err := d.LookupErr("latencyStats"); err == nil {
			ld := lv.Document()
			if w, err := ld.LookupErr("writes"); err == nil {
				st.writes += i64(w.Document(), "ops")
			}
			if r, err := ld.LookupErr("reads"); err == nil {
				st.reads += i64(r.Document(), "ops")
			}
		}
		return nil
	})
	st.err = unwrapCallback(err)
	return st
}

// startMarker returns the server start time rounded to a minute, or "" when the
// account may not ask. Counters of $collStats start from zero at every start.
func (s *session) startMarker(ctx context.Context) string {
	raw, err := s.run(ctx, "admin", bson.D{{Key: "serverStatus", Value: 1}, {Key: "metrics", Value: 0}, {Key: "wiredTiger", Value: 0}, {Key: "locks", Value: 0}, {Key: "tcmalloc", Value: 0},
		{Key: "opLatencies", Value: 0}, {Key: "transactions", Value: 0}, {Key: "security", Value: 0}, {Key: "repl", Value: 0}, {Key: "indexStats", Value: 0}, {Key: "opcounters", Value: 0}})
	if err != nil {
		return ""
	}
	up := i64(raw, "uptimeMillis")
	lt, err := raw.LookupErr("localTime")
	if err != nil || up == 0 {
		return ""
	}
	t, ok := lt.TimeOK()
	if !ok {
		return ""
	}
	return strconv.FormatInt(t.Add(-time.Duration(up)*time.Millisecond).UTC().Truncate(time.Minute).Unix(), 10)
}

// revision is the change marker of a collection. MongoDB keeps no modification
// time per collection. The marker combines the identity, the document count,
// the data size, and the number of write operations the member has served
// since it started together with its start time. Any insert, update or delete
// that this member served changes it; a change made on another member of a
// replica set shows only after replication has applied it here. See the
// operator page for what it cannot see.
func (e collEntry) revision(st collStats, start string) string {
	if !st.known {
		return ""
	}
	sum := crypto.HashBytes([]byte(fmt.Sprintf("%s|%d|%d|%d|%s", e.id(), st.count, st.size, st.writes, start)))
	return "mdbrev1:" + hex.EncodeToString(sum[:12])
}

func (s *session) Discover(ctx context.Context, scope connector.Scope, cur string, emit func(connector.Object) error, checkpoint func(string) error) error {
	c, err := parseCursor(cur)
	if err != nil {
		return err
	}
	ps, _, err := s.privileges(ctx)
	if err != nil {
		return err
	}
	dbs, partial, err := s.databases(ctx)
	if err != nil {
		return err
	}
	start := s.startMarker(ctx)
	for _, d := range dbs {
		if !scope.MayContain(d.name) || (c.Database != "" && d.name < c.Database) || (c.Database == d.name && c.Done) {
			continue
		}
		after := ""
		if c.Database == d.name {
			after = c.After
		}
		if err := s.discoverDatabase(ctx, d, scope, ps, partial, start, after, emit, checkpoint); err != nil {
			return err
		}
		if err := checkpoint(cursor{Database: d.name, Done: true}.String()); err != nil {
			return err
		}
	}
	return nil
}

func (s *session) discoverDatabase(ctx context.Context, d dbEntry, scope connector.Scope, ps privilegeSet, partial bool, start, after string, emit func(connector.Object) error, checkpoint func(string) error) error {
	dbo := connector.Object{Ref: connector.Ref{Namespace: d.name, ID: dbID(d.name), Path: d.name}, Kind: "database", Name: d.name, State: connector.StatePresent,
		Attributes: map[string]string{"product": "mongodb"}}
	if d.hasSize {
		dbo.Size = d.sizeOnDisk
		dbo.Attributes["size_basis"] = "bytes on disk, compressed"
		if d.empty {
			dbo.Attributes["empty"] = "true"
		}
	}
	var colls []collEntry
	switch {
	case d.notVisible:
		dbo.State = connector.StateDenied
		dbo.StateNote = "the database is not visible to this account: it does not exist, or the account holds no privilege on it"
	case !ps.canReadIn(d.name) && !ps.can("listCollections", d.name, ""):
		dbo.State = connector.StateDenied
		dbo.StateNote = "the account holds neither find nor listCollections on this database"
	default:
		var err error
		colls, err = s.collections(ctx, d.name)
		switch KindOf(err) {
		case "":
			if err != nil {
				return err
			}
		case ErrPermission:
			dbo.State, dbo.StateNote = connector.StateDenied, "the account may not list the collections of this database"
		case ErrNotFound:
			dbo.State, dbo.StateNote = connector.StateDeleted, "the database was dropped while it was listed"
		default:
			return err
		}
	}
	if partial {
		dbo.Attributes["listing"] = "partial: the account cannot list databases, so a database it holds no privilege on is invisible and is not reported as denied"
	}
	if err := emit(dbo); err != nil {
		return err
	}
	sinceCheckpoint := 0
	for _, e := range colls {
		if after != "" && e.name <= after {
			continue
		}
		ok, why := scope.Match(d.name + "/" + e.name)
		switch {
		case !ok && why == "not included":
			continue
		case !ok:
			o := s.baseObject(e)
			o.State, o.StateNote = connector.StateExcluded, "excluded by the pattern "+why
			if err := emit(o); err != nil {
				return err
			}
			continue
		}
		o, err := s.describe(ctx, e, ps, start)
		if err != nil {
			return err
		}
		if err := emit(o); err != nil {
			return err
		}
		if sinceCheckpoint++; sinceCheckpoint >= 50 {
			sinceCheckpoint = 0
			if err := checkpoint(cursor{Database: d.name, After: e.name}.String()); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *session) baseObject(e collEntry) connector.Object {
	kind := "collection"
	if e.typ == "view" {
		kind = "view"
	}
	o := connector.Object{Ref: connector.Ref{Namespace: e.db, ID: e.id(), Path: e.db + "/" + e.name}, Parent: dbID(e.db), Kind: kind, Name: e.name,
		State: connector.StatePresent, Attributes: map[string]string{"collection_type": e.typ}}
	if e.uuid == "" && !e.namedBy {
		o.Attributes["identity"] = "name"
	}
	if e.namedBy {
		o.Attributes["identity"] = "name: the account may not run listCollections, so the collection UUID is not visible"
	}
	return o
}

// describe builds the full object of one collection, with counts, columns and
// protection. A failure of one collection becomes its state; only the loss of
// the whole source stops the listing.
func (s *session) describe(ctx context.Context, e collEntry, ps privilegeSet, start string) (connector.Object, error) {
	o := s.baseObject(e)
	if why := e.unsupportedReason(); why != "" {
		o.State, o.StateNote = connector.StateUnsupported, why
		return o, nil
	}
	if !ps.can("find", e.db, e.name) {
		o.State = connector.StateDenied
		o.StateNote = "the account sees the collection but holds no find privilege on it"
		return o, nil
	}
	o.Protection = s.protection(e)
	for k, v := range e.optionAttributes() {
		o.Attributes[k] = v
	}
	st := s.collStats(ctx, e)
	switch KindOf(st.err) {
	case "":
		if st.err != nil {
			return o, st.err
		}
	case ErrPermission:
		o.Attributes["statistics"] = "denied: the account lacks collStats, so counts and sizes are unknown"
	case ErrNotFound:
		o.State, o.StateNote = connector.StateDeleted, "the collection was dropped while it was listed"
		return o, nil
	default:
		if !retryable(st.err) {
			o.Attributes["statistics"] = "unavailable: " + string(KindOf(st.err))
		} else {
			return o, st.err
		}
	}
	if st.known {
		o.Rows, o.Size = st.count, st.size
		if st.sizeKnown {
			o.Attributes["storage_bytes"] = strconv.FormatInt(st.storage, 10)
			o.Attributes["index_bytes"] = strconv.FormatInt(st.indexes, 10)
		} else {
			o.Size = 0
			o.Attributes["size"] = "unknown: statistics=counts"
		}
		o.Attributes["rows_basis"] = "estimated: the collection's metadata count, which a crash or an unfinished chunk migration can leave off"
		if st.count == 0 {
			o.Attributes["empty"] = "true"
		}
		o.Ref.Revision = e.revision(st, start)
		if o.Ref.Revision == "" || start == "" {
			o.Attributes["change_marker"] = "counters without server start time: a restart can reset them"
		}
	} else if e.typ != "view" {
		o.Attributes["rows_basis"] = "unknown"
	}
	if st.known && st.count == 0 {
		return o, nil
	}
	if s.st.schemaDocs == 0 {
		o.State, o.StateNote = connector.StateUnsupported, "schema_documents is 0, so no columns are inferred and the collection is not read as a table"
		return o, nil
	}
	sc, exact, err := s.inferSchema(ctx, e, st)
	switch KindOf(err) {
	case "":
		if err != nil {
			return o, err
		}
	case ErrPermission:
		o.State, o.StateNote = connector.StateDenied, "a privilege was revoked while the collection was sampled"
		return o, nil
	case ErrNotFound:
		o.State, o.StateNote = connector.StateDeleted, "the collection was dropped while it was sampled"
		return o, nil
	default:
		return o, err
	}
	cols, dropped := sc.columns()
	o.Columns = cols
	o.Attributes["schema_documents"] = strconv.FormatInt(sc.docs, 10)
	if exact {
		o.Attributes["schema"] = "complete: every document was inspected"
	} else {
		o.Attributes["schema"] = "sampled: fields that appear only in documents outside the sample are not columns; a read counts such documents"
	}
	if dropped > 0 {
		o.Attributes["columns_dropped"] = strconv.Itoa(dropped)
		o.StateNote = fmt.Sprintf("%d rarely used field paths did not fit the limit of %d columns", dropped, maxColumns)
	}
	var enc []string
	for _, c := range cols {
		if strings.Contains(c.Type, "encrypted") {
			enc = append(enc, c.Name)
		}
	}
	if len(enc) > 0 {
		if o.Protection == nil {
			o.Protection = map[string]string{}
		}
		o.Protection["field_level_encryption"] = fmt.Sprintf("%d field paths hold ciphertext that is never read: %s", len(enc), strings.Join(enc[:min(len(enc), 10)], ", "))
	}
	return o, nil
}

// protection reads what the collection's options say about encryption.
func (s *session) protection(e collEntry) map[string]string {
	p := map[string]string{}
	if e.options != nil {
		if ef, err := e.options.LookupErr("encryptedFields"); err == nil {
			var names []string
			if fv, err := ef.Document().LookupErr("fields"); err == nil {
				vals, _ := fv.Array().Values()
				for _, v := range vals {
					names = append(names, str(v.Document(), "path"))
				}
			}
			p["queryable_encryption"] = "fields: " + strings.Join(names, ", ")
		}
		if v, err := e.options.LookupErr("validator"); err == nil && strings.Contains(v.String(), `"encrypt"`) {
			p["client_side_field_level_encryption"] = "the collection's schema marks encrypted fields"
		}
	}
	if len(p) == 0 {
		return nil
	}
	return p
}

// optionAttributes turns collection options into safe attributes.
func (e collEntry) optionAttributes() map[string]string {
	out := map[string]string{}
	if e.typ == "timeseries" {
		out["timeseries"] = "true"
	}
	if e.options == nil {
		return out
	}
	if b(e.options, "capped") {
		out["capped"] = "true"
	}
	if _, err := e.options.LookupErr("clusteredIndex"); err == nil {
		out["clustered"] = "true"
	}
	if v, err := e.options.LookupErr("viewOn"); err == nil {
		out["view_on"] = v.StringValue()
		if p, err := e.options.LookupErr("pipeline"); err == nil {
			out["view_stages"] = strings.Join(stageNames(p), ",")
			if f := viewFields(p); f != "" {
				out["view_fields"] = f
			}
		}
	}
	if _, err := e.options.LookupErr("validator"); err == nil {
		out["validator"] = "set"
	}
	return out
}

// stageNames lists the stage operators of a pipeline, without arguments.
func stageNames(p bson.RawValue) []string {
	var out []string
	vals, err := p.Array().Values()
	if err != nil {
		return nil
	}
	for _, v := range vals {
		if el, err := v.Document().Elements(); err == nil && len(el) > 0 {
			out = append(out, el[0].Key())
		}
	}
	return out
}

// viewFields names the fields a view keeps with an inclusion $project, which
// is what makes the view a field-level restriction of its collection. The
// names are field names from the view definition, not data.
func viewFields(p bson.RawValue) string {
	vals, err := p.Array().Values()
	if err != nil {
		return ""
	}
	var names []string
	for _, v := range vals {
		el, err := v.Document().Elements()
		if err != nil || len(el) == 0 || el[0].Key() != "$project" {
			continue
		}
		proj, err := el[0].Value().Document().Elements()
		if err != nil {
			continue
		}
		include := false
		for _, f := range proj {
			if n := f.Value(); n.IsNumber() && (n.Int32() != 0 || n.Double() != 0) && f.Key() != "_id" {
				include = true
			}
		}
		if include {
			for _, f := range proj {
				if f.Key() != "_id" {
					names = append(names, f.Key())
				}
			}
		}
	}
	slices.Sort(names)
	return strings.Join(names, ",")
}

// inferSchema reads documents for the field list and says whether it saw all.
func (s *session) inferSchema(ctx context.Context, e collEntry, st collStats) (*schema, bool, error) {
	n := s.st.schemaDocs
	sc := newSchema()
	seen := map[string]bool{}
	add := func(d bson.Raw) error {
		if id, err := d.LookupErr("_id"); err == nil {
			k := string(id.Value) + string(rune(id.Type))
			if seen[k] {
				return nil
			}
			seen[k] = true
		}
		sc.add(d)
		return ctx.Err()
	}
	// Everything, when the collection is small or the count is unknown.
	if !st.known || st.count <= int64(n) {
		count := 0
		err := s.each(ctx, e.db, bson.D{{Key: "find", Value: e.name}, {Key: "filter", Value: bson.D{}}, {Key: "limit", Value: n + 1}, {Key: "batchSize", Value: min(n+1, 500)}}, func(d bson.Raw) error {
			if count++; count <= n {
				return add(d)
			}
			return nil
		})
		if err = unwrapCallback(err); err != nil {
			return nil, false, err
		}
		if count <= n {
			return sc, true, nil
		}
		// More than expected: the count was stale. Fall through to sampling.
		sc, seen = newSchema(), map[string]bool{}
	}
	err := s.each(ctx, e.db, bson.D{{Key: "aggregate", Value: e.name}, {Key: "pipeline", Value: bson.A{bson.D{{Key: "$sample", Value: bson.D{{Key: "size", Value: n}}}}}},
		{Key: "cursor", Value: bson.D{{Key: "batchSize", Value: 200}}}, {Key: "allowDiskUse", Value: true}}, add)
	if err = unwrapCallback(err); err != nil {
		return nil, false, err
	}
	// The newest documents by _id show fields that were added lately.
	if e.typ == "collection" {
		err = s.each(ctx, e.db, bson.D{{Key: "find", Value: e.name}, {Key: "filter", Value: bson.D{}}, {Key: "sort", Value: bson.D{{Key: "_id", Value: -1}}}, {Key: "limit", Value: 50}}, add)
		if err = unwrapCallback(err); err != nil && !errors.Is(err, connector.ErrNotFound) {
			return nil, false, err
		}
	}
	return sc, false, nil
}

// Estimate predicts object counts and bytes from the server's listings only.
func (s *session) Estimate(ctx context.Context, scope connector.Scope) (connector.Estimate, error) {
	var est connector.Estimate
	ps, _, err := s.privileges(ctx)
	if err != nil {
		return est, err
	}
	dbs, _, err := s.databases(ctx)
	if err != nil {
		return est, err
	}
	est.Requests = 3
	est.ObjectsKnown, est.BytesKnown = true, true
	for _, d := range dbs {
		if d.notVisible || !scope.MayContain(d.name) || !ps.canReadIn(d.name) {
			continue
		}
		colls, err := s.collections(ctx, d.name)
		est.Requests++
		if err != nil {
			if KindOf(err) == ErrPermission || KindOf(err) == ErrNotFound {
				est.ObjectsKnown = false
				continue
			}
			return est, err
		}
		for _, e := range colls {
			if ok, _ := scope.Match(d.name + "/" + e.name); ok && e.unsupportedReason() == "" {
				est.Objects++
			}
		}
		est.Bytes += d.sizeOnDisk
	}
	return est, nil
}
