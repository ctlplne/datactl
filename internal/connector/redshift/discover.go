package redshift

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

const cursorPrefix = "rs1:"

var errCursor = errors.New("redshift: unreadable discovery cursor; start a full listing")

func (s *session) ref(id string, names ...string) connector.Ref {
	return connector.Ref{Account: s.set.target, Namespace: s.set.database, ID: id, Path: objectPath(append([]string{s.set.database}, names...)...)}
}

type schemaInfo struct{ name, kind, source string }

func (s *session) schemas(ctx context.Context, scope connector.Scope) ([]schemaInfo, error) {
	var out []schemaInfo
	err := each(ctx, s.scan, qSchemas, nil, func(v record) {
		n := v["schema_name"]
		if strings.HasPrefix(n, "pg_") || n == "information_schema" || !s.set.wanted(scope, n) {
			return
		}
		out = append(out, schemaInfo{n, strings.ToLower(v["schema_type"]), v["source_database"]})
	})
	// The cursor is a name, so the order has to be the one of this comparison.
	slices.SortFunc(out, func(a, b schemaInfo) int { return strings.Compare(a.name, b.name) })
	return out, err
}

// Estimate counts the schemas; sizes need a query for each schema.
func (s *session) Estimate(ctx context.Context, scope connector.Scope) (connector.Estimate, error) {
	l, err := s.schemas(ctx, scope)
	if err != nil {
		return connector.Estimate{}, err
	}
	return connector.Estimate{Requests: int64(1 + 6*len(l))}, nil
}

var tableKinds = map[string]string{"table": "table", "base table": "table", "view": "view", "external table": "external_table", "shared table": "table"}

// Discover lists the database, its schemas in name order with their tables,
// and the datashares.
func (s *session) Discover(ctx context.Context, scope connector.Scope, cur string, emit func(connector.Object) error, checkpoint func(string) error) error {
	after, ok := strings.CutPrefix(cur, cursorPrefix)
	if cur != "" && !ok {
		return errCursor
	}
	schemas, err := s.schemas(ctx, scope)
	if err != nil {
		return err
	}
	p, err := s.loadPolicies(ctx)
	if err != nil {
		return err
	}
	if cur == "" {
		if err := emit(connector.Object{Ref: connector.Ref{Account: s.set.target, Namespace: s.set.database, ID: s.databaseID(), Path: objectPath(s.set.database)},
			Kind: "database", Name: s.set.database, State: connector.StatePresent}); err != nil {
			return err
		}
	}
	send := func(o connector.Object) error {
		if ok, _ := scope.Match(o.Ref.Path); !ok && !scope.MayContain(o.Ref.Path) {
			return nil
		}
		return emit(o)
	}
	for _, sc := range schemas {
		if after != "" && sc.name <= after {
			continue
		}
		if err := s.discoverSchema(ctx, sc, p, send); err != nil {
			return err
		}
		if err := checkpoint(cursorPrefix + sc.name); err != nil {
			return err
		}
	}
	return s.discoverShares(ctx, send)
}

func (s *session) discoverSchema(ctx context.Context, sc schemaInfo, p *policies, send func(connector.Object) error) error {
	so := connector.Object{Ref: s.ref(s.schemaID(sc.name), sc.name), Parent: s.databaseID(), Kind: "schema", Name: sc.name, State: connector.StatePresent,
		Attributes: map[string]string{"type": sc.kind}}
	if sc.kind == "external" {
		so.Attributes["external_database"] = sc.source
	}
	type table struct {
		name, kind, remarks string
	}
	var tables []table
	err := each(ctx, s.scan, qTables, []string{sc.name}, func(v record) {
		tables = append(tables, table{v["table_name"], strings.ToLower(v["table_type"]), v["remarks"]})
	})
	if errors.Is(err, connector.ErrDenied) {
		so.State, so.StateNote = connector.StateDenied, "the tables of this schema may not be listed by this user"
		return send(so)
	}
	if err != nil {
		return err
	}
	if err := send(so); err != nil {
		return err
	}
	oids, rows, sizes, late := map[string]string{}, map[string]int64{}, map[string]int64{}, map[string]bool{}
	cols := map[string][]connector.Column{}
	if err := optional(each(ctx, s.scan, qClasses, []string{sc.name}, func(v record) { oids[v["relname"]] = v["oid"] })); err != nil {
		return err
	}
	if err := optional(each(ctx, s.scan, qTableInfo, []string{sc.name}, func(v record) {
		n, _ := strconv.ParseFloat(v["tbl_rows"], 64)
		rows[v["table_name"]], sizes[v["table_name"]] = int64(n), v.num("size")<<20
	})); err != nil {
		return err
	}
	column := func(table string, c connector.Column) {
		if p.known {
			c.Masked = p.masks[key(sc.name, table)][c.Name]
		}
		cols[table] = append(cols[table], c)
	}
	if err := optional(each(ctx, s.scan, qColumns, []string{sc.name}, func(v record) {
		column(v["table_name"], connector.Column{Name: v["column_name"], Type: v["data_type"], Nullable: v.yes("is_nullable"), Comment: v["remarks"]})
	})); err != nil {
		return err
	}
	if err := optional(each(ctx, s.scan, qViews, []string{sc.name}, func(v record) {
		if strings.Contains(strings.ToLower(v["definition"]), "with no schema binding") {
			late[v["viewname"]] = true
		}
	})); err != nil {
		return err
	}
	lateCols := map[string][]connector.Column{}
	if len(late) > 0 {
		if err := optional(each(ctx, s.scan, qLateColumns, []string{sc.name}, func(v record) {
			lateCols[v["viewname"]] = append(lateCols[v["viewname"]], connector.Column{Name: v["columnname"], Type: v["columntype"], Nullable: true})
		})); err != nil {
			return err
		}
	}
	for _, t := range tables {
		kind, known := tableKinds[t.kind]
		oid := oids[t.name]
		if kind == "external_table" {
			oid = ""
		}
		o := connector.Object{Ref: s.ref(s.tableID(oid, sc.name, t.name), sc.name, t.name), Parent: so.Ref.ID, Kind: kind, Name: t.name,
			Rows: rows[t.name], Size: sizes[t.name], State: connector.StatePresent, Columns: cols[t.name],
			Attributes: map[string]string{"comment": t.remarks}, Protection: map[string]string{}}
		if !known {
			o.Kind, o.State, o.StateNote = "table", connector.StateUnsupported, "a kind of table that this connector does not know"
		}
		if late[t.name] {
			o.Attributes["late_binding"] = "true"
			if len(o.Columns) == 0 {
				for _, c := range lateCols[t.name] {
					column(t.name, c)
				}
				o.Columns = cols[t.name]
			}
			if len(o.Columns) == 0 {
				o.State, o.StateNote = connector.StateUnsupported, "the columns of this late-binding view cannot be listed"
			}
		}
		if kind == "external_table" {
			if !s.set.sampleExternal {
				o.State, o.StateNote = connector.StateUnsupported, "reading it is billed by Redshift Spectrum and is off (sample_external)"
			}
			o.Attributes["external"] = "true"
		}
		switch {
		case p.on[key(sc.name, t.name)]:
			o.Protection["row_level_security"] = "enabled"
			o.Protection["row_access_policy"] = p.rls[key(sc.name, t.name)]
		case !p.known:
			o.Protection["row_level_security"] = "unknown"
		}
		if !p.known {
			o.Protection["masking"] = "unknown: reading the policies takes sys:secadmin (grant_reader)"
		}
		o.Ref.Revision = "kind:" + o.Kind + ";rows:" + strconv.FormatInt(o.Rows, 10) + ";size:" + strconv.FormatInt(o.Size, 10) + ";columns:" + strconv.Itoa(len(o.Columns))
		if err := send(o); err != nil {
			return err
		}
	}
	return nil
}

func (s *session) discoverShares(ctx context.Context, send func(connector.Object) error) error {
	var out []connector.Object
	consumers := map[string][]string{}
	err := each(ctx, s.reader, qShareConsumers, nil, func(v record) {
		consumers[v["share_name"]] = append(consumers[v["share_name"]], strings.TrimSpace(v["consumer_account"]+" "+v["consumer_namespace"]))
	})
	if err := optional(err); err != nil {
		return err
	}
	if err := each(ctx, s.reader, qDatashares, nil, func(v record) {
		name, inbound := v["share_name"], strings.EqualFold(v["share_type"], "INBOUND")
		if !inbound && v["source_database"] != s.set.database || inbound && v["consumer_database"] != "" && v["consumer_database"] != s.set.database {
			return
		}
		direction := "outbound"
		if inbound {
			direction = "inbound"
		}
		o := connector.Object{Ref: s.ref(s.id("datashare", direction, name), "datashares", name), Parent: s.databaseID(), Kind: "share", Name: name, State: connector.StatePresent,
			Attributes: map[string]string{"direction": direction, "consumers": strings.Join(consumers[name], ", ")}}
		if inbound {
			o.Attributes["producer"] = strings.TrimSpace(v["producer_account"] + " " + v["producer_namespace"])
		}
		out = append(out, o)
	}); err != nil {
		if !errors.Is(err, connector.ErrDenied) {
			return err
		}
	}
	rt, err := s.rightsOf(ctx, s.reader)
	if err != nil {
		return err
	}
	if !rt.superuser {
		out = append(out, connector.Object{Ref: s.ref(s.id("datashare", "*"), "datashares"), Parent: s.databaseID(), Kind: "share", Name: "datashares that this user may not see",
			State: connector.StateDenied, StateNote: "SVV_DATASHARES shows a user only the datashares it owns or has a privilege on: GRANT ALTER ON DATASHARE <name> TO the user that reads grants"})
	}
	for _, o := range out {
		if err := send(o); err != nil {
			return err
		}
	}
	return nil
}
