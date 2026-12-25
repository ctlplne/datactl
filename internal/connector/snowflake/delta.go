package snowflake

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

const (
	deltaPrefix = "sfd1:"
	// deltaOverlap reaches back behind the last reading, because a row can
	// appear in ACCOUNT_USAGE up to three hours after its change.
	deltaOverlap = 4 * time.Hour
	// deltaLife is how old a position may be before everything is listed again.
	deltaLife = 14 * 24 * time.Hour
)

// ReadDelta reports the databases, schemas, tables and stages that were
// altered or dropped since the position, by LAST_ALTERED and DELETED. A change
// of a tag, a policy or a grant does not move these, so a complete listing
// reads those. The clock of the position is the one of Snowflake.
func (s *session) ReadDelta(ctx context.Context, scope connector.Scope, cur string, emit func(connector.Change) error) (string, error) {
	var now int64
	if err := s.all(ctx, statement{sql: qNow}, func(r row) error { now = r.num("now_ms"); return nil }); err != nil {
		return "", err
	}
	next := deltaPrefix + strconv.FormatInt(now, 10)
	if cur == "" {
		return next, nil
	}
	text, ok := strings.CutPrefix(cur, deltaPrefix)
	since, err := strconv.ParseInt(text, 10, 64)
	if !ok || err != nil || since > now || now-since > deltaLife.Milliseconds() {
		return "", connector.ErrCursorExpired
	}
	p, err := s.loadPolicies(ctx)
	if err != nil {
		return "", err
	}
	from := strconv.FormatInt(max(0, since-deltaOverlap.Milliseconds()), 10)
	args := []string{from, from}
	deliver := func(r row, db string, o connector.Object) error {
		if !s.wanted(scope, db) {
			return nil
		}
		if ok, _ := scope.Match(o.Ref.Path); !ok && !scope.MayContain(o.Ref.Path) {
			return nil
		}
		if r.str("deleted_ms") != "" {
			return emit(connector.Change{Kind: "delete", Object: connector.Object{Ref: connector.Ref{ID: o.Ref.ID}}})
		}
		return emit(connector.Change{Kind: "upsert", Object: o})
	}
	// Identifiers of the containers, so that changed objects keep their parent.
	databases, schemas := map[string]string{}, map[string]string{}
	if err := s.all(ctx, statement{sql: qDatabases}, func(r row) error {
		d := s.databaseObject(r)
		databases[d.name] = d.obj.Ref.ID
		return nil
	}); err != nil {
		return "", err
	}
	if err := s.all(ctx, statement{sql: qSchemasAll}, func(r row) error {
		o := s.schemaObject(r)
		schemas[key(o.Ref.Namespace, o.Name)] = o.Ref.ID
		return nil
	}); err != nil {
		return "", err
	}
	if err := s.all(ctx, statement{sql: qDatabasesChanged, args: args}, func(r row) error {
		d := s.databaseObject(r)
		return deliver(r, d.name, d.obj)
	}); err != nil {
		return "", err
	}
	if err := s.all(ctx, statement{sql: qSchemasChanged, args: args}, func(r row) error {
		o := s.schemaObject(r)
		o.Parent = databases[o.Ref.Namespace]
		return deliver(r, o.Ref.Namespace, o)
	}); err != nil {
		return "", err
	}
	type changed struct {
		r row
		o connector.Object
	}
	var tables []changed
	if err := s.all(ctx, statement{sql: qTablesChanged, args: args}, func(r row) error {
		if o, ok := s.tableObject(r, p, schemas[key(r.str("table_catalog"), r.str("table_schema"))]); ok {
			tables = append(tables, changed{r, o})
		}
		return nil
	}); err != nil {
		return "", err
	}
	for _, t := range tables {
		names := pathNames(t.o.Ref.Path)
		if t.r.str("deleted_ms") == "" && s.wanted(scope, names[0]) {
			id := t.r.str("table_id")
			if err := s.all(ctx, statement{sql: qColumnsOfTable, args: []string{id}}, func(r row) error {
				t.o.Columns = append(t.o.Columns, column(r, p, names[0], names[1], names[2]))
				return nil
			}); err != nil {
				return "", err
			}
		}
		if err := deliver(t.r, names[0], t.o); err != nil {
			return "", err
		}
	}
	err = s.all(ctx, statement{sql: qStagesChanged, args: args}, func(r row) error {
		o := s.stageObject(r, schemas[key(r.str("stage_catalog"), r.str("stage_schema"))])
		return deliver(r, o.Ref.Namespace, o)
	})
	if err != nil {
		return "", err
	}
	return next, nil
}
