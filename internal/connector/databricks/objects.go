package databricks

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

// IDs are made of names, which are what grants, activity and changes use. Each
// part is escaped, so that no name can pass for two.
func (s *session) id(kind string, names ...string) string {
	id := "databricks://" + s.set.host + "/" + kind
	for _, n := range names {
		id += "/" + url.PathEscape(n)
	}
	return id
}

func objectPath(names ...string) string {
	for i, n := range names {
		names[i] = strings.NewReplacer("%", "%25", "/", "%2F").Replace(n)
	}
	return strings.Join(names, "/")
}

func (s *session) ref(id string, names ...string) connector.Ref {
	ns := ""
	if len(names) > 0 {
		ns = names[0]
	}
	return connector.Ref{Account: s.set.host, Namespace: ns, ID: id, Path: objectPath(slices.Clone(names)...)}
}

type metastore struct {
	ID    string `json:"metastore_id"`
	Name  string `json:"name"`
	Owner string `json:"owner"`
	Cloud string `json:"cloud"`
	Area  string `json:"region"`
}

type catalog struct {
	Name      string `json:"name"`
	Owner     string `json:"owner"`
	Type      string `json:"catalog_type"`
	Isolation string `json:"isolation_mode"`
	Browse    bool   `json:"browse_only"`
}

type schema struct {
	Name    string `json:"name"`
	Catalog string `json:"catalog_name"`
	Owner   string `json:"owner"`
	Browse  bool   `json:"browse_only"`
}

type table struct {
	Name     string `json:"name"`
	ID       string `json:"table_id"`
	Type     string `json:"table_type"`
	Owner    string `json:"owner"`
	Comment  string `json:"comment"`
	Location string `json:"storage_location"`
	Updated  int64  `json:"updated_at"`
	Browse   bool   `json:"browse_only"`
	Columns  []struct {
		Name     string `json:"name"`
		Type     string `json:"type_text"`
		Nullable bool   `json:"nullable"`
		Comment  string `json:"comment"`
		Position int    `json:"position"`
		Mask     *struct {
			Function string `json:"function_name"`
		} `json:"mask"`
	} `json:"columns"`
	Filter *struct {
		Function string `json:"function_name"`
	} `json:"row_filter"`
}

// named is the part that volumes, functions, models, locations, credentials
// and recipients have in common. Fields that hold tokens, activation links,
// sharing codes or keys are not decoded.
type named struct {
	Name       string `json:"name"`
	Owner      string `json:"owner"`
	Comment    string `json:"comment"`
	Type       string `json:"volume_type"`
	Location   string `json:"storage_location"`
	URL        string `json:"url"`
	Credential string `json:"credential_name"`
	Auth       string `json:"authentication_type"`
	Browse     bool   `json:"browse_only"`
}

func (s *session) metastore(ctx context.Context) (metastore, error) {
	var m metastore
	err := s.c.get(ctx, uc+"metastore_summary", nil, &m)
	if err == nil && m.ID == "" {
		err = errors.New("databricks: the workspace has no Unity Catalog metastore")
	}
	return m, err
}

// The legacy Hive metastore is listed beside the catalogs and has access
// control of its own; the system catalog is Databricks' own.
const hive = "hive_metastore"

func skipped(c catalog) bool {
	return c.Name == "system" || c.Name == "__databricks_internal" || c.Type == "SYSTEM_CATALOG" || c.Type == "INTERNAL_CATALOG"
}

// catalogs lists the catalogs in scope in name order.
func (s *session) catalogs(ctx context.Context, scope connector.Scope) ([]catalog, error) {
	var out []catalog
	err := list(ctx, s.c, uc+"catalogs", paged("include_browse", "true"), "catalogs", func(c catalog) error {
		if c.Name != "" && !skipped(c) && s.set.wanted(scope, c.Name) {
			out = append(out, c)
		}
		return nil
	})
	slices.SortFunc(out, func(a, b catalog) int { return strings.Compare(a.Name, b.Name) })
	return out, err
}

func (s *session) schemas(ctx context.Context, scope connector.Scope, c string) ([]schema, error) {
	var out []schema
	err := list(ctx, s.c, uc+"schemas", paged("catalog_name", c, "include_browse", "true"), "schemas", func(x schema) error {
		if x.Name != "" && x.Name != "information_schema" && scope.MayContain(objectPath(c, x.Name)) {
			out = append(out, x)
		}
		return nil
	})
	slices.SortFunc(out, func(a, b schema) int { return strings.Compare(a.Name, b.Name) })
	return out, err
}

type contents struct {
	tables                     []table
	volumes, functions, models []named
	denied                     []string // kinds that may not be listed
}

func (s *session) contents(ctx context.Context, c, sch string) (contents, error) {
	var out contents
	q := func() url.Values { return paged("catalog_name", c, "schema_name", sch, "include_browse", "true") }
	note := func(kind string, err error) error {
		if errors.Is(err, connector.ErrDenied) {
			out.denied = append(out.denied, kind)
			return nil
		}
		return err
	}
	add := func(to *[]named) func(named) error {
		return func(n named) error { *to = append(*to, n); return nil }
	}
	if err := note("tables", list(ctx, s.c, uc+"tables", q(), "tables", func(t table) error { out.tables = append(out.tables, t); return nil })); err != nil {
		return out, err
	}
	if err := note("volumes", list(ctx, s.c, uc+"volumes", q(), "volumes", add(&out.volumes))); err != nil {
		return out, err
	}
	if err := note("functions", list(ctx, s.c, uc+"functions", q(), "functions", add(&out.functions))); err != nil {
		return out, err
	}
	err := note("models", list(ctx, s.c, uc+"models", q(), "registered_models", add(&out.models)))
	return out, err
}

var tableTypes = map[string]string{"MANAGED": "table", "EXTERNAL": "table", "VIEW": "view", "MATERIALIZED_VIEW": "table", "STREAMING_TABLE": "table",
	"MANAGED_SHALLOW_CLONE": "table", "EXTERNAL_SHALLOW_CLONE": "table", "FOREIGN": "external_table", "METRIC_VIEW": "view"}
