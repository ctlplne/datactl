package databricks

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

const maxProbes = 10

// Check proves each right with a harmless read, and names what is missing and
// what the service principal holds beyond that. The reads of rows start the
// warehouse.
func (s *session) Check(ctx context.Context) (connector.CheckReport, error) {
	rep := connector.CheckReport{Product: "Databricks Unity Catalog", Properties: map[string]string{"auth_mode": s.set.mode, "warehouse": s.set.warehouse}}
	var u self
	if err := s.c.get(ctx, "/api/2.0/preview/scim/v2/Me", nil, &u); err != nil {
		return rep, err
	}
	rep.Identity, rep.Reachable = u.Name, true
	m, err := s.metastore(ctx)
	if err != nil {
		return rep, err
	}
	rep.Region = m.Area
	if s.set.mode == ModeToken {
		rep.Warnings = append(rep.Warnings, "a personal access token acts as a person and lives long; use OAuth for a service principal")
	} else if s.set.scopes == "all-apis" {
		rep.Warnings = append(rep.Warnings, "the OAuth scope all-apis lets the token use every API that the service principal may")
	}
	whole, err := s.seesEverything(ctx, m)
	if err != nil {
		return rep, err
	}
	if !whole {
		rep.Missing = append(rep.Missing, "discover and permissions: without READ METADATA on the metastore, what this principal may not see is missing")
	}
	proofs := []string{"the metastore summary"}
	try := func(operation, what string, err error) error {
		switch {
		case errors.Is(err, connector.ErrDenied), errors.Is(err, connector.ErrNotFound):
			rep.Missing = append(rep.Missing, operation+": "+what)
		case err != nil:
			return err
		}
		return nil
	}
	for _, x := range []struct{ path, field, what string }{
		{"recipients", "recipients", "recipients cannot be listed (USE RECIPIENT)"},
		{"shares", "shares", "shares cannot be listed (USE SHARE)"},
	} {
		if err := try("permissions", x.what, list(ctx, s.c, uc+x.path, paged(), x.field, func(named) error { return nil })); err != nil {
			return rep, err
		}
	}
	if err := try("permissions", "users and groups of the workspace cannot be listed", s.c.get(ctx, "/api/2.0/preview/scim/v2/Groups", map[string][]string{"startIndex": {"1"}, "count": {"1"}}, nil)); err != nil {
		return rep, err
	}
	cats, err := s.catalogs(ctx, connector.Scope{})
	if err != nil {
		return rep, err
	}
	var tables [][]string
	for _, c := range cats {
		if c.Name == hive {
			rep.Warnings = append(rep.Warnings, "the legacy Hive metastore is not read")
			continue
		}
		if err := s.excess(ctx, &rep, u, "catalog", c.Name); err != nil {
			return rep, err
		}
		if len(tables) >= maxProbes {
			continue
		}
		schemas, err := s.schemas(ctx, connector.Scope{}, c.Name)
		if errors.Is(err, connector.ErrDenied) {
			continue
		}
		if err != nil {
			return rep, err
		}
		for _, sc := range schemas[:min(len(schemas), maxProbes)] {
			err := list(ctx, s.c, uc+"tables", paged("catalog_name", c.Name, "schema_name", sc.Name), "tables", func(t table) error {
				if len(tables) < maxProbes && tableTypes[t.Type] == "table" {
					tables = append(tables, []string{c.Name, sc.Name, t.Name})
				}
				return nil
			})
			if err != nil && !errors.Is(err, connector.ErrDenied) {
				return rep, err
			}
		}
	}
	read := ""
	for _, t := range tables {
		_, err := s.c.run(ctx, statement{sql: "SELECT 1 FROM " + qualified(t...) + " LIMIT 1"}, func([]*string) error { return nil })
		if errors.Is(err, connector.ErrDenied) {
			continue
		}
		if err != nil {
			return rep, err
		}
		read = qualified(t...)
		break
	}
	switch {
	case read != "":
		proofs = append(proofs, "one row of "+read)
	case len(tables) > 0:
		rep.Missing = append(rep.Missing, "sample: none of the tables tried can be read (USE CATALOG, USE SCHEMA, SELECT)")
	default:
		rep.Warnings = append(rep.Warnings, "no table was found to prove a read of rows")
	}
	for _, v := range []string{"table_lineage", "audit"} {
		_, err := s.c.run(ctx, statement{sql: "SELECT 1 FROM system.access." + v + " LIMIT 1"}, func([]*string) error { return nil })
		if err := try("activity", "system.access."+v+" cannot be read", err); err != nil {
			return rep, err
		}
	}
	rep.ReadProof = strings.Join(proofs, "; ")
	slices.Sort(rep.Excess)
	rep.Excess = slices.Compact(rep.Excess)
	return rep, nil
}

// The privileges that the manifest asks for.
var expected = []string{"USE_CATALOG", "USE_SCHEMA", "SELECT", "READ_VOLUME", "BROWSE", "READ_METADATA", "USE_SHARE", "USE_RECIPIENT"}

// excess lists what the service principal, or a group of it, holds on a
// container beyond reading.
func (s *session) excess(ctx context.Context, rep *connector.CheckReport, u self, kind, name string) error {
	names := []string{u.Name}
	for _, g := range u.Groups {
		names = append(names, g.Display)
	}
	for _, who := range names {
		l, err := s.effective(ctx, kind, name, who)
		if errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrNotFound) {
			rep.Warnings = append(rep.Warnings, "privileges beyond the manifest on "+kind+" "+name+" are unknown")
			return nil
		}
		if err != nil {
			return err
		}
		for _, a := range l {
			for _, p := range a.Privileges {
				if !slices.Contains(expected, p.Name) && len(rep.Excess) < 100 {
					rep.Excess = append(rep.Excess, p.Name+" on "+kind+" "+name)
				}
			}
		}
	}
	return nil
}
