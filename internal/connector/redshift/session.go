package redshift

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"

	"github.com/ctlplne/datactl/internal/connector"
)

type session struct {
	cfg    connector.Config
	set    *settings
	scan   runner
	reader runner // reads grants and policies; the same as scan without grant_reader

	mu       sync.Mutex
	rights   map[runner]*rights
	policies *policies
}

func (s *session) Close() error {
	s.scan.close()
	if s.reader != s.scan {
		s.reader.close()
	}
	return nil
}

func quote(name string) string { return `"` + strings.ReplaceAll(name, `"`, `""`) + `"` }

func qualified(parts ...string) string {
	q := make([]string, len(parts))
	for i, p := range parts {
		q[i] = quote(p)
	}
	return strings.Join(q, ".")
}

func objectPath(parts ...string) string {
	p := make([]string, len(parts))
	for i, x := range parts {
		p[i] = strings.ReplaceAll(strings.ReplaceAll(x, "%", "%25"), "/", "%2F")
	}
	return strings.Join(p, "/")
}

func pathNames(p string) []string {
	parts := strings.Split(p, "/")
	for i := range parts {
		parts[i] = strings.ReplaceAll(strings.ReplaceAll(parts[i], "%2F", "/"), "%25", "%")
	}
	return parts
}

// Object IDs. A table of the warehouse keeps its OID when it is renamed. What
// is outside the warehouse, such as an external table, is known by name.
func (s *session) id(kind string, parts ...string) string {
	return "redshift://" + s.set.target + "/" + kind + "/" + objectPath(parts...)
}

func (s *session) databaseID() string { return s.id("database", s.set.database) }
func (s *session) schemaID(name string) string {
	return s.id("schema", s.set.database, name)
}

func (s *session) tableID(oid, schema, name string) string {
	if oid != "" {
		return s.id("table", s.set.database, oid)
	}
	return s.id("external", s.set.database, schema, name)
}

func each(ctx context.Context, r runner, sql string, params []string, f func(record)) error {
	return r.query(ctx, sql, params, func(rec record, _ []*string) error { f(rec); return nil })
}

// rights are what a database user can see of other people's grants and of the
// policies (cm_chap_system-tables and the page of each view).
type rights struct {
	user string
	// superuser sees everything.
	superuser bool
	// systemTables sees the grants on databases, schemas and columns, the
	// default privileges and who holds which role: ACCESS SYSTEM TABLE.
	systemTables bool
	// relations sees the grants on tables and views of others: SYSLOG ACCESS
	// UNRESTRICTED. Another page says that this access does not open metadata
	// views; only a real warehouse settles it.
	relations bool
	// policies sees the masking and row-level security policies: sys:secadmin.
	policies bool
	roles    []string
}

func (s *session) rightsOf(ctx context.Context, r runner) (*rights, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if x, ok := s.rights[r]; ok {
		return x, nil
	}
	x := &rights{}
	if err := each(ctx, r, qSelf, nil, func(v record) { x.user = v["u"] }); err != nil {
		return nil, err
	}
	if err := optional(each(ctx, r, qSelfInfo, nil, func(v record) {
		x.superuser = v.yes("superuser")
		x.relations = strings.EqualFold(v["syslog_access"], "UNRESTRICTED")
	})); err != nil {
		return nil, err
	}
	held := map[string]bool{}
	if err := optional(each(ctx, r, qSelfRoles, nil, func(v record) { held[v["role_name"]] = true })); err != nil {
		return nil, err
	}
	var parents [][2]string
	if err := optional(each(ctx, r, qRoleParents, nil, func(v record) { parents = append(parents, [2]string{v["role_name"], v["granted_role_name"]}) })); err != nil {
		return nil, err
	}
	for range parents {
		for _, p := range parents {
			if held[p[0]] {
				held[p[1]] = true
			}
		}
	}
	if err := optional(each(ctx, r, qAccessSystem, nil, func(v record) {
		name := v["identity_name"]
		if strings.EqualFold(v["identity_type"], "user") && name == x.user || held[name] {
			x.systemTables = true
		}
	})); err != nil {
		return nil, err
	}
	// The system-defined roles sys:monitor and sys:operator may read system
	// tables, and sys:secadmin the policies (roles-default).
	x.systemTables = x.systemTables || x.superuser || held["sys:monitor"] || held["sys:operator"] || held["sys:superuser"]
	x.policies = x.superuser || held["sys:secadmin"]
	x.relations = x.relations || x.superuser
	for n := range held {
		x.roles = append(x.roles, n)
	}
	slices.Sort(x.roles)
	if s.rights == nil {
		s.rights = map[runner]*rights{}
	}
	s.rights[r] = x
	return x, nil
}

// optional treats a refusal as an empty answer. Callers then know from the
// rights that they saw nothing.
func optional(err error) error {
	if errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrNotFound) {
		return nil
	}
	return err
}

// policies are the row-level security and masking policies. When they cannot
// be read, both are unknown, never none.
type policies struct {
	known bool
	rls   map[string]string            // schema and table -> policy
	masks map[string]map[string]string // schema and table -> column -> policy
	on    map[string]bool              // relations that SVV_RLS_RELATION shows as protected
}

func key(schema, table string) string { return schema + "\x00" + table }

// columnList reads the column names of the input_columns of a masking policy,
// which the view shows as a list in JSON.
func columnList(v string) []string {
	var out []string
	if json.Unmarshal([]byte(v), &out) == nil {
		return out
	}
	return nil
}

func (s *session) loadPolicies(ctx context.Context) (*policies, error) {
	s.mu.Lock()
	p := s.policies
	s.mu.Unlock()
	if p != nil {
		return p, nil
	}
	rt, err := s.rightsOf(ctx, s.reader)
	if err != nil {
		return nil, err
	}
	p = &policies{known: rt.policies, rls: map[string]string{}, masks: map[string]map[string]string{}, on: map[string]bool{}}
	// What this view shows is true even when it does not show everything.
	if err := optional(each(ctx, s.reader, qRLSOn, nil, func(v record) {
		if v.yes("is_rls_on") {
			p.on[key(v["relschema"], v["relname"])] = true
		}
	})); err != nil {
		return nil, err
	}
	if p.known {
		err := each(ctx, s.reader, qRLSAttached, nil, func(v record) {
			if v.yes("is_pol_on") && v.yes("is_rls_on") {
				p.rls[key(v["relschema"], v["relname"])] = v["polname"]
				p.on[key(v["relschema"], v["relname"])] = true
			}
		})
		bad := false
		if err == nil {
			err = each(ctx, s.reader, qMasksAttached, nil, func(v record) {
				k := key(v["schema_name"], v["table_name"])
				if p.masks[k] == nil {
					p.masks[k] = map[string]string{}
				}
				cols := columnList(v["input_columns"])
				out := columnList(v["output_columns"])
				if len(cols) == 0 && len(out) == 0 {
					bad = true
				}
				for _, c := range append(cols, out...) {
					p.masks[k][c] = v["policy_name"]
				}
			})
		}
		switch {
		case errors.Is(err, connector.ErrDenied):
			p.known = false
		case err != nil:
			return nil, err
		}
		if bad {
			p.known = false // a list that cannot be read hides which columns are masked
		}
	}
	s.mu.Lock()
	s.policies = p
	s.mu.Unlock()
	return p, nil
}
