package redshift

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

var probeViews = []struct{ operation, view string }{
	{"discover", "svv_all_schemas"}, {"discover", "svv_all_tables"}, {"discover", "svv_all_columns"},
	{"permissions", "svv_user_grants"}, {"permissions", "svv_role_grants"}, {"permissions", "svv_relation_privileges"},
	{"permissions", "svv_schema_privileges"}, {"permissions", "svv_column_privileges"},
	{"activity", "sys_query_detail"},
}

// Check proves each right with a harmless read, says what each user cannot see
// and which statement would open it, and what it holds beyond the manifest.
func (s *session) Check(ctx context.Context) (connector.CheckReport, error) {
	rep := connector.CheckReport{Product: "Amazon Redshift", Properties: map[string]string{"transport": s.set.transport, "database": s.set.database}}
	var database string
	if err := each(ctx, s.scan, qSelf, nil, func(v record) {
		rep.Identity, database, rep.Product = v["u"], v["d"], v["v"]
	}); err != nil {
		return rep, err
	}
	rep.Reachable = true
	if database != s.set.database {
		rep.Missing = append(rep.Missing, "every operation: the connection is to database "+database)
	}
	var proofs []string
	for _, p := range probeViews {
		err := each(ctx, s.scan, "SELECT 1 AS x FROM "+p.view+" LIMIT 1", nil, func(record) {})
		switch {
		case errors.Is(err, connector.ErrDenied):
			rep.Missing = append(rep.Missing, p.operation+": cannot read "+p.view)
		case err != nil:
			return rep, err
		default:
			proofs = append(proofs, p.view)
		}
	}
	rt, err := s.rightsOf(ctx, s.reader)
	if err != nil {
		return rep, err
	}
	who := quote(rt.user)
	if !rt.systemTables {
		rep.Missing = append(rep.Missing, "permissions: grants of others on databases, schemas and columns and the holders of roles are not visible (GRANT ACCESS SYSTEM TABLE TO ROLE <role of "+who+">)")
	}
	if !rt.relations {
		rep.Missing = append(rep.Missing, "permissions: grants of others on tables are not visible (ALTER USER "+who+" SYSLOG ACCESS UNRESTRICTED)")
	}
	if !rt.policies {
		rep.Missing = append(rep.Missing, "permissions: row-level security and masking are unknown; reading them takes sys:secadmin, which belongs to a second user (grant_reader)")
	}
	if !rt.superuser && rt.relations {
		if err := s.checkViews(ctx, &rep); err != nil {
			return rep, err
		}
	}
	own, err := s.rightsOf(ctx, s.scan)
	if err != nil {
		return rep, err
	}
	if own.superuser {
		rep.Excess = append(rep.Excess, "the user that scans is a superuser")
	}
	if slices.Contains(own.roles, "sys:secadmin") {
		rep.Excess = append(rep.Excess, "the user that scans holds sys:secadmin, which can create users and grant roles; use grant_reader instead")
	}
	if s.reader != s.scan {
		rep.Properties["grant_reader"] = rt.user
		switch {
		case rt.superuser:
			rep.Excess = append(rep.Excess, "the user that reads grants is a superuser, which can do anything in the warehouse")
		case rt.policies:
			rep.Excess = append(rep.Excess, "the user that reads grants holds sys:secadmin: it can create and drop users and roles, grant roles and manage policies. It is needed to read row-level security and masking policies")
		}
	}
	held := append([]string{own.user}, own.roles...)
	err = each(ctx, s.scan, qRelationPriv, nil, func(v record) {
		if slices.Contains(held, v["identity_name"]) && !strings.EqualFold(v["privilege_type"], "SELECT") && len(rep.Excess) < 100 {
			rep.Excess = append(rep.Excess, strings.ToUpper(v["privilege_type"])+" on "+v["namespace_name"]+"."+v["relation_name"])
		}
	})
	if err := optional(err); err != nil {
		return rep, err
	}
	read, err := s.probeSample(ctx, &rep)
	if err != nil {
		return rep, err
	}
	rep.ReadProof = "one row of " + strings.Join(proofs, ", ")
	if read != "" {
		rep.ReadProof += " and of " + read
	}
	slices.Sort(rep.Excess)
	rep.Excess = slices.Compact(rep.Excess)
	return rep, nil
}

func (s *session) probeSample(ctx context.Context, rep *connector.CheckReport) (string, error) {
	schemas, err := s.schemas(ctx, connector.Scope{})
	if err != nil {
		return "", optional(err)
	}
	tried := 0
	for _, sc := range schemas {
		if sc.kind == "external" {
			continue
		}
		var tables []string
		if err := optional(each(ctx, s.scan, qTables, []string{sc.name}, func(v record) {
			if tableKinds[strings.ToLower(v["table_type"])] == "table" {
				tables = append(tables, v["table_name"])
			}
		})); err != nil {
			return "", err
		}
		for _, t := range tables {
			if tried++; tried > 10 {
				break
			}
			err := each(ctx, s.scan, "SELECT 1 AS x FROM "+qualified(sc.name, t)+" LIMIT 1", nil, func(record) {})
			switch {
			case err == nil:
				return qualified(sc.name, t), nil
			case !errors.Is(err, connector.ErrDenied):
				return "", err
			}
		}
	}
	if tried == 0 {
		rep.Warnings = append(rep.Warnings, "no table was found to prove a read of rows")
	} else {
		rep.Missing = append(rep.Missing, "sample: no table could be read (USAGE on the schema, SELECT on the table)")
	}
	return "", nil
}

// checkTime bounds the comparison within Check, which a person waits for.
var checkTime = 60 * time.Second

// checkViews reads the permissions once, which compares a sample of them with
// HAS_TABLE_PRIVILEGE, and reports what the comparison found.
func (s *session) checkViews(parent context.Context, rep *connector.CheckReport) error {
	ctx, cancel := context.WithTimeout(parent, checkTime)
	defer cancel()
	seen := map[string]bool{}
	err := s.ReadAccess(ctx, connector.Scope{}, func(f connector.AccessFact) error {
		switch {
		case f.Gap != nil && (strings.HasPrefix(f.Gap.Reason, hiddenGrants) || strings.HasPrefix(f.Gap.Reason, unverified)):
			if !seen[f.Gap.Reason] {
				rep.Missing = append(rep.Missing, "permissions: "+f.Gap.Reason)
			}
			seen[f.Gap.Reason] = true
		case f.Principal != nil && f.Principal.Attributes["warehouse_disagrees"] != "":
			rep.Warnings = append(rep.Warnings, "user "+f.Principal.Name+": "+f.Principal.Attributes["warehouse_disagrees"])
		}
		return nil
	})
	if err != nil && ctx.Err() != nil && parent.Err() == nil {
		rep.Warnings = append(rep.Warnings, "the comparison of the grant views with HAS_TABLE_PRIVILEGE did not finish within "+checkTime.String()+"; the next scan finishes it")
		return nil
	}
	if err != nil && !errors.Is(err, connector.ErrIncomplete) && !errors.Is(err, connector.ErrDenied) {
		return err
	}
	return nil
}
