package snowflake

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

const (
	qWhoAmI     = "SELECT CURRENT_USER() AS U, CURRENT_ROLE() AS R, CURRENT_WAREHOUSE() AS W, CURRENT_ACCOUNT() AS A, CURRENT_REGION() AS G, CURRENT_VERSION() AS V, CURRENT_SECONDARY_ROLES() AS S"
	qProbeTable = "SELECT TABLE_CATALOG, TABLE_SCHEMA, TABLE_NAME FROM " + usage + "TABLES WHERE DELETED IS NULL AND TABLE_TYPE = 'BASE TABLE' ORDER BY TABLE_ID LIMIT 200"
	maxProbes   = 10
	maxRoles    = 100
)

func probe(view string) string { return "SELECT 1 AS X FROM " + usage + view + " LIMIT 1" }

// The views that each operation reads, with the database role that may read them.
var probes = []struct {
	operation, grant string
	views            []string
}{
	{"discover", "SNOWFLAKE.OBJECT_VIEWER", []string{"DATABASES", "SCHEMATA", "TABLES", "COLUMNS", "STAGES"}},
	{"permissions", "SNOWFLAKE.SECURITY_VIEWER", []string{"USERS", "ROLES", "GRANTS_TO_USERS", "GRANTS_TO_ROLES", "GRANTS_TO_SHARES", "SHARES"}},
	{"permissions", "SNOWFLAKE.GOVERNANCE_VIEWER", []string{"POLICY_REFERENCES", "TAG_REFERENCES"}},
	{"activity", "SNOWFLAKE.GOVERNANCE_VIEWER and Enterprise Edition", []string{"ACCESS_HISTORY"}},
}

// Check proves each right with a harmless read and names what is missing and
// what the role and the user have beyond that.
func (s *session) Check(ctx context.Context) (connector.CheckReport, error) {
	rep := connector.CheckReport{Product: "Snowflake", Properties: map[string]string{"auth_mode": s.mode, "warehouse": s.set.warehouse, "role": s.who.role}}
	var secondary string
	err := s.all(ctx, statement{sql: qWhoAmI}, func(r row) error {
		rep.Identity = "user " + r.str("u") + " with role " + r.str("r")
		rep.Region, rep.Product, secondary = r.str("g"), "Snowflake "+r.str("v"), r.str("s")
		rep.Properties["account_locator"] = r.str("a")
		if r.str("w") == "" {
			rep.Missing = append(rep.Missing, "every operation: the warehouse cannot be used (GRANT USAGE ON WAREHOUSE)")
		}
		return nil
	})
	if err != nil {
		return rep, err
	}
	rep.Reachable = true
	var sec struct {
		Value string `json:"value"`
		Roles string `json:"roles"`
	}
	if json.Unmarshal([]byte(secondary), &sec) == nil && sec.Roles != "" {
		rep.Warnings = append(rep.Warnings, "secondary roles are active, so statements run with more than the configured role; set DEFAULT_SECONDARY_ROLES = () on the user")
	}
	var proofs []string
	for _, p := range probes {
		for _, v := range p.views {
			err := s.all(ctx, statement{sql: probe(v)}, nil)
			switch {
			case errors.Is(err, connector.ErrDenied):
				rep.Missing = append(rep.Missing, p.operation+": cannot read ACCOUNT_USAGE."+v+" (database role "+p.grant+")")
			case err != nil:
				return rep, err
			default:
				proofs = append(proofs, v)
			}
		}
	}
	proof := "one row of the views " + strings.Join(proofs, ", ")
	read, err := s.probeSample(ctx, &rep)
	if err != nil {
		return rep, err
	}
	if read != "" {
		proof += "; one row of " + read
	}
	rep.ReadProof = proof
	if err := s.excess(ctx, &rep); err != nil {
		if !errors.Is(err, connector.ErrDenied) && !errors.Is(err, connector.ErrIncomplete) {
			return rep, err
		}
		rep.Warnings = append(rep.Warnings, "privileges beyond the manifest are unknown: the grants of the role cannot be shown completely")
	}
	slices.Sort(rep.Excess)
	rep.Excess = slices.Compact(rep.Excess)
	return rep, nil
}

func (s *session) probeSample(ctx context.Context, rep *connector.CheckReport) (string, error) {
	var tables [][]string
	err := s.all(ctx, statement{sql: qProbeTable}, func(r row) error {
		if db := r.str("table_catalog"); s.wanted(connector.Scope{}, db) && db != "SNOWFLAKE" && len(tables) < maxProbes {
			tables = append(tables, []string{db, r.str("table_schema"), r.str("table_name")})
		}
		return nil
	})
	if errors.Is(err, connector.ErrDenied) {
		return "", nil // already reported as missing
	}
	if err != nil {
		return "", err
	}
	if len(tables) == 0 {
		rep.Warnings = append(rep.Warnings, "no table was found to prove a read of rows")
		return "", nil
	}
	for _, t := range tables {
		err := s.all(ctx, statement{sql: "SELECT 1 AS X FROM " + qualified(t...) + " LIMIT 1"}, nil)
		switch {
		case err == nil:
			return qualified(t...), nil
		case !errors.Is(err, connector.ErrDenied):
			return "", err
		}
	}
	rep.Missing = append(rep.Missing, fmt.Sprintf("sample: none of %d tables can be read (USAGE on the database and schema, SELECT on the table)", len(tables)))
	return "", nil
}

// showRows runs a SHOW command. A SHOW command returns at most 10000 rows
// (show-streams names the limit), so a list of that size may be cut.
func (s *session) showRows(ctx context.Context, sql string, each func(row) error) error {
	n := 0
	err := s.all(ctx, statement{sql: sql, noWarehouse: true}, func(r row) error { n++; return each(r) })
	if err == nil && n >= 10000 {
		return fmt.Errorf("%w: the SHOW command returned as many rows as it can", connector.ErrIncomplete)
	}
	return err
}

// expected reports a privilege that the manifest asks for.
func expected(on, privilege, name string) bool {
	switch privilege {
	case "USAGE":
		switch on {
		case "DATABASE", "SCHEMA", "WAREHOUSE", "STAGE", "ROLE", "FILE_FORMAT":
			return true
		case "DATABASE_ROLE":
			p, err := splitName(name)
			return err == nil && len(p) == 2 && p[0] == "SNOWFLAKE" && strings.HasSuffix(p[1], "_VIEWER")
		}
	case "SELECT":
		return on == "TABLE" || tableKinds[on] != "" || on == "STREAM" || on == "DYNAMIC_TABLE" || on == "ICEBERG_TABLE"
	case "READ":
		return on == "STAGE"
	}
	return false
}

// excess lists what the role, the roles below it and the user hold beyond what
// is needed. SHOW answers at once, unlike ACCOUNT_USAGE.
func (s *session) excess(ctx context.Context, rep *connector.CheckReport) error {
	if err := s.showRows(ctx, "SHOW GRANTS TO USER "+quote(s.who.user), func(r row) error {
		if role := r.str("role"); role != "" && role != s.who.role && role != "PUBLIC" {
			rep.Excess = append(rep.Excess, "the user also has the role "+role)
		}
		return nil
	}); err != nil {
		return err
	}
	queue, seen := []string{s.who.role}, map[string]bool{s.who.role: true}
	for len(queue) > 0 {
		role := queue[0]
		queue = queue[1:]
		if slices.Contains([]string{"ACCOUNTADMIN", "SECURITYADMIN", "SYSADMIN", "USERADMIN", "ORGADMIN"}, role) {
			rep.Excess = append(rep.Excess, "the system role "+role)
			continue
		}
		if err := s.showRows(ctx, "SHOW GRANTS TO ROLE "+quote(role), func(r row) error {
			on, privilege, name := upperWords(r.str("granted_on")), strings.ToUpper(r.str("privilege")), r.str("name")
			if on == "ROLE" && privilege == "USAGE" {
				if p, err := splitName(name); err == nil && len(p) == 1 && !seen[p[0]] && len(seen) < maxRoles {
					seen[p[0]] = true
					queue = append(queue, p[0])
				}
			}
			if !expected(on, privilege, name) && len(rep.Excess) < 100 {
				rep.Excess = append(rep.Excess, privilege+" on "+strings.ToLower(on)+" "+name)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}
