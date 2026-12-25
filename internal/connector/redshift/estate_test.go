package redshift

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
)

func sha256Hex(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func ptr(s string) *string { return &s }

// odd is a table name that is only a name, whatever it looks like.
const odd = `a";drop table x;--/%`

func (f *fake) table(schema, name, oid, kind, owner string, columns ...[2]string) {
	f.tables[schema] = append(f.tables[schema], rec{"table_name": name, "table_type": kind})
	if oid != "" {
		f.classes[schema] = append(f.classes[schema], rec{"oid": oid, "relname": name, "relowner": owner})
	}
	q := qualified(schema, name)
	data := [][]*string{{}, {}}
	for _, c := range columns {
		f.columns[schema] = append(f.columns[schema], rec{"table_name": name, "column_name": c[0], "data_type": c[1], "is_nullable": "yes"})
		f.cols[q] = append(f.cols[q], c[0])
		for i := range data {
			data[i] = append(data[i], ptr("value-of-"+c[0]))
		}
	}
	f.data[q] = data
}

func (f *fake) view(sql string, r rec) { f.views[sql] = append(f.views[sql], r) }

// estate is a database with two local schemas, an external one, users, a
// group, nested roles, row-level security, a masking policy and datashares.
func estate(f *fake) {
	for _, s := range []rec{{"schema_name": "public", "schema_type": "local"}, {"schema_name": "hr", "schema_type": "local"}, {"schema_name": "lake", "schema_type": "external", "source_database": "gluedb"}, {"schema_name": "pg_catalog", "schema_type": "local"}} {
		f.view(qSchemas, s)
	}
	for i, u := range []string{"admin", "ana", "ben", "cara", "datactl_scan"} {
		super := "f"
		if u == "admin" {
			super = "t"
		}
		f.view(qUsers, rec{"usesysid": strconv.Itoa(100 + i), "usename": u, "usesuper": super})
	}
	f.view(qNamespaces, rec{"oid": "2200", "nspname": "public", "nspowner": "100"})
	f.view(qNamespaces, rec{"oid": "2201", "nspname": "hr", "nspowner": "100"})
	f.table("public", "orders", "500", "BASE TABLE", "100", [2]string{"id", "integer"}, [2]string{"email", "character varying"}, [2]string{"note", "character varying"})
	f.table("public", odd, "501", "BASE TABLE", "100", [2]string{`c"1`, "character varying"})
	f.table("public", "report", "502", "VIEW", "100", [2]string{"id", "integer"})
	f.table("hr", "people", "503", "BASE TABLE", "102", [2]string{"name", "character varying"})
	f.table("lake", "events", "", "EXTERNAL TABLE", "", [2]string{"payload", "character varying"})
	f.tableInfo["public"] = []rec{{"table_name": "orders", "tbl_rows": "2", "size": "6"}}
	f.tables["public"] = append(f.tables["public"], rec{"table_name": "late", "table_type": "VIEW"})
	f.classes["public"] = append(f.classes["public"], rec{"oid": "504", "relname": "late", "relowner": "100"})
	f.viewDefs["public"] = []rec{{"viewname": "late", "definition": "SELECT x FROM public.orders WITH NO SCHEMA BINDING;"}}
	f.late["public"] = []rec{{"viewname": "late", "table_name": "late", "columnname": "x", "column_name": "x", "columntype": "integer", "data_type": "integer"}}
	f.data[qualified("public", "late")] = [][]*string{}

	f.view(qRoles, rec{"role_id": "1", "role_name": "analyst"})
	f.view(qRoles, rec{"role_id": "2", "role_name": "reader"})
	f.view(qUserGrants, rec{"user_name": "ana", "role_name": "analyst"})
	f.view(qRoleParents, rec{"role_name": "analyst", "granted_role_name": "reader"})
	f.view(qGroups, rec{"grosysid": "10", "groname": "finance", "grolist": "{102}"})
	priv := func(schema, table, p, kind, who string) {
		f.view(qRelationPriv, rec{"namespace_name": schema, "relation_name": table, "privilege_type": p, "identity_name": who, "identity_type": kind, "admin_option": "f"})
	}
	priv("public", "orders", "SELECT", "role", "reader")
	priv("public", odd, "SELECT", "public", "public")
	priv("hr", "people", "SELECT", "group", "finance")
	schema := func(s, p, kind, who, scope string) {
		f.view(qSchemaPriv, rec{"namespace_name": s, "privilege_type": p, "identity_name": who, "identity_type": kind, "admin_option": "f", "privilege_scope": scope})
	}
	schema("public", "USAGE", "public", "public", "SCHEMA")
	schema("hr", "USAGE", "group", "finance", "SCHEMA")
	f.view(qColumnPriv, rec{"namespace_name": "public", "relation_name": "orders", "column_name": "id", "privilege_type": "SELECT", "identity_name": "cara", "identity_type": "user"})
	f.view(qDefaultPriv, rec{"schema_name": "hr", "object_type": "RELATION", "owner_name": "admin", "privilege_type": "SELECT", "grantee_name": "reader", "grantee_type": "role"})

	f.view(qRLSOn, rec{"relschema": "hr", "relname": "people", "is_rls_on": "t"})
	f.view(qRLSAttached, rec{"relschema": "hr", "relname": "people", "polname": "own_region", "is_pol_on": "t", "is_rls_on": "t"})
	f.view(qMasksAttached, rec{"policy_name": "hide_mail", "schema_name": "public", "table_name": "orders", "input_columns": `["email"]`, "output_columns": `["email"]`})

	f.view(qDatashares, rec{"share_name": "partner", "share_type": "OUTBOUND", "source_database": "dev"})
	f.view(qShareConsumers, rec{"share_name": "partner", "consumer_account": "210987654321"})
	f.view(qShareObjects, rec{"share_name": "partner", "object_type": "table", "object_name": "public.orders"})
}
