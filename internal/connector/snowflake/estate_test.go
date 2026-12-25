package snowflake

import (
	"errors"
	"strconv"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

func ptr(s string) *string { return &s }

// odd is a table name that is only a name, whatever it looks like.
const odd = `a";drop table x;--/%`

// estate is a small account: one database with two schemas, a shared database,
// users, roles, a database role and a share.
func estate(f *fake) {
	old := strconv.FormatInt(time.Now().Add(-48*time.Hour).UnixMilli(), 10)
	db := func(id, name, kind string) {
		f.add("DATABASES", rec{"DATABASE_ID": id, "DATABASE_NAME": name, "DATABASE_OWNER": "SYSADMIN", "TYPE": kind, "RETENTION_TIME": "1", "CREATED_MS": old, "ALTERED_MS": old})
	}
	db("10", "SALES", "STANDARD")
	db("11", "VENDOR", "IMPORTED DATABASE")
	schema := func(id, name string) {
		f.add("SCHEMATA", rec{"SCHEMA_ID": id, "SCHEMA_NAME": name, "CATALOG_NAME": "SALES", "SCHEMA_OWNER": "SYSADMIN", "IS_MANAGED_ACCESS": "NO", "RETENTION_TIME": "1", "CREATED_MS": old, "ALTERED_MS": old})
	}
	schema("20", "PUBLIC")
	schema("21", "hr data")
	tbl := func(id, schema, name, kind, rows string, columns ...[2]string) {
		f.add("TABLES", rec{"TABLE_ID": id, "TABLE_NAME": name, "TABLE_SCHEMA": schema, "TABLE_CATALOG": "SALES", "TABLE_OWNER": "SYSADMIN", "TABLE_TYPE": kind,
			"IS_DYNAMIC": "NO", "ROW_COUNT": rows, "BYTES": "2048", "RETENTION_TIME": "1", "CREATED_MS": old, "ALTERED_MS": old})
		data := &table{}
		for i, c := range columns {
			f.add("COLUMNS", rec{"TABLE_ID": id, "TABLE_CATALOG": "SALES", "COLUMN_NAME": c[0], "DATA_TYPE": c[1], "IS_NULLABLE": "YES", "ORDINAL_POSITION": strconv.Itoa(i + 1)})
			data.columns = append(data.columns, c[0])
		}
		data.rows = [][]*string{}
		for range min(int(num(rows)), 3) {
			var r []*string
			for _, c := range columns {
				r = append(r, ptr("value-of-"+c[0]))
			}
			data.rows = append(data.rows, r)
		}
		f.data[qualified("SALES", schema, name)] = data
	}
	tbl("100", "PUBLIC", "CUSTOMERS", "BASE TABLE", "3", [2]string{"ID", "NUMBER"}, [2]string{"EMAIL", "TEXT"}, [2]string{"SEEN", "TIMESTAMP_NTZ"}, [2]string{"DOC", "VARIANT"})
	tbl("101", "PUBLIC", odd, "BASE TABLE", "1", [2]string{`c"1`, "TEXT"})
	tbl("102", "hr data", "people", "BASE TABLE", "2", [2]string{"name", "TEXT"}, [2]string{"SALARY", "NUMBER"}, [2]string{"BLOB", "BINARY"})
	tbl("103", "PUBLIC", "BIG", "BASE TABLE", "5000000", [2]string{"X", "TEXT"})
	tbl("104", "PUBLIC", "V_CUSTOMERS", "VIEW", "0", [2]string{"ID", "NUMBER"})
	f.add("STAGES", rec{"STAGE_ID": "300", "STAGE_NAME": "DROPZONE", "STAGE_SCHEMA": "PUBLIC", "STAGE_CATALOG": "SALES", "STAGE_TYPE": "External Named",
		"STAGE_URL": "s3://bucket/path?sig=" + "not-a-real-signature", "CREATED_MS": old, "ALTERED_MS": old})
	f.files[qualified("SALES", "PUBLIC", "DROPZONE")] = []rec{{"name": "s3://bucket/path/a.csv", "size": "12", "md5": "abc", "last_modified": "Mon, 21 Dec 2026 10:00:00 GMT"}}
	f.streams = []rec{{"name": "CUSTOMER_CHANGES", "database_name": "SALES", "schema_name": "PUBLIC", "table_name": "SALES.PUBLIC.CUSTOMERS"}}
	f.add("SHARES", rec{"NAME": "PARTNER", "DATABASE_NAME": "SALES", "TARGET_ACCOUNTS": "OTHERORG.THEM", "LISTING_GLOBAL_NAME": "GZT0ABC", "CREATED_MS": old})

	f.add("POLICY_REFERENCES", rec{"POLICY_KIND": "ROW_ACCESS_POLICY", "POLICY_DB": "SALES", "POLICY_SCHEMA": "PUBLIC", "POLICY_NAME": "REGION", "REF_DATABASE_NAME": "SALES", "REF_SCHEMA_NAME": "hr data", "REF_ENTITY_NAME": "people", "REF_ENTITY_DOMAIN": "TABLE"})
	f.add("POLICY_REFERENCES", rec{"POLICY_KIND": "MASKING_POLICY", "POLICY_DB": "SALES", "POLICY_SCHEMA": "PUBLIC", "POLICY_NAME": "HIDE", "REF_DATABASE_NAME": "SALES", "REF_SCHEMA_NAME": "PUBLIC", "REF_ENTITY_NAME": "CUSTOMERS", "REF_ENTITY_DOMAIN": "TABLE", "REF_COLUMN_NAME": "EMAIL"})
	f.add("POLICY_REFERENCES", rec{"POLICY_KIND": "MASKING_POLICY", "POLICY_DB": "SALES", "POLICY_SCHEMA": "PUBLIC", "POLICY_NAME": "TAGGED", "REF_DATABASE_NAME": "SALES", "REF_SCHEMA_NAME": "PUBLIC", "REF_ENTITY_NAME": "PII", "REF_ENTITY_DOMAIN": "TAG"})
	f.add("TAG_REFERENCES", rec{"DOMAIN": "COLUMN", "OBJECT_DATABASE": "SALES", "OBJECT_SCHEMA": "hr data", "OBJECT_NAME": "people", "COLUMN_NAME": "SALARY", "TAG_DATABASE": "SALES", "TAG_SCHEMA": "PUBLIC", "TAG_NAME": "PII", "TAG_VALUE": "pay"})
	f.add("TAG_REFERENCES", rec{"DOMAIN": "TABLE", "OBJECT_DATABASE": "SALES", "OBJECT_SCHEMA": "PUBLIC", "OBJECT_NAME": "CUSTOMERS", "TAG_DATABASE": "SALES", "TAG_SCHEMA": "PUBLIC", "TAG_NAME": "OWNER", "TAG_VALUE": "crm"})

	user := func(name, typ, def, secondary string) {
		f.add("USERS", rec{"NAME": name, "LOGIN_NAME": name, "TYPE": typ, "DISABLED": "false", "DEFAULT_ROLE": def, "DEFAULT_SECONDARY_ROLE": secondary})
	}
	user("ANA", "PERSON", "ANALYST", "")
	user("BEN", "PERSON", "PUBLIC", "")
	user("LOADER", "SERVICE", "LOAD", "ALL")
	for _, r := range []string{"ANALYST", "READER", "LOAD", "SYSADMIN", "DATACTL_SCAN"} {
		f.add("ROLES", rec{"NAME": r, "ROLE_TYPE": "ROLE"})
	}
	f.add("ROLES", rec{"NAME": "HR_READ", "ROLE_TYPE": "DATABASE_ROLE", "ROLE_DATABASE_NAME": "SALES"})
	has := func(user, role string) {
		f.add("GRANTS_TO_USERS", rec{"ROLE": role, "GRANTEE_NAME": user, "GRANTED_TO": "USER", "GRANTED_BY": "SECURITYADMIN", "CREATED_ON": "c1"})
	}
	has("ANA", "ANALYST")
	has("BEN", "ANALYST")
	has("LOADER", "LOAD")
	grant := func(priv, on, db, schema, name, to, grantee string) {
		r := rec{"PRIVILEGE": priv, "GRANTED_ON": on, "NAME": name, "GRANTED_TO": to, "GRANTEE_NAME": grantee, "GRANT_OPTION": "false", "GRANTED_BY": "SYSADMIN", "CREATED_ON": "c1"}
		if db != "" {
			r["TABLE_CATALOG"] = db
		}
		if schema != "" {
			r["TABLE_SCHEMA"] = schema
		}
		f.add("GRANTS_TO_ROLES", r)
	}
	grant("USAGE", "ROLE", "", "", "READER", "ROLE", "ANALYST")
	grant("USAGE", "DATABASE", "", "", "SALES", "ROLE", "READER")
	grant("USAGE", "SCHEMA", "SALES", "", "PUBLIC", "ROLE", "READER")
	grant("SELECT", "TABLE", "SALES", "PUBLIC", "CUSTOMERS", "ROLE", "READER")
	grant("SELECT", "TABLE", "SALES", "PUBLIC", odd, "ROLE", "READER")
	grant("USAGE", "DATABASE_ROLE", "SALES", "", "HR_READ", "ROLE", "LOAD")
	grant("USAGE", "DATABASE", "", "", "SALES", "DATABASE_ROLE", "HR_READ")
	grant("USAGE", "SCHEMA", "SALES", "", "hr data", "DATABASE_ROLE", "HR_READ")
	grant("SELECT", "TABLE", "SALES", "hr data", "people", "DATABASE_ROLE", "HR_READ")
	grant("OWNERSHIP", "TABLE", "SALES", "PUBLIC", "BIG", "ROLE", "LOAD")
	grant("MANAGE GRANTS", "ACCOUNT", "", "", "ACCT", "ROLE", "SECURITYADMIN")
	grant("SELECT", "TABLE", "SALES", "PUBLIC", "CUSTOMERS", "USER", "BEN")
	f.add("GRANTS_TO_SHARES", rec{"PRIVILEGE": "SELECT", "GRANTED_ON": "TABLE", "OBJECT_NAME": "CUSTOMERS", "OBJECT_DATABASE": "SALES", "OBJECT_SCHEMA": "PUBLIC", "SHARE_NAME": "PARTNER"})
	// What the scanning role holds, as SHOW sees it.
	has("DATACTL_SCAN", "DATACTL_SCAN")
	grant("USAGE", "WAREHOUSE", "", "", "DATACTL_WH", "ROLE", "DATACTL_SCAN")
	grant("USAGE", "DATABASE", "", "", "SALES", "ROLE", "DATACTL_SCAN")
	grant("SELECT", "TABLE", "SALES", "PUBLIC", "CUSTOMERS", "ROLE", "DATACTL_SCAN")
}

func itoa(n int) string { return strconv.Itoa(n) }

func isIncomplete(err error) bool { return errors.Is(err, connector.ErrIncomplete) }
