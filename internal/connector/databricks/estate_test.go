package databricks

import (
	"strconv"
	"time"
)

const (
	ana, ben = "ana@nordvik-invented.no", "ben@nordvik-invented.no"
	odd      = "a`;drop table x"
)

func col(name, typ string, position int) obj {
	return obj{"name": name, "type_text": typ, "position": position, "nullable": true}
}

// estate is a small account: two readers, a masked column, a filtered table, a
// name that looks like a statement, files, a share and the legacy metastore.
func estate(f *fake) {
	f.owner = "metastore admins"
	f.users = []obj{{"id": "id-" + ana, "userName": ana, "active": true}, {"id": "id-" + ben, "userName": ben, "active": true}}
	f.principals = []obj{{"id": "id-" + scanApp, "applicationId": scanApp, "displayName": "datactl scan", "active": true},
		{"id": "id-" + changeApp, "applicationId": changeApp, "displayName": "datactl changes", "active": true}}
	f.groups = []obj{
		{"id": "g1", "displayName": "analysts", "members": []obj{{"value": "id-" + ana}}},
		{"id": "g2", "displayName": "metastore admins", "members": []obj{}},
	}
	f.catalogs = []obj{
		{"name": "main", "owner": "metastore admins", "catalog_type": "MANAGED_CATALOG", "isolation_mode": "OPEN"},
		{"name": "hive_metastore", "catalog_type": "MANAGED_CATALOG"},
		{"name": "system", "catalog_type": "SYSTEM_CATALOG"},
	}
	f.schemas["main"] = []obj{{"name": "sales", "catalog_name": "main", "owner": "metastore admins"}, {"name": "information_schema", "catalog_name": "main"}}
	mask := col("national_id", "string", 2)
	mask["mask"] = obj{"function_name": "main.sales.hide"}
	f.tables["main.sales"] = []obj{
		{"name": "customers", "table_id": "t1", "table_type": "MANAGED", "owner": "metastore admins", "updated_at": 1, "columns": []obj{col("id", "bigint", 0), col("email", "string", 1), mask}},
		{"name": "orders", "table_id": "t2", "table_type": "MANAGED", "owner": "metastore admins", "columns": []obj{col("note", "string", 0)}, "row_filter": obj{"function_name": "main.sales.mine"}},
		{"name": odd, "table_id": "t3", "table_type": "MANAGED", "owner": "metastore admins", "columns": []obj{col("v`w", "struct<a:int>", 0)}},
	}
	f.rows["`main`.`sales`.`customers`"] = [][]*string{{ptr("1"), ptr("ingrid.solheim@nordvik-invented.no"), ptr("value-of-the-masked-column")}}
	f.rows["`main`.`sales`.`orders`"] = [][]*string{{ptr("value-of-a-note")}}
	f.rows["`main`.`sales`.`a``;drop table x`"] = [][]*string{{ptr(`{"a":1}`)}}
	f.volumes["main.sales"] = []obj{{"name": "landing", "volume_type": "MANAGED", "owner": "metastore admins"}}
	when := time.Date(2026, 12, 1, 10, 0, 0, 500e6, time.UTC).UnixMilli()
	for p, c := range map[string]string{"/Volumes/main/sales/landing/people #1.csv": "email\nola.berg@nordvik-invented.no\n", "/Volumes/main/sales/landing/2026/q4.txt": "nothing here\n"} {
		f.files[p], f.modified[p] = c, when
	}
	f.functions["main.sales"] = []obj{{"name": "hide", "owner": "metastore admins"}}
	f.models["main.sales"] = []obj{{"name": "churn", "owner": "metastore admins"}}
	f.locations = []obj{{"name": "raw", "url": "s3://nordvik-raw/x", "credential_name": "cred", "owner": "metastore admins"}}
	f.credentials = []obj{{"name": "cred", "owner": "metastore admins"}}
	f.recipients = []obj{{"name": "partner", "authentication_type": "TOKEN", "tokens": []obj{{"activation_url": "https://activation-secret"}}}}
	f.shares["outward"] = []obj{{"name": "main.sales.orders", "data_object_type": "TABLE"}}
	f.sharedWith["outward"] = []string{"partner"}

	f.grant("metastore/m1", scanApp, "READ_METADATA")
	f.grant("catalog/main", scanApp, "USE_CATALOG", "USE_SCHEMA", "SELECT", "READ_VOLUME")
	f.grant("catalog/main", "analysts", "USE_CATALOG", "USE_SCHEMA")
	f.grant("table/main.sales.customers", "analysts", "SELECT")
	// ben may SELECT and lacks USE on what is above.
	f.grant("table/main.sales.customers", ben, "SELECT")
	f.grant("volume/main.sales.landing", "analysts", "READ_VOLUME")
}

func historyAt() time.Time { return time.Now().UTC().Add(-8 * time.Hour).Truncate(time.Millisecond) }

func since() time.Time { return historyAt().Add(-time.Hour) }

// addHistory holds a read of a table, a download of a file, and rows that name
// nothing usable.
func addHistory(f *fake) {
	row := func(offset int, v ...string) {
		out := []*string{ptr(strconv.FormatInt(historyAt().UnixMilli()+int64(offset), 10))}
		for _, x := range v {
			out = append(out, ptr(x))
		}
		f.history = append(f.history, out)
	}
	row(0, "r1", ana, "main.sales.customers", "table")
	row(1, "e1", ben, "/Volumes/main/sales/landing/2026/q4.txt", "file")
	row(2, "r2", "", "main.sales.customers", "table")
	row(3, "r3", ana, "not-a-table", "table")
	row(4, "e2", ana, "/tmp/x", "file")
}
