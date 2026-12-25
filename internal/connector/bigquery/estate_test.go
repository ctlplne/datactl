package bigquery

import (
	"errors"
	"strconv"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

func fld(name, typ string, extra ...obj) obj {
	f := obj{"name": name, "type": typ, "mode": "NULLABLE"}
	for _, e := range extra {
		for k, v := range e {
			f[k] = v
		}
	}
	return f
}

func v(x any) obj { return obj{"v": x} }

func (f *fake) addTable(d, name, typ string, rows int, fields ...obj) {
	if f.tables[d] == nil {
		f.tables[d] = map[string]obj{}
	}
	var fs []any
	for _, x := range fields {
		fs = append(fs, x)
	}
	old := strconv.FormatInt(time.Now().Add(-time.Hour).UnixMilli(), 10)
	f.tables[d][name] = obj{"tableReference": obj{"datasetId": d, "tableId": name}, "type": typ, "numRows": strconv.Itoa(rows), "numBytes": "100",
		"creationTime": old, "lastModifiedTime": old, "schema": obj{"fields": fs}}
}

const odd = "a`; DROP TABLE x --"

// estate is a small project: a dataset with tables and a view, a dataset whose
// view is authorised on it, and IAM at the organisation, folder, project,
// dataset and table.
func estate(f *fake) {
	f.datasets["sales"] = obj{"datasetReference": obj{"datasetId": "sales"}, "location": "EU", "etag": "d1", "access": []any{
		obj{"role": "OWNER", "specialGroup": "projectOwners"},
		obj{"role": "READER", "specialGroup": "projectReaders"},
		obj{"role": "READER", "userByEmail": "ana@example.com"},
		obj{"role": "roles/bigquery.dataViewer", "iamMember": "user:cyn@example.com", "condition": obj{"title": "office hours", "expression": "request.time.getHours() < 18"}},
		obj{"view": obj{"projectId": "proj-one-12345", "datasetId": "reports", "tableId": "v_sales"}},
	}}
	f.datasets["reports"] = obj{"datasetReference": obj{"datasetId": "reports"}, "location": "EU", "etag": "d2", "access": []any{
		obj{"role": "READER", "groupByEmail": "analysts@example.com"},
	}}
	f.addTable("sales", "orders", "TABLE", 3,
		fld("id", "INTEGER"), fld("note", "STRING"), fld("at", "TIMESTAMP"),
		fld("customer", "RECORD", obj{"fields": []any{fld("email", "STRING"), fld("phones", "STRING", obj{"mode": "REPEATED"})}}),
		fld("doc", "JSON"), fld("ssn", "STRING", obj{"policyTags": obj{"names": []any{"projects/p/locations/eu/taxonomies/1/policyTags/2"}}}))
	for i := range 3 {
		f.rows["sales.orders"] = append(f.rows["sales.orders"], obj{"f": []any{v(strconv.Itoa(i)), v("value-note"), v("1.6E9"),
			v(obj{"f": []any{v("value-mail"), v([]any{v("value-phone")})}}), v(`{"k":"value-json"}`), v("value-ssn")}})
	}
	f.addTable("sales", "filtered", "TABLE", 5, fld("x", "STRING"))
	f.rowPol["sales.filtered"] = []string{"only_eu"}
	f.addTable("sales", odd, "TABLE", 1, fld("x", "STRING"))
	f.rows["sales."+odd] = []any{obj{"f": []any{v("value-odd")}}}
	f.addTable("sales", "snap", "SNAPSHOT", 0, fld("x", "STRING"))
	f.tables["sales"]["snap"]["snapshotDefinition"] = obj{"baseTableReference": obj{"datasetId": "sales", "tableId": "orders"}, "snapshotTime": "2026-12-01T00:00:00Z"}
	f.addTable("sales", "lake", "EXTERNAL", 0, fld("x", "STRING"))
	f.tables["sales"]["lake"]["externalDataConfiguration"] = obj{"sourceFormat": "PARQUET", "connectionId": "c", "sourceUris": []any{"gs://b/p?sig=" + "x"}}
	f.addTable("reports", "v_sales", "VIEW", 0, fld("note", "STRING"))

	f.parents["projects/proj-one-12345"] = "folders/7"
	f.parents["folders/7"] = "organizations/9"
	bind := func(role string, members ...any) obj { return obj{"role": role, "members": members} }
	f.policies["projects/proj-one-12345"] = obj{"etag": "p1", "version": 3, "bindings": []any{
		bind("roles/viewer", "user:vic@example.com"),
		bind("roles/owner", "user:olu@example.com"),
		bind("roles/bigquery.dataViewer", "serviceAccount:etl@proj-one-12345.iam.gserviceaccount.com", "user:dee@example.com"),
		bind("roles/bigquery.jobUser", "user:ana@example.com"),
	}, "auditConfigs": []any{obj{"service": "allServices"}}}
	f.policies["folders/7"] = obj{"etag": "f1", "bindings": []any{bind("roles/bigquery.dataOwner", "group:data-admins@example.com")}}
	f.policies["sales.orders"] = obj{"etag": "t1", "bindings": []any{bind("roles/bigquery.dataViewer", "user:tam@example.com", "user:ana@example.com")}}
	f.policies["reports.v_sales"] = obj{"etag": "t2", "bindings": []any{bind("roles/bigquery.dataViewer", "user:ren@example.com")}}
	f.listings = []obj{{"name": "projects/proj-one-12345/locations/eu/dataExchanges/x1/listings/l1", "displayName": "partner sales", "state": "ACTIVE",
		"bigqueryDataset": obj{"dataset": "projects/proj-one-12345/datasets/sales"}}}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func isIncomplete(err error) bool { return errors.Is(err, connector.ErrIncomplete) }
