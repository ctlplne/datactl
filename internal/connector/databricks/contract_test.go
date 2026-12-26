package databricks

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

func discover(t *testing.T, s *session, cursor string) (out map[string]connector.Object, cursors []string) {
	t.Helper()
	out = map[string]connector.Object{}
	if err := s.Discover(context.Background(), connector.Scope{}, cursor, func(o connector.Object) error {
		if _, twice := out[o.Ref.ID]; twice {
			t.Errorf("listed twice: %s", o.Ref.ID)
		}
		out[o.Ref.ID] = o
		return nil
	}, func(c string) error { cursors = append(cursors, c); return nil }); err != nil {
		t.Fatal(err)
	}
	return out, cursors
}

const base = "databricks://" + hostName

func TestCheckProvesEachRightAndNamesWhatIsMissingAndExcess(t *testing.T) {
	f := newFake(t)
	estate(f)
	rep, err := f.session(nil).Check(context.Background())
	if err != nil || !rep.Reachable || rep.Identity != scanApp || len(rep.Missing) != 0 || len(rep.Excess) != 0 {
		t.Fatalf("%v %+v", err, rep)
	}
	for _, want := range []string{"SELECT 1 FROM `main`.`sales`.`customers` LIMIT 1", "SELECT 1 FROM system.access.audit LIMIT 1"} {
		if !slices.Contains(f.statements, want) {
			t.Errorf("not proved by %s: %v", want, f.statements)
		}
	}
	// The lesser way in is said, and so is what is too much.
	f.grant("catalog/main", scanApp, "MODIFY")
	f.grants["metastore/m1"] = nil
	f.denied = []string{"/recipients", "/scim/v2/Groups"}
	rep, err = f.session(map[string]string{"auth_mode": ModeToken}).Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	missing := strings.Join(rep.Missing, "\n")
	for _, want := range []string{"READ METADATA", "USE RECIPIENT", "users and groups"} {
		if !strings.Contains(missing, want) {
			t.Errorf("missing lacks %s: %s", want, missing)
		}
	}
	if !slices.Contains(rep.Excess, "MODIFY on catalog main") || !strings.Contains(strings.Join(rep.Warnings, "\n"), "personal access token") {
		t.Errorf("excess %v warnings %v", rep.Excess, rep.Warnings)
	}
}

func TestDiscoverListsWhatThereIsAndGoesOnFromACursor(t *testing.T) {
	f := newFake(t)
	estate(f)
	f.pageSize = 1 // every listing has several pages, the first of them empty
	got, cursors := discover(t, f.session(nil), "")
	for id, state := range map[string]connector.ObjectState{
		"/metastore/m1": "present", "/catalog/main": "present", "/catalog/hive_metastore": "unsupported", "/schema/main/sales": "present",
		"/table/main/sales/customers": "present", "/table/main/sales/a%60%3Bdrop%20table%20x": "present", "/volume/main/sales/landing": "present",
		"/file/main/sales/landing/people%20%231.csv": "present", "/file/main/sales/landing/2026/q4.txt": "present", "/function/main/sales/hide": "unsupported",
		"/model/main/sales/churn": "unsupported", "/location/raw": "present", "/credential/cred": "present", "/share/outward": "present",
	} {
		if o := got[base+id]; o.State != state {
			t.Errorf("%s is %q, not %q", id, o.State, state)
		}
	}
	for id, o := range got {
		if strings.Contains(id, "system") || strings.Contains(id, "information_schema") {
			t.Errorf("listed %s", id)
		}
		for _, v := range o.Attributes {
			if strings.Contains(v, "activation-secret") {
				t.Errorf("a secret of a recipient is kept on %s", id)
			}
		}
	}
	c := got[base+"/table/main/sales/customers"]
	if len(c.Columns) != 3 || c.Columns[2].Masked != "main.sales.hide" || c.Columns[1].Masked != "" {
		t.Errorf("columns %+v", c.Columns)
	}
	if got[base+"/table/main/sales/orders"].Protection["row_level_security"] != "enabled" {
		t.Error("the row filter is not said")
	}
	if !slices.Equal(cursors, []string{"dbx1:main/sales"}) {
		t.Fatalf("cursors %v", cursors)
	}
	rest, _ := discover(t, f.session(nil), cursors[0])
	if _, again := rest[base+"/table/main/sales/customers"]; again || rest[base+"/share/outward"].Name == "" {
		t.Errorf("after the cursor: %d objects", len(rest))
	}
	if err := f.session(nil).Discover(context.Background(), connector.Scope{}, "other", nil, nil); err == nil {
		t.Error("a foreign cursor was taken")
	}
}

func TestSamplesNeverReadAMaskedColumnAndQuoteEveryName(t *testing.T) {
	f := newFake(t)
	estate(f)
	s := f.session(nil)
	read := func(id string) (connector.ReadStats, string, error) {
		var all strings.Builder
		st, err := s.ReadTable(context.Background(), connector.Ref{ID: base + id}, connector.ReadPlan{Mode: "sample"}, func(r connector.Row) error {
			for _, v := range r.Values {
				if v != nil {
					all.WriteString(*v + "|")
				}
			}
			return nil
		})
		return st, all.String(), err
	}
	st, values, err := read("/table/main/sales/customers")
	if err != nil || st.Rows != 1 || st.Complete || !strings.Contains(st.Note, "masked and not read: national_id") || strings.Contains(values, "masked-column") {
		t.Errorf("%+v %q %v", st, values, err)
	}
	if last := f.statements[len(f.statements)-1]; last != "SELECT `id`, left(`email`, 65536) AS `email` FROM `main`.`sales`.`customers` LIMIT 1000" {
		t.Error(last)
	}
	if st, _, err = read("/table/main/sales/orders"); err != nil || st.Complete || !strings.Contains(st.Note, "row filter") {
		t.Errorf("a filtered table: %+v %v", st, err)
	}
	if st, values, err = read("/table/main/sales/a%60%3Bdrop%20table%20x"); err != nil || !st.Complete || values != `{"a":1}|` {
		t.Errorf("an odd name: %+v %q %v", st, values, err)
	}
	if last := f.statements[len(f.statements)-1]; !strings.Contains(last, "to_json(`v``w`) AS `v``w` FROM `main`.`sales`.`a``;drop table x`") {
		t.Error(last)
	}
	// A mask of a policy that may apply hides every column; one that excepts
	// this identity hides none.
	f.policies["schema/main.sales"] = []obj{{"name": "pii", "policy_type": "POLICY_TYPE_COLUMN_MASK", "to_principals": []string{"account users"}}}
	if st, values, err = read("/table/main/sales/customers"); err != nil || st.Rows != 0 || values != "" || !strings.Contains(st.Note, "masked") {
		t.Errorf("under a policy: %+v %v", st, err)
	}
	f.policies["schema/main.sales"][0]["except_principals"] = []string{scanApp}
	if st, _, err = read("/table/main/sales/customers"); err != nil || st.Rows != 1 {
		t.Errorf("excepted: %+v %v", st, err)
	}
	f.denied = []string{"/policies/"}
	if st, _, err = read("/table/main/sales/a%60%3Bdrop%20table%20x"); err != nil || st.Complete {
		t.Errorf("unknown policies: %+v %v", st, err)
	}
	f.denied = nil
	for _, id := range []string{"/table/main/sales", "/file/main/sales/landing/x", "/table/main/sales/..", "/table/main/sales/a%2Fb"} {
		if _, _, err := read(id); !errors.Is(err, connector.ErrNotFound) {
			t.Errorf("%s: %v", id, err)
		}
	}
	delete(f.rows, "`main`.`sales`.`orders`")
	if _, _, err = read("/table/main/sales/orders"); !errors.Is(err, connector.ErrNotFound) || strings.Contains(err.Error(), "secret-name") {
		t.Errorf("a failed statement: %v", err)
	}
}

func TestFilesAreReadInPartAndOnlyWhileTheyAreAsListed(t *testing.T) {
	f := newFake(t)
	estate(f)
	s := f.session(nil)
	got, _ := discover(t, s, "")
	o := got[base+"/file/main/sales/landing/people%20%231.csv"]
	r, v, err := s.OpenObject(context.Background(), o.Ref, connector.ReadPlan{MaxBytes: 5})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r)
	_ = r.Close()
	if string(b) != "email" || v.Size != o.Size {
		t.Errorf("%q %+v", b, v)
	}
	// No ID leads out of the volume.
	before := len(f.requests)
	for _, id := range []string{"/file/main/sales/landing/..", "/file/main/sales/landing/%2E%2E/x", "/file/main/sales/landing/a%2F..%2Fb", "/file/main/sales"} {
		if _, _, err := s.OpenObject(context.Background(), connector.Ref{ID: base + id}, connector.ReadPlan{}); !errors.Is(err, connector.ErrNotFound) {
			t.Errorf("%s: %v", id, err)
		}
	}
	if len(f.requests) != before {
		t.Errorf("sent: %v", f.requests[before:])
	}
	f.modified["/Volumes/main/sales/landing/people #1.csv"] += 5000
	if _, _, err = s.OpenObject(context.Background(), o.Ref, connector.ReadPlan{}); !errors.Is(err, connector.ErrNotFound) {
		t.Errorf("a changed file: %v", err)
	}
}

func TestADirectoryThatListsSomethingElsewhereStopsTheListing(t *testing.T) {
	const root = "/Volumes/main/sales/landing"
	for _, stray := range []string{"/Volumes/main/hr/secret/x", root + "/..", root + "/a/b", root, "/etc/passwd"} {
		f := newFake(t)
		estate(f)
		f.stray = []obj{{"name": "x", "path": stray, "file_size": 1}}
		err := f.session(nil).Discover(context.Background(), connector.Scope{}, "", func(connector.Object) error { return nil }, func(string) error { return nil })
		if err == nil || !strings.Contains(err.Error(), "not in it") {
			t.Errorf("%s: %v", stray, err)
		}
	}
}

func TestAListingThatDoesNotEndIsGivenUp(t *testing.T) {
	f := newFake(t)
	estate(f)
	f.stuck = true
	_, err := f.session(nil).catalogs(context.Background(), connector.Scope{})
	if !errors.Is(err, connector.ErrIncomplete) || len(f.requests) > 5 {
		t.Errorf("%v after %d requests", err, len(f.requests))
	}
}

func TestRefusalsKeepNoMessageAndNoSecret(t *testing.T) {
	f := newFake(t)
	estate(f)
	f.denied = []string{"/metastore_summary"}
	_, err := f.session(nil).Check(context.Background())
	if !errors.Is(err, connector.ErrDenied) {
		t.Fatal(err)
	}
	bad := f.config(nil)
	bad.Secrets = func(context.Context, string) (string, error) { return "wrong-secret-value", nil }
	s, oerr := New().Open(context.Background(), bad)
	if oerr != nil {
		t.Fatal(oerr)
	}
	_, err2 := s.Check(context.Background())
	if !errors.Is(err2, ErrCredential) {
		t.Error(err2)
	}
	for _, e := range []error{err, err2} {
		for _, secret := range []string{"secret-name", "wrong-secret-value", scanSecret, "token-of-"} {
			if strings.Contains(e.Error(), secret) {
				t.Errorf("%v holds %s", e, secret)
			}
		}
	}
}

func TestOnlyWorkspaceHostsAreTaken(t *testing.T) {
	f := newFake(t)
	testAPI = nil
	for url, ok := range map[string]bool{
		"https://dbc-1.cloud.databricks.com": true, "https://adb-1.2.azuredatabricks.net": true, "https://1.2.gcp.databricks.com/": true,
		"http://dbc-1.cloud.databricks.com": false, "https://cloud.databricks.com.evil.example": false, "https://evil.example": false,
		"https://user@dbc-1.cloud.databricks.com": false, "https://dbc-1.cloud.databricks.com/path": false,
	} {
		rules, err := New().Endpoints(f.config(map[string]string{"workspace_url": url}))
		if (err == nil) != ok || ok && (len(rules) != 1 || rules[0].Port != 443) {
			t.Errorf("%s: %v %v", url, rules, err)
		}
	}
	if _, err := New().Endpoints(f.config(map[string]string{"change_client_id": scanApp})); err == nil {
		t.Error("one identity for scanning and changes")
	}
}
