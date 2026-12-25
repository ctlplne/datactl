package snowflake

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

func discover(t *testing.T, s *session, cursor string) (map[string]connector.Object, []string) {
	t.Helper()
	out := map[string]connector.Object{}
	var cursors []string
	if err := s.Discover(context.Background(), connector.Scope{}, cursor, func(o connector.Object) error { out[o.Kind+" "+o.Ref.Path] = o; return nil },
		func(c string) error { cursors = append(cursors, c); return nil }); err != nil {
		t.Fatal(err)
	}
	return out, cursors
}

func keys(m map[string]connector.Object) []string {
	var k []string
	for n := range m {
		k = append(k, n)
	}
	slices.Sort(k)
	return k
}

func column_(o connector.Object, name string) connector.Column {
	for _, c := range o.Columns {
		if c.Name == name {
			return c
		}
	}
	return connector.Column{}
}

func TestDiscoverListsTheCatalogueWithStatesPoliciesAndStableIDs(t *testing.T) {
	f := newFake(t)
	estate(f)
	objs, cursors := discover(t, f.session(map[string]string{"stage_files": "true"}), "")
	oddPath := objectPath("SALES", "PUBLIC", odd)
	want := []string{"database SALES", "database VENDOR", "file SALES/PUBLIC/DROPZONE/" + objectPath("s3://bucket/path/a.csv"), "schema SALES/PUBLIC", "schema SALES/hr data",
		"share shares/PARTNER", "stage SALES/PUBLIC/DROPZONE", "stream SALES/PUBLIC/CUSTOMER_CHANGES", "table SALES/PUBLIC/BIG", "table SALES/PUBLIC/CUSTOMERS", "table " + oddPath,
		"table SALES/hr data/people", "view SALES/PUBLIC/V_CUSTOMERS"}
	slices.Sort(want)
	if got := keys(objs); !slices.Equal(got, want) {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	if o := objs["database VENDOR"]; o.State != connector.StateUnsupported || o.StateNote == "" {
		t.Errorf("a shared database must not look empty: %+v", o)
	}
	c := objs["table SALES/PUBLIC/CUSTOMERS"]
	if c.Ref.ID != "snowflake://myorg-acct/table/100" || c.Rows != 3 || c.Size != 2048 || c.Parent != "snowflake://myorg-acct/schema/20" || c.Attributes["tags"] != "OWNER=crm" {
		t.Errorf("customers: %+v", c)
	}
	if column_(c, "EMAIL").Masked != "SALES/PUBLIC/HIDE" || column_(c, "ID").Masked != "" {
		t.Errorf("masking: %+v", c.Columns)
	}
	p := objs["table SALES/hr data/people"]
	if p.Protection["row_access_policy"] != "SALES/PUBLIC/REGION" || column_(p, "SALARY").Masked != "SALES/PUBLIC/TAGGED" {
		t.Errorf("people: %+v %+v", p.Protection, p.Columns)
	}
	if st := objs["stage SALES/PUBLIC/DROPZONE"]; st.Attributes["stage_url"] != "s3://bucket/path" {
		t.Errorf("the query of a stage URL is kept: %q", st.Attributes["stage_url"])
	}
	if sh := objs["share shares/PARTNER"]; sh.Attributes["listing"] != "GZT0ABC" || sh.Attributes["target_accounts"] != "OTHERORG.THEM" {
		t.Errorf("share: %+v", sh.Attributes)
	}
	// Every name in a statement is quoted or bound.
	for _, sql := range f.statements() {
		if strings.Contains(sql, "drop table") && !strings.Contains(sql, `"a"";drop table x;--/%"`) {
			t.Errorf("an unquoted name: %s", sql)
		}
	}
	// A later start from each place misses nothing that came after it.
	for _, cur := range cursors {
		again, _ := discover(t, f.session(map[string]string{"stage_files": "true"}), cur)
		cc, err := parseCursor(cur)
		if err != nil {
			t.Fatal(err)
		}
		for k, o := range objs {
			if o.Kind == "table" && cc.Database == 10 && !cc.Done && o.Ref.ID > "snowflake://myorg-acct/table/"+strings.Repeat("0", 0) && num(o.Ref.ID[strings.LastIndex(o.Ref.ID, "/")+1:]) > cc.After {
				if _, ok := again[k]; !ok {
					t.Errorf("after %s the table %s is missing", cur, k)
				}
			}
		}
	}
	if _, err := parseCursor("sf1:!!"); err == nil {
		t.Error("a broken cursor was accepted")
	}
}

func TestPagesPartitionsSlowStatementsThrottlingAndExpiredTokens(t *testing.T) {
	f := newFake(t)
	estate(f)
	for i := range 1200 {
		id := 1000 + i
		f.add("TABLES", rec{"TABLE_ID": itoa(id), "TABLE_NAME": "T" + itoa(id), "TABLE_SCHEMA": "PUBLIC", "TABLE_CATALOG": "SALES", "TABLE_TYPE": "BASE TABLE", "ALTERED_MS": "1"})
	}
	f.partSize, f.async, f.throttle, f.expireAll = 200, true, 2, 1
	s := f.session(nil)
	s.pollFirst = time.Millisecond
	objs, cursors := discover(t, s, "")
	n := 0
	for _, o := range objs {
		if o.Kind == "table" {
			n++
		}
	}
	if n != 1204 || len(cursors) < 4 {
		t.Fatalf("%d tables, %d checkpoints", n, len(cursors))
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var partitions, retried int
	for _, r := range f.requests {
		if strings.Contains(r, "partition=") {
			partitions++
		}
		if strings.HasPrefix(r, "POST") && strings.Contains(r, "retry=true") {
			retried++
		}
	}
	if partitions == 0 || retried == 0 {
		t.Errorf("partitions %d, resubmissions with retry=true %d", partitions, retried)
	}
}

func TestRefusalsAreStatesNeverEmpty(t *testing.T) {
	f := newFake(t)
	estate(f)
	f.deniedViews["TABLES"] = true
	s := f.session(nil)
	err := s.Discover(context.Background(), connector.Scope{}, "", func(connector.Object) error { return nil }, func(string) error { return nil })
	if !errors.Is(err, connector.ErrDenied) {
		t.Fatalf("a denied catalogue: %v", err)
	}
	if strings.Contains(err.Error(), "secret-name") {
		t.Errorf("the message of the service is repeated: %v", err)
	}
	delete(f.deniedViews, "TABLES")
	f.deniedViews["SHARES"] = true
	f.deniedData[qualified("SALES", "PUBLIC", "DROPZONE")] = true
	objs, _ := discover(t, f.session(map[string]string{"stage_files": "true"}), "")
	if o := objs["share shares"]; o.State != connector.StateDenied {
		t.Errorf("shares: %+v", o)
	}
	if o := objs["stage SALES/PUBLIC/DROPZONE"]; o.State != connector.StateDenied {
		t.Errorf("stage: %+v", o)
	}
}

func TestAStatementThatRunsOnIsCancelled(t *testing.T) {
	f := newFake(t)
	estate(f)
	f.async, f.stuck = true, true
	s := f.session(nil)
	s.pollFirst = time.Millisecond
	ctx, stop := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer stop()
	if err := s.all(ctx, statement{sql: qNow}, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if last := f.requests[len(f.requests)-1]; !strings.HasSuffix(strings.TrimSpace(last), "/cancel") {
		t.Errorf("the statement was not cancelled: %s", last)
	}
}

func read(t *testing.T, s *session, o connector.Object, plan connector.ReadPlan) (connector.ReadStats, [][]*string, error) {
	t.Helper()
	var names []string
	for _, c := range o.Columns {
		names = append(names, c.Name)
	}
	plan.Columns = names
	var rows [][]*string
	st, err := s.ReadTable(context.Background(), o.Ref, plan, func(r connector.Row) error { rows = append(rows, r.Values); return nil })
	return st, rows, err
}

func TestSamplesAreBoundedAndMaskedColumnsAreNeverRead(t *testing.T) {
	f := newFake(t)
	estate(f)
	s := f.session(nil)
	objs, _ := discover(t, s, "")
	before := len(f.statements())
	st, rows, err := read(t, s, objs["table SALES/PUBLIC/CUSTOMERS"], connector.ReadPlan{Mode: "sample", MaxRows: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 || rows[0][1] != nil || rows[0][0] == nil || st.Complete || !strings.Contains(st.Note, "EMAIL") {
		t.Errorf("customers: %+v %v", st, rows)
	}
	sql := f.statements()[len(f.statements())-1]
	if want := `SELECT "ID", TO_VARCHAR("SEEN") AS "SEEN", "DOC" FROM "SALES"."PUBLIC"."CUSTOMERS" SAMPLE ROW (100 ROWS)`; sql != want {
		t.Errorf("statement %s", sql)
	}
	for _, sql := range f.statements()[before:] {
		if strings.Contains(sql, `"EMAIL"`) {
			t.Errorf("a masked column was selected: %s", sql)
		}
	}
	// A view, a large table and a name that looks like SQL.
	if _, _, err := read(t, s, objs["view SALES/PUBLIC/V_CUSTOMERS"], connector.ReadPlan{Mode: "sample", MaxRows: 10}); err == nil {
		sql = f.statements()[len(f.statements())-1]
		if !strings.HasSuffix(sql, `"V_CUSTOMERS" LIMIT 10`) {
			t.Errorf("view: %s", sql)
		}
	}
	st, _, err = read(t, s, objs["table SALES/PUBLIC/BIG"], connector.ReadPlan{Mode: "sample", MaxRows: 1000, Seed: 7})
	if err != nil || st.Complete || !strings.HasPrefix(st.Method, "SAMPLE SYSTEM (0.4") {
		t.Errorf("big: %+v %v", st, err)
	}
	st, rows, err = read(t, s, objs["table "+objectPath("SALES", "PUBLIC", odd)], connector.ReadPlan{Mode: "sample", MaxRows: 10})
	if err != nil || len(rows) != 1 || !st.Complete {
		t.Errorf("odd name: %+v %v %v", st, rows, err)
	}
	// A row access policy: no row seen is not an empty table.
	f.data[qualified("SALES", "hr data", "people")].rows = [][]*string{}
	st, rows, err = read(t, s, objs["table SALES/hr data/people"], connector.ReadPlan{Mode: "sample"})
	if err != nil || len(rows) != 0 || st.Complete || !strings.Contains(st.Note, "row access policy") {
		t.Errorf("people: %+v %v", st, err)
	}
	// A row access policy alone, on a table with nothing masked: still not complete.
	f.add("POLICY_REFERENCES", rec{"POLICY_KIND": "ROW_ACCESS_POLICY", "POLICY_DB": "SALES", "POLICY_SCHEMA": "PUBLIC", "POLICY_NAME": "R", "REF_DATABASE_NAME": "SALES", "REF_SCHEMA_NAME": "PUBLIC", "REF_ENTITY_NAME": odd, "REF_ENTITY_DOMAIN": "TABLE"})
	if st, _, err := read(t, f.session(nil), objs["table "+objectPath("SALES", "PUBLIC", odd)], connector.ReadPlan{Mode: "sample", MaxRows: 10}); err != nil || st.Complete {
		t.Errorf("a filtered table: %+v %v", st, err)
	}
	f.deniedData[qualified("SALES", "PUBLIC", "CUSTOMERS")] = true
	if _, _, err := read(t, s, objs["table SALES/PUBLIC/CUSTOMERS"], connector.ReadPlan{Mode: "sample"}); !errors.Is(err, connector.ErrDenied) {
		t.Errorf("denied table: %v", err)
	}
}

func TestUnreadablePoliciesLeaveEveryReadIncomplete(t *testing.T) {
	f := newFake(t)
	estate(f)
	f.deniedViews["POLICY_REFERENCES"] = true
	s := f.session(nil)
	objs, _ := discover(t, s, "")
	o := objs["table "+objectPath("SALES", "PUBLIC", odd)]
	if o.Protection["row_level_security"] != "unknown" {
		t.Errorf("%+v", o.Protection)
	}
	st, _, err := read(t, s, o, connector.ReadPlan{Mode: "sample"})
	if err != nil || st.Complete || !strings.Contains(st.Note, "cannot be read") {
		t.Errorf("%+v %v", st, err)
	}
}

func TestDeltaReportsAlteredAndDroppedObjects(t *testing.T) {
	f := newFake(t)
	estate(f)
	s := f.session(nil)
	ctx := context.Background()
	cur, err := s.ReadDelta(ctx, connector.Scope{}, "", func(connector.Change) error { t.Error("a change without a position"); return nil })
	if err != nil {
		t.Fatal(err)
	}
	now := itoa(int(time.Now().UnixMilli()))
	f.mu.Lock()
	f.views["TABLES"][0]["ALTERED_MS"] = now
	f.views["TABLES"][0]["TABLE_NAME"] = "CLIENTS"
	f.views["TABLES"][1]["DELETED_MS"] = now
	f.mu.Unlock()
	var got []string
	if _, err := s.ReadDelta(ctx, connector.Scope{}, cur, func(c connector.Change) error {
		got = append(got, c.Kind+" "+c.Object.Ref.ID+" "+c.Object.Name+" "+itoa(len(c.Object.Columns)))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	want := []string{"upsert snowflake://myorg-acct/table/100 CLIENTS 4", "delete snowflake://myorg-acct/table/101  0"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
	for _, bad := range []string{"x", "sfd1:1", "sfd1:99999999999999"} {
		if _, err := s.ReadDelta(ctx, connector.Scope{}, bad, nil); !errors.Is(err, connector.ErrCursorExpired) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestActivityIsOneEventForEachQueryAndTableReadForwardInSpans(t *testing.T) {
	f := newFake(t)
	estate(f)
	now := time.Now().UTC()
	at := now.Add(-10 * time.Hour).Truncate(time.Millisecond)
	f.add("ACCESS_HISTORY", rec{"QUERY_ID": "01a", "AT_MS": itoa(int(at.UnixMilli())), "USER_NAME": "ANA", "OBJECT_ID": "100", "OBJECT_DOMAIN": "Table"})
	var got []connector.Activity
	s := f.session(nil)
	read := func(since time.Time) (time.Time, error) {
		got = nil
		return s.ReadActivity(context.Background(), since, func(a connector.Activity) error { got = append(got, a); return nil })
	}
	through, err := read(at.Add(-time.Hour))
	if err != nil || len(got) != 1 || got[0].Principal != "snowflake://myorg-acct/user/ANA" || got[0].Resource != "snowflake://myorg-acct/table/100" || !got[0].At.Equal(at) || got[0].Attributes["event_id"] != "01a/100" {
		t.Fatalf("%v %+v", err, got)
	}
	if late := time.Since(through); late < activityLate {
		t.Errorf("the position is only %s old", late)
	}
	// History that was not read for long is read forward, span by span, and not
	// skipped.
	old := now.Add(-30 * 24 * time.Hour)
	through, err = read(old)
	if !isIncomplete(err) || !through.Equal(old.Truncate(0).Add(activityWindow)) {
		t.Fatalf("%v %v", through, err)
	}
	for _, sql := range f.statements() {
		if strings.Contains(strings.ToUpper(sql), "QUERY_TEXT") {
			t.Errorf("a query text was asked for: %s", sql)
		}
	}
}

func TestCheckNamesWhatIsMissingPerOperationAndWhatIsTooMuch(t *testing.T) {
	f := newFake(t)
	estate(f)
	rep, err := f.session(nil).Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Reachable || rep.Identity != "user DATACTL_SCAN with role DATACTL_SCAN" || len(rep.Missing) != 0 || len(rep.Excess) != 0 || !strings.Contains(rep.ReadProof, `"SALES"."PUBLIC"."CUSTOMERS"`) {
		t.Fatalf("%+v", rep)
	}
	f.deniedViews["ACCESS_HISTORY"], f.deniedViews["GRANTS_TO_ROLES"] = true, true
	f.deniedData[qualified("SALES", "PUBLIC", "CUSTOMERS")] = true
	f.deniedData[qualified("SALES", "PUBLIC", odd)] = true
	f.deniedData[qualified("SALES", "hr data", "people")] = true
	f.deniedData[qualified("SALES", "PUBLIC", "BIG")] = true
	for _, r := range []rec{
		{"PRIVILEGE": "INSERT", "GRANTED_ON": "TABLE", "NAME": "CUSTOMERS", "TABLE_CATALOG": "SALES", "TABLE_SCHEMA": "PUBLIC", "GRANTED_TO": "ROLE", "GRANTEE_NAME": "DATACTL_SCAN"},
		{"PRIVILEGE": "USAGE", "GRANTED_ON": "ROLE", "NAME": "SYSADMIN", "GRANTED_TO": "ROLE", "GRANTEE_NAME": "DATACTL_SCAN"},
	} {
		f.add("GRANTS_TO_ROLES", r)
	}
	f.add("GRANTS_TO_USERS", rec{"ROLE": "LOAD", "GRANTEE_NAME": "DATACTL_SCAN"})
	if rep, err = f.session(nil).Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(rep.Missing, "\n")
	for _, w := range []string{"permissions: cannot read ACCOUNT_USAGE.GRANTS_TO_ROLES", "activity: cannot read ACCOUNT_USAGE.ACCESS_HISTORY", "sample: none of"} {
		if !strings.Contains(all, w) {
			t.Errorf("missing lacks %q: %s", w, all)
		}
	}
	for _, w := range []string{"INSERT on table SALES.PUBLIC.CUSTOMERS", "the system role SYSADMIN", "the user also has the role LOAD"} {
		if !slices.Contains(rep.Excess, w) {
			t.Errorf("excess lacks %q: %q", w, rep.Excess)
		}
	}
}

func TestSignInWithOAuthAndARefusedCredential(t *testing.T) {
	f := newFake(t)
	estate(f)
	oauth := map[string]string{"auth_mode": ModeOAuth, "oauth_client_id": "client id="}
	if err := f.session(oauth).all(context.Background(), statement{sql: qNow}, nil); err != nil {
		t.Fatal(err)
	}
	f.refresh = "another"
	s := f.session(oauth)
	cfg := f.config(oauth)
	cfg.Secrets = func(_ context.Context, k string) (string, error) { return "old-" + "secret-value", nil }
	s.cfg = cfg
	err := s.all(context.Background(), statement{sql: qNow}, nil)
	if !errors.Is(err, ErrCredential) || strings.Contains(err.Error(), "secret-value") || strings.Contains(err.Error(), "secret-name") {
		t.Fatalf("%v", err)
	}
	// A key that the user does not have.
	f.keys["DATACTL_SCAN"] = newKey(t)
	k := f.session(nil)
	f.keys["DATACTL_SCAN"] = newKey(t)
	if err := k.all(context.Background(), statement{sql: qNow}, nil); !errors.Is(err, ErrCredential) {
		t.Fatalf("%v", err)
	}
}

func TestOnlyTheAccountHostAndOnlyReadingStatements(t *testing.T) {
	for name, set := range map[string]map[string]string{
		"a url":        {"account": "https://evil.example"},
		"other host":   {"account": "acct", "host": "evil.example.com"},
		"look alike":   {"account": "acct", "host": "snowflakecomputing.com.evil.example"},
		"sub look":     {"account": "acct", "host": "a.snowflakecomputing.com.evil.example"},
		"host with at": {"account": "acct", "host": "a.snowflakecomputing.com@evil.example"},
		"bare domain":  {"account": "acct", "host": "snowflakecomputing.com"},
		"same user":    {"account": "acct", "change_user": "datactl_scan", "change_role": "C"},
		"same role":    {"account": "acct", "change_user": "C", "change_role": "DATACTL_SCAN"},
		"no mode":      {"account": "acct", "auth_mode": "password"},
		"long timeout": {"account": "acct", "statement_timeout_seconds": "99999"},
	} {
		full := map[string]string{"user": "DATACTL_SCAN", "role": "DATACTL_SCAN", "warehouse": "W", "auth_mode": ModeKeyPair}
		for k, v := range set {
			full[k] = v
		}
		if _, err := New().Endpoints(connector.Config{Settings: full}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for acc, want := range map[string][2]string{
		"MyOrg-My_Account":     {"myorg-my-account.snowflakecomputing.com", "MYORG-MY_ACCOUNT"},
		"xy12345.eu-central-1": {"xy12345.eu-central-1.snowflakecomputing.com", "XY12345"},
	} {
		set := map[string]string{"account": acc, "user": "U", "role": "R", "warehouse": "W", "auth_mode": ModeKeyPair}
		rules, err := New().Endpoints(connector.Config{Settings: set})
		p, _ := parseSettings(connector.Config{Settings: set})
		if err != nil || len(rules) != 1 || rules[0].Host != want[0] || rules[0].Port != 443 || p.account != want[1] {
			t.Errorf("%s: %v %v %s", acc, rules, err, p.account)
		}
	}
	f := newFake(t)
	estate(f)
	s := f.session(map[string]string{"stage_files": "true"})
	var seen []netx.Attempt
	s.cfg.Net.Observe(func(a netx.Attempt) { seen = append(seen, a) })
	objs, _ := discover(t, s, "")
	_, _, _ = read(t, s, objs["table SALES/PUBLIC/CUSTOMERS"], connector.ReadPlan{Mode: "sample"})
	if _, err := s.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := s.ReadAccess(context.Background(), connector.Scope{}, func(connector.AccessFact) error { return nil }); err != nil {
		t.Fatal(err)
	}
	for _, sql := range f.statements() {
		if verb, _, _ := strings.Cut(sql, " "); verb != "SELECT" && verb != "SHOW" && verb != "LIST" {
			t.Errorf("a scan sent %s", sql)
		}
	}
	for _, a := range seen {
		if "http://"+a.Address != f.srv.URL {
			t.Errorf("a connection to %s", a.Address)
		}
	}
}
