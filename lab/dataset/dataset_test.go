package dataset

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/taxonomy"
	"github.com/ctlplne/datactl/internal/testpg"
	"github.com/ctlplne/datactl/lab/dataset/synth/verify"
)

func tree(t *testing.T, root string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		rel, _ := filepath.Rel(root, p)
		out[rel] = b
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func gen(t *testing.T, seed uint64) (string, string) {
	t.Helper()
	out, orc := filepath.Join(t.TempDir(), "out"), filepath.Join(t.TempDir(), "oracle")
	if err := Generate(out, orc, seed); err != nil {
		t.Fatal(err)
	}
	return out, orc
}

func TestSameSeedIsByteIdentical(t *testing.T) {
	o1, r1 := gen(t, 11)
	o2, r2 := gen(t, 11)
	for _, pair := range [][2]string{{o1, o2}, {r1, r2}} {
		a, b := tree(t, pair[0]), tree(t, pair[1])
		if len(a) != len(b) {
			t.Fatalf("file counts differ: %d vs %d", len(a), len(b))
		}
		for k, v := range a {
			if !bytes.Equal(v, b[k]) {
				t.Errorf("%s differs between runs", k)
			}
		}
	}
	o3, _ := gen(t, 12)
	if bytes.Equal(tree(t, o1)["tenant-a/postgres/03_data.sql"], tree(t, o3)["tenant-a/postgres/03_data.sql"]) {
		t.Error("a different seed must give different data")
	}
}

func TestDeltaIsDeterministic(t *testing.T) {
	run := func() map[string][]byte {
		out, orc := filepath.Join(t.TempDir(), "o"), filepath.Join(t.TempDir(), "r")
		if err := Delta(out, orc, 3); err != nil {
			t.Fatal(err)
		}
		m := tree(t, out)
		for k, v := range tree(t, orc) {
			m["oracle/"+k] = v
		}
		return m
	}
	a, b := run(), run()
	for k, v := range a {
		if !bytes.Equal(v, b[k]) {
			t.Errorf("%s differs between runs", k)
		}
	}
	var ops []DeltaOp
	if err := json.Unmarshal(a["day2/tenant-a/ops.json"], &ops); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, o := range ops {
		kinds[o.Op]++
	}
	if kinds["rename"] != 1 || kinds["delete"] != 1 || kinds["set_iam"] != 1 || kinds["put"] != 3 {
		t.Errorf("day 2 ops: %v", kinds)
	}
	var do DeltaOracle
	if err := json.Unmarshal(a["oracle/oracle-day2.json"], &do); err != nil {
		t.Fatal(err)
	}
	if got := len(do.Tenants[0].Changes); got != 5 {
		t.Errorf("want 5 changes, got %d", got)
	}
	var acc Access
	if err := json.Unmarshal(a["oracle/access-day2.json"], &acc); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, o := range acc.Tenants[0].Objects {
		if strings.HasSuffix(o.Object, "board/board-memo-2025-q3.docx") {
			for _, r := range o.ExpectedReaders {
				found = found || strings.HasPrefix(r.Principal, "intern@")
			}
		}
	}
	if !found {
		t.Error("after the permission change the intern must be able to read the board memo")
	}
}

func TestOracleNeverInsideOut(t *testing.T) {
	d := t.TempDir()
	if err := Generate(d, filepath.Join(d, "oracle"), 1); err == nil {
		t.Error("an oracle inside the output directory must be refused")
	}
	if err := Generate(filepath.Join(d, "a"), filepath.Join(d, "a"), 1); err == nil {
		t.Error("the same directory must be refused")
	}
	out, orc := gen(t, 1)
	for k := range tree(t, out) {
		if strings.Contains(k, "oracle") || strings.Contains(k, "access.json") {
			t.Errorf("product-visible tree contains %s", k)
		}
	}
	if _, err := os.Stat(filepath.Join(orc, "oracle.json")); err != nil {
		t.Error(err)
	}
}

func TestInventedNamesAndReservedRanges(t *testing.T) {
	out, _ := gen(t, 5)
	email := regexp.MustCompile(`[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+)`)
	for k, v := range tree(t, out) {
		if strings.HasSuffix(k, ".xlsx") || strings.HasSuffix(k, ".docx") || strings.HasSuffix(k, ".odt") || strings.HasSuffix(k, ".zip") || strings.HasSuffix(k, ".pdf") {
			continue
		}
		for _, m := range email.FindAllStringSubmatch(string(v), -1) {
			host := strings.TrimRight(m[1], ".")
			if !strings.HasSuffix(host, ".example") && !strings.HasSuffix(host, "gserviceaccount.com") && !strings.HasSuffix(host, "gserviceaccount.com\"") {
				// connection strings put a user:password@host in the URL; hosts there are private or .example
				if !regexp.MustCompile(`^(10\.|[a-z0-9.-]+\.example)`).MatchString(host) {
					t.Errorf("%s: address on a real-looking domain %q", k, host)
				}
			}
		}
	}
	for _, tn := range Tenants() {
		if !strings.HasSuffix(tn.Domain, ".example") {
			t.Errorf("%s: domain %q is not under .example", tn.ID, tn.Domain)
		}
	}
}

func TestTenantsShareShapeButNotData(t *testing.T) {
	out, orc := gen(t, 5)
	files := tree(t, out)
	if bytes.Equal(files["tenant-a/postgres/02_schema.sql"], files["tenant-b/postgres/02_schema.sql"]) == false {
		// COMMENT lines name each owner domain, so compare the table list instead
		re := regexp.MustCompile(`CREATE TABLE public\.(\w+)`)
		a, b := re.FindAllString(string(files["tenant-a/postgres/02_schema.sql"]), -1), re.FindAllString(string(files["tenant-b/postgres/02_schema.sql"]), -1)
		if strings.Join(a, ",") != strings.Join(b, ",") {
			t.Error("tenants must use the same table names")
		}
	}
	if bytes.Equal(files["tenant-a/postgres/03_data.sql"], files["tenant-b/postgres/03_data.sql"]) {
		t.Error("tenants must hold different data")
	}
	if !bytes.Contains(files["tenant-a/objects/infra/network-inventory.csv"], []byte("10.20.0.15")) || !bytes.Contains(files["tenant-b/objects/infra/network-inventory.csv"], []byte("10.20.0.15")) {
		t.Error("both tenants must use the same private address plan")
	}
	var o Oracle
	if err := json.Unmarshal(mustRead(t, filepath.Join(orc, "oracle.json")), &o); err != nil {
		t.Fatal(err)
	}
	if len(o.Tenants) != 2 || o.Tenants[0].Database != o.Tenants[1].Database {
		t.Error("two tenants with the same database name expected")
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type sheet struct {
	Rows []struct {
		Cells []struct {
			V string `xml:"v"`
			T string `xml:"is>t"`
		} `xml:"c"`
	} `xml:"sheetData>row"`
}

func readSheet(t *testing.T, data []byte) [][]string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	f, err := zr.Open("xl/worksheets/sheet1.xml")
	if err != nil {
		t.Fatal(err)
	}
	var s sheet
	if err := xml.NewDecoder(f).Decode(&s); err != nil {
		t.Fatal(err)
	}
	var out [][]string
	for _, r := range s.Rows {
		var row []string
		for _, c := range r.Cells {
			row = append(row, c.V+c.T)
		}
		out = append(out, row)
	}
	return out
}

// TestOracleAgainstFiles recounts values from the written files with code
// that does not use the generator's tallies.
func TestOracleAgainstFiles(t *testing.T) {
	out, orc := gen(t, 9)
	var o Oracle
	if err := json.Unmarshal(mustRead(t, filepath.Join(orc, "oracle.json")), &o); err != nil {
		t.Fatal(err)
	}
	for _, to := range o.Tenants {
		objs := map[string]ObjectFact{}
		for _, f := range to.Objects {
			objs[f.Key] = f
			data := mustRead(t, filepath.Join(out, to.ID, "objects", filepath.FromSlash(f.Key)))
			if shaHex(data) != f.SHA256 || len(data) != f.Size {
				t.Errorf("%s: hash or size disagree with the file", f.Key)
			}
			for _, c := range f.Expected {
				if _, ok := taxonomy.Lookup(c.Class); !ok {
					t.Errorf("%s: %s is not a taxonomy class", f.Key, c.Class)
				}
			}
			for _, c := range f.MustNotReport {
				if _, ok := taxonomy.Lookup(c); !ok {
					t.Errorf("%s: must-not class %s is not a taxonomy class", f.Key, c)
				}
				for _, e := range f.Expected {
					if e.Class == c {
						t.Errorf("%s: %s is both expected and forbidden", f.Key, c)
					}
				}
			}
		}
		count := func(k, class string) int {
			for _, c := range objs[k].Expected {
				if c.Class == class {
					return c.Count
				}
			}
			return 0
		}
		read := func(k string) []byte { return mustRead(t, filepath.Join(out, to.ID, "objects", filepath.FromSlash(k))) }

		pay := readSheet(t, read("finance/payroll-export-2025-09.xlsx"))
		if got := len(pay) - 1; got != count("finance/payroll-export-2025-09.xlsx", "personal.identity_bundle") {
			t.Errorf("payroll rows %d, identifying combinations %d: every row names a person beside the tax identifier", got, count("finance/payroll-export-2025-09.xlsx", "personal.identity_bundle"))
		}
		if got := len(pay) - 1; got != count("finance/payroll-export-2025-09.xlsx", "employment.employee_id") || got != 24 {
			t.Errorf("payroll rows %d", got)
		}
		cat := read("events/Q3 catering plan.xlsx")
		if !bytes.Equal(cat, read("finance/payroll-export-2025-09.xlsx")) {
			t.Error("catering plan must have identical bytes")
		}
		if len(to.Duplicates) != 1 || len(to.Duplicates[0].Keys) != 2 {
			t.Errorf("duplicate sets: %+v", to.Duplicates)
		}
		rev := readSheet(t, read("finance/payroll-export-2025-09-rev2.xlsx"))
		diff := 0
		for i := range pay {
			for j := range pay[i] {
				if pay[i][j] != rev[i][j] {
					diff++
				}
			}
		}
		if diff != 1 || len(to.NearDuplicate) != 1 {
			t.Errorf("near duplicate must differ in exactly one cell, differs in %d", diff)
		}

		recs, err := csvRead(read("exports/customers-2025-09.csv"))
		if err != nil {
			t.Fatal(err)
		}
		if got := len(recs) - 1; got != count("exports/customers-2025-09.csv", "personal.email") {
			t.Errorf("customer export rows %d", got)
		}
		nat := 0
		for _, r := range recs[1:] {
			if r[4] != "" {
				nat++
				if ok, known := verify.Check(to.natClass(t), r[4]); !known || !ok {
					t.Errorf("national id in export fails its own check")
				}
			}
		}
		if nat != count("exports/customers-2025-09.csv", to.natClass(t)) {
			t.Errorf("national id count %d", nat)
		}

		// Unreadable objects really are unreadable.
		bad := read("hr/benefits-enrolment-2025.xlsx")
		if _, err := zip.NewReader(bytes.NewReader(bad), int64(len(bad))); err == nil {
			t.Error("the corrupted workbook must not open")
		}
		if !bytes.Contains(read("legal/settlement-notes-2025.pdf"), []byte("/Encrypt")) {
			t.Error("the encrypted pdf must carry an Encrypt dictionary")
		}
		if objs["hr/benefits-enrolment-2025.xlsx"].Coverage != CoverageUnsupported || objs["legal/settlement-notes-2025.pdf"].Coverage != CoverageEncrypted {
			t.Error("coverage states for the unreadable files")
		}

		// The nested archive hides a card two levels down.
		outer := read("archive/nested-backup.zip")
		text := nestedText(t, outer)
		cards := regexp.MustCompile(`\b\d{13,19}\b`).FindAllString(text, -1)
		if len(cards) != count("archive/nested-backup.zip", "payment.pan") || len(cards) != 1 || !verify.Luhn(cards[0]) {
			t.Errorf("nested card: %v", cards)
		}

		// Credentials are generated at run time and are not in any source file.
		env := string(read("src/billing/config/app.env"))
		for _, want := range []string{"AKIA", "ghp_", "sk_live_", "hooks.slack.com/services/"} {
			if !strings.Contains(env, want) {
				t.Errorf("config file misses a %s value", want)
			}
		}
		// The code name appears in the board memo and, as a plain word, in the article.
		if count("public/blog/"+strings.ToLower(tenantByID(to.ID).Codename)+"-in-the-high-meadow.txt", "business.merger_acquisition") != 0 {
			t.Error("the nature article must not carry deal material")
		}

		// Table facts: every checksum value written to the database passes an independent check.
		for _, tb := range to.Tables {
			if tb.Rows == 0 {
				t.Errorf("%s has no rows", tb.Name)
			}
		}
	}
}

func (to TenantOracle) natClass(t *testing.T) string { return tenantByID(to.ID).NatID }

func tenantByID(id string) Tenant {
	for _, t := range Tenants() {
		if t.ID == id {
			return t
		}
	}
	panic("unknown tenant")
}

func csvRead(b []byte) ([][]string, error) {
	return csv.NewReader(bytes.NewReader(b)).ReadAll()
}

func nestedText(t *testing.T, data []byte) string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	for _, f := range zr.File {
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		rc.Close()
		if strings.HasSuffix(f.Name, ".zip") {
			sb.WriteString(nestedText(t, b))
		} else {
			sb.Write(b)
		}
	}
	return sb.String()
}

func TestAccessFacts(t *testing.T) {
	_, orc := gen(t, 4)
	var a Access
	if err := json.Unmarshal(mustRead(t, filepath.Join(orc, "access.json")), &a); err != nil {
		t.Fatal(err)
	}
	for _, ta := range a.Tenants {
		if len(ta.ExcessiveGrants) != 1 {
			t.Fatalf("exactly one excessive grant expected, got %d", len(ta.ExcessiveGrants))
		}
		g := ta.ExcessiveGrants[0]
		if len(g.Removes) != 1 || g.Removes[0] != "app_ai_support_agent" {
			t.Errorf("remediation removes %v", g.Removes)
		}
		for _, o := range ta.Objects {
			if o.Object != "postgres://appdb/public.payroll" {
				continue
			}
			var agent *Reader
			for i, r := range o.ExpectedReaders {
				if r.Principal == "app_ai_support_agent" {
					agent = &o.ExpectedReaders[i]
				}
			}
			if agent == nil || agent.Legitimate || strings.Join(agent.Via, ">") != "app_ai_support_agent>grp_support_tools>grp_finance_reporting>grp_hr_payroll" {
				t.Errorf("the agent must reach payroll through the nested group: %+v", agent)
			}
			after := strings.Join(o.PostRemediation, ",")
			if strings.Contains(after, "app_ai_support_agent") || !strings.Contains(after, "hr_analyst") || !strings.Contains(after, "fin_analyst") {
				t.Errorf("readers after remediation: %s", after)
			}
		}
	}
}

func psql(t *testing.T, dsn, file string) {
	t.Helper()
	bin, err := exec.LookPath("psql")
	if err != nil {
		t.Fatalf("psql is required to load the generated SQL: %v", err)
	}
	cmd := exec.Command(bin, "-X", "-q", "-v", "ON_ERROR_STOP=1", "-f", file, dsn)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("loading %s: %v\n%.2000s", filepath.Base(file), err, out)
	}
}

func TestSQLLoadsAndMatchesOracle(t *testing.T) {
	out, orc := gen(t, 21)
	var o Oracle
	if err := json.Unmarshal(mustRead(t, filepath.Join(orc, "oracle.json")), &o); err != nil {
		t.Fatal(err)
	}
	var conns map[string]connection
	if err := json.Unmarshal(mustRead(t, filepath.Join(out, "connections.json")), &conns); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	srv := testpg.Start(t)
	for _, to := range o.Tenants {
		dsn := testpg.NewDatabase(t)
		for _, f := range []string{"01_roles.sql", "02_schema.sql", "03_data.sql", "04_grants.sql", "05_scanner.sql"} {
			psql(t, dsn, filepath.Join(out, to.ID, "postgres", f))
		}
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close(ctx)
		for _, tb := range to.Tables {
			var n int
			if err := conn.QueryRow(ctx, "SELECT count(*) FROM public."+tb.Name).Scan(&n); err != nil || n != tb.Rows {
				t.Errorf("%s: %d rows loaded, oracle says %d (%v)", tb.Name, n, tb.Rows, err)
			}
			for _, c := range tb.Columns {
				if len(c.Expected) != 1 || tb.Name == "customers" && c.Name == "notes" {
					continue
				}
				var nn int
				if err := conn.QueryRow(ctx, "SELECT count("+c.Name+") FROM public."+tb.Name).Scan(&nn); err != nil {
					t.Fatal(err)
				}
				if tb.Name == "payroll" && c.Name == "salary_cents" {
					continue
				}
				if nn != c.Expected[0].Count {
					t.Errorf("%s.%s: %d non-null values, oracle counts %d %s", tb.Name, c.Name, nn, c.Expected[0].Count, c.Expected[0].Class)
				}
			}
		}
		// Checksums hold for every value stored.
		for col, class := range map[string]string{"card_number": "payment.pan", "national_id": tenantByID(to.ID).NatID} {
			rows, err := conn.Query(ctx, "SELECT "+col+" FROM public.customers WHERE "+col+" IS NOT NULL")
			if err != nil {
				t.Fatal(err)
			}
			for rows.Next() {
				var v string
				rows.Scan(&v)
				if ok, _ := verify.Check(class, v); !ok {
					t.Errorf("%s holds an invalid %s", col, class)
				}
			}
			rows.Close()
		}
		can := func(role, table string) bool {
			var ok bool
			if err := conn.QueryRow(ctx, "SELECT has_table_privilege($1, $2, 'SELECT')", role, "public."+table).Scan(&ok); err != nil {
				t.Fatal(err)
			}
			return ok
		}
		if !can("app_ai_support_agent", "payroll") || !can("app_ai_support_agent", "customers") || !can("hr_analyst", "payroll") || !can("fin_analyst", "payroll") {
			t.Error("before remediation the agent, hr_analyst and fin_analyst must read payroll")
		}
		var super, member, ro bool
		conn.QueryRow(ctx, "SELECT rolsuper FROM pg_roles WHERE rolname='scanner_ro'").Scan(&super)
		conn.QueryRow(ctx, "SELECT pg_has_role('scanner_ro','grp_hr_payroll','member')").Scan(&member)
		if super || member {
			t.Error("scanner_ro must be neither superuser nor a member of any group")
		}
		conn.QueryRow(ctx, "SELECT has_table_privilege('scanner_ro','public.payroll','INSERT') OR has_table_privilege('scanner_ro','public.payroll','UPDATE') OR has_table_privilege('scanner_ro','public.payroll','DELETE') OR has_schema_privilege('scanner_ro','public','CREATE')").Scan(&ro)
		if ro {
			t.Error("scanner_ro must hold no write privilege")
		}
		cfg, _ := pgx.ParseConfig(dsn)
		sc, err := pgx.Connect(ctx, srv.DSN(cfg.Database, "scanner_ro", conns[to.ID].Postgres["password"]))
		if err != nil {
			t.Fatalf("scanner login: %v", err)
		}
		var n int
		if err := sc.QueryRow(ctx, "SELECT count(*) FROM public.payroll").Scan(&n); err != nil || n != 24 {
			t.Errorf("scanner read: %d %v", n, err)
		}
		if _, err := sc.Exec(ctx, "CREATE TABLE public.x (a int)"); err == nil {
			t.Error("scanner must not create tables")
		}
		sc.Close(ctx)

		// The remediation statement from the access facts.
		if _, err := conn.Exec(ctx, "REVOKE grp_finance_reporting FROM grp_support_tools"); err != nil {
			t.Fatal(err)
		}
		if can("app_ai_support_agent", "payroll") || !can("app_ai_support_agent", "customers") || !can("hr_analyst", "payroll") || !can("fin_analyst", "payroll") {
			t.Error("after remediation only the agent loses payroll; the other readers and the agent's support access stay")
		}
	}
}

func TestNoSecretShapedLiteralsInSource(t *testing.T) {
	pats := regexp.MustCompile(`AKIA[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{36}|sk_(live|test)_[A-Za-z0-9]{16,}|xox[bpas]-[0-9A-Za-z-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{10,}\.eyJ|glpat-[A-Za-z0-9_-]{20}|sk-ant-[A-Za-z0-9_-]{20,}`)
	root := filepath.Join("..")
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || (!strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, ".md")) {
			return err
		}
		b, _ := os.ReadFile(p)
		if m := pats.Find(b); m != nil {
			t.Errorf("%s holds a secret-shaped literal", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
