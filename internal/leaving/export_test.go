package leaving

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db/dbtest"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/keys"
	"github.com/ctlplne/datactl/internal/testpg/fill"
)

type place struct {
	dbtest.Env
	t       *testing.T
	owner   *pgx.Conn
	svc     *Service
	tenants []ids.UUID
}

// filled is a server with three organisations and awkward rows in every table.
func filled(t *testing.T, rows int) *place {
	t.Helper()
	p := &place{Env: dbtest.New(t), t: t}
	root, _ := crypto.GenerateKey()
	f := fill.All(t, p.OwnerDSN, p.DB, root, rows, 11)
	km, err := keys.New(root)
	if err != nil {
		t.Fatal(err)
	}
	p.svc = &Service{DB: p.DB, Keys: km, Instance: "ins_test"}
	if p.owner, err = pgx.Connect(context.Background(), p.OwnerDSN); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.owner.Close(context.Background()) })
	// Made-up key rows cannot sign anything.
	if _, err := p.owner.Exec(context.Background(), "DELETE FROM datactl.signing_keys WHERE public_key NOT LIKE 'ed25519:%'"); err != nil {
		t.Fatal(err)
	}
	for _, s := range f.Tenants {
		u, err := ids.ParseUUID(s)
		if err != nil {
			t.Fatal(err)
		}
		p.tenants = append(p.tenants, u)
	}
	return p
}

func admin(tenant ids.UUID) *authn.Principal {
	return &authn.Principal{Kind: "user", Tenant: tenant, ID: ids.New(), Access: authz.Resolve([]authz.Binding{{Role: "tenant_admin", Scope: authz.Scope{Type: "tenant"}}}, false, time.Now())}
}

func open(t *testing.T, b []byte) map[string][]byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, f := range zr.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		if out[f.Name], err = io.ReadAll(r); err != nil {
			t.Fatal(err)
		}
		_ = r.Close()
	}
	return out
}

// check runs the real verifier, which shares no code with the server.
func check(t *testing.T, export []byte, args ...string) (code int, stdout string) {
	t.Helper()
	dir := t.TempDir()
	exe, file := filepath.Join(dir, "datactl-verify"), filepath.Join(dir, "export.zip")
	if out, err := exec.Command("go", "build", "-o", exe, "github.com/ctlplne/datactl/cmd/datactl-verify").CombinedOutput(); err != nil {
		t.Fatalf("the verifier does not build: %s", out)
	}
	if err := os.WriteFile(file, export, 0o600); err != nil {
		t.Fatal(err)
	}
	var so, se bytes.Buffer
	c := exec.Command(exe, append([]string{file}, args...)...)
	c.Stdout, c.Stderr = &so, &se
	err := c.Run()
	var x *exec.ExitError
	if err != nil && !errors.As(err, &x) {
		t.Fatal(err)
	}
	return c.ProcessState.ExitCode(), so.String() + se.String()
}

func (p *place) key(tenant ids.UUID) string {
	p.t.Helper()
	var s string
	if err := p.owner.QueryRow(context.Background(), "SELECT public_key FROM datactl.signing_keys WHERE tenant_id = $1 AND purpose = 'evidence-manifest'", tenant.String()).Scan(&s); err != nil {
		p.t.Fatal(err)
	}
	return s
}

func (p *place) texts(sql string, args ...any) []string {
	p.t.Helper()
	rows, _ := p.owner.Query(context.Background(), sql, args...)
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		p.t.Fatalf("%s: %v", sql, err)
	}
	return out
}

func TestAnExportHasEverythingOfOneOrganisationAndNothingElse(t *testing.T) {
	p := filled(t, 24)
	me, others := p.tenants[1], []ids.UUID{p.tenants[0], p.tenants[2]}
	var buf bytes.Buffer
	if err := p.svc.Export(context.Background(), admin(me), &buf); err != nil {
		t.Fatal(err)
	}
	files := open(t, buf.Bytes())
	var doc tablesDoc
	if err := json.Unmarshal(files["tables.json"], &doc); err != nil {
		t.Fatal(err)
	}
	all := bytes.Join(func() (out [][]byte) {
		for _, b := range files {
			out = append(out, b)
		}
		return out
	}(), nil)

	rows := 0
	for _, d := range doc.Tables {
		i := slices.IndexFunc(tables, func(x table) bool { return x.name == d.Name })
		where := " WHERE tenant_id = $1"
		if d.Name == "tenants" {
			where = " WHERE id = $1"
		}
		if tables[i].where != "" {
			where += " AND " + tables[i].where
		}
		var n int64
		if err := p.owner.QueryRow(context.Background(), "SELECT count(*) FROM datactl."+d.Name+where, me.String()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if d.Rows != n {
			t.Errorf("%s: %d rows in the export, %d in the database", d.Name, d.Rows, n)
		}
		rows += int(n)
		// Every row is there under its public name.
		if prefix := tables[i].ids["id"]; prefix != "" && d.Name != "tenants" {
			exported := map[string]bool{}
			for line := range bytes.Lines(files[d.Files[0]]) {
				var row struct {
					ID string `json:"id"`
				}
				if err := json.Unmarshal(line, &row); err != nil {
					t.Fatalf("%s: %v", d.Name, err)
				}
				exported[row.ID] = true
			}
			for _, s := range p.texts("SELECT id::text FROM datactl."+d.Name+where, me.String()) {
				u, _ := ids.ParseUUID(s)
				if !exported[ids.Format(prefix, u)] {
					t.Errorf("%s: a row is missing", d.Name)
					break
				}
			}
			for _, o := range others {
				for _, s := range p.texts("SELECT id::text FROM datactl."+d.Name+strings.Replace(where, "$1", "$1::uuid", 1), o.String()) {
					u, _ := ids.ParseUUID(s)
					if bytes.Contains(all, []byte(ids.Format(prefix, u))) || bytes.Contains(all, []byte(s)) {
						t.Fatalf("%s: a row of another organisation is in the export", d.Name)
					}
				}
			}
		}
	}
	if rows < 300 {
		t.Fatalf("only %d rows; the test shows little", rows)
	}

	// What may not leave is in no file, in no form.
	secrets := 0
	hidden := map[string][]string{}
	for _, tb := range tables {
		for c := range tb.without {
			hidden[tb.name] = append(hidden[tb.name], c)
		}
	}
	for _, tb := range []string{"user_totp", "user_totp_pending"} {
		hidden[tb] = []string{"secret"}
	}
	hidden["tenant_keys"], hidden["signing_keys"], hidden["recovery_codes"], hidden["sessions"] = []string{"wrapped"}, []string{"sealed"}, []string{"code_hash"}, []string{"token_hash"}
	for tb, cols := range hidden {
		for _, c := range cols {
			for _, s := range p.texts("SELECT COALESCE(" + c + "::text, '') FROM datactl." + tb) {
				raw := []byte(s)
				if h, ok := strings.CutPrefix(s, `\x`); ok {
					raw, _ = hex.DecodeString(h)
				}
				if len(raw) < 12 || len(bytes.Trim(raw, "long ")) == 0 {
					continue
				}
				secrets++
				quoted, _ := json.Marshal(string(raw))
				for _, form := range [][]byte{raw, []byte(hex.EncodeToString(raw)), []byte(base64.StdEncoding.EncodeToString(raw)), bytes.Trim(quoted, `"`)} {
					// The generator uses the same texts everywhere, so only
					// bytes that are unique to this column say something.
					if strings.HasPrefix(s, `\x`) && bytes.Contains(all, form) {
						t.Fatalf("%s.%s left the server", tb, c)
					}
				}
			}
		}
	}
	if secrets < 50 {
		t.Errorf("only %d secrets were looked for", secrets)
	}

	// Somebody without the server can check it and read it.
	key := p.key(me)
	code, out := check(t, buf.Bytes(), "--key", key)
	if code != 0 {
		t.Fatalf("the verifier says %d:\n%s", code, out)
	}
	if code, out = check(t, buf.Bytes(), "--key", key, "--table", "sources", "--csv"); code != 0 || !strings.HasPrefix(out, "id,kind,name,") {
		t.Errorf("sources as CSV: %d %.200s", code, out)
	}
	if err := p.svc.Export(context.Background(), admin(others[0]), io.Discard); err != nil {
		t.Fatal(err)
	}
	if code, out = check(t, buf.Bytes(), "--key", p.key(others[0])); code != 1 || !strings.Contains(out, "signature.unknown_signer") {
		t.Errorf("with the key of somebody else: %d %.300s", code, out)
	}

	// The trail says who took it, and with which result.
	got := p.texts("SELECT action || ' ' || outcome || ' ' || COALESCE(detail->>'digest','') FROM datactl.audit_events WHERE tenant_id = $1 AND action LIKE 'export.%' ORDER BY seq", me.String())
	if len(got) != 2 || got[0] != "export.start pending " || got[1] != "export.finish success "+crypto.Digest(buf.Bytes()) {
		t.Errorf("audit: %q", got)
	}
}

// brokenPipe fails after some bytes, as a reader does who closes the browser.
type brokenPipe struct{ left int }

func (b *brokenPipe) Write(p []byte) (int, error) {
	if b.left -= len(p); b.left < 0 {
		return 0, errors.New("the reader is gone")
	}
	return len(p), nil
}

func TestAnExportThatBreaksOff(t *testing.T) {
	p := filled(t, 6)
	if err := p.svc.Export(context.Background(), admin(p.tenants[0]), &brokenPipe{left: 20_000}); err == nil {
		t.Fatal("nobody noticed that the reader is gone")
	}
	got := p.texts("SELECT action || ' ' || outcome FROM datactl.audit_events WHERE tenant_id = $1 AND action LIKE 'export.%' ORDER BY seq", p.tenants[0].String())
	if !slices.Equal(got, []string{"export.start pending", "export.finish failed"}) {
		t.Errorf("audit: %q", got)
	}
}

// TestDamagedExports changes an export in ways that a manifest signed by
// somebody else could not cover up.
func TestDamagedExports(t *testing.T) {
	p := filled(t, 6)
	var buf bytes.Buffer
	if err := p.svc.Export(context.Background(), admin(p.tenants[2]), &buf); err != nil {
		t.Fatal(err)
	}
	key := p.key(p.tenants[2])
	files := open(t, buf.Bytes())
	again := func(edit func(name string, b []byte) []byte) []byte {
		var out bytes.Buffer
		zw := zip.NewWriter(&out)
		for name, b := range files {
			if b = edit(name, b); b == nil {
				continue
			}
			w, err := zw.Create(name)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = w.Write(b)
		}
		_ = zw.Close()
		return out.Bytes()
	}
	same := func(_ string, b []byte) []byte { return b }
	if code, out := check(t, again(same), "--key", key); code != 0 {
		t.Fatalf("packed again without a change: %d\n%s", code, out)
	}
	for name, c := range map[string]struct {
		edit func(name string, b []byte) []byte
		want string
	}{
		"a row less":    {func(n string, b []byte) []byte { return cutLine(n, "tables/users.jsonl", b) }, "file.digest"},
		"a file less":   {func(n string, b []byte) []byte { return drop(n, "tables/users.jsonl", b) }, "archive.missing_file"},
		"an event less": {func(n string, b []byte) []byte { return cutLine(n, "audit.jsonl", b) }, "chain."},
		"no manifest":   {func(n string, b []byte) []byte { return drop(n, "manifest.json", b) }, "manifest.missing"},
		"no signature":  {func(n string, b []byte) []byte { return drop(n, "manifest.sig", b) }, "signature.missing"},
		"another key list": {func(n string, b []byte) []byte {
			return bytes.ReplaceAll(b, []byte("evidence-manifest"), []byte("evidence_manifest"))
		}, "signature."},
	} {
		t.Run(name, func(t *testing.T) {
			code, out := check(t, again(c.edit), "--key", key)
			if code != 1 || !strings.Contains(out, c.want) {
				t.Errorf("exit %d without %s:\n%.1500s", code, c.want, out)
			}
			if code, out := check(t, again(c.edit), "--key", key, "--table", "sources"); code != 1 || strings.Contains(out, `{"id":"src_`) {
				t.Errorf("a table of a damaged export was printed (%d)", code)
			}
		})
	}
}

func cutLine(name, want string, b []byte) []byte {
	if name != want {
		return b
	}
	i := bytes.IndexByte(b, '\n')
	return b[i+1:]
}

func drop(name, want string, b []byte) []byte {
	if name == want {
		return nil
	}
	return b
}
