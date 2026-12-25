package evidence_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/cases"
	"github.com/ctlplne/datactl/internal/changes"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/evidence"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/keys"
	"github.com/ctlplne/datactl/internal/scan"
	"github.com/ctlplne/datactl/internal/sources"
	"github.com/ctlplne/datactl/internal/stewards"
)

var estate = connectortest.NewEstate("estate")

func init() { connector.Register(estate) }

var company = []string{
	"hana in payroll-readers", "finance in payroll-readers", "fred in finance", "support in finance", "sam in support", "agent in support",
	"payroll-readers on payroll.csv", "finance on ledger.csv", "support on orders.csv",
}

// quietOffice takes messages and gives them to nobody.
type quietOffice struct{}

func (quietOffice) Ways(context.Context, db.Tx, ids.UUID, ids.UUID) ([]cases.Way, error) {
	return nil, nil
}
func (quietOffice) Send(context.Context, db.Tx, ids.UUID, ids.UUID, ids.UUID, cases.Note) error {
	return nil
}
func (quietOffice) Room(context.Context, db.Tx, ids.UUID) (string, error) {
	return "", cases.ErrNotFound
}
func (quietOffice) Told(context.Context, db.Tx, ids.UUID) ([]cases.Told, error) { return nil, nil }

// world is a tenant with a source, people with different roles and the services
// that carry out changes and build bundles.
type world struct {
	*apitest.Env
	t        *testing.T
	changes  *changes.Service
	owners   *stewards.Service
	cases    *cases.Service
	svc      *evidence.Service
	exec     *scan.Executor
	handlers map[string]jobs.Handler
	tenant   ids.UUID
	source   ids.UUID
	now      time.Time // zero means the real clock

	admin, analyst, approver, operator, auditor *apitest.Client
}

func newWorld(t *testing.T, configure func(s *evidence.Service)) *world {
	t.Helper()
	w := &world{t: t}
	estate.Reset(company...)
	w.Env = apitest.New(t, func(e *apitest.Env) []api.Extension {
		w.exec = &scan.Executor{DB: e.DB, Keys: e.Keys, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Worker: "test"}
		w.changes = &changes.Service{DB: e.DB, Exec: w.exec}
		w.svc = &evidence.Service{DB: e.DB, Keys: e.Keys, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Instance: "ins_test",
			Now: func() time.Time {
				if !w.now.IsZero() {
					return w.now
				}
				return time.Now()
			}}
		if configure != nil {
			configure(w.svc)
		}
		w.handlers = w.changes.Handlers()
		for k, h := range w.svc.Handlers() {
			w.handlers[k] = h
		}
		w.handlers[scan.JobKind] = w.exec.Handle
		w.owners = &stewards.Service{DB: e.DB}
		w.cases = &cases.Service{DB: e.DB, Exec: w.exec, Stewards: w.owners, Messenger: quietOffice{}}
		w.handlers[cases.JobEvaluate] = w.cases.Handle
		return []api.Extension{&sources.Service{DB: e.DB, Keys: e.Keys, Exec: w.exec}, &access.Service{DB: e.DB}, w.changes, w.owners, w.cases, w.svc}
	})
	w.admin = w.Admin(t)
	if err := w.DB.Lookup(context.Background(), func(ctx context.Context, tx db.Tx) error {
		var id string
		if err := tx.QueryRow(ctx, "SELECT id::text FROM datactl.tenant_list() LIMIT 1").Scan(&id); err != nil {
			return err
		}
		var err error
		w.tenant, err = ids.ParseUUID(id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var src sources.Source
	w.admin.Must("POST", "/api/v1/sources", map[string]any{"kind": "estate", "name": "Estate", "description": "", "site_id": "", "environment": "production",
		"settings": map[string]string{"label": "x", "change_user": "fixer"}, "secrets": map[string]string{"change_password": "correct horse"}, "scope": map[string]any{}, "budget": map[string]any{},
		"read_mode": "metadata", "schedule": "manual", "quiet_hours": []any{}, "version": 0}, &src)
	w.admin.Must("POST", "/api/v1/sources/"+src.ID+"/check", map[string]any{}, nil)
	w.admin.Must("POST", "/api/v1/sources/"+src.ID+"/status", map[string]any{"status": "active", "reason": "ready"}, nil)
	w.admin.Must("POST", "/api/v1/sources/"+src.ID+"/scans", map[string]any{"kind": "full"}, nil)
	w.work()
	var err error
	if w.source, err = ids.Parse("src", src.ID); err != nil {
		t.Fatal(err)
	}
	w.analyst = w.admin.Join("ana@halden.example", apitest.Role("security_analyst"))
	w.approver = w.admin.Join("omar@halden.example", apitest.Role("approver"))
	w.operator = w.admin.Join("kim@halden.example", apitest.Role("change_operator"))
	w.auditor = w.admin.Join("aud@halden.example", apitest.Role("auditor"))
	return w
}

func (w *world) tx(fn func(ctx context.Context, tx db.Tx) error) {
	w.t.Helper()
	if err := w.DB.InTenant(context.Background(), w.tenant, fn); err != nil {
		w.t.Fatal(err)
	}
}

// step runs the next waiting job in this process.
func (w *world) step() bool {
	w.t.Helper()
	j := &jobs.Job{Tenant: w.tenant}
	var id string
	found := true
	w.tx(func(ctx context.Context, tx db.Tx) error {
		err := tx.QueryRow(ctx, `UPDATE jobs SET state = 'leased', lease_owner = 'test', lease_until = now() + interval '1 minute', fence = fence + 1, attempts = attempts + 1
			WHERE id = (SELECT id FROM jobs WHERE state = 'queued' ORDER BY created_at, id LIMIT 1) RETURNING id::text, kind, payload, attempts, max_attempts, fence`).
			Scan(&id, &j.Kind, &j.Payload, &j.Attempt, &j.Max, &j.Fence)
		if db.IsNoRows(err) {
			found = false
			return nil
		}
		return err
	})
	if !found {
		return false
	}
	var err error
	if j.ID, err = ids.ParseUUID(id); err != nil {
		w.t.Fatal(err)
	}
	_, herr := w.handlers[j.Kind](context.Background(), j)
	state, detail := "succeeded", ""
	if herr != nil {
		detail = herr.Error()
		switch {
		case jobs.IsPermanent(herr):
			state = "failed"
		case j.Last():
			state = "dead"
		default:
			state = "queued"
		}
	}
	w.tx(func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE jobs SET state = $1, error_detail = $2, lease_owner = NULL, lease_until = NULL WHERE id = $3 AND fence = $4", state, detail, id, j.Fence)
		return err
	})
	return true
}

func (w *world) work() {
	w.t.Helper()
	for n := 0; w.step(); n++ {
		if n > 200 {
			w.t.Fatal("the jobs never end")
		}
	}
}

func (w *world) fact(line string) string {
	w.t.Helper()
	table, prefix := "memberships", "mem"
	if strings.Contains(line, " on ") {
		table, prefix = "grants", "agr"
	}
	var id string
	w.tx(func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT id::text FROM "+table+" WHERE change_ref = $1 AND ended_at IS NULL", line).Scan(&id)
	})
	u, err := ids.ParseUUID(id)
	if err != nil {
		w.t.Fatal(err)
	}
	return ids.Format(prefix, u)
}

// change carries a change through proposal, approval, execution and
// observation, and returns its identifier. With observe false the jobs stop
// before the result is looked at.
func (w *world) change(line string, observe bool) string {
	w.t.Helper()
	var c changes.Change
	w.analyst.Must("POST", "/api/v1/changes", map[string]any{"title": "Take support out of finance", "reason": "Support has no business with payroll data, says Mira Voss.",
		"memberships": []string{w.fact(line)}, "grants": []string{}, "canary": 0}, &c)
	w.work()
	w.analyst.Must("GET", "/api/v1/changes/"+c.ID, nil, &c)
	if c.State != "proposed" {
		w.t.Fatalf("the change is %s", c.State)
	}
	w.approver.Must("POST", "/api/v1/changes/"+c.ID+"/decision", map[string]any{"approve": true, "digest": c.Digest, "note": "Agreed with Ana Lind."}, nil)
	w.operator.Must("POST", "/api/v1/changes/"+c.ID+"/execute", map[string]any{}, nil)
	if observe {
		w.work()
		w.analyst.Must("GET", "/api/v1/changes/"+c.ID, nil, &c)
		if c.State != "verified" {
			w.t.Fatalf("the change is %s: %s", c.State, c.Outcome)
		}
	}
	return c.ID
}

// export asks for a bundle as a client and waits for the build.
func (w *world) export(c *apitest.Client, body map[string]any) evidence.Export {
	w.t.Helper()
	var e evidence.Export
	c.Must("POST", "/api/v1/evidence/exports", body, &e)
	w.work()
	c.Must("GET", "/api/v1/evidence/exports/"+e.ID, nil, &e)
	if e.State != "ready" {
		w.t.Fatalf("the bundle is %s: %s", e.State, e.Problem)
	}
	return e
}

// fetch returns the bytes of a built bundle through the service.
func (w *world) fetch(p *authn.Principal, id string) []byte {
	w.t.Helper()
	u, err := ids.Parse("evd", id)
	if err != nil {
		w.t.Fatal(err)
	}
	d, err := w.svc.Open(context.Background(), p, u)
	if err != nil {
		w.t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := w.svc.Stream(context.Background(), d, &buf); err != nil {
		w.t.Fatal(err)
	}
	if int64(buf.Len()) != d.Size {
		w.t.Fatalf("%d bytes instead of %d", buf.Len(), d.Size)
	}
	return buf.Bytes()
}

// principal builds the caller of a person for service-level calls.
func (w *world) principal(email string) *authn.Principal {
	w.t.Helper()
	var p authn.Principal
	var id string
	w.tx(func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT id::text FROM users WHERE email = $1", email).Scan(&id)
	})
	u, err := ids.ParseUUID(id)
	if err != nil {
		w.t.Fatal(err)
	}
	p.Kind, p.Tenant, p.ID = "user", w.tenant, u
	if err := w.DB.ReadTenant(context.Background(), w.tenant, func(ctx context.Context, tx db.Tx) error {
		a, err := authn.AccessOf(ctx, tx, u, time.Now())
		p.Access = a
		return err
	}); err != nil {
		w.t.Fatal(err)
	}
	return &p
}

// publicKeys returns the key text of every key of a purpose, the way an
// operator copies them from the API.
func (w *world) publicKeys(purposes ...string) []string {
	w.t.Helper()
	var page struct {
		Items []keys.PublicKey `json:"items"`
	}
	w.auditor.Must("GET", "/api/v1/audit/keys", nil, &page)
	var out []string
	for _, k := range page.Items {
		for _, p := range purposes {
			if k.Purpose == p {
				out = append(out, k.Public)
			}
		}
	}
	return out
}

var (
	verifierOnce sync.Once
	verifierPath string
	verifierErr  error
)

// verifier builds the real datactl-verify once.
func verifier(t *testing.T) string {
	t.Helper()
	verifierOnce.Do(func() {
		dir, err := os.MkdirTemp("", "datactl-verify")
		if err != nil {
			verifierErr = err
			return
		}
		verifierPath = filepath.Join(dir, "datactl-verify")
		out, err := exec.Command("go", "build", "-o", verifierPath, "github.com/ctlplne/datactl/cmd/datactl-verify").CombinedOutput()
		if err != nil {
			verifierErr = &buildError{string(out)}
		}
	})
	if verifierErr != nil {
		t.Fatalf("the verifier does not build: %v", verifierErr)
	}
	return verifierPath
}

type buildError struct{ out string }

func (e *buildError) Error() string { return e.out }

type verdict struct {
	Verdict  string `json:"verdict"`
	Exit     int    `json:"exit_code"`
	Signer   string `json:"signer"`
	Findings []struct {
		Severity string `json:"severity"`
		Code     string `json:"code"`
		File     string `json:"file"`
		Detail   string `json:"detail"`
	} `json:"findings"`
	Gaps []struct {
		Code string `json:"code"`
	} `json:"declared_gaps"`
	Contents map[string]int `json:"contents"`
}

func (v verdict) has(code string) bool {
	for _, f := range v.Findings {
		if f.Code == code {
			return true
		}
	}
	return false
}

func (v verdict) hasPrefix(p string) bool {
	for _, f := range v.Findings {
		if strings.HasPrefix(f.Code, p) {
			return true
		}
	}
	return false
}

func (v verdict) codes() []string {
	var out []string
	for _, f := range v.Findings {
		out = append(out, f.Severity+":"+f.Code)
	}
	return out
}

// run checks a bundle with the real binary and the given keys.
func runVerifier(t *testing.T, bundle []byte, keyTexts []string, extra ...string) verdict {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "bundle.zip")
	if err := os.WriteFile(path, bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{path, "--json"}
	for _, k := range keyTexts {
		args = append(args, "--key", k)
	}
	args = append(args, extra...)
	out, err := exec.Command(verifier(t), args...).Output()
	var v verdict
	if jerr := json.Unmarshal(out, &v); jerr != nil {
		t.Fatalf("the verifier printed no JSON (%v): %s", err, out)
	}
	return v
}

// unzip returns the files of a bundle.
func unzip(t *testing.T, b []byte) map[string][]byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		out[f.Name] = data
	}
	return out
}

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

// token creates an API token with the listed permissions.
func (w *world) token(c *apitest.Client, permissions ...string) string {
	w.t.Helper()
	var tok struct {
		Value string `json:"value"`
	}
	c.Must("POST", "/api/v1/me/tokens", map[string]any{"name": "export", "permissions": permissions, "days": 7}, &tok)
	return tok.Value
}

// download fetches a bundle over HTTP as the API serves it.
func (w *world) download(token, id string) ([]byte, http.Header) {
	w.t.Helper()
	req, err := http.NewRequest(http.MethodGet, w.Server.URL+"/api/v1/evidence/exports/"+id+"/download", nil)
	if err != nil {
		w.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		w.t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		w.t.Fatalf("download of %s: %d %s", id, resp.StatusCode, b)
	}
	return b, resp.Header
}
