package worker_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/changes"
	"github.com/ctlplne/datactl/internal/classifiers"
	"github.com/ctlplne/datactl/internal/classify/detect"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/connector/files"
	"github.com/ctlplne/datactl/internal/connector/postgres"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/gatewayctl"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/netx"
	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/internal/remote"
	"github.com/ctlplne/datactl/internal/scan"
	"github.com/ctlplne/datactl/internal/secretref"
	"github.com/ctlplne/datactl/internal/sources"
	"github.com/ctlplne/datactl/internal/worker"
)

var (
	estate = connectortest.NewEstate("estate")
	shelf  = connectortest.New("shelf")
)

func init() {
	files.Register()
	postgres.Register()
	connector.Register(estate)
	connector.Register(shelf)
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// tap keeps everything that goes between a worker and the server, and can cut
// the line.
type tap struct {
	mu    sync.Mutex
	seen  bytes.Buffer
	cut   atomic.Bool
	posts atomic.Int64
	at    func(path string) error // asked before every request
}

func (p *tap) RoundTrip(r *http.Request) (*http.Response, error) {
	if p.cut.Load() {
		return nil, errors.New("the line is cut")
	}
	if p.at != nil {
		if err := p.at(r.URL.Path); err != nil {
			return nil, err
		}
	}
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	answer, err := io.ReadAll(resp.Body)
	resp.Body = io.NopCloser(bytes.NewReader(answer))
	p.mu.Lock()
	defer p.mu.Unlock()
	p.posts.Add(1)
	p.seen.Write(body)
	p.seen.Write(answer)
	return resp, err
}

func (p *tap) text() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.seen.String()
}

type world struct {
	*apitest.Env
	t      *testing.T
	exec   *scan.Executor
	hub    *remote.Hub
	admin  *apitest.Client
	site   string
	here   string // a folder that the server may read
	there  string // one that only the site may read
	dialed atomic.Int64
}

func start(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, here: t.TempDir(), there: t.TempDir()}
	bus := gatewayctl.NewBus()
	var runners []*jobs.Runner
	w.Env = apitest.New(t, func(e *apitest.Env) []api.Extension {
		loader := &classifiers.Loader{DB: e.DB, Keys: e.Keys, Detectors: detect.Builtin(), Bundle: detect.BundleEvidence}
		w.exec = &scan.Executor{DB: e.DB, Keys: e.Keys, Log: quiet, Parse: parse.Parse, Limits: parse.DefaultLimits(), Worker: "server", Engine: loader.Engine,
			Secrets: secretref.Place{Folders: []string{w.here}}, Observe: func(netx.Attempt) { w.dialed.Add(1) }}
		w.hub = &remote.Hub{DB: e.DB, Keys: e.Keys, Log: quiet, Bus: bus, Rules: loader.Export, Load: scan.LoadSource, Binding: scan.SecretBinding, Gone: 6 * time.Second}
		w.exec.Sites = w.hub
		ch := &changes.Service{DB: e.DB, Exec: w.exec, Log: quiet}
		for _, q := range []string{"scan", scan.QueueAway, "default"} {
			r := jobs.NewRunner(e.DB, quiet, jobs.Options{Owner: "server/" + q, Queues: []string{q}, Poll: 20 * time.Millisecond, Concurrency: 4})
			r.Handle(scan.JobKind, w.exec.Handle)
			for k, h := range ch.Handlers() {
				r.Handle(k, h)
			}
			runners = append(runners, r)
		}
		return []api.Extension{&sources.Service{DB: e.DB, Keys: e.Keys, Exec: w.exec, Secrets: secretref.Place{Folders: []string{w.here}}}, &access.Service{DB: e.DB}, ch, w.hub, &classifiers.Service{DB: e.DB, Keys: e.Keys, Loader: loader}}
	})
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for _, r := range runners {
		wg.Add(1)
		go func() { defer wg.Done(); r.Run(ctx) }()
	}
	wg.Add(1)
	go func() { defer wg.Done(); bus.Listen(ctx, w.AppDSN, quiet) }()
	t.Cleanup(func() { cancel(); wg.Wait() })
	w.admin = w.Admin(t)
	w.site = w.newSite("Lindau", "workers")
	return w
}

func (w *world) newSite(name, readBy string) string { return w.siteWith(name, readBy, "full") }

func (w *world) siteWith(name, readBy, detail string) string {
	w.t.Helper()
	var s sources.Site
	w.admin.Must("POST", "/api/v1/sites", map[string]any{"name": name, "region": "de", "read_by": readBy, "detail": detail}, &s)
	return s.ID
}

// token enrols a service.
func (w *world) token(kind, site string) string {
	w.t.Helper()
	_, token := w.enrol(kind, site)
	return token
}

func (w *world) enrol(kind, site string) (id, token string) {
	w.t.Helper()
	var out struct {
		ID    string `json:"id"`
		Token string `json:"token"`
	}
	w.admin.Must("POST", "/api/v1/services", map[string]any{"kind": kind, "name": kind + " " + ids.New().String(), "site_id": site, "attributes": map[string]string{}}, &out)
	return out.ID, out.Token
}

// person starts a worker of the site. It ends with the test or when the returned
// function is called.
func (w *world) worker(p *tap, change func(*worker.Config)) (stop func()) {
	w.t.Helper()
	_, stop = w.running(p, change)
	return stop
}

func (w *world) running(p *tap, change func(*worker.Config)) (_ *worker.Worker, stop func()) {
	w.t.Helper()
	cfg := worker.Config{ServerURL: w.URL(), Token: w.token("worker", w.site), Slots: 2, Place: secretref.Place{Folders: []string{w.there}}, Detectors: detect.Builtin(), Bundle: detect.BundleEvidence,
		Parse: parse.Parse, Limits: parse.DefaultLimits(), Log: loud(w.t), Client: &http.Client{Transport: p, Timeout: 40 * time.Second}, Beat: time.Second, Idle: -1}
	if change != nil {
		change(&cfg)
	}
	wk, err := worker.New(cfg)
	if err != nil {
		w.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); wk.Run(ctx) }()
	var once sync.Once
	stop = func() { once.Do(func() { cancel(); <-done }) }
	w.t.Cleanup(stop)
	return wk, stop
}

func (w *world) source(kind, name, site string, settings, secrets map[string]string) string {
	w.t.Helper()
	if secrets == nil {
		secrets = map[string]string{}
	}
	var src sources.Source
	w.admin.Must("POST", "/api/v1/sources", map[string]any{"kind": kind, "name": name, "description": "", "site_id": site, "environment": "production", "settings": settings, "secrets": secrets,
		"scope": map[string]any{}, "budget": map[string]any{}, "read_mode": "full", "schedule": "manual", "quiet_hours": []any{}, "version": 0}, &src)
	return src.ID
}

func (w *world) activate(id string) {
	w.t.Helper()
	var chk sources.CheckResult
	w.admin.Must("POST", "/api/v1/sources/"+id+"/check", map[string]any{}, &chk)
	if !chk.OK {
		w.t.Fatalf("check: %+v %+v", chk.Error, chk.Report)
	}
	w.admin.Must("POST", "/api/v1/sources/"+id+"/status", map[string]any{"status": "active", "reason": "ready"}, nil)
}

func (w *world) scan(id, kind string) sources.Scan {
	w.t.Helper()
	var sc sources.Scan
	w.admin.Must("POST", "/api/v1/sources/"+id+"/scans", map[string]any{"kind": kind}, &sc)
	return w.wait(sc.ID)
}

func (w *world) wait(id string) (s sources.Scan) {
	w.t.Helper()
	w.eventually("the end of the scan", func() bool {
		s = sources.Scan{}
		w.admin.Must("GET", "/api/v1/scans/"+id, nil, &s)
		return s.FinishedAt != nil
	})
	return s
}

func (w *world) eventually(what string, ok func() bool) {
	w.t.Helper()
	for deadline := time.Now().Add(90 * time.Second); !ok(); time.Sleep(30 * time.Millisecond) {
		if time.Now().After(deadline) {
			w.t.Fatalf("waited in vain for %s", what)
		}
	}
}

func (w *world) tenant() (id ids.UUID) {
	w.t.Helper()
	if err := w.DB.Lookup(context.Background(), func(ctx context.Context, tx db.Tx) error {
		var s string
		if err := tx.QueryRow(ctx, "SELECT id::text FROM datactl.tenant_list() LIMIT 1").Scan(&s); err != nil {
			return err
		}
		var err error
		id, err = ids.ParseUUID(s)
		return err
	}); err != nil {
		w.t.Fatal(err)
	}
	return id
}

// lines reads rows as text.
func (w *world) lines(query string, args ...any) []string {
	w.t.Helper()
	var out []string
	if err := w.DB.InTenant(context.Background(), w.tenant(), func(ctx context.Context, tx db.Tx) error {
		out = nil
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				return err
			}
			out = append(out, s)
		}
		return rows.Err()
	}); err != nil {
		w.t.Fatal(err)
	}
	return out
}

// known is everything that the inventory says about a source, without what is
// different by nature: identifiers and times.
func (w *world) known(source, root string) []string {
	w.t.Helper()
	u, err := ids.Parse("src", source)
	if err != nil {
		w.t.Fatal(err)
	}
	out := w.lines(`SELECT concat_ws(' ', 'object', o.kind, o.name, o.path, o.size_bytes, o.media_type, o.state, o.content_state, o.content_reason, o.max_tier, o.owner_ref, o.columns, o.content_detail, o.engine_version) FROM objects o WHERE o.source_id = $1
		UNION ALL SELECT concat_ws(' ', 'finding', o.path, f.field, f.class_id, f.tier, round(f.confidence::numeric, 6), f.occurrences, f.distinct_count, f.distinct_exact, f.examined, f.data_state, f.signals, f.contrary, f.detectors, f.locations)
			FROM findings f JOIN objects o ON o.id = f.object_id WHERE f.source_id = $1
		UNION ALL SELECT concat_ws(' ', 'principal', kind, name, email, enabled, attributes) FROM principals WHERE source_id = $1 AND ended_at IS NULL
		UNION ALL SELECT concat_ws(' ', 'grant', o.path, p.name, g.actions, g.effect, g.condition) FROM grants g JOIN objects o ON o.id = g.object_id JOIN principals p ON p.id = g.principal_id WHERE g.source_id = $1 AND g.ended_at IS NULL
		UNION ALL SELECT concat_ws(' ', 'copies', x.kind, least(a.path, b.path), greatest(a.path, b.path)) FROM object_fingerprints x JOIN object_fingerprints y ON y.kind = x.kind AND y.value = x.value AND y.object_id > x.object_id
			JOIN objects a ON a.id = x.object_id JOIN objects b ON b.id = y.object_id WHERE a.source_id = $1 AND b.source_id = $1
		ORDER BY 1`, u.String())
	for i := range out {
		out[i] = strings.ReplaceAll(out[i], root, "ROOT")
	}
	slices.Sort(out)
	return out
}

// Values that are in the folders and must not leave the site.
var private = []string{"Ilse Brandtner", "ilse.brandtner@firma.example", "5555 5555 5555 4444", "5555555555554444", "4111 1111 1111 1111", "DE89370400440532013000", "Zuckerkrankheit"}

func fill(t *testing.T, dir string) {
	t.Helper()
	put(t, dir, map[string]string{
		"hr/people.csv":     "name,email,card\nIlse Brandtner,ilse.brandtner@firma.example,5555 5555 5555 4444\nTom Aigner,tom.aigner@firma.example,4111 1111 1111 1111\n",
		"hr/copy.csv":       "name,email,card\nIlse Brandtner,ilse.brandtner@firma.example,5555 5555 5555 4444\nTom Aigner,tom.aigner@firma.example,4111 1111 1111 1111\n",
		"notes/letter.txt":  "Dear Ilse Brandtner, please transfer the amount to DE89370400440532013000. The diagnosis Zuckerkrankheit stays between us.\n",
		"notes/empty.txt":   "",
		"notes/plain.md":    "# Opening hours\n\nMonday to Friday, nine to five.\n",
		"data/nested.json":  `{"customer":{"name":"Ilse Brandtner","iban":"DE89370400440532013000"}}`,
		"data/broken.docx":  "this is no document",
		"data/unknown.blob": "\x00\x01\x02\x03\x04\xff\xfe binary",
	})
}

func put(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestAWorkerFindsWhatTheServerWouldFind reads the same files once by the server
// and once by a worker of a site that the server cannot reach. The inventory has
// to say the same about both, and nothing of the content may cross the line.
func TestAWorkerFindsWhatTheServerWouldFind(t *testing.T) {
	w := start(t)
	fill(t, w.here)
	fill(t, w.there)
	local := w.source("files", "Here", "", map[string]string{"roots": w.here}, nil)
	away := w.source("files", "Lindau files", w.site, map[string]string{"roots": w.there}, nil)

	// Without a worker, somebody who waits is told at once what is missing.
	var chk sources.CheckResult
	w.admin.Must("POST", "/api/v1/sources/"+away+"/check", map[string]any{}, &chk)
	if chk.OK || chk.Error == nil || chk.Error.Code != "no_worker" || !strings.Contains(chk.Error.Detail, "Lindau") {
		t.Fatalf("a check without a worker: %+v", chk.Error)
	}
	line := &tap{}
	w.worker(line, nil)
	w.eventually("the worker", func() bool { return w.connected() == 1 })
	if w.admin.Must("POST", "/api/v1/sources/"+away+"/check", map[string]any{}, &chk); !chk.OK {
		t.Fatalf("a check through the worker: %+v %+v", chk.Error, chk.Report)
	}
	w.activate(local)
	w.activate(away)
	for _, id := range []string{local, away} {
		if s := w.scan(id, "full"); s.Status != "succeeded" {
			t.Fatalf("scan of %s: %+v", id, s)
		}
	}
	want, got := w.known(local, w.here), w.known(away, w.there)
	if !slices.Equal(got, want) {
		for _, x := range want {
			if !slices.Contains(got, x) {
				t.Errorf("only the server found: %s", x)
			}
		}
		for _, x := range got {
			if !slices.Contains(want, x) {
				t.Errorf("only the worker found: %s", x)
			}
		}
	}
	if n := len(want); n < 20 || !slices.ContainsFunc(want, func(s string) bool { return strings.HasPrefix(s, "finding ") && strings.Contains(s, "payment.pan") }) ||
		!slices.ContainsFunc(want, func(s string) bool { return strings.HasPrefix(s, "copies ") }) {
		t.Fatalf("the folders say too little to compare: %d lines %q", n, want)
	}
	seen := line.text()
	for _, v := range private {
		if strings.Contains(seen, v) {
			t.Errorf("%q crossed the line", v)
		}
	}
	if !strings.Contains(seen, "people.csv") {
		t.Fatal("the tap sees nothing")
	}

	// A second scan finds nothing new and does not read the files again.
	before := len(w.known(away, w.there))
	if s := w.scan(away, "full"); s.Status != "succeeded" || counts(t, s).New != 0 || counts(t, s).Changed != 0 {
		t.Errorf("second scan: %+v", s)
	}
	if after := len(w.known(away, w.there)); after != before {
		t.Errorf("the second scan changed %d lines to %d", before, after)
	}

	// The operator sees the worker.
	var list struct{ Items []remote.Worker }
	w.admin.Must("GET", "/api/v1/workers?site_id="+w.site, nil, &list)
	if len(list.Items) != 1 || list.Items[0].State != "connected" || !slices.Contains(list.Items[0].Kinds, "files") || list.Items[0].Changes {
		t.Errorf("the list of workers: %+v", list.Items)
	}
	// Nothing of the steps is left behind.
	w.eventually("empty tables", func() bool {
		return w.lines("SELECT ((SELECT count(*) FROM worker_calls) + (SELECT count(*) FROM worker_frames))::text")[0] == "0"
	})
}

// TestAnotherWorkerGoesOnWhereOneWasLost cuts the line of a worker in the middle
// of a scan. A second one finishes the scan from the last checkpoint.
func TestAnotherWorkerGoesOnWhereOneWasLost(t *testing.T) {
	w := start(t)
	shelf.Set(func(m *connectortest.Memory) {
		m.Clear()
		m.Page = 50
		for i := range 400 {
			m.Files[fmt.Sprintf("file-%03d.txt", i)] = fmt.Sprintf("card 5555 5555 5555 4444 in file %d", i)
		}
	})
	id := w.source("shelf", "Shelf", w.site, map[string]string{"label": "x"}, map[string]string{"password": "hunter-two-22"})
	first := &tap{}
	var listed atomic.Int64
	stop := w.worker(first, func(c *worker.Config) { c.Slots = 1 })
	w.eventually("a worker", func() bool { return w.connected() == 1 })
	w.activate(id)
	shelf.Set(func(m *connectortest.Memory) {
		m.Step = func() {
			if listed.Add(1) == 220 {
				first.cut.Store(true)
			}
		}
	})
	var sc sources.Scan
	w.admin.Must("POST", "/api/v1/sources/"+id+"/scans", map[string]any{"kind": "full"}, &sc)
	w.eventually("the cut", func() bool { return first.cut.Load() })
	w.worker(&tap{}, nil)
	done := w.wait(sc.ID)
	if c := counts(t, done); done.Status != "succeeded" || c.Listed != 401 || c.FindingsAdded != 400 { // the shelf is an object too
		t.Fatalf("scan: %+v %+v", done, done.Error)
	}
	if done.Error != nil {
		t.Errorf("a scan that succeeded in the end still says: %+v", done.Error)
	}
	u, _ := ids.Parse("src", id)
	if got := w.lines("SELECT concat(count(*), ' ', count(DISTINCT provider_id), ' ', count(*) FILTER (WHERE content_state = 'complete')) FROM objects WHERE source_id = $1", u.String())[0]; got != "401 401 400" {
		t.Errorf("objects, different ones, read ones: %s", got)
	}
	// The second one did not begin from the start.
	if n := listed.Load(); n > 400+220+400+60 {
		t.Errorf("%d steps at the source; the listing began again", n)
	}
	// The credential went to the workers and is nowhere in the tables.
	if shelf.Password != "hunter-two-22" {
		t.Errorf("the worker signed in with %q", shelf.Password)
	}
	first.cut.Store(false)
	stop()
}

func counts(t *testing.T, s sources.Scan) (c scan.Counts) {
	t.Helper()
	if err := json.Unmarshal(s.Counts, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func (w *world) connected() (n int) {
	w.t.Helper()
	var list struct{ Items []remote.Worker }
	w.admin.Must("GET", "/api/v1/workers", nil, &list)
	for _, x := range list.Items {
		if x.State == "connected" {
			n++
		}
	}
	return n
}

// TestOnlyAWorkerOfTheSiteGetsItsWork tries to take and to answer a step as
// somebody else.
func TestOnlyAWorkerOfTheSiteGetsItsWork(t *testing.T) {
	w := start(t)
	other := w.newSite("Kiel", "workers")
	id := w.source("shelf", "Shelf", w.site, map[string]string{"label": "x"}, map[string]string{"password": "hunter-two-22"})
	hello := func() map[string]any {
		return map[string]any{"protocol": remote.Protocol, "worker": ids.Format("wrk", ids.New()), "host": "h", "version": "1", "kinds": []string{"shelf", "files", "estate"}, "changes": true, "opaque": false, "slots": 1, "busy": 0}
	}
	take := func(token string, h map[string]any) (int, string, *remote.Call) {
		var c remote.Call
		status, code := w.Bearer(t, token).Do("POST", "/api/v1/worker/calls/take", h, &c)
		if c.ID == "" {
			return status, code, nil
		}
		return status, code, &c
	}
	mine := w.token("worker", w.site)
	me := hello()
	if status, code, c := take(mine, me); status != http.StatusNoContent || c != nil {
		t.Fatalf("nothing to do: %d %s", status, code)
	}
	// The first step of a scan waits for a worker of the site.
	w.admin.Must("POST", "/api/v1/sources/"+id+"/scans", map[string]any{"kind": "full"}, nil)
	w.eventually("a waiting step", func() bool { return len(w.lines("SELECT id::text FROM worker_calls WHERE worker_id IS NULL")) == 1 })
	for name, c := range map[string]struct {
		token  string
		status int
	}{
		"a worker of another site": {w.token("worker", other), http.StatusNoContent},
		"a worker of no site":      {w.token("worker", ""), http.StatusForbidden},
		"a gateway of the site":    {w.token("gateway", w.site), http.StatusForbidden},
		"nobody":                   {"dctl_svc_nothing", http.StatusUnauthorized},
	} {
		if status, code, got := take(c.token, hello()); status != c.status || got != nil {
			t.Errorf("%s: %d %s %+v", name, status, code, got)
		}
	}
	if status, code := w.admin.Do("POST", "/api/v1/worker/calls/take", hello(), nil); status != http.StatusForbidden {
		t.Errorf("an administrator: %d %s", status, code)
	}
	old := hello()
	old["protocol"] = 99
	if status, code, _ := take(mine, old); status != http.StatusConflict || code != "worker_version" {
		t.Errorf("another protocol: %d %s", status, code)
	}
	blind := hello()
	blind["kinds"] = []string{"files"}
	if status, _, c := take(mine, blind); status != http.StatusNoContent || c != nil {
		t.Errorf("a worker that cannot read the kind got the step")
	}
	status, code, c := take(mine, me)
	if status != http.StatusOK || c == nil || c.Method != remote.MethodOpen || c.Source.Credentials["password"].Value != "hunter-two-22" {
		t.Fatalf("the worker of the site: %d %s %+v", status, code, c)
	}
	if _, _, again := take(mine, hello()); again != nil {
		t.Errorf("the step was given away twice")
	}
	// Whoever else answers is not heard.
	say := func(token string, worker any, seq int) (int, bool) {
		var a remote.Answer
		status, _ := w.Bearer(t, token).Do("POST", "/api/v1/worker/calls/"+c.ID+"/frames", map[string]any{"worker": worker, "seq": seq, "end": map[string]any{"engine": "forged", "can": map[string]any{}}}, &a)
		return status, a.Go
	}
	if status, heard := say(w.token("worker", other), me["worker"], 1); status != http.StatusOK || heard {
		t.Errorf("another site answers: %d %v", status, heard)
	}
	if status, heard := say(w.token("worker", w.site), me["worker"], 1); status != http.StatusOK || heard {
		t.Errorf("another identity of the site answers: %d %v", status, heard)
	}
	if status, heard := say(mine, ids.Format("wrk", ids.New()), 1); status != http.StatusOK || heard {
		t.Errorf("another process answers: %d %v", status, heard)
	}
	if n := len(w.lines("SELECT seq::text FROM worker_frames")); n != 0 {
		t.Errorf("%d answers of strangers were kept", n)
	}
	if status, heard := say(mine, me["worker"], 1); status != http.StatusOK || !heard {
		t.Errorf("the worker that has the step: %d %v", status, heard)
	}
	// Tables hold no credential, not even for the seconds of a step.
	for _, x := range w.lines("SELECT args::text FROM worker_calls") {
		if strings.Contains(x, "hunter") {
			t.Errorf("a credential is in the table: %s", x)
		}
	}
}

// TestChangesNeedTheConsentOfTheSite takes a reviewed change to a source at the
// site: first to a worker whose operator does not allow changes, then to one who
// does.
func TestChangesNeedTheConsentOfTheSite(t *testing.T) {
	w := start(t)
	estate.Reset("hana in payroll-readers", "support in payroll-readers", "agent in support", "payroll-readers on payroll.csv", "support on orders.csv")
	id := w.source("estate", "Estate", w.site, map[string]string{"label": "x", "change_user": "fixer"}, map[string]string{"change_password": "correct horse"})
	readOnly := &tap{}
	stop := w.worker(readOnly, nil)
	w.eventually("a worker", func() bool { return w.connected() == 1 })
	w.activate(id)
	if s := w.scan(id, "full"); s.Status != "succeeded" {
		t.Fatalf("scan: %+v", s)
	}
	analyst := w.admin.Join("ana@halden.example", apitest.Role("security_analyst"))
	approver := w.admin.Join("omar@halden.example", apitest.Role("approver"))
	operator := w.admin.Join("kim@halden.example", apitest.Role("change_operator"))
	member := w.lines("SELECT id::text FROM memberships WHERE change_ref = 'support in payroll-readers' AND ended_at IS NULL")[0]
	u, err := ids.ParseUUID(member)
	if err != nil {
		t.Fatal(err)
	}
	type change struct {
		ID, State string
		Outcome   string `json:"outcome"`
		Digest    string `json:"digest"`
	}
	propose := func() string {
		var c change
		analyst.Must("POST", "/api/v1/changes", map[string]any{"title": "Take support out of payroll", "reason": "Support has no business with payroll.", "memberships": []string{ids.Format("mem", u)}, "grants": []string{}, "canary": 0}, &c)
		return c.ID
	}
	reaches := func(c, state string) (out change) {
		w.eventually("the state "+state, func() bool {
			var raw json.RawMessage
			w.admin.Must("GET", "/api/v1/changes/"+c, nil, &raw)
			_ = json.Unmarshal(raw, &out)
			if out.State == "failed" && state != "failed" {
				t.Fatalf("the change failed: %s", raw)
			}
			return out.State == state
		})
		return out
	}
	refused := reaches(propose(), "failed")
	if !strings.Contains(refused.Outcome, "makes changes") {
		t.Errorf("why it failed: %q", refused.Outcome)
	}
	if e := estate.Effects(); len(e) != 0 {
		t.Fatalf("changed without consent: %v", e)
	}
	if strings.Contains(readOnly.text(), "correct horse") {
		t.Error("a worker that only reads was told the password for changes")
	}
	stop()

	w.worker(&tap{}, func(c *worker.Config) { c.Changes = true })
	w.eventually("the other worker", func() bool { return w.connected() == 1 })
	c := reaches(propose(), "proposed")
	approver.Must("POST", "/api/v1/changes/"+c.ID+"/decision", map[string]any{"approve": true, "digest": c.Digest, "note": "agreed"}, nil)
	operator.Must("POST", "/api/v1/changes/"+c.ID+"/execute", map[string]any{}, nil)
	reaches(c.ID, "verified")
	if e := estate.Effects(); len(e) != 1 || !strings.Contains(e[0], "support in payroll-readers") {
		t.Errorf("effects at the source: %v", e)
	}
}

// TestTheHostOfAWorkerDecides gives the worker settings that its operator does
// not allow.
func TestTheHostOfAWorkerDecides(t *testing.T) {
	w := start(t)
	w.worker(&tap{}, func(c *worker.Config) { c.Allow = []netx.Rule{{Host: "*.corp.example", Port: 443}} })
	w.eventually("a worker", func() bool { return w.connected() == 1 })
	check := func(id string) *sources.Alert {
		var chk sources.CheckResult
		w.admin.Must("POST", "/api/v1/sources/"+id+"/check", map[string]any{}, &chk)
		if chk.OK {
			t.Errorf("%s was opened", id)
		}
		return chk.Error
	}
	if e := check(w.source("files", "Another folder", w.site, map[string]string{"roots": t.TempDir()}, nil)); e == nil || e.Code != "host_refused" {
		t.Errorf("a folder that is not lent: %+v", e)
	}
	if e := check(w.source("shelf", "Elsewhere", w.site, map[string]string{"label": "x", "host": "db.partner.example"}, nil)); e == nil || e.Code != "host_refused" || !strings.Contains(e.Detail, "db.partner.example") {
		t.Errorf("a destination that is not allowed: %+v", e)
	}
	if e := check(w.source("shelf", "A secret of the host", w.site, map[string]string{"label": "x"}, map[string]string{"password": "file:/etc/passwd"})); e == nil {
		t.Errorf("a file outside the places for secrets: %+v", e)
	}
}

// loud logs into the output of a test that fails.
func loud(t *testing.T) *slog.Logger {
	return slog.New(slog.NewTextHandler(testWriter{t}, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(b []byte) (int, error) {
	defer func() { _ = recover() }() // a worker may end after its test
	w.t.Log(strings.TrimSpace(string(b)))
	return len(b), nil
}
