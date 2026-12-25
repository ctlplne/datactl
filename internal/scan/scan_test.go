package scan_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/db/dbtest"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/keys"
	"github.com/ctlplne/datactl/internal/netx"
	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/internal/scan"
)

// memory is a connector over an in-memory store that a test can change.
type memory struct {
	mu     sync.Mutex
	files  map[string]string
	denied map[string]bool
	tables map[string][][]string
	broken error
}

var store = &memory{}

func init() { connector.Register(store) }

func (m *memory) set(f func(*memory)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f(m)
}

func (m *memory) Descriptor() connector.Descriptor {
	return connector.Descriptor{Kind: "memory", Title: "Memory", Family: "file"}
}

func (m *memory) Endpoints(connector.Config) ([]netx.Rule, error) { return nil, nil }

func (m *memory) Open(context.Context, connector.Config) (connector.Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return &session{m}, m.broken
}

type session struct{ m *memory }

func (s *session) Check(context.Context) (connector.CheckReport, error) {
	return connector.CheckReport{Reachable: true}, nil
}
func (s *session) Estimate(context.Context, connector.Scope) (connector.Estimate, error) {
	return connector.Estimate{}, nil
}
func (s *session) Close() error { return nil }

func (s *session) Discover(ctx context.Context, scope connector.Scope, _ string, emit func(connector.Object) error, checkpoint func(string) error) error {
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	if err := emit(connector.Object{Ref: connector.Ref{Namespace: "store", ID: "root", Path: ""}, Kind: "folder", Name: "store"}); err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps(s.m.files)) {
		if ok, _ := scope.Match(name); !ok {
			continue
		}
		state := connector.StatePresent
		if s.m.denied[name] {
			state = connector.StateDenied
		}
		body := s.m.files[name]
		o := connector.Object{Ref: connector.Ref{Namespace: "store", ID: "f:" + name, Path: name, Revision: fmt.Sprint(len(body), body[:min(8, len(body))])}, Parent: "root", Kind: "file", Name: name, Size: int64(len(body)), State: state}
		if err := emit(o); err != nil {
			return err
		}
	}
	for _, name := range slices.Sorted(maps(s.m.tables)) {
		rows := s.m.tables[name]
		if err := emit(connector.Object{Ref: connector.Ref{Namespace: "store", ID: "t:" + name, Path: name, Revision: fmt.Sprint(len(rows))}, Parent: "root", Kind: "table", Name: name,
			Rows: int64(len(rows)), Columns: []connector.Column{{Name: "Name"}, {Name: "Card"}}}); err != nil {
			return err
		}
	}
	return checkpoint("done")
}

func maps[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

func (s *session) OpenObject(_ context.Context, ref connector.Ref, plan connector.ReadPlan) (io.ReadCloser, connector.ObjectVersion, error) {
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	body, ok := s.m.files[ref.Path]
	if !ok {
		return nil, connector.ObjectVersion{}, connector.ErrNotFound
	}
	if s.m.denied[ref.Path] {
		return nil, connector.ObjectVersion{}, connector.ErrDenied
	}
	v := connector.ObjectVersion{Revision: fmt.Sprint(len(body), body[:min(8, len(body))]), Size: int64(len(body))}
	r := io.Reader(strings.NewReader(body))
	if plan.MaxBytes > 0 {
		r = io.LimitReader(r, plan.MaxBytes)
	}
	return io.NopCloser(r), v, nil
}

func (s *session) ReadTable(_ context.Context, ref connector.Ref, plan connector.ReadPlan, emit func(connector.Row) error) (connector.ReadStats, error) {
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	var st connector.ReadStats
	for i, r := range s.m.tables[ref.Path] {
		if plan.MaxRows > 0 && st.Rows >= plan.MaxRows {
			return st, nil
		}
		vals := make([]*string, len(r))
		for j := range r {
			vals[j] = &r[j]
		}
		if err := emit(connector.Row{Number: int64(i + 1), Values: vals}); err != nil {
			return st, err
		}
		st.Rows++
	}
	st.Complete = true
	return st, nil
}

type marker struct{}

func (marker) Info() classify.DetectorInfo {
	return classify.DetectorInfo{ID: "m", Classes: []string{"payment.pan"}, Version: "1", Kind: "pattern", MaxSpan: 8}
}

var cardRE = regexp.MustCompile(`CARD-\d{3}`)

func (marker) Find(in *classify.Input, emit func(classify.Match)) {
	for _, loc := range cardRE.FindAllStringIndex(in.Text, -1) {
		emit(classify.Match{Class: "payment.pan", Start: loc[0], End: loc[1], Confidence: 0.95, Signals: []classify.Signal{{Kind: "format", Detail: "marker", Weight: 1}}})
	}
}

type fixture struct {
	env    dbtest.Env
	x      *scan.Executor
	tenant ids.UUID
	source ids.UUID
	clock  time.Time
}

func newFixture(t *testing.T, readMode string) *fixture {
	t.Helper()
	env := dbtest.New(t)
	root, _ := crypto.GenerateKey()
	km, err := keys.New(root)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{env: env, tenant: env.NewTenant(t, "scan-"+strings.ToLower(t.Name()[:min(20, len(t.Name()))])), source: ids.New(), clock: time.Now().UTC().Add(-24 * time.Hour)}
	eng := classify.NewEngine(classify.Options{Detectors: []classify.Detector{marker{}}})
	f.x = &scan.Executor{DB: env.DB, Keys: km, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Limits: parse.DefaultLimits(), Parse: parse.Parse,
		Engine: func(context.Context, ids.UUID) (*classify.Engine, error) { return eng, nil }, Worker: "test", Now: func() time.Time { return f.clock }}
	f.tx(t, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO sources (tenant_id, id, kind, name, status, read_mode) VALUES ($1,$2,'memory','store','active',$3)", f.tenant.String(), f.source.String(), readMode)
		return err
	})
	return f
}

func (f *fixture) tx(t *testing.T, fn func(ctx context.Context, tx db.Tx) error) {
	t.Helper()
	if err := f.env.DB.InTenant(context.Background(), f.tenant, fn); err != nil {
		t.Fatal(err)
	}
}

// run performs one full scan and returns its status and counts. Each scan
// happens one hour after the last.
func (f *fixture) run(t *testing.T, kind string) (string, scan.Counts) {
	t.Helper()
	f.clock = f.clock.Add(time.Hour)
	id := ids.New()
	f.tx(t, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO scans (tenant_id, id, source_id, kind, trigger) VALUES ($1,$2,$3,$4,'manual')", f.tenant.String(), id.String(), f.source.String(), kind)
		return err
	})
	payload, _ := json.Marshal(scan.Payload{Scan: ids.Format("scn", id)})
	_, err := f.x.Handle(context.Background(), &jobs.Job{Tenant: f.tenant, ID: ids.New(), Payload: payload, Attempt: 5, Max: 5})
	var status string
	var raw []byte
	f.tx(t, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT status, counts FROM scans WHERE id = $1", id.String()).Scan(&status, &raw)
	})
	if err != nil {
		t.Logf("scan ended with: %v", err)
	}
	var c scan.Counts
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	return status, c
}

func (f *fixture) object(t *testing.T, path string) (contentState, reason, tier string, removed bool, open int) {
	t.Helper()
	f.tx(t, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, `SELECT o.content_state, o.content_reason, o.max_tier, o.removed_at IS NOT NULL,
			(SELECT count(*) FROM findings f WHERE f.object_id = o.id AND f.status = 'open') FROM objects o WHERE o.path = $1`, path).Scan(&contentState, &reason, &tier, &removed, &open)
	})
	return
}

func reset() {
	store.set(func(m *memory) {
		m.files = map[string]string{
			"exports/pay.txt":  "Pay CARD-123 now",
			"exports/copy.txt": "Pay CARD-123 now",
			"notes/plain.txt":  "Nothing to see here at all",
			"notes/locked.txt": "CARD-999",
			"notes/bin.dat":    "\x00\x01\x02CARD-111",
		}
		m.denied = map[string]bool{"notes/locked.txt": true}
		m.tables = map[string][][]string{"customers": {{"Nora", "CARD-001"}, {"Odd", "CARD-002"}}}
		m.broken = nil
	})
}

func TestEveryObjectHasAnHonestState(t *testing.T) {
	reset()
	f := newFixture(t, "full")
	status, c := f.run(t, "full")
	if status != "partial" || c.Listed != 7 || c.New != 7 || c.Inspected["complete"] != 4 || c.Inspected["denied"] != 0 {
		t.Fatalf("scan %s: %+v", status, c)
	}
	want := map[string][4]string{
		"exports/pay.txt":  {"complete", "", "restricted", "1"},
		"notes/plain.txt":  {"complete", "", "", "0"},
		"notes/locked.txt": {"denied", "", "", "0"},
		"notes/bin.dat":    {"unsupported", "unrecognised_format", "", "0"},
		"customers":        {"complete", "", "restricted", "1"},
	}
	for path, w := range want {
		st, reason, tier, removed, open := f.object(t, path)
		if st != w[0] || reason != w[1] || tier != w[2] || removed || fmt.Sprint(open) != w[3] {
			t.Errorf("%s: %s %q %q open=%d", path, st, reason, tier, open)
		}
	}
	var dupes int
	f.tx(t, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM object_fingerprints a JOIN object_fingerprints b ON b.kind = 'exact' AND b.value = a.value AND b.object_id <> a.object_id WHERE a.kind = 'exact'").Scan(&dupes)
	})
	if dupes != 2 {
		t.Errorf("the renamed copy was not linked: %d", dupes)
	}
	// A second run without changes inspects nothing again.
	if status, c = f.run(t, "full"); c.Changed != 0 || c.New != 0 || c.Inspected["complete"] != 0 {
		t.Errorf("an unchanged store was read again: %s %+v", status, c)
	}
}

func TestChangesResolveAndReopen(t *testing.T) {
	reset()
	f := newFixture(t, "full")
	f.run(t, "full")
	store.set(func(m *memory) { m.files["exports/pay.txt"] = "Redacted" })
	if _, c := f.run(t, "full"); c.Changed != 1 {
		t.Fatalf("change not detected: %+v", c)
	}
	if st, _, tier, _, open := f.object(t, "exports/pay.txt"); st != "complete" || tier != "" || open != 0 {
		t.Fatalf("a finding that a complete inspection did not see again must resolve: %s %q %d", st, tier, open)
	}
	store.set(func(m *memory) { m.files["exports/pay.txt"] = "CARD-555 is back" })
	f.run(t, "full")
	if _, _, tier, _, open := f.object(t, "exports/pay.txt"); tier != "restricted" || open != 1 {
		t.Fatalf("a returning finding must reopen: %q %d", tier, open)
	}
}

func TestSamplesNeverResolveFindings(t *testing.T) {
	reset()
	f := newFixture(t, "sample")
	big := "CARD-321 " + strings.Repeat("word ", 2<<20)
	store.set(func(m *memory) { m.files["notes/plain.txt"] = big })
	f.run(t, "full")
	if st, _, _, _, open := f.object(t, "notes/plain.txt"); st != "sampled" || open != 1 {
		t.Fatalf("large file: %s open=%d", st, open)
	}
	store.set(func(m *memory) { m.files["notes/plain.txt"] = strings.Repeat("word ", 2<<20) + "CARD-321" })
	f.run(t, "full")
	if st, _, _, _, open := f.object(t, "notes/plain.txt"); st != "sampled" || open != 1 {
		t.Fatalf("a sample must not prove absence: %s open=%d", st, open)
	}
}

func TestRemovalNeedsTwoListingsAndMassLossNeedsAPerson(t *testing.T) {
	reset()
	f := newFixture(t, "metadata")
	f.run(t, "discovery")
	store.set(func(m *memory) { delete(m.files, "exports/copy.txt") })
	f.run(t, "discovery")
	if _, _, _, removed, _ := f.object(t, "exports/copy.txt"); removed {
		t.Fatal("one missed listing must not remove an object")
	}
	f.run(t, "discovery")
	if _, _, _, removed, _ := f.object(t, "exports/copy.txt"); !removed {
		t.Fatal("two missed listings must remove an object")
	}

	store.set(func(m *memory) {
		for i := range 40 {
			m.files[fmt.Sprintf("bulk/%02d.txt", i)] = "x"
		}
	})
	f.run(t, "discovery")
	store.set(func(m *memory) { m.files = map[string]string{"exports/pay.txt": "Pay CARD-123 now"} })
	status, c := f.run(t, "discovery")
	if status != "partial" || c.Held < 40 {
		t.Fatalf("a mass disappearance must be held: %s %+v", status, c)
	}
	f.run(t, "discovery")
	var alert string
	var gone int
	f.tx(t, func(ctx context.Context, tx db.Tx) error {
		if err := tx.QueryRow(ctx, "SELECT alert FROM sources").Scan(&alert); err != nil {
			return err
		}
		return tx.QueryRow(ctx, "SELECT count(*) FROM objects WHERE path LIKE 'bulk/%' AND removed_at IS NOT NULL").Scan(&gone)
	})
	if alert != "mass_disappearance" || gone != 0 {
		t.Fatalf("alert %q, %d objects removed without a person", alert, gone)
	}
}

func TestLostAccessKeepsTheInventory(t *testing.T) {
	reset()
	f := newFixture(t, "full")
	f.run(t, "full")
	store.set(func(m *memory) { m.broken = fmt.Errorf("login: %w", connector.ErrDenied) })
	status, _ := f.run(t, "full")
	var alert string
	var live, open int
	f.tx(t, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, `SELECT (SELECT alert FROM sources), (SELECT count(*) FROM objects WHERE removed_at IS NULL), (SELECT count(*) FROM findings WHERE status = 'open')`).Scan(&alert, &live, &open)
	})
	if status != "failed" || alert != "access_lost" || live != 7 || open != 3 {
		t.Fatalf("status %s alert %q live %d open %d", status, alert, live, open)
	}
}

func TestCancelledScanStops(t *testing.T) {
	reset()
	f := newFixture(t, "full")
	id := ids.New()
	f.tx(t, func(ctx context.Context, tx db.Tx) error {
		if _, err := tx.Exec(ctx, "INSERT INTO scans (tenant_id, id, source_id, kind, trigger) VALUES ($1,$2,$3,'full','manual')", f.tenant.String(), id.String(), f.source.String()); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "UPDATE scans SET status = 'cancelled'")
		return err
	})
	payload, _ := json.Marshal(scan.Payload{Scan: ids.Format("scn", id)})
	if _, err := f.x.Handle(context.Background(), &jobs.Job{Tenant: f.tenant, Payload: payload, Attempt: 1, Max: 5}); err != nil {
		t.Fatal(err)
	}
	var n int
	f.tx(t, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM objects").Scan(&n)
	})
	if n != 0 {
		t.Fatalf("a cancelled scan listed %d objects", n)
	}
}

func TestSecretReferences(t *testing.T) {
	t.Setenv("DATACTL_TEST_SECRET", "s3cret")
	if v, err := scan.ResolveReference("env:DATACTL_TEST_SECRET"); err != nil || v != "s3cret" {
		t.Fatalf("env reference: %q %v", v, err)
	}
	for _, r := range []string{"env:DATACTL_MISSING_SECRET", "file:relative", "vault:x", "plain"} {
		if _, err := scan.ResolveReference(r); err == nil {
			t.Errorf("reference %q resolved", r)
		}
	}
}
