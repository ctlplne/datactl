package scan_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/db/dbtest"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/keys"
	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/internal/scan"
)

var store = connectortest.New("memory")

func init() { connector.Register(store) }

type marker struct{}

func (marker) Info() classify.DetectorInfo {
	return classify.DetectorInfo{ID: "m", Classes: []string{"payment.pan"}, Version: "1", Kind: "pattern", MaxSpan: 8}
}

var cardRE = regexp.MustCompile(`CARD-\d{3}`)

func (marker) Find(in *classify.Input, emit func(classify.Match)) {
	for _, loc := range cardRE.FindAllStringIndex(in.Text, -1) {
		m := classify.Match{Class: "payment.pan", Start: loc[0], End: loc[1], Confidence: 0.95, Signals: []classify.Signal{{Kind: "format", Detail: "marker", Weight: 1}}}
		if in.Text[loc[0]:loc[1]] == "CARD-999" {
			// The marker's stand-in for a value that belongs to nobody.
			m.State = classify.StateUnattributed
			m.Contrary = []classify.Signal{{Kind: classify.SignalOrganisation, Detail: "printed for an organisation"}}
		}
		emit(m)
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
	id := f.addScan(t, kind)
	payload, _ := json.Marshal(scan.Payload{Scan: ids.Format("scn", id)})
	_, err := f.x.Handle(context.Background(), &jobs.Job{Tenant: f.tenant, ID: ids.New(), Payload: payload, Attempt: 5, Max: 5})
	if err != nil {
		t.Logf("scan ended with: %v", err)
	}
	return f.result(t, id)
}

// newSource continues with an empty source of the same kind.
func (f *fixture) newSource(t *testing.T) {
	t.Helper()
	f.source = ids.New()
	f.tx(t, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO sources (tenant_id, id, kind, name, status, read_mode) VALUES ($1,$2,'memory',$3,'active','full')", f.tenant.String(), f.source.String(), f.source.String())
		return err
	})
}

func (f *fixture) addScan(t *testing.T, kind string) ids.UUID {
	t.Helper()
	f.clock = f.clock.Add(time.Hour)
	id := ids.New()
	f.tx(t, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO scans (tenant_id, id, source_id, kind, trigger) VALUES ($1,$2,$3,$4,'manual')", f.tenant.String(), id.String(), f.source.String(), kind)
		return err
	})
	return id
}

func (f *fixture) result(t *testing.T, id ids.UUID) (string, scan.Counts) {
	t.Helper()
	var status string
	var raw []byte
	f.tx(t, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT status, counts FROM scans WHERE id = $1", id.String()).Scan(&status, &raw)
	})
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
	store.Set(func(m *connectortest.Memory) {
		m.Clear()
		m.Files = map[string]string{
			"exports/pay.txt":  "Pay CARD-123 now",
			"exports/copy.txt": "Pay CARD-123 now",
			"notes/plain.txt":  "Nothing to see here at all",
			"notes/locked.txt": "CARD-999",
			"notes/bin.dat":    "\x00\x01\x02CARD-111",
		}
		m.Denied = map[string]bool{"notes/locked.txt": true}
		m.Tables = map[string][][]string{"customers": {{"Nora", "CARD-001"}, {"Odd", "CARD-002"}}}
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
	store.Set(func(m *connectortest.Memory) { m.Files["exports/pay.txt"] = "Redacted" })
	if _, c := f.run(t, "full"); c.Changed != 1 {
		t.Fatalf("change not detected: %+v", c)
	}
	if st, _, tier, _, open := f.object(t, "exports/pay.txt"); st != "complete" || tier != "" || open != 0 {
		t.Fatalf("a finding that a complete inspection did not see again must resolve: %s %q %d", st, tier, open)
	}
	store.Set(func(m *connectortest.Memory) { m.Files["exports/pay.txt"] = "CARD-555 is back" })
	f.run(t, "full")
	if _, _, tier, _, open := f.object(t, "exports/pay.txt"); tier != "restricted" || open != 1 {
		t.Fatalf("a returning finding must reopen: %q %d", tier, open)
	}
}

func TestUnattributedValuesAreStoredAndRaiseNoLevel(t *testing.T) {
	reset()
	f := newFixture(t, "full")
	store.Set(func(m *connectortest.Memory) { m.Files["exports/office.txt"] = "Branch line CARD-999" })
	f.run(t, "full")
	if _, _, tier, _, open := f.object(t, "exports/office.txt"); tier != "internal" || open != 1 {
		t.Fatalf("tier %q with %d open findings", tier, open)
	}
	var state string
	f.tx(t, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT f.data_state FROM findings f JOIN objects o ON o.id = f.object_id WHERE o.path = 'exports/office.txt'").Scan(&state)
	})
	if state != "unattributed" {
		t.Errorf("stored state %q", state)
	}
}

func TestSamplesNeverResolveFindings(t *testing.T) {
	reset()
	f := newFixture(t, "sample")
	big := "CARD-321 " + strings.Repeat("word ", 2<<20)
	store.Set(func(m *connectortest.Memory) { m.Files["notes/plain.txt"] = big })
	f.run(t, "full")
	if st, _, _, _, open := f.object(t, "notes/plain.txt"); st != "sampled" || open != 1 {
		t.Fatalf("large file: %s open=%d", st, open)
	}
	store.Set(func(m *connectortest.Memory) {
		m.Files["notes/plain.txt"] = strings.Repeat("word ", 2<<20) + "CARD-321"
	})
	f.run(t, "full")
	if st, _, _, _, open := f.object(t, "notes/plain.txt"); st != "sampled" || open != 1 {
		t.Fatalf("a sample must not prove absence: %s open=%d", st, open)
	}
}

func TestRemovalNeedsTwoListingsAndMassLossNeedsAPerson(t *testing.T) {
	reset()
	f := newFixture(t, "metadata")
	f.run(t, "discovery")
	store.Set(func(m *connectortest.Memory) { delete(m.Files, "exports/copy.txt") })
	f.run(t, "discovery")
	if _, _, _, removed, _ := f.object(t, "exports/copy.txt"); removed {
		t.Fatal("one missed listing must not remove an object")
	}
	f.run(t, "discovery")
	if _, _, _, removed, _ := f.object(t, "exports/copy.txt"); !removed {
		t.Fatal("two missed listings must remove an object")
	}

	store.Set(func(m *connectortest.Memory) {
		for i := range 40 {
			m.Files[fmt.Sprintf("bulk/%02d.txt", i)] = "x"
		}
	})
	f.run(t, "discovery")
	store.Set(func(m *connectortest.Memory) { m.Files = map[string]string{"exports/pay.txt": "Pay CARD-123 now"} })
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
	store.Set(func(m *connectortest.Memory) { m.Broken = fmt.Errorf("login: %w", connector.ErrDenied) })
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

// TestInterruptedScanTellsTheSameStory stops a scan at every single step and
// lets a new process finish it. The result must be the one an undisturbed scan
// gives, down to the object that nobody may read.
func TestInterruptedScanTellsTheSameStory(t *testing.T) {
	reset()
	f := newFixture(t, "full")
	wantStatus, want := f.run(t, "full")
	if wantStatus != "partial" || want.Unreadable["denied"] != 1 {
		t.Fatalf("the undisturbed scan: %s %+v", wantStatus, want)
	}
	steps := 0
	store.Set(func(m *connectortest.Memory) { m.Page = 2; m.Step = func() { steps++ } })
	f.newSource(t)
	f.run(t, "full")
	if steps < 10 {
		t.Fatalf("only %d steps", steps)
	}
	for stop := 1; stop <= steps; stop++ {
		f.newSource(t)
		ctx, cancel := context.WithCancel(context.Background())
		n := 0
		store.Set(func(m *connectortest.Memory) {
			m.Step = func() {
				if n++; n == stop {
					cancel()
				}
			}
		})
		id := f.addScan(t, "full")
		payload, _ := json.Marshal(scan.Payload{Scan: ids.Format("scn", id)})
		job := &jobs.Job{Tenant: f.tenant, ID: ids.New(), Payload: payload, Attempt: 1, Max: 5}
		if _, err := f.x.Handle(ctx, job); err == nil {
			t.Fatalf("step %d: the scan was not interrupted", stop)
		}
		cancel()
		f.clock = f.clock.Add(10 * time.Minute) // the next process starts later
		if _, err := f.x.Handle(context.Background(), job); err != nil {
			t.Fatalf("step %d: %v", stop, err)
		}
		status, got := f.result(t, id)
		if status != wantStatus || fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("interrupted at step %d: %s\n%+v\nwant %s\n%+v", stop, status, got, wantStatus, want)
		}
		f.tx(t, func(ctx context.Context, tx db.Tx) error {
			var missing int
			if err := tx.QueryRow(ctx, "SELECT count(*) FROM objects WHERE source_id = $1 AND (missing_since IS NOT NULL OR removed_at IS NOT NULL)", f.source.String()).Scan(&missing); err != nil || missing > 0 {
				t.Errorf("step %d: %d objects are thought to be gone: %v", stop, missing, err)
			}
			return nil
		})
	}
}
