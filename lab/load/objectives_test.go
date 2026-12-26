package load

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadPromptMustReachTheModelIntact(t *testing.T) {
	model := &standIn{seen: map[string]served{}}
	for index, mutate := range []bool{false, true} {
		key, body := prompt("a1", index)
		if mutate {
			body[len(body)-5] = '?' // keep the unique marker, change the message
		}
		w := httptest.NewRecorder()
		model.answer(w, httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body)))
		if (w.Code == http.StatusOK) == mutate {
			t.Errorf("model returned %d with modified=%t", w.Code, mutate)
		}
		if !mutate && model.seen[key].times != 1 {
			t.Fatal("the unmodified prompt did not arrive once")
		}
	}
}

func TestLoadDecisionAndReceiptBelongToOnlyOneRequest(t *testing.T) {
	for _, repeated := range []string{"decision", "digest"} {
		t.Run(repeated, func(t *testing.T) {
			x := Sent{Key: "request-1", Digest: "digest-1", Decision: "decision-1", Arrived: 1, Total: time.Second, StandIn: standInDelay}
			y := x
			y.Key = "request-2"
			if repeated == "decision" {
				y.Digest = "digest-2"
			} else {
				y.Decision = "decision-2"
			}
			r := &Result{}
			if invalid := latency(r, "gateway", []Sent{x, y}, true); invalid != 2 {
				t.Errorf("ambiguous %s affected both requests, counted %d errors", repeated, invalid)
			}
			for _, m := range r.Metrics {
				if m.Met != nil {
					t.Fatal("ambiguous requests produced a latency target")
				}
			}
		})
	}
}

func TestLoadScanOverlapExcludesQueueAndTail(t *testing.T) {
	start := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name             string
		queued, finished time.Duration
		want             float64
	}{
		{"queue", 15 * time.Second, 30 * time.Second, 0.25},
		{"tail", 45 * time.Second, 95 * time.Second, 0.25},
		{"starts late", 61 * time.Second, 92 * time.Second, 0},
		{"earlier", -10 * time.Second, 10 * time.Second, 1.0 / 6},
		{"finished before traffic", -2 * time.Minute, -time.Minute, 0},
		{"full overlap", -time.Minute, 2 * time.Minute, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scan := scanned{Created: start, Started: start.Add(tc.queued), Finished: start.Add(tc.finished)}
			if got := scanShare(start, time.Minute, scan); got != tc.want {
				t.Errorf("overlap %g, want %g", got, tc.want)
			}
		})
	}
}

type objectiveResult struct {
	Reference bool     `json:"reference_workload"`
	Measured  bool     `json:"measurements_complete"`
	Verdict   string   `json:"verdict"`
	Missing   []string `json:"missing"`
	Missed    []string `json:"missed"`
}

func savedObjectives(t *testing.T, r *Result) objectiveResult {
	t.Helper()
	dir := t.TempDir()
	if err := r.save(dir); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "result.json"))
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Site objectiveResult `json:"small_site"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	return result.Site
}

func TestLoadShortRunCannotMeetTheSmallSiteObjective(t *testing.T) {
	r := &Result{Complete: true, Size: Size{Objects: 2000, Rows: 20000, Users: 20, Minutes: 1, Rate: 50, APISeconds: 20}}
	r.target("gateway.alone.added.p99", 1, "ms", "measured", 50)
	got := savedObjectives(t, r)
	if !r.Pass || got.Reference || got.Verdict != "not_evaluated" {
		t.Errorf("instrumentation pass %t, reference %t, small-site verdict %q", r.Pass, got.Reference, got.Verdict)
	}
}

func TestLoadMissedTargetIsVisibleEvenWhenChecksPass(t *testing.T) {
	r := &Result{Complete: true, Size: Size{Objects: 100000, Rows: 1000000, Users: 20, Minutes: 30, Rate: 50, APISeconds: 300, Seed: 1}}
	r.target("gateway.alone.added.p99", 50, "ms", "measured", 50)
	got := savedObjectives(t, r)
	if !r.Pass || !got.Reference || got.Measured || got.Verdict != "incomplete" || len(got.Missed) != 1 || got.Missed[0] != "gateway.alone.added.p99" || len(got.Missing) == 0 {
		t.Errorf("checks %t, complete measurements %t, verdict %q, missing %d, missed %d", r.Pass, got.Measured, got.Verdict, len(got.Missing), len(got.Missed))
	}
}

// Build the evidence expected from the default workload using the published
// limits. These numbers are test inputs, never measurement evidence.
func fullWorkload() *Result {
	r := &Result{Schema: 1, Complete: true, Size: Size{Objects: 100_000, Rows: 1_000_000, Users: 20, Minutes: 30, Rate: 50, APISeconds: 300, Seed: 1},
		Data: Totals{Objects: 100_000}, Database: Tables(1_000_000)}
	for _, phase := range []string{"company", "install", "scan.full", "verify", "scan.unchanged", "change", "scan.changed", "api", "gateway.start", "gateway.alone", "gateway.with_scan"} {
		r.Phases = append(r.Phases, Phase{Name: phase})
	}
	for _, key := range []string{"objects.listed", "objects.states", "access.readers", "database.tables", "database.columns", "unchanged.rows", "changed.new", "changed.edited", "changed.missing", "changed.bytes", "api.errors"} {
		r.check(key, true, "checked")
	}
	for _, class := range judgedClasses {
		r.check("findings."+class, true, "checked")
	}
	r.target("scan.unchanged.content_bytes_read_again", 0, "bytes", "checked", 1)
	r.metric("api.requests", 6000, "requests", "scheduled")
	for i, v := range views {
		r.target("api."+v.name+".p95", 1500, "ms", "checked", 2000)
		n := 6000 / len(views)
		if i < 6000%len(views) {
			n++
		}
		r.metric("api."+v.name+".requests", float64(n), "requests", "answered")
	}
	r.metric("api.errors", 0, "requests", "checked")
	r.metric("api.all.p95", 1500, "ms", "checked")
	r.metric("api.all.p99", 1800, "ms", "checked")
	addResourceEvidence(r)
	for _, phase := range []string{"gateway.alone", "gateway.with_scan"} {
		r.check(phase+".errors", true, "checked")
		r.check(phase+".records", true, "checked")
		r.metric(phase+".requests", 90_000, "requests", "scheduled")
		r.metric(phase+".errors", 0, "requests", "checked")
		r.metric(phase+".records_complete_seconds", 0.25, "s", "checked")
		r.metric(phase+".records_verified", 180_000, "records", "matched")
		for _, part := range []string{"queue", "standin", "total", "added"} {
			r.metric(phase+"."+part+".p95", 30, "ms", "checked")
			if part != "added" {
				r.metric(phase+"."+part+".p99", 72, "ms", "checked")
			}
		}
		r.target(phase+".added.p99", 49, "ms", "checked", 50)
	}
	r.metric("gateway.with_scan.overlap", 0.9, "share", "checked")
	s := site{res: r}
	s.cost(r.Phases[2], scanned{}, scanned{})
	return r
}

func TestLoadSmallSiteVerdictRequiresAllEvidence(t *testing.T) {
	for _, tc := range []struct {
		name     string
		change   func(*Result)
		status   string
		measured bool
	}{
		{"reference", func(*Result) {}, "met", true},
		{"missed", func(r *Result) {
			r.Metrics = r.Metrics[:len(r.Metrics)-2]
			r.target("gateway.with_scan.added.p99", 50, "ms", "checked", 50)
			r.metric("gateway.with_scan.overlap", 1, "share", "checked")
		}, "missed", true},
		{"broken delivery", func(r *Result) { r.Checks[len(r.Checks)-1].Pass = false }, "invalid", true},
		{"missing checks", func(r *Result) { r.Checks = r.Checks[1:] }, "incomplete", false},
		{"no overlap", func(r *Result) { r.Metrics[len(r.Metrics)-1].Value = 0 }, "incomplete", false},
		{"missing target", func(r *Result) { r.Metrics = r.Metrics[1:] }, "incomplete", false},
		{"wrong denominator", func(r *Result) { r.Metrics[1].Value-- }, "incomplete", false},
		{"duplicate", func(r *Result) { r.Metrics = append(r.Metrics, r.Metrics[0]) }, "incomplete", false},
		{"wrong unit", func(r *Result) { r.Metrics[1].Unit = "seconds" }, "incomplete", false},
		{"stale pass", func(r *Result) { r.Metrics[0].Value = 100 }, "incomplete", false},
		{"different limit", func(r *Result) { *r.Metrics[0].Limit = 100 }, "incomplete", false},
		{"interrupted", func(r *Result) { r.Complete = false }, "incomplete", false},
		{"no content", func(r *Result) { r.Size.MetadataOnly = true }, "not_evaluated", false},
		{"partial", func(r *Result) { r.Size.Phases = []string{"api"} }, "not_evaluated", false},
		{"fewer rows", func(r *Result) { r.Size.Rows-- }, "not_evaluated", false},
		{"lower rate", func(r *Result) { r.Size.Rate-- }, "not_evaluated", false},
		{"brief console use", func(r *Result) { r.Size.APISeconds-- }, "not_evaluated", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := fullWorkload()
			tc.change(r)
			got := savedObjectives(t, r)
			if got.Verdict != tc.status || got.Measured != tc.measured {
				t.Errorf("verdict %q (measured %t), want %q (measured %t), missing %v", got.Verdict, got.Measured, tc.status, tc.measured, got.Missing)
			}
			if !bytes.Contains([]byte(r.Markdown()), []byte("Small-site objectives")) {
				t.Error("the summary hid the profile verdict")
			}
		})
	}
}

func addResourceEvidence(r *Result) {
	r.Machine = Machine{OS: "linux", CPUs: 4, MemoryBytes: 16 << 30}
	for i := range r.Phases {
		p := &r.Phases[i]
		p.Source = &Served{ContentBytes: 100_000, Requests: map[string]int64{"get": 100_000}}
		p.Usage = map[string]Usage{}
		for _, role := range []string{"server", "postgres", "gateway"} {
			p.Usage[role] = Usage{Samples: 30, PeakBytes: 200, SteadyBytes: 100, CPUSeconds: 8}
		}
	}
	for _, phase := range []string{"scan.full", "scan.unchanged", "scan.changed"} {
		r.metric(phase+".files.seconds", 10, "s", "observed")
		r.metric(phase+".database.seconds", 1, "s", "observed")
		r.metric(phase+".files.bytes_examined", 100, "bytes", "observed")
		r.metric(phase+".database.rows_examined", 1000, "rows", "observed")
		r.metric(phase+".queue_drain_seconds", 1, "s", "observed")
		r.metric(phase+".source.content_bytes", 100, "bytes", "observed")
		r.metric(phase+".source.other_bytes", 25, "bytes", "observed")
		r.metric(phase+".source.requests", 12, "requests", "observed")
	}
	for _, class := range judgedClasses {
		r.metric("findings.expected."+class, 100, "objects", "observed")
		r.metric("findings.detected."+class, 98, "objects", "observed")
		r.metric("findings.unexpected."+class, 2, "objects", "observed")
		r.metric("findings.recall."+class, 0.98, "share", "observed")
		r.metric("findings.precision."+class, 0.98, "share", "observed")
	}
	r.metric("scan.unchanged.bytes_skipped", 100_000, "bytes", "observed")
	r.metric("scan.unchanged.of_full", 1, "share", "observed")
	r.metric("scan.changed.objects_changed", 1000, "objects", "observed")
	r.metric("scan.changed.of_full", 1, "share", "observed")
	r.metric("gateway.with_scan.scan_seconds", 1620, "s", "observed")
	r.metric("database.growth_per_100000_objects_bytes", 10_000, "bytes", "observed")
	r.metric("gateway.alone.database_bytes_per_million_decisions", 10_000, "bytes", "observed")
}
