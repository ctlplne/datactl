package load

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadAuditReaderCompatibility(t *testing.T) {
	r := fullWorkload()
	for i := range r.Metrics {
		m := &r.Metrics[i]
		switch m.ID {
		case "api." + views[0].name + ".p95":
			m.Value = 1700
		case "gateway.alone.added.p99":
			m.Value = 49.999999
		}
	}
	dir := t.TempDir()
	if err := r.save(dir); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "result.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Existing readers can continue to consume schema 1 without decoding
	// any of the new fields.
	var old struct {
		Schema         int
		Complete, Pass bool
		Metrics        []struct {
			ID    string
			Value float64
		}
	}
	if err := json.Unmarshal(data, &old); err != nil {
		t.Fatal(err)
	}
	got := 0.0
	for _, m := range old.Metrics {
		if m.ID == "gateway.with_scan.added.p99" {
			got = m.Value
		}
	}
	if old.Schema != 1 || !old.Complete || !old.Pass || got != 49 {
		t.Error("a schema 1 reader lost the run status or added latency")
	}
	var current Result
	if err := json.Unmarshal(data, &current); err != nil {
		t.Fatal(err)
	}
	want := WorkloadSummary{WorstViewP95: 1700, WorstGatewayP99: 49.999999, MinimumRecall: 0.98, MinimumPrecision: 0.98}
	if got := current.SmallSite.Summary; got == nil || *got != want {
		t.Errorf("unexpected objective summary %v", got)
	}
	if !strings.Contains(current.Markdown(), "Worst added gateway p99 was 49.999999 ms") {
		t.Error("the workflow summary omitted or rounded the worst gateway result")
	}
	r.Size.Minutes = 1
	if got := savedObjectives(t, r); got.Verdict != "not_evaluated" || r.SmallSite.Summary != nil {
		t.Error("a development measurement retained a reference summary")
	}
}

func TestLoadAuditIntervalsAndCost(t *testing.T) {
	start := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	s := &sampler{}
	for i, v := range []float64{1, 1.25, 1.75, 2, 10} {
		s.samples = append(s.samples, sample{at: start.Add(time.Duration(i-1) * sampleEvery),
			cpu: map[string]float64{"server": v}, mem: map[string]int64{"server": int64(100 * i)}})
	}
	u := s.span(start, start.Add(2*sampleEvery))["server"]
	if u.Samples != 3 || u.CPUSeconds != 1 || u.PeakBytes != 300 || u.SteadyBytes != 200 {
		t.Fatalf("bad sampled interval %+v", u)
	}
	r := fullWorkload()
	if r.Cost == nil || r.Cost.Per100kObjects["cpu_seconds_server"] != 8 || r.Cost.PerMillionDecisions["cpu_seconds_gateway"] != 44.444 {
		t.Error("CPU time was not scaled by the verified decision count")
	}
	for _, p := range r.Phases {
		if p.Name == "gateway.alone" {
			usage := p.Usage["gateway"]
			usage.Samples = 1
			p.Usage["gateway"] = usage
		}
	}
	site := site{res: r}
	site.cost(r.Phases[2], scanned{}, scanned{})
	if r.Cost != nil {
		t.Error("one processor sample cannot establish CPU time")
	}
}

func TestLoadAuditIncompleteCostAndPercentiles(t *testing.T) {
	for _, tc := range []struct {
		name string
		drop func(*Result)
	}{
		{"processor cost", func(r *Result) { delete(r.Cost.PerMillionDecisions, "cpu_seconds_gateway") }},
		{"source cost", func(r *Result) { delete(r.Cost.Per100kObjects, "source_requests") }},
		{"resource assumption", func(r *Result) { r.Cost.Assumptions = nil }},
		{"negative memory", func(r *Result) { r.Cost.Per100kObjects["peak_memory_bytes_server"] = -1 }},
		{"api p95", func(r *Result) { removeMetric(r, "api.all.p95") }},
		{"database growth", func(r *Result) { removeMetric(r, "database.growth_per_100000_objects_bytes") }},
		{"decision growth", func(r *Result) { removeMetric(r, "gateway.alone.database_bytes_per_million_decisions") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := fullWorkload()
			tc.drop(r)
			if got := savedObjectives(t, r); got.Verdict != "incomplete" || r.SmallSite.Summary != nil {
				t.Error("an incomplete cost or latency sample produced a reference summary")
			}
		})
	}
}

func TestLoadAuditScanReproduction(t *testing.T) {
	for _, id := range []string{
		"scan.full.files.seconds", "scan.full.database.seconds",
		"scan.unchanged.bytes_skipped", "scan.unchanged.of_full",
		"scan.changed.objects_changed", "scan.changed.of_full",
		"gateway.with_scan.scan_seconds",
	} {
		t.Run(id, func(t *testing.T) {
			r := fullWorkload()
			removeMetric(r, id)
			if got := savedObjectives(t, r); got.Verdict != "incomplete" || r.SmallSite.Summary != nil {
				t.Error("an incomplete scan comparison produced a reference summary")
			}
		})
	}
}
