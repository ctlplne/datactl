package load

import (
	"slices"
	"testing"
	"time"
)

func TestLoadMissingEvidenceCannotMeetAnObjective(t *testing.T) {
	for _, tc := range []struct {
		name string
		drop func(*Result)
	}{
		{"machine", func(r *Result) { r.Machine = Machine{} }},
		{"usage", func(r *Result) {
			for i := range r.Phases {
				if r.Phases[i].Name == "gateway.with_scan" {
					r.Phases[i].Usage = nil
				}
			}
		}},
		{"cost", func(r *Result) { r.Cost = nil }},
		{"api errors", func(r *Result) { removeMetric(r, "api.errors") }},
		{"receiver evidence", func(r *Result) { removeMetric(r, "gateway.alone.records_verified") }},
		{"total p99", func(r *Result) { removeMetric(r, "gateway.with_scan.total.p99") }},
		{"api p99", func(r *Result) { removeMetric(r, "api.all.p99") }},
		{"source bytes", func(r *Result) { removeMetric(r, "scan.full.files.bytes_examined") }},
		{"recall", func(r *Result) { removeMetric(r, "findings.recall."+judgedClasses[0]) }},
		{"precision", func(r *Result) { removeMetric(r, "findings.precision."+judgedClasses[0]) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := fullWorkload()
			tc.drop(r)
			got := savedObjectives(t, r)
			if got.Verdict != "incomplete" || got.Measured || len(got.Missing) == 0 {
				t.Errorf("missing %s produced %q and %d reported gaps", tc.name, got.Verdict, len(got.Missing))
			}
		})
	}
}

func removeMetric(r *Result, id string) {
	r.Metrics = slices.DeleteFunc(r.Metrics, func(m Metric) bool { return m.ID == id })
}

func TestLoadKeepsObjectivePrecision(t *testing.T) {
	r := &Result{}
	value := float64(9798) / 10000
	r.metric("findings.recall.example", value, "share", "example")
	if got := r.value("findings.recall.example"); got != value {
		t.Errorf("recall %g displayed as %g", value, got)
	}
	tail := 50*time.Millisecond - time.Nanosecond
	r.target("gateway.alone.added.p99", sortedMillis([]time.Duration{tail})[0], "ms", "example", 50)
	if got := r.value("gateway.alone.added.p99"); got != float64(tail)/float64(time.Millisecond) {
		t.Errorf("gateway sample lost resolution at %g ms", got)
	}
}

func TestLoadNoCostEstimateForFailedDeliveries(t *testing.T) {
	r := fullWorkload()
	r.Cost = nil
	for i := range r.Checks {
		if r.Checks[i].ID == "gateway.alone.records" {
			r.Checks[i].Pass = false
		}
	}
	s := &site{res: r}
	full := Phase{Name: "scan.full", Source: &Served{ContentBytes: 100}}
	for _, p := range r.Phases {
		if p.Name == "scan.full" {
			full.Usage = p.Usage
		}
	}
	s.cost(full, scanned{}, scanned{})
	if r.Cost != nil && len(r.Cost.PerMillionDecisions) != 0 {
		t.Fatal("the report extrapolated the cost of unverified decisions")
	}
}
