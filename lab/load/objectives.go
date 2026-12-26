package load

import (
	"slices"
	"strings"
)

// SmallSite distinguishes a complete functional run from meeting the reference
// workload objectives. It makes no claim about another deployment or its host.
type SmallSite struct {
	Summary              *WorkloadSummary `json:"summary,omitempty"`
	Protocol             string           `json:"protocol"`
	ReferenceWorkload    bool             `json:"reference_workload"`
	MeasurementsComplete bool             `json:"measurements_complete"`
	Verdict              string           `json:"verdict"`
	Missing              []string         `json:"missing"`
	Missed               []string         `json:"missed"`
}

func (s Size) referenceWorkload() bool {
	return !s.MetadataOnly && len(s.Phases) == 0 && s.Seed == 1 && s.Objects == 100_000 && s.Rows == 1_000_000 &&
		s.APISeconds == 300 && s.Users == 20 && s.Rate == 50 && s.Minutes == 30
}

func (r *Result) objectives() SmallSite {
	out := SmallSite{Protocol: "small-site/v2", ReferenceWorkload: r.Size.referenceWorkload(), Verdict: "not_evaluated", Missing: []string{}, Missed: []string{}}
	metrics := map[string]Metric{}
	counts := map[string]int{}
	for _, m := range r.Metrics {
		counts[m.ID]++
		metrics[m.ID] = m
		if m.Met != nil && !*m.Met {
			out.Missed = append(out.Missed, m.ID)
		}
	}
	slices.Sort(out.Missed)
	if !out.ReferenceWorkload {
		return out
	}

	// Each item of evidence must be present exactly once. Missing metrics do
	// not have an implicit value of zero.
	require := func(ok bool, id string) {
		if !ok {
			out.Missing = append(out.Missing, id)
		}
	}
	require(r.Complete, "run.complete")
	require(r.Data.Objects == r.Size.Objects, "data.objects")
	rows := 0
	for _, table := range r.Database {
		rows += table.Rows
	}
	require(rows == r.Size.Rows, "tables.rows")
	phases := map[string]int{}
	for _, p := range r.Phases {
		phases[p.Name]++
	}
	for _, id := range []string{"company", "install", "scan.full", "verify", "scan.unchanged", "change", "scan.changed", "api", "gateway.start", "gateway.alone", "gateway.with_scan"} {
		require(phases[id] == 1, "phase."+id)
	}
	checks := map[string]int{}
	for _, c := range r.Checks {
		checks[c.ID]++
	}
	for _, id := range []string{"objects.listed", "objects.states", "access.readers", "database.tables", "database.columns", "unchanged.rows", "changed.new", "changed.edited", "changed.missing", "changed.bytes", "api.errors"} {
		require(checks[id] == 1, "check."+id)
	}
	for _, class := range judgedClasses {
		require(checks["findings."+class] == 1, "check.findings."+class)
	}

	target := func(id, unit string, limit float64) {
		m := metrics[id]
		require(counts[id] == 1 && m.Unit == unit && m.Met != nil && m.Limit != nil && *m.Limit == limit &&
			m.Value >= 0 && *m.Met == (m.Value < limit), id)
	}
	target("scan.unchanged.content_bytes_read_again", "bytes", 1)
	require(counts["api.requests"] == 1 && metrics["api.requests"].Unit == "requests" && metrics["api.requests"].Value == 6000, "api.requests")
	for _, v := range views {
		target("api."+v.name+".p95", "ms", viewLimit)
	}
	for _, prefix := range []string{"gateway.alone", "gateway.with_scan"} {
		target(prefix+".added.p99", "ms", 50)
		for _, kind := range []string{".errors", ".records"} {
			require(checks[prefix+kind] == 1, "check."+prefix+kind)
		}
		n := prefix + ".requests"
		require(counts[n] == 1 && metrics[n].Unit == "requests" && metrics[n].Value == 90_000, n)
		failures := prefix + ".errors"
		require(counts[failures] == 1 && metrics[failures].Unit == "requests" && metrics[failures].Value == 0, failures)
		drain := prefix + ".records_complete_seconds"
		require(counts[drain] == 1 && metrics[drain].Unit == "s" && metrics[drain].Value >= 0, drain)
	}
	const overlap = "gateway.with_scan.overlap"
	require(counts[overlap] == 1 && metrics[overlap].Unit == "share" && metrics[overlap].Value > 0 && metrics[overlap].Value <= 1, overlap)
	summary := r.auditMeasurements(metrics, counts, require)
	slices.Sort(out.Missing)
	out.Missing = slices.Compact(out.Missing)
	out.MeasurementsComplete = len(out.Missing) == 0
	switch {
	case !out.MeasurementsComplete:
		out.Verdict = "incomplete"
	case !r.Pass:
		out.Verdict = "invalid"
	case len(out.Missed) > 0:
		out.Verdict = "missed"
	default:
		out.Verdict = "met"
	}
	if out.MeasurementsComplete && r.Pass {
		out.Summary = &summary
	}
	return out
}

// WorkloadSummary exposes conservative aggregates from one complete profile.
// Recall and precision count objects by class, not individual matched values.
type WorkloadSummary struct {
	WorstViewP95     float64 `json:"worst_view_p95_ms"`
	WorstGatewayP99  float64 `json:"worst_gateway_added_p99_ms"`
	MinimumRecall    float64 `json:"minimum_object_class_recall"`
	MinimumPrecision float64 `json:"minimum_object_class_precision"`
}

func measuredUsage(p Phase) bool {
	roles := []string{"server", "postgres"}
	if strings.HasPrefix(p.Name, "gateway.") {
		roles = append(roles, "gateway")
	}
	for _, role := range roles {
		u := p.Usage[role]
		// At least two samples are needed to establish a CPU interval.
		if u.Samples < 2 || u.PeakBytes < u.SteadyBytes || u.SteadyBytes <= 0 || u.CPUSeconds < 0 {
			return false
		}
	}
	return true
}

func completeCost(c *Cost) bool {
	if c == nil || len(c.Assumptions) == 0 {
		return false
	}
	has := func(estimates map[string]float64, keys ...string) bool {
		for _, k := range keys {
			if v, ok := estimates[k]; !ok || v < 0 {
				return false
			}
		}
		return true
	}
	return has(c.Per100kObjects, "source_bytes", "source_requests", "scan_seconds", "cpu_seconds_server", "cpu_seconds_postgres", "database_bytes", "peak_memory_bytes_server", "peak_memory_bytes_postgres") &&
		has(c.PerMillionDecisions, "database_bytes", "cpu_seconds_gateway", "cpu_seconds_server", "cpu_seconds_postgres")
}

func (r *Result) auditMeasurements(m map[string]Metric, counts map[string]int, require func(bool, string)) WorkloadSummary {
	out := WorkloadSummary{MinimumRecall: 1, MinimumPrecision: 1}
	read := func(id, unit string) float64 {
		v := m[id]
		require(counts[id] == 1 && v.Unit == unit && v.Value >= 0, id)
		return v.Value
	}
	require(r.Machine.OS != "" && r.Machine.CPUs > 0 && r.Machine.MemoryBytes > 0, "machine")
	for _, p := range r.Phases {
		switch p.Name {
		case "scan.full", "scan.unchanged", "scan.changed", "api", "gateway.alone", "gateway.with_scan":
			require(measuredUsage(p), p.Name+".usage")
		}
	}
	for _, prefix := range []string{"scan.full", "scan.unchanged", "scan.changed"} {
		read(prefix+".files.seconds", "s")
		read(prefix+".database.seconds", "s")
		read(prefix+".files.bytes_examined", "bytes")
		read(prefix+".database.rows_examined", "rows")
		read(prefix+".queue_drain_seconds", "s")
		read(prefix+".source.content_bytes", "bytes")
		read(prefix+".source.other_bytes", "bytes")
		read(prefix+".source.requests", "requests")
	}
	read("scan.unchanged.bytes_skipped", "bytes")
	read("scan.unchanged.of_full", "share")
	require(read("scan.changed.objects_changed", "objects") > 0, "scan.changed.objects_changed")
	read("scan.changed.of_full", "share")
	require(read("gateway.with_scan.scan_seconds", "s") > 0, "gateway.with_scan.scan_seconds")
	objectGrowth := read("database.growth_per_100000_objects_bytes", "bytes")
	decisionGrowth := read("gateway.alone.database_bytes_per_million_decisions", "bytes")
	require(completeCost(r.Cost) && r.Cost.Per100kObjects["database_bytes"] == objectGrowth &&
		r.Cost.PerMillionDecisions["database_bytes"] == decisionGrowth, "cost")
	for _, class := range judgedClasses {
		expected := read("findings.expected."+class, "objects")
		hit := read("findings.detected."+class, "objects")
		extra := read("findings.unexpected."+class, "objects")
		recall := read("findings.recall."+class, "share")
		precision := read("findings.precision."+class, "share")
		require(expected > 0 && hit <= expected && hit+extra > 0 && recall == hit/expected && precision == hit/(hit+extra), "findings.support."+class)
		out.MinimumRecall = min(out.MinimumRecall, recall)
		out.MinimumPrecision = min(out.MinimumPrecision, precision)
	}
	require(read("api.all.p95", "ms") <= read("api.all.p99", "ms"), "api.all.percentiles")
	answered := 0.0
	for _, v := range views {
		n := read("api."+v.name+".requests", "requests")
		require(n > 0, "api."+v.name+".samples")
		answered += n
		out.WorstViewP95 = max(out.WorstViewP95, m["api."+v.name+".p95"].Value)
	}
	require(read("api.errors", "requests") == 0 && answered == m["api.requests"].Value, "api.deliveries")
	for _, prefix := range []string{"gateway.alone", "gateway.with_scan"} {
		require(read(prefix+".records_verified", "records") == 2*m[prefix+".requests"].Value, prefix+".receipts")
		for _, part := range []string{"added", "total", "queue", "standin"} {
			p95 := read(prefix+"."+part+".p95", "ms")
			p99 := read(prefix+"."+part+".p99", "ms")
			require(p95 <= p99, prefix+"."+part+".percentiles")
		}
		out.WorstGatewayP99 = max(out.WorstGatewayP99, m[prefix+".added.p99"].Value)
	}
	return out
}
