package load

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/lab/trial"
)

// Cost is what the work cost per unit, extrapolated in a straight line from
// this run.
type Cost struct {
	Per100kObjects      map[string]float64 `json:"per_100000_objects"`
	PerMillionDecisions map[string]float64 `json:"per_1000000_decisions"`
	Assumptions         []string           `json:"assumptions"`
}

// Run builds the company, installs the product, puts it under load and writes
// the result. The result is saved after every phase, so that a run that is cut
// short still says what it measured.
func Run(ctx context.Context, opt Options) (*Result, error) {
	if err := opt.check(); err != nil {
		return nil, err
	}
	phases, err := selected(opt.Phases)
	if err != nil {
		return nil, err
	}
	if opt.Log == nil {
		opt.Log = io.Discard
	}
	if opt.Out == "" {
		opt.Out = filepath.Join(opt.Work, "out")
	}
	for _, p := range []*string{&opt.Product, &opt.Work, &opt.Out} {
		if *p, err = filepath.Abs(*p); err != nil {
			return nil, err
		}
	}
	if es, err := os.ReadDir(opt.Work); err == nil && len(es) > 0 {
		return nil, fmt.Errorf("--work must be empty: %s", opt.Work)
	}
	if err := os.MkdirAll(opt.Work, 0o700); err != nil {
		return nil, err
	}
	if opt.PostgresBin != "" {
		if err := os.Setenv("PATH", opt.PostgresBin+string(os.PathListSeparator)+os.Getenv("PATH")); err != nil {
			return nil, err
		}
	}
	if opt.Commit == "" {
		opt.Commit = commit(ctx)
	}
	version, err := exec.CommandContext(ctx, opt.Product, "version").Output() //nolint:gosec // the evaluator names the program
	if err != nil {
		return nil, fmt.Errorf("datactl version: %w", err)
	}
	apiSeconds := opt.APISeconds
	if apiSeconds == 0 {
		apiSeconds = min(max(opt.Minutes*10, 20), 300)
	}
	res := &Result{Schema: 1, Started: time.Now().UTC(), Commit: opt.Commit, Product: strings.TrimSpace(string(version)), Machine: machine(ctx),
		Size:   Size{Objects: opt.Objects, Rows: opt.Rows, Minutes: opt.Minutes, APISeconds: apiSeconds, Users: opt.Users, Rate: opt.Rate, Seed: opt.Seed, MetadataOnly: opt.MetadataOnly},
		Phases: []Phase{}, Metrics: []Metric{}, Checks: []Check{}}
	if len(phases) < len(optionalPhases) {
		res.Size.Phases = slices.Sorted(maps.Keys(phases))
	}
	s := &site{opt: opt, runs: phases, res: res, data: Data{Seed: opt.Seed, Objects: opt.Objects}, procs: startSampler(ctx)}
	defer func() {
		s.close()
		if !opt.Keep {
			for _, d := range []string{"store", "sourcedb", "datactl", "gateway", "truth"} {
				if err := os.RemoveAll(s.path(d)); err != nil {
					s.logf("removing %s: %v", d, err)
				}
			}
		}
	}()
	err = s.measure(ctx)
	res.Finished = time.Now().UTC()
	res.Complete = err == nil
	if serr := res.save(opt.Out); serr != nil {
		return res, errors.Join(err, serr)
	}
	s.logf("result: %s", filepath.Join(opt.Out, "result.json"))
	fmt.Fprintln(opt.Log, res.Markdown())
	return res, err
}

// phase runs one part and records how long it took and what it used.
func (s *site) phase(ctx context.Context, name string, fn func() error) error {
	s.logf("phase %s", name)
	p := Phase{Name: name, Started: time.Now().UTC(), Load: loadAverage(ctx)}
	var before Served
	if s.meter != nil {
		before = s.meter.read()
	}
	err := fn()
	end := time.Now()
	p.Seconds = round(end.Sub(p.Started).Seconds())
	p.Load += " to " + loadAverage(ctx)
	p.Usage = s.procs.span(p.Started, end)
	if s.meter != nil {
		served := s.meter.read().minus(before)
		p.Source = &served
	}
	if err != nil {
		p.Error = err.Error()
		err = fmt.Errorf("%s: %w", name, err)
	}
	s.res.Phases = append(s.res.Phases, p)
	for _, role := range slices.Sorted(maps.Keys(p.Usage)) {
		u := p.Usage[role]
		how := fmt.Sprintf("sampled every %s over the process and what it started", sampleEvery)
		s.res.metric(name+"."+role+".peak_memory_bytes", float64(u.PeakBytes), "bytes", how)
		s.res.metric(name+"."+role+".steady_memory_bytes", float64(u.SteadyBytes), "bytes", how+"; the median")
		s.res.metric(name+"."+role+".cpu_seconds", u.CPUSeconds, "s", how+"; on Linux children that ended are included")
	}
	s.logf("phase %s took %.1f s", name, p.Seconds)
	return errors.Join(err, s.res.save(s.opt.Out))
}

func (s *site) served(name string, p Phase) {
	if p.Source == nil {
		return
	}
	s.res.metric(name+".source.content_bytes", float64(p.Source.ContentBytes), "bytes", "object content that the store served, counted between datactl and the store")
	s.res.metric(name+".source.other_bytes", float64(p.Source.OtherBytes), "bytes", "listings, permissions and errors that the store served")
	s.res.metric(name+".source.requests", float64(p.Source.total()), "requests", "requests to the store")
	for _, op := range slices.Sorted(maps.Keys(p.Source.Requests)) {
		s.res.metric(name+".source.requests."+op, float64(p.Source.Requests[op]), "requests", "requests to the store")
	}
	if p.Seconds > 0 {
		s.res.metric(name+".source.requests_per_second", float64(p.Source.total())/p.Seconds, "requests/s", "mean over the phase")
	}
}

func (s *site) last() Phase { return s.res.Phases[len(s.res.Phases)-1] }

func (s *site) measure(ctx context.Context) error {
	if err := s.phase(ctx, "company", func() error { return s.company(ctx) }); err != nil {
		return err
	}
	if err := s.phase(ctx, "install", func() error { return s.install(ctx) }); err != nil {
		return err
	}
	before, err := s.databaseBytes(ctx)
	if err != nil {
		return err
	}
	// One complete scan.
	var fullFiles, fullDB scanned
	if err := s.phase(ctx, "scan.full", func() (err error) {
		fullFiles, fullDB, err = s.scanBoth(ctx, "scan.full")
		return err
	}); err != nil {
		return err
	}
	full := s.last()
	s.served("scan.full", full)
	after, err := s.databaseBytes(ctx)
	if err != nil {
		return err
	}
	stored, err := s.number(ctx, "SELECT count(*)::float8 FROM datactl.objects")
	if err != nil {
		return err
	}
	findings, err := s.number(ctx, "SELECT count(*)::float8 FROM datactl.findings")
	if err != nil {
		return err
	}
	s.res.metric("database.bytes_empty", before, "bytes", "pg_database_size before the first scan")
	s.res.metric("database.growth_first_scan_bytes", after-before, "bytes", "growth of pg_database_size during the first scan, without the write-ahead log")
	s.res.metric("database.growth_per_100000_objects_bytes", (after-before)/stored*100_000, "bytes", "that growth for every 100,000 stored objects")
	s.res.metric("database.objects", stored, "rows", "stored objects, with containers")
	s.res.metric("database.findings", findings, "rows", "stored findings")
	largest, err := s.largest(ctx)
	if err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(largest)) {
		s.res.metric("database.table_bytes."+name, float64(largest[name]), "bytes", "table with its indexes after the first scan")
	}
	if s.runs["verify"] {
		if err := s.phase(ctx, "verify", func() error {
			return errors.Join(s.checkFirstScan(ctx), s.checkReaders(ctx))
		}); err != nil {
			return err
		}
	}
	if s.runs["scan"] {
		if err := s.rescans(ctx, fullFiles); err != nil {
			return err
		}
	}

	// People at the console.
	if s.runs["api"] {
		if err := s.phase(ctx, "api", func() error {
			if err := signInAgain(ctx, append([]*trial.Person{s.admin}, s.users...)...); err != nil {
				return err
			}
			return s.console(ctx, time.Duration(s.res.Size.APISeconds)*time.Second)
		}); err != nil {
			return err
		}
	}
	if !s.runs["gateway"] && !s.runs["gateway-with-scan"] {
		return nil
	}
	return s.gatewayRuns(ctx, full, fullFiles, fullDB)
}

// rescans reads everything again unchanged, then changes one percent and reads
// that.
func (s *site) rescans(ctx context.Context, fullFiles scanned) error {
	// The same scan again with nothing changed.
	var again, againDB scanned
	if err := s.phase(ctx, "scan.unchanged", func() (err error) {
		again, againDB, err = s.scanBoth(ctx, "scan.unchanged")
		return err
	}); err != nil {
		return err
	}
	p := s.last()
	s.served("scan.unchanged", p)
	s.res.target("scan.unchanged.content_bytes_read_again", float64(p.Source.ContentBytes), "bytes", "object content that the store served to a scan of unchanged objects", 1)
	s.res.check("unchanged.rows", againDB.Counts.RowsRead == 0, "%d rows were read again", againDB.Counts.RowsRead)
	s.res.metric("scan.unchanged.of_full", again.seconds()/max(fullFiles.seconds(), 0.001), "share", "duration of the unchanged scan of the files against the first one")
	s.res.metric("scan.unchanged.bytes_skipped", float64(s.res.Data.Bytes), "bytes", "size of the objects that did not have to be read")

	// One percent changes.
	changes := s.data.Changes()
	var expected int64
	if err := s.phase(ctx, "change", func() (err error) {
		expected, err = s.change(ctx, changes)
		return err
	}); err != nil {
		return err
	}
	var changed scanned
	if err := s.phase(ctx, "scan.changed", func() (err error) {
		changed, _, err = s.scanBoth(ctx, "scan.changed")
		return err
	}); err != nil {
		return err
	}
	p = s.last()
	s.served("scan.changed", p)
	s.res.metric("scan.changed.objects_changed", float64(len(changes)), "objects", "edited, added, renamed and deleted")
	s.res.metric("scan.changed.content_bytes_expected", float64(expected), "bytes", "content of the edited, added and renamed objects")
	if s.opt.MetadataOnly {
		expected = 0
	}
	s.res.check("changed.bytes", p.Source.ContentBytes == expected, "the store served %d bytes of content, the changed objects hold %d", p.Source.ContentBytes, expected)
	s.res.metric("scan.changed.of_full", changed.seconds()/max(fullFiles.seconds(), 0.001), "share", "duration of the scan after the changes against the first one")
	return s.checkChanged(ctx, changes, changed)
}

func (s *site) gatewayRuns(ctx context.Context, full Phase, fullFiles, fullDB scanned) error {
	model, err := startStandIn()
	if err != nil {
		return err
	}
	defer model.close()
	var endpoint string
	if err := s.phase(ctx, "gateway.start", func() (err error) {
		if endpoint, err = s.startGateway(ctx, model.URL); err != nil {
			return err
		}
		_, err = s.drain(ctx)
		return err
	}); err != nil {
		return err
	}
	length := time.Duration(s.res.Size.Minutes) * time.Minute
	recordBytes := func() (float64, error) {
		return s.number(ctx, "SELECT sum(pg_total_relation_size(inhrelid))::float8 FROM pg_inherits WHERE inhparent = 'datactl.decisions'::regclass")
	}
	run := func(name, key string, alongside func() error) error {
		bytesBefore, err := recordBytes()
		if err != nil {
			return err
		}
		var sent []Sent
		started := time.Now().UTC()
		if err := s.phase(ctx, name, func() error {
			var other chan error
			if alongside != nil {
				other = make(chan error, 1)
				go func() { other <- alongside() }()
			}
			sent = drive(ctx, endpoint, s.agentToken, key, s.res.Size.Rate, length, model)
			if other != nil {
				return <-other
			}
			return ctx.Err()
		}); err != nil {
			return err
		}
		failed := latency(s.res, name, sent, true)
		why := map[string]int{}
		for _, x := range sent {
			if x.Error != "" {
				why[x.Error]++
			}
		}
		expected := s.res.Size.Rate * s.res.Size.Minutes * 60
		s.res.check(name+".errors", failed == 0 && len(sent) == expected,
			"%d of %d requests failed, expected %d requests, transport and answer errors %v", failed, len(sent), expected, why)
		if err := s.checkRecords(ctx, name, sent, started); err != nil {
			return err
		}
		bytesAfter, err := recordBytes()
		if err != nil {
			return err
		}
		n, err := s.number(ctx, "SELECT count(*)::float8 FROM datactl.decisions WHERE at >= $1", started)
		if err != nil {
			return err
		}
		if n > 0 {
			s.res.metric(name+".database_bytes_per_million_decisions", (bytesAfter-bytesBefore)/n*1e6, "bytes", "growth of the table of decision records with its indexes")
		}
		return nil
	}
	if s.runs["gateway"] {
		if err := run("gateway.alone", "a1", nil); err != nil {
			return err
		}
		s.cost(full, fullFiles, fullDB)
	}
	if !s.runs["gateway-with-scan"] {
		return nil
	}
	// The same load while a source that was never scanned is read completely.
	if err := signInAgain(ctx, s.admin); err != nil {
		return err
	}
	again, err := s.addStore(ctx, "Company files again")
	if err != nil {
		return err
	}
	var beside scanned
	var begun time.Time
	if err := run("gateway.with_scan", "s1", func() error {
		id, err := s.startScan(ctx, again)
		if err != nil {
			return err
		}
		begun = time.Now()
		beside, err = s.awaitScan(ctx, id)
		return err
	}); err != nil {
		return err
	}
	s.res.metric("gateway.with_scan.scan_seconds", beside.seconds(), "s", "complete scan of the files while the gateway was under load")
	s.res.metric("gateway.with_scan.overlap", min(1, beside.Finished.Sub(begun).Seconds()/length.Seconds()), "share", "of the load during which the scan ran")
	return nil
}

// checkRecords holds every request against the records: the decision to send
// it, found by the digest of what the model received, and the decision on the
// answer, found by the identifier that came back with it.
func (s *site) checkRecords(ctx context.Context, name string, sent []Sent, started time.Time) error {
	begin := time.Now()
	want := float64(2 * len(sent))
	for {
		n, err := s.number(ctx, "SELECT count(*)::float8 FROM datactl.decisions WHERE at >= $1", started)
		if err != nil {
			return err
		}
		if n >= want || time.Since(begin) > 3*time.Minute {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	s.res.metric(name+".records_complete_seconds", time.Since(begin).Seconds(), "s", "from the last answer until the control plane held every record")
	rows, err := s.owner.Query(ctx, "SELECT COALESCE(record->'decision'->>'id',''), action, COALESCE(record->'release'->>'digest','') FROM datactl.decisions WHERE at >= $1", started)
	if err != nil {
		return err
	}
	defer rows.Close()
	submits, answers := map[string]int{}, map[string]int{}
	total := 0
	for rows.Next() {
		var id, action, digest string
		if err := rows.Scan(&id, &action, &digest); err != nil {
			return err
		}
		total++
		switch action {
		case "model.submit":
			submits[digest]++
		case "model.response":
			answers[id]++
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	var without, twice int
	for _, x := range sent {
		if x.Arrived == 0 || x.Digest == "" || x.Decision == "" {
			without++
			continue
		}
		for _, n := range []int{submits[x.Digest], answers[x.Decision]} {
			switch {
			case n == 0:
				without++
			case n > 1:
				twice++
			}
		}
		if x.Arrived > 1 {
			twice++
		}
	}
	s.res.check(name+".records", without == 0 && twice == 0 && total == 2*len(sent),
		"%d requests, %d records (two each: what was sent and what came back); without a record %d, with more than one %d", len(sent), total, without, twice)
	return nil
}

func (s *site) cost(full Phase, files, database scanned) {
	r := s.res
	n := float64(r.Data.Objects)
	per := func(v float64) float64 { return round(v / n * 100_000) }
	decisions := float64(2*r.Size.Rate*r.Size.Minutes*60) / 1e6
	gw := func(role string) float64 {
		for _, p := range r.Phases {
			if p.Name == "gateway.alone" {
				return round(p.Usage[role].CPUSeconds / decisions)
			}
		}
		return 0
	}
	r.Cost = &Cost{
		Per100kObjects: map[string]float64{
			"source_bytes":               per(float64(full.Source.ContentBytes + full.Source.OtherBytes)),
			"source_requests":            per(float64(full.Source.total())),
			"scan_seconds":               per(files.seconds()),
			"cpu_seconds_server":         per(full.Usage["server"].CPUSeconds),
			"cpu_seconds_postgres":       per(full.Usage["postgres"].CPUSeconds),
			"database_bytes":             r.value("database.growth_per_100000_objects_bytes"),
			"peak_memory_bytes_server":   float64(full.Usage["server"].PeakBytes),
			"peak_memory_bytes_postgres": float64(full.Usage["postgres"].PeakBytes),
		},
		PerMillionDecisions: map[string]float64{
			"database_bytes":       r.value("gateway.alone.database_bytes_per_million_decisions"),
			"cpu_seconds_gateway":  gw("gateway"),
			"cpu_seconds_server":   gw("server"),
			"cpu_seconds_postgres": gw("postgres"),
		},
		Assumptions: []string{
			fmt.Sprintf("objects average %.0f bytes with a long tail up to %d; about 30 of 100 documents hold personal or payment data", float64(r.Data.Bytes)/n, r.Data.Largest),
			"the default read mode: at most 8 MiB of an object and a sample of 1,000 rows of a table",
			fmt.Sprintf("the %d tables and the %.0f seconds of their scan are part of the processor time and database growth of a scan", len(s.tables), database.seconds()),
			"memory is the peak of this run and is not multiplied; it is reported to show what a site of this size needs",
			"two decision records for one model request; requests of 4 KiB without sensitive values",
			"straight-line extrapolation; a larger site was not measured",
		},
	}
}
