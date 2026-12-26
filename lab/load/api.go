package load

import (
	"context"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"time"
)

// People look at the console at the same time. Each one asks for one view a
// second, on a schedule that does not wait for the answer before.

// view is one kind of question and how often it is asked.
type view struct {
	name   string
	weight int
	path   func(r *rand.Rand, m *material) string
}

// material is what the questions are about, gathered before the clock starts.
type material struct {
	sources  []string
	objects  []string    // identifiers of files and tables
	reach    [][2]string // object and an identity that can read it
	cases    []string
	sensible []string // objects with findings
}

func one(r *rand.Rand, s []string) string {
	if len(s) == 0 {
		return "none"
	}
	return s[r.IntN(len(s))]
}

func fixed(p string) func(*rand.Rand, *material) string {
	return func(*rand.Rand, *material) string { return p }
}

var views = []view{
	{"home", 10, fixed("/api/v1/overview")},
	{"objects", 4, fixed("/api/v1/objects?limit=50")},
	{"objects.by_source", 4, func(r *rand.Rand, m *material) string { return "/api/v1/objects?limit=50&source=" + one(r, m.sources) }},
	{"objects.sensitive", 6, fixed("/api/v1/objects?limit=50&tier=sensitive")},
	{"objects.by_class", 4, func(r *rand.Rand, _ *material) string {
		return "/api/v1/objects?limit=50&class=" + judgedClasses[r.IntN(len(judgedClasses))]
	}},
	{"objects.unread", 3, func(r *rand.Rand, _ *material) string {
		return "/api/v1/objects?limit=50&inspection=" + []string{stateDenied, stateEncrypted, stateCorrupt, stateUnsupported}[r.IntN(4)]
	}},
	{"objects.unowned", 3, fixed("/api/v1/objects?limit=50&unowned=true")},
	{"objects.search", 5, func(r *rand.Rand, _ *material) string {
		return fmt.Sprintf("/api/v1/objects?limit=50&q=%s-%03d", []string{"text", "csv", "mail", "pdf"}[r.IntN(4)], r.IntN(1000))
	}},
	{"object", 12, func(r *rand.Rand, m *material) string { return "/api/v1/objects/" + one(r, m.sensible) }},
	{"readers", 8, func(r *rand.Rand, m *material) string {
		return "/api/v1/objects/" + one(r, m.objects) + "/access?limit=50"
	}},
	{"why", 6, func(r *rand.Rand, m *material) string {
		if len(m.reach) == 0 {
			return "/api/v1/objects/" + one(r, m.objects) + "/access"
		}
		x := m.reach[r.IntN(len(m.reach))]
		return "/api/v1/objects/" + x[0] + "/access/" + x[1]
	}},
	{"findings", 5, fixed("/api/v1/findings?limit=50")},
	{"findings.by_class", 5, func(r *rand.Rand, _ *material) string {
		return "/api/v1/findings?limit=50&class=" + judgedClasses[r.IntN(len(judgedClasses))]
	}},
	{"findings.by_source", 3, func(r *rand.Rand, m *material) string {
		return "/api/v1/findings?limit=50&tier=restricted&source=" + one(r, m.sources)
	}},
	{"cases", 7, fixed("/api/v1/cases?limit=50")},
	{"case", 4, func(r *rand.Rand, m *material) string { return "/api/v1/cases/" + one(r, m.cases) }},
	{"decisions", 7, fixed("/api/v1/decisions?limit=50")},
	{"decisions.denied", 4, fixed("/api/v1/decisions?limit=50&outcome=deny")},
}

const viewLimit = 2000 // milliseconds, the target for the 95th percentile

func (s *site) gather(ctx context.Context) (*material, error) {
	m := &material{sources: []string{s.files, s.db}}
	list := func(sql string, a ...any) ([]string, error) {
		rows, err := s.owner.Query(ctx, sql, a...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return nil, err
			}
			x, err := apiID("obj", id)
			if err != nil {
				return nil, err
			}
			out = append(out, x)
		}
		return out, rows.Err()
	}
	var err error
	if m.objects, err = list(`SELECT id::text FROM datactl.objects WHERE kind IN ('file','table') AND removed_at IS NULL ORDER BY md5(path) LIMIT 500`); err != nil {
		return nil, err
	}
	if m.sensible, err = list(`SELECT id::text FROM datactl.objects WHERE max_tier <> '' AND removed_at IS NULL ORDER BY md5(path) LIMIT 500`); err != nil {
		return nil, err
	}
	for _, o := range m.objects[:min(40, len(m.objects))] {
		var page struct {
			Items []struct {
				Principal struct{ ID string } `json:"principal"`
			} `json:"items"`
		}
		if err := get(ctx, s.admin, s.url+"/api/v1/objects/"+o+"/access?limit=5", &page); err != nil {
			return nil, err
		}
		for _, r := range page.Items {
			m.reach = append(m.reach, [2]string{o, r.Principal.ID})
		}
	}
	var cases struct {
		Items []struct{ ID string } `json:"items"`
	}
	if err := get(ctx, s.admin, s.url+"/api/v1/cases?limit=200", &cases); err != nil {
		return nil, err
	}
	for _, c := range cases.Items {
		m.cases = append(m.cases, c.ID)
	}
	if len(m.sensible) == 0 {
		m.sensible = m.objects // nothing has a finding, as in a run without content
	}
	n, err := s.number(ctx, "SELECT count(*)::float8 FROM datactl.cases")
	s.res.metric("api.cases_open", n, "cases", "cases that the rules opened after the scans")
	return m, err
}

type answer struct {
	view    string
	latency time.Duration
	err     string
}

// console lets the users ask for views and reports the latency of each.
func (s *site) console(ctx context.Context, d time.Duration) error {
	m, err := s.gather(ctx)
	if err != nil {
		return err
	}
	usable := slices.DeleteFunc(slices.Clone(views), func(v view) bool { return v.name == "case" && len(m.cases) == 0 })
	weights := 0
	for _, v := range usable {
		weights += v.weight
	}
	var mu sync.Mutex
	var all []answer
	var wg sync.WaitGroup
	start := time.Now().Add(100 * time.Millisecond)
	for i, u := range s.users {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := rand.New(rand.NewPCG(s.data.Seed, uint64(i))) //nolint:gosec // a repeatable choice of views
			var open sync.WaitGroup
			defer open.Wait()
			for k := 0; ; k++ {
				due := start.Add(time.Duration(k)*time.Second + time.Duration(i)*time.Second/time.Duration(len(s.users)))
				if due.Sub(start) >= d {
					return
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Until(due)):
				}
				n := r.IntN(weights)
				var v view
				for _, v = range usable {
					if n -= v.weight; n < 0 {
						break
					}
				}
				path := v.path(r, m)
				open.Add(1)
				go func() {
					defer open.Done()
					a := answer{view: v.name}
					if err := get(ctx, u, s.url+path, nil); err != nil {
						a.err = err.Error()
					}
					a.latency = time.Since(due)
					mu.Lock()
					defer mu.Unlock()
					all = append(all, a)
				}()
			}
		}()
	}
	wg.Wait()
	byView := map[string][]time.Duration{}
	var every []time.Duration
	refused := map[string]int{}
	for _, a := range all {
		if a.err != "" {
			refused[a.view+" "+a.err]++
			continue
		}
		byView[a.view] = append(byView[a.view], a.latency)
		every = append(every, a.latency)
	}
	for _, name := range slices.Sorted(maps.Keys(byView)) {
		ms := sortedMillis(byView[name])
		how := fmt.Sprintf("%d requests of %d users at once, one a second each, timed from the moment it was due", len(ms), len(s.users))
		s.res.metric("api."+name+".requests", float64(len(ms)), "requests", "completed successfully")
		s.res.target("api."+name+".p95", percentile(ms, 95), "ms", how, viewLimit)
		s.res.metric("api."+name+".p50", percentile(ms, 50), "ms", how)
		s.res.metric("api."+name+".max", percentile(ms, 100), "ms", how)
	}
	if len(every) > 0 {
		ms := sortedMillis(every)
		s.res.metric("api.all.p95", percentile(ms, 95), "ms", "every answered view")
		s.res.metric("api.all.p99", percentile(ms, 99), "ms", "every answered view")
	}
	s.res.metric("api.errors", float64(len(all)-len(every)), "requests", "scheduled requests that failed")
	s.res.metric("api.requests", float64(len(all)), "requests", "scheduled")
	var bad []string
	for k, n := range refused {
		bad = append(bad, fmt.Sprintf("%s (%d times)", strings.TrimSpace(k), n))
	}
	want := int(d/time.Second) * len(s.users)
	s.res.check("api.errors", len(bad) == 0 && len(all) == want && want > 0,
		"completed %d of %d scheduled requests, failed %s", len(all), want, some(bad))
	return ctx.Err()
}
