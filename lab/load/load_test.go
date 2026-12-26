package load

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/classify/detect"
	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/lab/dataset/synth"
)

func TestSameSeedSameBytes(t *testing.T) {
	d := Data{Seed: 7, Objects: 600}
	var a, b bytes.Buffer
	var first []byte
	ta, err := d.Truth(&a, func(o Object, body []byte, _ string) error {
		first = append(first, body...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var second []byte
	if _, err := d.Truth(&b, func(o Object, body []byte, _ string) error {
		second = append(second, body...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if a.String() != b.String() || !bytes.Equal(first, second) {
		t.Fatal("the same seed gave other bytes")
	}
	var other bytes.Buffer
	if _, err := (Data{Seed: 8, Objects: 600}).Truth(&other, nil); err != nil {
		t.Fatal(err)
	}
	if other.String() == a.String() {
		t.Fatal("another seed gave the same set")
	}
	for _, s := range []string{stateComplete, stateDenied, stateEncrypted, stateCorrupt} {
		if ta.States[s] == 0 {
			t.Errorf("no object ends %s: %v", s, ta.States)
		}
	}
	if ta.Copies == 0 {
		t.Error("no copies")
	}
}

// The truth has to be something the product can reach, or a failed check would
// say nothing about the product.
func TestTruthAgainstTheDetectors(t *testing.T) {
	eng := classify.NewEngine(classify.Options{Detectors: detect.Builtin(), Bundle: detect.BundleEvidence})
	d := Data{Seed: 3, Objects: 500}
	want, missed, invented := 0, []string{}, []string{}
	if _, err := d.Truth(io.Discard, func(o Object, body []byte, _ string) error {
		if o.State == stateDenied || o.State == stateSampled {
			return nil
		}
		in := eng.Inspect(o.Key[strings.LastIndexByte(o.Key, '/')+1:], nil)
		res, err := parse.Parse(context.Background(), o.Key, bytes.NewReader(body), parse.DefaultLimits(), func(s parse.Segment) error { in.Segment(s); return nil })
		if err != nil {
			return err
		}
		if string(res.Status) != o.State {
			t.Errorf("%s is %s, the truth says %s", o.Key, res.Status, o.State)
		}
		got := map[string]bool{} // true when the finding says that somebody is exposed
		for _, f := range in.Report().Findings {
			if slices.Contains(judgedClasses, f.Class) {
				got[f.Class] = got[f.Class] || !slices.Contains(harmless, string(f.State))
			}
		}
		for _, c := range o.Classes {
			want++
			if _, ok := got[c]; !ok {
				missed = append(missed, o.Key+" "+c)
			}
		}
		for c, exposed := range got {
			if exposed && !slices.Contains(o.Classes, c) {
				invented = append(invented, o.Key+" "+c)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(missed)*100 > want || len(invented)*100 > want {
		t.Errorf("of %d expected: missed %s; invented %s", want, some(missed), some(invented))
	}
}

func TestChangesAreOnePercentOfWhatCanBeRead(t *testing.T) {
	d := Data{Seed: 1, Objects: 20_000}
	ops := map[string]int{}
	seen := map[int]bool{}
	for _, c := range d.Changes() {
		ops[c.Op]++
		if seen[c.Index] {
			t.Errorf("object %d is changed twice", c.Index)
		}
		seen[c.Index] = true
		if c.Op == "edit" {
			before, a, _ := d.Make(c.Index, 0)
			after, b, _ := d.Make(c.Index, 1)
			if bytes.Equal(a, b) || before.Key != after.Key {
				t.Errorf("%s: an edit has to change the content and keep the name", c.Key)
			}
		}
	}
	for op, n := range map[string]int{"edit": 80, "new": 60, "rename": 30, "delete": 30} {
		if ops[op] != n {
			t.Errorf("%d changes of kind %s, want %d", ops[op], op, n)
		}
	}
}

func TestPercentileOfEverySample(t *testing.T) {
	var d []time.Duration
	for i := 100; i >= 1; i-- {
		d = append(d, time.Duration(i)*time.Millisecond)
	}
	ms := sortedMillis(d)
	for p, want := range map[float64]float64{50: 50, 95: 95, 99: 99, 100: 100} {
		if got := percentile(ms, p); got != want {
			t.Errorf("p%g is %g, want %g", p, got, want)
		}
	}
}

func TestPromptHasTheSizeAndItsOwnMarker(t *testing.T) {
	for _, n := range []int{0, 7, 89_999} {
		key, body := prompt("a1", n)
		if len(body) != requestSize {
			t.Errorf("%d bytes", len(body))
		}
		if markerOf(string(body)) != key {
			t.Errorf("marker %q, key %q", markerOf(string(body)), key)
		}
	}
}

// A request that is answered late must count against every request that it
// held up: the schedule does not wait.
func TestLoadKeepsItsSchedule(t *testing.T) {
	model, err := startStandIn()
	if err != nil {
		t.Fatal(err)
	}
	defer model.close()
	sent := drive(context.Background(), model.URL, "token", "t1", 100, time.Second, model)
	if len(sent) != 100 {
		t.Fatalf("%d requests", len(sent))
	}
	for _, x := range sent {
		if x.Error != "" || x.Arrived != 1 || x.StandIn < standInDelay || x.Total < x.StandIn {
			t.Fatalf("%+v", x)
		}
	}
}

// The same for the columns of the database, on a sample of rows such as the
// product takes.
func TestColumnTruthAgainstTheDetectors(t *testing.T) {
	eng := classify.NewEngine(classify.Options{Detectors: detect.Builtin(), Bundle: detect.BundleEvidence})
	for _, table := range tables {
		for _, rows := range []int{5, 1000} {
			r := synth.New(1, "columns/"+table.name)
			names := make([]string, len(table.cols))
			for i, c := range table.cols {
				names[i] = c.name
			}
			in := eng.Inspect(table.name[strings.IndexByte(table.name, '.')+1:], names)
			for k := range rows {
				for i, c := range table.cols {
					in.Segment(parse.Segment{Kind: parse.KindCell, Field: names[i], Text: cellText(c.value(r, k+1)), Record: int64(k + 1)})
				}
			}
			got := map[string]map[string]bool{}
			for _, f := range in.Report().Findings {
				if slices.Contains(judgedClasses, f.Class) {
					if got[f.Field] == nil {
						got[f.Field] = map[string]bool{}
					}
					got[f.Field][f.Class] = !slices.Contains(harmless, string(f.State))
				}
			}
			for _, c := range table.cols {
				var want []string
				if c.class != "" {
					want = []string{c.class}
				}
				if !agrees(got[c.name], want) {
					t.Errorf("%s.%s with %d rows: found %v, the truth says %v", table.name, c.name, rows, got[c.name], want)
				}
			}
		}
	}
}

// cellText writes a value the way PostgreSQL does.
func cellText(v any) string {
	if t, ok := v.(time.Time); ok {
		return t.Format("2006-01-02 15:04:05-07")
	}
	return fmt.Sprint(v)
}

func TestPhasesOfARun(t *testing.T) {
	all, err := selected("all")
	if err != nil || len(all) != len(optionalPhases) {
		t.Fatal(all, err)
	}
	some, err := selected("api, gateway")
	if err != nil || len(some) != 2 || !some["api"] || !some["gateway"] || some["gateway-with-scan"] {
		t.Fatal(some, err)
	}
	for _, list := range []string{"api,everything", "api,", "api,api", "api,all"} {
		if _, err := selected(list); err == nil {
			t.Errorf("accepted invalid phase selection %q", list)
		}
	}
	for _, seconds := range []int{-1, 86401} {
		o := Options{Product: "unused", Work: "unused", Users: 20, Objects: 50, Rows: 200, Rate: 50, Minutes: 1, APISeconds: seconds}
		if o.check() == nil {
			t.Fatalf("accepted %d seconds", seconds)
		}
	}
	summary := (&Result{Size: Size{Phases: []string{"gateway"}}}).Markdown()
	if !strings.Contains(summary, "PART OF A RUN") || !strings.Contains(summary, "only gateway after the first scan") {
		t.Fatal("a partial run does not identify its scope")
	}
}
