package documents

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/classify/detect"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/parse"
)

var updateEngine = flag.Bool("update-engine", false, "write testdata/engine.golden after the version of the engine was raised")

// TestResultsChangeOnlyWithTheVersionOfTheEngine holds the promise of
// Engine.Version. A scan reads an object again only when its content or that
// version changed. If the detectors, the engine or the parser find something else
// in the same documents under the same version, everything that was read before
// keeps its old findings after an upgrade.
//
// When it fails: raise the generation in internal/classify/engine.go, then run
//
//	go test ./lab/documents -run ResultsChangeOnly -update-engine
func TestResultsChangeOnlyWithTheVersionOfTheEngine(t *testing.T) {
	files, err := Build(1, prSplit)
	if err != nil {
		t.Fatal(err)
	}
	more, err := Build(1, "dev")
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, more...)
	eng := classify.NewEngine(classify.Options{Detectors: detect.Builtin(), Bundle: detect.BundleEvidence})
	lines := make([][]string, len(files))
	next := make(chan int)
	var wg sync.WaitGroup
	for range runtime.NumCPU() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				f := files[i]
				insp := eng.Inspect(f.Path, nil)
				if _, err := parse.Parse(context.Background(), filepath.Base(f.Path), bytes.NewReader(f.Data), parse.DefaultLimits(), func(s parse.Segment) error { insp.Segment(s); return nil }); err != nil {
					t.Errorf("%s: %v", f.Path, err)
				}
				report := insp.Report()
				for _, x := range report.Findings {
					lines[i] = append(lines[i], fmt.Sprintf("%s\t%s\t%s\t%d\t%s\t%.2f", f.Path, x.Class, x.Field, x.Occurrences, x.State, x.Confidence))
				}
				slices.Sort(lines[i])
			}
		}()
	}
	for i := range files {
		next <- i
	}
	close(next)
	wg.Wait()
	if t.Failed() {
		return
	}
	var all strings.Builder
	n := 0
	for _, l := range lines {
		for _, x := range l {
			n++
			all.WriteString(x + "\n")
		}
	}
	if n < 5000 {
		t.Fatalf("%d findings in %d documents say little", n, len(files))
	}
	path := filepath.Join("testdata", "engine.golden")
	golden, err := os.ReadFile(path)
	if err != nil && !*updateEngine {
		t.Fatal(err)
	}
	was := strings.Fields(string(golden))
	now := []string{eng.Version(), crypto.Digest([]byte(all.String()))}
	if slices.Equal(was, now) {
		return
	}
	sameVersion := len(was) == 2 && was[0] == now[0]
	switch {
	case sameVersion && *updateEngine:
		t.Fatalf("the results changed and the version of the engine is still %s; raise the generation in internal/classify/engine.go first", now[0])
	case *updateEngine:
		if err := os.MkdirAll("testdata", 0o755); err != nil { //nolint:gosec // a folder of the repository
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(strings.Join(now, "\n")+"\n"), 0o644); err != nil { //nolint:gosec // a file of the repository
			t.Fatal(err)
		}
	case sameVersion:
		t.Errorf("the engine finds something else in the same documents under the same version %s. What was read before would keep its old findings after an upgrade. Raise the generation in internal/classify/engine.go, then run this test with -update-engine", now[0])
	default:
		t.Errorf("the version of the engine is %s and testdata/engine.golden has %s; run this test with -update-engine", now[0], was)
	}
}
