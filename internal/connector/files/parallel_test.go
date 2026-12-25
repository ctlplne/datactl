package files

import (
	"context"
	"io"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

// TestParallelReadsOfFiles opens many files at once; the race detector watches.
func TestParallelReadsOfFiles(t *testing.T) {
	root := realRoot(t)
	for i := range 40 {
		write(t, filepath.Join(root, "d", strconv.Itoa(i)+".txt"), "text", 0o644)
	}
	s := open(t, []string{root}, nil, connector.Budget{MaxConcurrency: 6})
	if n := s.ParallelReads(); n != 6 {
		t.Fatalf("%d parallel reads under a budget of 6", n)
	}
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			body, _, err := s.OpenObject(context.Background(), connector.Ref{Namespace: root, Path: "d/" + strconv.Itoa(i) + ".txt"}, connector.ReadPlan{Mode: "full"})
			if err != nil {
				t.Error(err)
				return
			}
			defer func() { _ = body.Close() }()
			if b, err := io.ReadAll(body); err != nil || string(b) != "text" {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n := open(t, []string{root}, nil, connector.Budget{BytesPerSecond: 10}).ParallelReads(); n != 1 {
		t.Errorf("%d parallel reads under a byte budget", n)
	}
	if n := open(t, []string{root}, nil, connector.Budget{}).ParallelReads(); n != defaultParallel {
		t.Errorf("%d parallel reads without a budget", n)
	}
}
