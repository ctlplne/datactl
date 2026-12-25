//go:build unix

package sandbox

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/parse"
)

func pooled(t *testing.T, p *Pool, name, input string) (parse.Result, []parse.Segment) {
	t.Helper()
	var segs []parse.Segment
	res, err := p.Parse(context.Background(), name, strings.NewReader(input), limits(), func(s parse.Segment) error {
		segs = append(segs, s)
		return nil
	})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return res, segs
}

// same compares what a reader of the result relies on with what a process of
// its own says.
func same(t *testing.T, p *Pool, name, input string) {
	t.Helper()
	a, as := pooled(t, p, name, input)
	b, bs := run(t, Config{}, name, input)
	if a.Status != b.Status || a.MediaType != b.MediaType || a.InputBytes != b.InputBytes || a.Segments != b.Segments && b.Segments != 0 || !reflect.DeepEqual(as, bs) || len(a.Reasons) != len(b.Reasons) {
		t.Errorf("%s: pooled %s %s %d %v (%d segments), alone %s %s %d %v (%d segments)", name, a.Status, a.MediaType, a.InputBytes, a.Reasons, len(as), b.Status, b.MediaType, b.InputBytes, b.Reasons, len(bs))
	}
	if a.Properties["isolation"] != b.Properties["isolation"] {
		t.Errorf("%s: isolation %q, alone %q", name, a.Properties["isolation"], b.Properties["isolation"])
	}
}

func zipped(t *testing.T) string {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	f, err := w.Create("a.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(f, "inside an archive")
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestSmallTextsShareOneProcess(t *testing.T) {
	p := NewPool(Config{})
	defer p.Close()
	for i := range 40 {
		switch i % 4 {
		case 0:
			same(t, p, "a.txt", fmt.Sprintf("note %d for ann@people.example\n", i))
		case 1:
			same(t, p, "a.csv", fmt.Sprintf("name,email\nAnn,ann%d@people.example\n", i))
		case 2:
			same(t, p, "a.json", fmt.Sprintf(`{"email":"ann%d@people.example"}`, i))
		case 3:
			same(t, p, "empty.txt", "")
		}
	}
	if n := p.started.Load(); n != 1 {
		t.Errorf("%d processes for 40 small texts", n)
	}
}

// Archives, Office files, mail, PDF and markup never reach a shared child that
// reads another document afterwards.
func TestRiskyFormatsGetProcessesOfTheirOwn(t *testing.T) {
	p := NewPool(Config{})
	defer p.Close()
	risky := map[string]string{
		"a.zip":  zipped(t),
		"a.eml":  "From: a@b.example\r\nTo: c@d.example\r\nSubject: x\r\n\r\nbody\r\n",
		"a.pdf":  "%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>",
		"a.html": "<!doctype html><p>hi</p>",
		"a.xml":  `<?xml version="1.0"?><a>b</a>`,
		"a.txt":  zipped(t), // the name does not decide
		"a.bin":  "\x00\x01\x02\x03",
	}
	before := p.started.Load()
	for name, input := range risky {
		same(t, p, name, input)
	}
	// One each, and no shared child at all: the pool does not even ask.
	if n := p.started.Load() - before; n != int64(len(risky)) {
		t.Errorf("%d processes for %d documents of risky formats", n, len(risky))
	}
	// The child decides for itself too, whatever its parent believes.
	c := p.take()
	for name, input := range risky {
		if _, segs, got := c.read(name, []byte(input), limits()); got != declined || len(segs) != 0 {
			t.Errorf("%s: the shared child answered %d with %d segments", name, got, len(segs))
		}
	}
	p.put(c)
}

func TestAChildEndsAfterAnythingUnusual(t *testing.T) {
	for _, odd := range []struct{ name, input string }{
		{"hook:crash", "x"}, {"hook:crashafter", "x"}, {"hook:panic", "x"}, {"hook:segv", "x"}, {"hook:flood", "x"},
		{"broken.json", `{"a":`},
	} {
		p := NewPool(Config{Timeout: 3 * time.Second})
		pooled(t, p, "a.txt", "first")
		first := int(lastChildPID.Load())
		cfg := limits()
		cfg.MaxSegments = 100
		a, _ := p.Parse(context.Background(), odd.name, strings.NewReader(odd.input), cfg, func(parse.Segment) error { return nil })
		b, _ := Config{Timeout: 3 * time.Second}.Parse(context.Background(), odd.name, strings.NewReader(odd.input), cfg, func(parse.Segment) error { return nil })
		// What is reported is what a process of its own says.
		if a.Status != b.Status || a.Status == parse.StatusComplete && len(b.Reasons) == 0 && odd.name != "hook:flood" {
			t.Errorf("%s: %s %v, alone %s %v", odd.name, a.Status, a.Reasons, b.Status, b.Reasons)
		}
		if gone := waitGone(first); !gone {
			t.Errorf("%s: the shared child %d still runs", odd.name, first)
		}
		pooled(t, p, "a.txt", "after")
		if int(lastChildPID.Load()) == first {
			t.Errorf("%s: the next document got the same process", odd.name)
		}
		p.Close()
	}
}

func waitGone(pid int) bool {
	for end := time.Now().Add(5 * time.Second); alive(pid); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			return false
		}
	}
	return true
}

func TestAChildEndsAfterItsShare(t *testing.T) {
	p := NewPool(Config{})
	defer p.Close()
	for range 2*sharedDocuments + 1 {
		pooled(t, p, "a.txt", "text")
	}
	if n := p.started.Load(); n != 3 {
		t.Errorf("%d processes for %d documents", n, 2*sharedDocuments+1)
	}
}

func TestLongDocumentsAreNotShared(t *testing.T) {
	p := NewPool(Config{})
	defer p.Close()
	long := strings.Repeat("a line of words\n", sharedDocument/16+2)
	same(t, p, "long.txt", long)
	same(t, p, "long.txt", long)
	if n := p.started.Load(); n != 2 {
		t.Errorf("%d processes", n)
	}
}

func TestSinkAndCancelWithAPool(t *testing.T) {
	p := NewPool(Config{})
	defer p.Close()
	res, err := p.Parse(context.Background(), "a.csv", strings.NewReader("a,b\n1,2\n3,4\n"), limits(), func(parse.Segment) error { return parse.ErrStop })
	if err != nil || res.Status != parse.StatusPartial || !has(res, "sink_stopped") {
		t.Errorf("stop: %v %s %v", err, res.Status, res.Reasons)
	}
	broken := errors.New("broken")
	if _, err := p.Parse(context.Background(), "a.txt", strings.NewReader("x"), limits(), func(parse.Segment) error { return broken }); !errors.Is(err, broken) {
		t.Errorf("sink error: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(500 * time.Millisecond); cancel() }()
	res, err = p.Parse(ctx, "hook:hang", strings.NewReader("x"), limits(), func(parse.Segment) error { return nil })
	if !errors.Is(err, context.Canceled) || res.Status == parse.StatusComplete {
		t.Errorf("cancel: %v %s", err, res.Status)
	}
	if !waitGone(int(lastChildPID.Load())) {
		t.Error("a child outlived the cancelled parse")
	}
}

func TestCloseEndsIdleChildren(t *testing.T) {
	p := NewPool(Config{})
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for k := range 10 {
				_, err := p.Parse(context.Background(), "a.txt", strings.NewReader(fmt.Sprint(i, k)), limits(), func(parse.Segment) error { return nil })
				if err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	p.mu.Lock()
	var pids []int
	for _, c := range p.idle {
		pids = append(pids, c.pid)
	}
	p.mu.Unlock()
	if len(pids) == 0 || len(pids) > 8 || p.started.Load() > 8 {
		t.Errorf("%d idle children, %d started, for 8 readers", len(pids), p.started.Load())
	}
	p.Close()
	for _, pid := range pids {
		if !waitGone(pid) {
			t.Errorf("child %d outlived the pool", pid)
		}
	}
}

// A child that has read its whole share must not have grown without bound.
func TestMemoryOfAChildThatReadsItsShare(t *testing.T) {
	p := NewPool(Config{})
	defer p.Close()
	doc := strings.Repeat("name,ann@people.example,+1 415 555 0100\n", sharedDocument/41)
	var most int
	for range sharedBytes/len(doc) - 1 {
		pooled(t, p, "a.csv", doc)
		p.mu.Lock()
		pid := p.idle[0].pid
		p.mu.Unlock()
		out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(pid)).Output() //nolint:gosec // ps with a numeric pid
		if err != nil {
			t.Skipf("ps: %v", err)
		}
		kib, _ := strconv.Atoi(strings.TrimSpace(string(out)))
		most = max(most, kib)
	}
	t.Logf("%d processes, at most %d MiB resident", p.started.Load(), most>>10)
	if most > 256<<10 {
		t.Errorf("a shared child holds %d MiB", most>>10)
	}
}
