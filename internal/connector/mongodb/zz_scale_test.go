//go:build connectors

package mongodb

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/ctlplne/datactl/internal/connector"
)

// documentCount is the size of the scale test. The requirement is a million
// small documents; DATACTL_TEST_DOCUMENTS lowers it on a machine that cannot wait.
func documentCount() int {
	if v := os.Getenv("DATACTL_TEST_DOCUMENTS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return 1_000_000
}

// TestAMillionSmallDocumentsAreListedSampledAndReadWithBoundedMemory measures
// throughput and memory and prints them; the numbers go into the operator page.
func TestAMillionSmallDocumentsAreListedSampledAndReadWithBoundedMemory(t *testing.T) {
	n := documentCount()
	e := newEnv(t)
	app := e.db("scale")
	coll := e.root.Database(app).Collection("people")
	start := time.Now()
	var wg sync.WaitGroup
	var next atomic.Int64
	var failed atomic.Value
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				from := int(next.Add(10_000)) - 10_000
				if from >= n {
					return
				}
				docs := make([]any, 0, 10_000)
				for i := from; i < min(from+10_000, n); i++ {
					docs = append(docs, bson.D{{Key: "_id", Value: int64(i)}, {Key: "name", Value: "person " + strconv.Itoa(i%5000)},
						{Key: "email", Value: fmt.Sprintf("user%d@example.test", i)}, {Key: "n", Value: int32(i)},
						{Key: "address", Value: bson.D{{Key: "city", Value: "city " + strconv.Itoa(i%300)}, {Key: "zip", Value: strconv.Itoa(10000 + i%90000)}}},
						{Key: "tags", Value: bson.A{"a" + strconv.Itoa(i%7), "b" + strconv.Itoa(i%11)}}})
				}
				if _, err := coll.InsertMany(context.Background(), docs); err != nil {
					failed.CompareAndSwap(nil, err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if err := failed.Load(); err != nil {
		t.Fatal(err)
	}
	t.Logf("loaded %d documents in %s", n, time.Since(start).Round(time.Second))
	user, pw := e.scanUser(app)
	s := open(t, e.settings(user, "databases", app), pw)

	start = time.Now()
	o := mustFind(t, discoverAll(t, s, connector.Scope{}), app+"/people")
	t.Logf("discovery (count, sizes, schema of %s documents): %s; %d rows, %d bytes of data", o.Attributes["schema_documents"], time.Since(start).Round(time.Millisecond), o.Rows, o.Size)
	if o.Rows != int64(n) {
		t.Errorf("rows = %d", o.Rows)
	}

	var peak atomic.Uint64
	stop := make(chan struct{})
	go func() {
		var m runtime.MemStats
		for {
			select {
			case <-stop:
				return
			case <-time.After(50 * time.Millisecond):
				runtime.ReadMemStats(&m)
				if m.HeapInuse > peak.Load() {
					peak.Store(m.HeapInuse)
				}
			}
		}
	}()
	runtime.GC()

	start = time.Now()
	rows, st := readAll(t, s, o, connector.ReadPlan{Mode: "sample", MaxRows: 1000})
	t.Logf("sample of 1000: %s (%d rows, %s)", time.Since(start).Round(time.Millisecond), len(rows), st.Method)

	start = time.Now()
	var count int64
	var textBytes int64
	stats, err := s.(connector.TableReader).ReadTable(context.Background(), o.Ref, connector.ReadPlan{Mode: "full", Columns: columnNames(o)}, func(r connector.Row) error {
		count++
		for _, v := range r.Values {
			if v != nil {
				textBytes += int64(len(*v))
			}
		}
		return nil
	})
	d := time.Since(start)
	close(stop)
	if err != nil || !stats.Complete || count != int64(n) {
		t.Fatalf("full read: %d rows, %+v, %v", count, stats, err)
	}
	t.Logf("full read: %d documents in %s = %.0f documents/s, %.1f MB/s of document bytes, %.1f MB/s of text; Go heap in use peaked at %d MiB",
		count, d.Round(time.Millisecond), float64(count)/d.Seconds(), float64(stats.Bytes)/d.Seconds()/1e6, float64(textBytes)/d.Seconds()/1e6, peak.Load()>>20)
	if mb := peak.Load() >> 20; mb > 200 {
		t.Errorf("the heap peaked at %d MiB for a read of %d documents", mb, n)
	}
	if out, err := sh(t, "docker", "stats", "--no-stream", "--format", "{{.MemUsage}} {{.CPUPerc}}", e.srv.Container); err == nil {
		t.Logf("server container after the read: %s", strings.TrimSpace(out))
	}
	// A resumed read after a third of the collection touches only the rest.
	_, st1 := readAll(t, s, o, connector.ReadPlan{Mode: "full", MaxRows: int64(n / 3)})
	start = time.Now()
	rest, st2 := readAll(t, s, o, connector.ReadPlan{Mode: "full", Since: st1.Resume})
	if int64(len(rest)) != int64(n)-int64(n/3) || !st2.Complete {
		t.Errorf("resume read %d rows, %+v", len(rest), st2)
	}
	t.Logf("resumed read of the last two thirds: %s", time.Since(start).Round(time.Millisecond))
}

func columnNames(o connector.Object) []string {
	out := make([]string, len(o.Columns))
	for i, c := range o.Columns {
		out[i] = c.Name
	}
	return out
}
