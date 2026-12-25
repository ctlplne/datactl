package detect

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/classify"
)

func reportCPU(b *testing.B, start time.Duration, bytes int) {
	d := cpuTime() - start
	if d > 0 && b.N > 0 {
		b.ReportMetric(float64(bytes)*float64(b.N)/d.Seconds()/1e6, "cpuMB/s")
	}
}

// benchProse builds English-like prose with a sprinkling of identifiers, and a
// CSV block, so that the benchmark exercises both the text and table paths.
func benchProse(n int) string {
	rng := rand.New(rand.NewPCG(7, 9))
	words := strings.Fields(`the quick brown fox jumps over a lazy dog while engineers review quarterly plans and customers
		report that the service was reliable although the invoice arrived late for order number 55810 shipped on Monday from
		the central warehouse near Springfield; version 2.4.1 build 3321 was deployed after tests passed on staging and the
		team agreed to meet again next week to discuss budget, hiring and the roadmap for the next release of the platform`)
	var b strings.Builder
	for b.Len() < n {
		for i := 0; i < 40; i++ {
			b.WriteString(words[rng.IntN(len(words))])
			b.WriteByte(' ')
		}
		switch rng.IntN(6) {
		case 0:
			fmt.Fprintf(&b, "Reach Alex Morgan at alex%d@example.org or +44 20 7946 %04d. ", rng.IntN(100), rng.IntN(1000))
		case 1:
			fmt.Fprintf(&b, "Reference %d-%d-%d recorded at 10.0.%d.%d. ", rng.IntN(900)+100, rng.IntN(90)+10, rng.IntN(9000)+1000, rng.IntN(255), rng.IntN(255))
		case 2:
			b.WriteString("The balance was $12,345.67 as of 2024-03-05. ")
		}
		b.WriteString(".\n")
	}
	return b.String()
}

func benchCSV(n int) string {
	rng := rand.New(rand.NewPCG(3, 5))
	var b strings.Builder
	b.WriteString("id,name,email,phone,city,amount,note\n")
	for i := 0; b.Len() < n; i++ {
		fmt.Fprintf(&b, "%d,Customer %d,user%d@example.com,555-%04d,Springfield,%d.%02d,order %d shipped\n", 100000+i, i, i, rng.IntN(10000), rng.IntN(5000), rng.IntN(100), 900000+i)
	}
	return b.String()
}

func benchAll(b *testing.B, text string) {
	dets := Builtin()
	idx() // the shared index is built once per process; keep it out of the timing
	b.SetBytes(int64(len(text)))
	b.ResetTimer()
	start := cpuTime()
	for i := 0; i < b.N; i++ {
		in := classify.Input{Text: text}
		for _, d := range dets {
			d.Find(&in, func(classify.Match) {})
		}
	}
	reportCPU(b, start, len(text))
}

func BenchmarkAllDetectorsProse(b *testing.B) { benchAll(b, benchProse(256<<10)) }
func BenchmarkAllDetectorsCSV(b *testing.B)   { benchAll(b, benchCSV(256<<10)) }
func BenchmarkAllDetectorsMixed(b *testing.B) {
	benchAll(b, benchProse(128<<10)+benchCSV(128<<10))
}

func BenchmarkScanOnly(b *testing.B) {
	text := benchProse(256 << 10)
	b.SetBytes(int64(len(text)))
	start := cpuTime()
	for i := 0; i < b.N; i++ {
		in := classify.Input{Text: text}
		c := contextOf(&in)
		c.hasHits()
	}
	reportCPU(b, start, len(text))
}

func BenchmarkNewScan(b *testing.B) {
	text := benchProse(256 << 10)
	b.SetBytes(int64(len(text)))
	start := cpuTime()
	for i := 0; i < b.N; i++ {
		classify.NewScan(text)
	}
	reportCPU(b, start, len(text))
}

func BenchmarkHitsOnly(b *testing.B) {
	text := benchProse(256 << 10)
	s := classify.NewScan(text)
	m := idx().matcher
	b.SetBytes(int64(len(text)))
	b.ResetTimer()
	start := cpuTime()
	for i := 0; i < b.N; i++ {
		s2 := classify.NewScan(text)
		_ = s
		s2.Hits(m)
	}
	reportCPU(b, start, len(text))
}

// BenchmarkAllDetectorsCells feeds a CSV the way the pipeline does: one Input
// per cell with the column name as the field.
func BenchmarkAllDetectorsCells(b *testing.B) {
	csv := benchCSV(256 << 10)
	lines := strings.Split(strings.TrimSpace(csv), "\n")
	header := strings.Split(lines[0], ",")
	var cells []classify.Input
	for _, l := range lines[1:] {
		for i, v := range strings.Split(l, ",") {
			cells = append(cells, classify.Input{Text: v, Field: header[i], Kind: "cell"})
		}
	}
	dets := Builtin()
	idx()
	b.SetBytes(int64(len(csv)))
	b.ResetTimer()
	start := cpuTime()
	for i := 0; i < b.N; i++ {
		for _, c := range cells {
			in := c
			for _, d := range dets {
				d.Find(&in, func(classify.Match) {})
			}
		}
	}
	reportCPU(b, start, len(csv))
}
