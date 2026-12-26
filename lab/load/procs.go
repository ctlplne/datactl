package load

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Memory and processor time of the product's processes are sampled from the
// operating system. A role is a process and everything it started, without the
// trees of other roles: the server has the database and the parsers below it.

type proc struct {
	pid, ppid int
	cpu       float64 // seconds, with those of children that ended (Linux only)
	rss       int64   // bytes; proportional set size on Linux, so shared pages count once
}

type sample struct {
	at  time.Time
	mem map[string]int64
	cpu map[string]float64
}

type sampler struct {
	mu      sync.Mutex
	roots   map[string]func() int // role to the process, asked anew because programs restart
	samples []sample
	stop    context.CancelFunc
	done    chan struct{}
}

const sampleEvery = 500 * time.Millisecond

func startSampler(ctx context.Context) *sampler {
	ctx, stop := context.WithCancel(ctx)
	s := &sampler{roots: map[string]func() int{}, stop: stop, done: make(chan struct{})}
	go func() {
		defer close(s.done)
		t := time.NewTicker(sampleEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.take(ctx)
			}
		}
	}()
	return s
}

func (s *sampler) watch(role string, pid func() int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.roots[role] = pid
}

func (s *sampler) close() { s.stop(); <-s.done }

func (s *sampler) take(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	roots := map[int]string{}
	for role, pid := range s.roots {
		if p := pid(); p > 0 {
			roots[p] = role
		}
	}
	if len(roots) == 0 {
		return
	}
	list := processes(ctx)
	children := map[int][]int{}
	byPID := map[int]proc{}
	for _, p := range list {
		byPID[p.pid] = p
		children[p.ppid] = append(children[p.ppid], p.pid)
	}
	x := sample{at: time.Now(), mem: map[string]int64{}, cpu: map[string]float64{}}
	for root, role := range roots {
		queue := []int{root}
		for len(queue) > 0 {
			pid := queue[0]
			queue = queue[1:]
			p, ok := byPID[pid]
			if !ok {
				continue
			}
			x.mem[role] += memoryOf(p)
			x.cpu[role] += p.cpu
			for _, c := range children[pid] {
				if _, other := roots[c]; !other {
					queue = append(queue, c)
				}
			}
		}
	}
	s.samples = append(s.samples, x)
}

// Usage is what one role used in a span of time.
type Usage struct {
	Samples     int     `json:"samples"`
	PeakBytes   int64   `json:"peak_bytes"`
	SteadyBytes int64   `json:"steady_bytes"` // median of the samples
	CPUSeconds  float64 `json:"cpu_seconds"`
}

// span returns the usage of every role between two times.
func (s *sampler) span(from, to time.Time) map[string]Usage {
	s.mu.Lock()
	defer s.mu.Unlock()
	mem := map[string][]int64{}
	first, last := map[string]float64{}, map[string]float64{}
	prev := map[string]float64{}
	sum := map[string]float64{}
	for _, x := range s.samples {
		for role, c := range x.cpu {
			if x.at.Before(from) {
				prev[role] = c
				continue
			}
			if x.at.After(to) {
				continue
			}
			mem[role] = append(mem[role], x.mem[role])
			if _, ok := first[role]; !ok {
				if p, seen := prev[role]; seen {
					first[role] = p
				} else {
					first[role] = c
				}
				last[role] = first[role]
			}
			// A process that ends takes its time from a tree until its parent
			// collects it, and a restart begins at zero. Only what grows counts.
			if d := c - last[role]; d > 0 {
				sum[role] += d
				last[role] = c
			} else if c < last[role]/2 {
				last[role] = c
			}
		}
	}
	out := map[string]Usage{}
	for role, m := range mem {
		slices.Sort(m)
		out[role] = Usage{Samples: len(m), PeakBytes: m[len(m)-1], SteadyBytes: m[len(m)/2], CPUSeconds: round(sum[role])}
	}
	return out
}

// memoryOf reads the proportional set size where the kernel gives it.
func memoryOf(p proc) int64 {
	if runtime.GOOS != "linux" {
		return p.rss
	}
	b, err := os.ReadFile("/proc/" + strconv.Itoa(p.pid) + "/smaps_rollup")
	if err != nil {
		return p.rss
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if rest, ok := strings.CutPrefix(line, "Pss:"); ok {
			n, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimSpace(rest), " kB"), 10, 64)
			if err == nil {
				return n * 1024
			}
		}
	}
	return p.rss
}

func processes(ctx context.Context) []proc {
	if runtime.GOOS == "linux" {
		return linuxProcesses()
	}
	out, err := exec.CommandContext(ctx, "ps", "-axo", "pid=,ppid=,rss=,cputime=").Output()
	if err != nil {
		return nil
	}
	var list []proc
	for line := range strings.SplitSeq(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) != 4 {
			continue
		}
		pid, _ := strconv.Atoi(f[0])
		ppid, _ := strconv.Atoi(f[1])
		rss, _ := strconv.ParseInt(f[2], 10, 64)
		list = append(list, proc{pid: pid, ppid: ppid, rss: rss * 1024, cpu: cpuTime(f[3])})
	}
	return list
}

// cpuTime reads the form of ps: [[dd-]hh:]mm:ss.ss.
func cpuTime(s string) float64 {
	var days float64
	if d, rest, ok := strings.Cut(s, "-"); ok {
		days, _ = strconv.ParseFloat(d, 64)
		s = rest
	}
	var total float64
	for part := range strings.SplitSeq(s, ":") {
		v, _ := strconv.ParseFloat(part, 64)
		total = total*60 + v
	}
	return days*86400 + total
}

func linuxProcesses() []proc {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	// Fields 14 to 17 of stat are in ticks of a hundredth of a second on every
	// system that Linux runs on in practice.
	const ticks = 100.0
	var list []proc
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		s := string(b)
		i := strings.LastIndexByte(s, ')')
		if i < 0 {
			continue
		}
		f := strings.Fields(s[i+1:]) // state is field 3
		if len(f) < 22 {
			continue
		}
		n := func(field int) float64 {
			v, _ := strconv.ParseFloat(f[field-3], 64)
			return v
		}
		list = append(list, proc{pid: pid, ppid: int(n(4)), cpu: (n(14) + n(15) + n(16) + n(17)) / ticks, rss: int64(n(24)) * int64(os.Getpagesize())})
	}
	return list
}
