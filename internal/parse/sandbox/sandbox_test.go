//go:build unix

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/parse"
)

// TestMain turns the test binary into the parser child when it is started
// with the child command, exactly as cmd/datactl does in production.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == ChildCommand {
		ChildMain()
	}
	os.Exit(m.Run())
}

func text(env *hookEnv, s string) {
	env.emit(parse.Segment{Kind: parse.KindText, Text: s, Loc: parse.Location{Part: "hook"}})
	env.flush()
}

func init() {
	childHooks["hang"] = func(env *hookEnv, _ string) {
		text(env, "emitted before the hang")
		select {}
	}
	childHooks["hangchild"] = func(env *hookEnv, _ string) {
		cmd := exec.Command("/bin/sleep", "120")
		// explicit descriptors: opening /dev/null for the child would be
		// refused by the write-denying profile
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		if err := cmd.Start(); err != nil {
			text(env, "nochild:"+err.Error())
		} else {
			text(env, "childpid:"+strconv.Itoa(cmd.Process.Pid))
		}
		select {}
	}
	childHooks["crash"] = func(env *hookEnv, _ string) { os.Exit(7) }
	childHooks["crashafter"] = func(env *hookEnv, _ string) {
		text(env, "segment before the crash")
		os.Exit(9)
	}
	childHooks["panic"] = func(env *hookEnv, _ string) { panic("hook panic") }
	childHooks["segv"] = func(env *hookEnv, _ string) { _ = syscall.Kill(os.Getpid(), syscall.SIGSEGV); select {} }
	childHooks["network"] = func(env *hookEnv, addr string) {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			c.Close()
			text(env, "tcp:connected")
		} else {
			text(env, "tcp:failed")
		}
		u, err := net.DialTimeout("udp", addr, time.Second)
		if err == nil {
			u.Close()
			text(env, "udp:connected")
		} else {
			text(env, "udp:failed")
		}
	}
	childHooks["write"] = func(env *hookEnv, dir string) {
		f, err := os.Create(dir + "/child-wrote-this")
		if err != nil {
			text(env, "create:failed")
			return
		}
		_, werr := f.WriteString("x")
		f.Close()
		if werr != nil {
			text(env, "write:failed")
		} else {
			text(env, "write:ok")
		}
	}
	childHooks["env"] = func(env *hookEnv, _ string) { text(env, strings.Join(os.Environ(), "\n")) }
	childHooks["limits"] = func(env *hookEnv, _ string) {
		var out []string
		for name, res := range map[string]int{"cpu": rlimitCPU, "nofile": rlimitNOFILE, "fsize": rlimitFSIZE} {
			var l syscall.Rlimit
			_ = syscall.Getrlimit(res, &l)
			out = append(out, fmt.Sprintf("%s=%d", name, l.Cur))
		}
		text(env, strings.Join(out, " "))
	}
	childHooks["flood"] = func(env *hookEnv, _ string) {
		for i := 0; i < 1000; i++ {
			env.emit(parse.Segment{Kind: parse.KindText, Text: "flood"})
		}
		env.flush()
		time.Sleep(time.Minute)
	}
}

func limits() parse.Limits {
	l := parse.DefaultLimits()
	l.MaxInputBytes = 8 << 20
	l.MaxExtractedBytes = 8 << 20
	return l
}

func run(t *testing.T, cfg Config, name, input string) (parse.Result, []parse.Segment) {
	t.Helper()
	var segs []parse.Segment
	res, err := cfg.Parse(context.Background(), name, strings.NewReader(input), limits(), func(s parse.Segment) error {
		segs = append(segs, s)
		return nil
	})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return res, segs
}

func has(res parse.Result, code string) bool {
	for _, r := range res.Reasons {
		if r.Code == code {
			return true
		}
	}
	return false
}

func alive(pid int) bool { return syscall.Kill(pid, 0) == nil }

func TestParsesLikeInProcess(t *testing.T) {
	input := "name,email\nAda,ada@example.com\nBob,bob@example.com\n"
	res, segs := run(t, Config{}, "people.csv", input)
	var want []parse.Segment
	wres, err := parse.Parse(context.Background(), "people.csv", strings.NewReader(input), limits(), func(s parse.Segment) error {
		want = append(want, s)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != wres.Status || res.MediaType != wres.MediaType || len(segs) != len(want) {
		t.Fatalf("sandboxed %s %s %d segments, in-process %s %s %d", res.Status, res.MediaType, len(segs), wres.Status, wres.MediaType, len(want))
	}
	for i := range segs {
		if segs[i].Text != want[i].Text || segs[i].Field != want[i].Field || segs[i].Record != want[i].Record || segs[i].Loc.Row != want[i].Loc.Row {
			t.Errorf("segment %d differs: %+v vs %+v", i, segs[i], want[i])
		}
	}
	iso := res.Properties["isolation"]
	t.Logf("isolation: %s", iso)
	for _, must := range []string{"rlimit_cpu", "rlimit_nofile", "rlimit_fsize"} {
		if !strings.Contains(iso, must) {
			t.Errorf("isolation %q lacks %s", iso, must)
		}
	}
}

func TestHangingParserIsKilledWithItsGroup(t *testing.T) {
	start := time.Now()
	res, segs := run(t, Config{Timeout: 3 * time.Second}, "hook:hangchild", "x")
	if time.Since(start) > 15*time.Second {
		t.Fatalf("took %s", time.Since(start))
	}
	if !has(res, "parser_timeout") || res.Status != parse.StatusPartial {
		t.Errorf("status %s reasons %v", res.Status, res.Reasons)
	}
	if len(segs) == 0 || !strings.Contains(segs[0].Text, "child") {
		t.Fatalf("partial output lost: %+v", segs)
	}
	pid := int(lastChildPID.Load())
	deadline := time.Now().Add(5 * time.Second)
	for alive(pid) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if alive(pid) {
		t.Errorf("child %d still running", pid)
	}
	if rest, ok := strings.CutPrefix(segs[0].Text, "childpid:"); ok {
		gpid, _ := strconv.Atoi(rest)
		for alive(gpid) && time.Now().Before(deadline.Add(5*time.Second)) {
			time.Sleep(20 * time.Millisecond)
		}
		if alive(gpid) {
			_ = syscall.Kill(gpid, syscall.SIGKILL)
			t.Errorf("grandchild %d survived the group kill", gpid)
		}
	} else {
		t.Logf("no grandchild: %s", segs[0].Text)
	}
	res, _ = run(t, Config{Timeout: 500 * time.Millisecond}, "hook:hang", "x")
	if !has(res, "parser_timeout") {
		t.Errorf("hang: %v", res.Reasons)
	}
}

func TestCrashingChildIsNeverClean(t *testing.T) {
	for _, name := range []string{"hook:crash", "hook:panic", "hook:segv"} {
		res, segs := run(t, Config{}, name, "x")
		if res.Status != parse.StatusCorrupt || !has(res, "parser_crashed") || len(segs) != 0 {
			t.Errorf("%s: status %s reasons %v", name, res.Status, res.Reasons)
		}
	}
	res, segs := run(t, Config{}, "hook:crashafter", "x")
	if res.Status != parse.StatusPartial || !has(res, "parser_crashed") || len(segs) != 1 {
		t.Errorf("crash after output: %s %v %d", res.Status, res.Reasons, len(segs))
	}
}

func TestMisbehavingChildIsKilled(t *testing.T) {
	var n int
	lim := limits()
	lim.MaxSegments = 10
	start := time.Now()
	res, err := Config{}.Parse(context.Background(), "hook:flood", strings.NewReader("x"), lim, func(parse.Segment) error { n++; return nil })
	if err != nil || !has(res, "parser_crashed") || res.Status != parse.StatusPartial || n != 10 || time.Since(start) > 10*time.Second {
		t.Errorf("err %v status %s reasons %v n %d after %s", err, res.Status, res.Reasons, n, time.Since(start))
	}
}

func TestChildHasNoNetwork(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
			accepted <- struct{}{}
		}
	}()
	res, segs := run(t, Config{}, "hook:network:"+ln.Addr().String(), "x")
	iso := res.Properties["isolation"]
	var got []string
	for _, s := range segs {
		got = append(got, s.Text)
	}
	t.Logf("isolation %q results %v", iso, got)
	if !strings.Contains(iso, "verified_network_denied") {
		t.Fatalf("this machine did not give the child a network-denying sandbox (isolation %q): the sandbox prerequisite is missing", iso)
	}
	select {
	case <-accepted:
		t.Error("the child connected to the listener")
	case <-time.After(300 * time.Millisecond):
	}
	if len(got) < 1 || got[0] != "tcp:failed" {
		t.Errorf("tcp attempt: %v", got)
	}
}

func TestChildCannotWriteFiles(t *testing.T) {
	dir := t.TempDir()
	res, segs := run(t, Config{}, "hook:write:"+dir, "x")
	if _, err := os.Stat(dir + "/child-wrote-this"); err == nil {
		if info, _ := os.Stat(dir + "/child-wrote-this"); info.Size() > 0 {
			t.Errorf("the child wrote data (%s)", res.Properties["isolation"])
		}
	}
	if len(segs) != 1 || segs[0].Text == "write:ok" {
		t.Errorf("write attempt: %+v (isolation %s)", segs, res.Properties["isolation"])
	}
}

func TestChildEnvironmentAndLimits(t *testing.T) {
	t.Setenv("DATACTL_TEST_SECRET", "must-not-reach-child")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "must-not-reach-child")
	_, segs := run(t, Config{}, "hook:env", "x")
	if len(segs) != 1 || strings.Contains(segs[0].Text, "must-not-reach-child") || strings.Contains(segs[0].Text, "HOME=") || strings.Contains(segs[0].Text, "PATH=") {
		t.Errorf("environment leaked: %q", segs[0].Text)
	}
	_, segs = run(t, Config{Timeout: 30 * time.Second}, "hook:limits", "x")
	if len(segs) != 1 || !strings.Contains(segs[0].Text, "fsize=0") || !strings.Contains(segs[0].Text, "nofile=64") || !strings.Contains(segs[0].Text, "cpu=35") {
		t.Errorf("limits: %q", segs[0].Text)
	}
}

func TestSinkStopAndError(t *testing.T) {
	input := strings.Repeat("line of text\n", 100000)
	res, err := Config{}.Parse(context.Background(), "big.txt", strings.NewReader(input), limits(), func(parse.Segment) error { return parse.ErrStop })
	if err != nil || res.Status != parse.StatusPartial || !has(res, "sink_stopped") {
		t.Errorf("stop: %v %s %v", err, res.Status, res.Reasons)
	}
	boom := errors.New("boom")
	res, err = Config{}.Parse(context.Background(), "big.txt", strings.NewReader(input), limits(), func(parse.Segment) error { return boom })
	if !errors.Is(err, boom) || res.Status == parse.StatusComplete {
		t.Errorf("error: %v %s", err, res.Status)
	}
}

func TestContextCancelKillsChild(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(300 * time.Millisecond); cancel() }()
	res, err := Config{}.Parse(ctx, "hook:hang", strings.NewReader("x"), limits(), func(parse.Segment) error { return nil })
	if !errors.Is(err, context.Canceled) || res.Status == parse.StatusComplete {
		t.Errorf("err %v status %s", err, res.Status)
	}
}

func TestInvalidLimits(t *testing.T) {
	if _, err := Parse(context.Background(), "x", strings.NewReader("x"), parse.Limits{}, nil); err == nil {
		t.Error("invalid limits accepted")
	}
}
