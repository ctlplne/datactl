//go:build unix

package sandbox

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ctlplne/datactl/internal/parse"
)

// childHooks lets tests replace parsing inside the child, for example to hang,
// crash or try the network. It is empty in every real binary: only test files
// register hooks, and a hook runs only when the name starts with "hook:".
var childHooks = map[string]func(env *hookEnv, arg string){}

type hookEnv struct {
	emit   func(parse.Segment)
	flush  func()
	limits parse.Limits
}

func envInt(name string, def int64) int64 {
	if v, err := strconv.ParseInt(os.Getenv(name), 10, 64); err == nil && v > 0 {
		return v
	}
	return def
}

// ChildMain is the entry point of the parser child. cmd/datactl calls it when
// its first argument is ChildCommand. It never returns.
func ChildMain() {
	code := 0
	defer func() { os.Exit(code) }()
	defer func() {
		if p := recover(); p != nil {
			code = 2 // the parent reports the missing result; nothing about the panic is printed
		}
	}()
	code = runChild()
}

func runChild() int {
	mem := envInt("DATACTL_PARSE_MEM", defaultMemory)
	cpu := envInt("DATACTL_PARSE_CPU", 600)
	debug.SetMemoryLimit(mem * 3 / 4)
	tokens := applyLimits(mem, cpu)
	tokens = append(tokens, applyKernelSandbox()...)
	if os.Getenv("DATACTL_PARSE_WRAPPER") == "sandbox-exec" {
		tokens = append(tokens, "sandbox_exec")
	}
	tokens = append(tokens, verifyIsolation()...)
	isolation := strings.Join(tokens, ",")

	out := bufio.NewWriterSize(os.Stdout, 64<<10)
	var wmu sync.Mutex
	write := func(typ byte, payload []byte) error {
		wmu.Lock()
		defer wmu.Unlock()
		return writeFrame(out, typ, payload)
	}
	flush := func() {
		wmu.Lock()
		defer wmu.Unlock()
		_ = out.Flush()
	}
	if write(frameIsolation, []byte(isolation)) != nil {
		return 3
	}
	flush()
	stop := make(chan struct{})
	go func() { // buffered segments must survive a kill, so flush on a timer
		t := time.NewTicker(20 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				flush()
			case <-stop:
				return
			}
		}
	}()
	defer close(stop)

	in := bufio.NewReaderSize(os.Stdin, 64<<10)
	if os.Getenv(sharedEnv) != "" {
		return serve(in, write, flush, isolation)
	}
	typ, payload, err := readFrame(in, 1<<20)
	if err != nil || typ != frameConfig {
		return 4
	}
	var cfg childConfig
	if json.Unmarshal(payload, &cfg) != nil || cfg.Limits.Validate() != nil {
		return 4
	}
	if res, handled := runHook(cfg, write, flush); handled {
		b, _ := json.Marshal(res)
		_ = write(frameResult, b)
		flush()
		return 0
	}
	res, err := parse.ParseWith(context.Background(), cfg.Name, in, cfg.Limits, parse.Options{}, func(s parse.Segment) error {
		b, _ := json.Marshal(toWire(s))
		return write(frameSegment, b)
	})
	if err != nil {
		return 5
	}
	if res.Properties == nil {
		res.Properties = map[string]string{}
	}
	res.Properties["isolation"] = isolation
	b, _ := json.Marshal(res)
	if write(frameResult, b) != nil {
		return 3
	}
	flush()
	return 0
}

// runHook lets a test stand in for the parsers. No real binary registers a
// hook.
func runHook(cfg childConfig, write func(byte, []byte) error, flush func()) (parse.Result, bool) {
	rest, ok := strings.CutPrefix(cfg.Name, "hook:")
	if !ok {
		return parse.Result{}, false
	}
	name, arg, _ := strings.Cut(rest, ":")
	h, ok := childHooks[name]
	if !ok {
		return parse.Result{}, false
	}
	emit := func(s parse.Segment) {
		b, _ := json.Marshal(toWire(s))
		_ = write(frameSegment, b)
	}
	h(&hookEnv{emit: emit, flush: flush, limits: cfg.Limits}, arg)
	return parse.Result{Status: parse.StatusComplete, Properties: map[string]string{}}, true
}

// applyLimits sets resource limits before any input is read and returns the
// names of those that took effect.
func applyLimits(mem, cpu int64) []string {
	var tokens []string
	set := func(name string, res int, soft, hard uint64) {
		if setRlimit(res, soft, hard) == nil {
			tokens = append(tokens, name)
		}
	}
	set("rlimit_cpu", rlimitCPU, uint64(cpu), uint64(cpu)+5)
	set("rlimit_nofile", rlimitNOFILE, 64, 64)
	set("rlimit_fsize", rlimitFSIZE, 0, 0)
	set("rlimit_core", rlimitCORE, 0, 0)
	tokens = append(tokens, "gomemlimit")
	tokens = append(tokens, applyMemoryRlimit(mem)...)
	return tokens
}

// verifyIsolation tries what the sandbox must forbid. A refusal because of a
// permission error is evidence; any other failure proves nothing and is not
// reported. Nothing is written and no packet leaves the machine: the UDP
// "connect" only selects a route, and /dev/null is opened for writing only.
func verifyIsolation() []string {
	var tokens []string
	denied := func(err error) bool {
		return errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES)
	}
	conn, err := net.DialTimeout("udp", "192.0.2.1:9", 200*time.Millisecond)
	if conn != nil {
		_ = conn.Close()
	}
	if err != nil && denied(err) {
		tokens = append(tokens, "verified_network_denied")
	}
	f, err := os.OpenFile("/dev/null", os.O_WRONLY, 0)
	if f != nil {
		_ = f.Close()
	}
	if err != nil && denied(err) {
		tokens = append(tokens, "verified_write_denied")
	}
	f, err = os.Open("/etc/hosts")
	if f != nil {
		_ = f.Close()
	}
	if err != nil && denied(err) {
		tokens = append(tokens, "verified_read_denied")
	}
	return tokens
}

var _ = fmt.Sprintf
var _ io.Reader
