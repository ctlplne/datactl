package estate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Proc is a process the estate started. Down stops only these, by pid, after
// checking that the pid still runs the command line that was recorded.
type Proc struct {
	Name    string    `json:"name"`
	Kind    string    `json:"kind"` // service, postgres, minio
	PID     int       `json:"pid"`
	Marker  string    `json:"marker"` // text that must appear on the command line
	DataDir string    `json:"data_dir,omitempty"`
	Port    int       `json:"port,omitempty"`
	Log     string    `json:"log,omitempty"`
	Started time.Time `json:"started"`
}

type registry struct {
	mu    sync.Mutex
	path  string
	Procs map[string]Proc `json:"procs"`
}

func loadRegistry(path string) (*registry, error) {
	r := &registry{path: path, Procs: map[string]Proc{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, r); err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if r.Procs == nil {
		r.Procs = map[string]Proc{}
	}
	return r, nil
}

func (r *registry) save() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, _ := json.MarshalIndent(r, "", "  ")
	return writeAtomic(r.path, append(b, '\n'))
}

func (r *registry) set(p Proc) error {
	r.mu.Lock()
	r.Procs[p.Name] = p
	r.mu.Unlock()
	return r.save()
}

func (r *registry) del(name string) error {
	r.mu.Lock()
	delete(r.Procs, name)
	r.mu.Unlock()
	return r.save()
}

func writeAtomic(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

// commandOf returns the full command line of a pid, or "" when it is gone.
func commandOf(ctx context.Context, pid int) string {
	out, err := exec.CommandContext(ctx, "ps", "-ww", "-o", "command=", "-p", strconv.Itoa(pid)).Output() //nolint:gosec // ps with a numeric pid
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// ours reports whether the pid is alive and still runs what we recorded.
func (p Proc) ours(ctx context.Context) bool {
	if !pidAlive(p.PID) {
		return false
	}
	return strings.Contains(commandOf(ctx, p.PID), p.Marker)
}

// stopPID sends SIGTERM and waits; SIGKILL only after the grace period and
// only when the pid still carries the recorded marker.
func (p Proc) stopPID(ctx context.Context, grace time.Duration) error {
	if !p.ours(ctx) {
		return nil
	}
	_ = syscall.Kill(p.PID, syscall.SIGTERM)
	deadline := time.Now().Add(grace)
	for time.Now().Before(deadline) {
		if !pidAlive(p.PID) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	if p.ours(ctx) {
		_ = syscall.Kill(p.PID, syscall.SIGKILL)
	}
	return nil
}

func portFree(port int) bool {
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

func waitTCP(ctx context.Context, port int, d time.Duration) error {
	deadline := time.Now().Add(d)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	for {
		c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("port %d did not open within %s", port, d)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// startDetached starts a child in its own session with output going to a log
// file. The child outlives this process.
func startDetached(exe string, args []string, env []string, logPath string) (int, error) {
	lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	defer func() { _ = lf.Close() }()
	cmd := exec.Command(exe, args...) //nolint:gosec // the lab binary or minio chosen by the operator
	cmd.Env = append(cleanEnv(), env...)
	cmd.Stdout, cmd.Stderr = lf, lf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	pid := cmd.Process.Pid
	go func() { _ = cmd.Wait() }() // reap it if it exits while we are still running
	return pid, nil
}

// cleanEnv drops variables that would point a child at someone else's database
// or object store.
func cleanEnv() []string {
	var out []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(k, "PG") || strings.HasPrefix(k, "MINIO_") || strings.HasPrefix(k, "MC_") || strings.HasPrefix(k, "AWS_") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func mustAbs(p string) string {
	a, err := filepath.Abs(p)
	if err != nil {
		return p
	}
	return a
}
