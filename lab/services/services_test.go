package services

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func buildLab(t *testing.T) string {
	t.Helper()
	exe := filepath.Join(t.TempDir(), "datactl-lab")
	if out, err := exec.Command("go", "build", "-o", exe, "github.com/ctlplne/datactl/cmd/datactl-lab").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return exe
}

func freePort(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestEveryCommandHasHelp(t *testing.T) {
	exe := buildLab(t)
	for _, c := range Commands() {
		var stderr bytes.Buffer
		cmd := exec.Command(exe, append(strings.Fields(c.Name), "--help")...)
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("%s --help: %v", c.Name, err)
		}
		if !strings.Contains(stderr.String(), "Usage: datactl-lab "+c.Name) {
			t.Fatalf("%s --help lacks usage text:\n%s", c.Name, stderr.String())
		}
	}
}

func TestReceiverShutsDownOnSIGTERMWithJSONLogsAndNoPayloads(t *testing.T) {
	exe := buildLab(t)
	dir := t.TempDir()
	app, ctl := freePort(t), freePort(t)
	cmd := exec.Command(exe, "service", "receiver", "--capture", filepath.Join(dir, "cap"),
		"--listen", fmt.Sprintf("approved=127.0.0.1:%d", app), "--control", fmt.Sprintf("127.0.0.1:%d", ctl))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	deadline := time.Now().Add(10 * time.Second)
	for {
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", app))
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("receiver did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	resp, err := http.Post(fmt.Sprintf("http://127.0.0.1:%d/x?token=SECRET-IN-URL", app), "text/plain", strings.NewReader("SECRET-PAYLOAD-4111"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	_ = cmd.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-exited:
		if err != nil {
			t.Fatalf("exit after SIGTERM: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("receiver did not stop on SIGTERM")
	}
	sc := bufio.NewScanner(&stderr)
	lines := 0
	for sc.Scan() {
		var v map[string]any
		if err := json.Unmarshal(sc.Bytes(), &v); err != nil {
			t.Fatalf("log line is not JSON: %q", sc.Text())
		}
		lines++
	}
	if lines == 0 || strings.Contains(stderr.String(), "SECRET") {
		t.Fatalf("logs: %d lines, payload or query leaked: %s", lines, stderr.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "cap", "index.jsonl")); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyCommandExitStatus(t *testing.T) {
	exe := buildLab(t)
	dir := t.TempDir()
	cap := filepath.Join(dir, "cap")
	if err := os.MkdirAll(cap, 0o750); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(cap, "00000001.body"), []byte("hello leaked-value-123 world"), 0o640)
	_ = os.WriteFile(filepath.Join(cap, "index.jsonl"), []byte(`{"seq":1,"listener":"unapproved","protocol":"http","body_file":"00000001.body","complete":true}`+"\n"), 0o640)
	run := func(expect string) (string, error) {
		f := filepath.Join(dir, "expect.json")
		_ = os.WriteFile(f, []byte(expect), 0o640)
		out, err := exec.Command(exe, "verify", "receiver", "--capture", cap, "--expect", f).Output()
		return string(out), err
	}
	out, err := run(`{"expectations":[{"id":"x","forbid":["leaked-value-123"]}]}`)
	if err == nil || !strings.Contains(out, `"pass": false`) {
		t.Fatalf("a leak must exit non-zero with a verdict: %v %s", err, out)
	}
	out, err = run(`{"expectations":[{"id":"x","forbid":["other-value-999"],"require":["hello"]}]}`)
	if err != nil || !strings.Contains(out, `"pass": true`) {
		t.Fatalf("%v %s", err, out)
	}
}
