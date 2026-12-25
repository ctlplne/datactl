package mcp_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/mcp"
)

// The test binary doubles as a stdio MCP server when MCP_TEST_SERVER is set,
// so the launcher is tested against a real child process.
func TestMain(m *testing.M) {
	if os.Getenv("MCP_TEST_SERVER") == "1" {
		s := mcp.NewServer(mcp.Implementation{Name: "child", Version: "1"}, nil)
		_ = mcp.AddTool(s, mcp.Tool{Name: "env"}, func(ctx context.Context, r *mcp.Request, in struct{}) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{mcp.TextContent(strings.Join(os.Environ(), "\n"))}}, nil, nil
		})
		_ = mcp.AddTool(s, mcp.Tool{Name: "argv"}, func(ctx context.Context, r *mcp.Request, in struct{}) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{mcp.TextContent(strings.Join(os.Args[1:], "|"))}}, nil, nil
		})
		_ = mcp.AddTool(s, mcp.Tool{Name: "slow"}, func(ctx context.Context, r *mcp.Request, in struct{}) (*mcp.CallToolResult, any, error) {
			<-ctx.Done()
			return nil, nil, ctx.Err()
		})
		mcp.ServeStdio(context.Background(), s, os.Stdin, os.Stdout, mcp.Limits{}, nil)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func launcher(t *testing.T, mod func(*mcp.LaunchConfig)) mcp.LaunchConfig {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	c := mcp.LaunchConfig{Path: exe, Args: []string{"-test.run=^$", "a b", "$(touch pwned)", ";ls"}, Env: []string{"MCP_TEST_SERVER=1"}, GracePeriod: 2 * time.Second}
	if mod != nil {
		mod(&c)
	}
	return c
}

func TestStdioLaunchedChildAllRevisions(t *testing.T) {
	t.Setenv("DATACTL_PARENT_SECRET", "must-not-leak")
	for _, rev := range []mcp.Revision{mcp.Rev20241105, mcp.Rev20250326, mcp.Rev20250618, mcp.Rev20251125, mcp.Rev20260728} {
		t.Run(string(rev), func(t *testing.T) {
			cs := connect(t, launcher(t, nil), rev)
			if cs.Revision() != rev {
				t.Fatalf("revision %s", cs.Revision())
			}
			res, err := cs.CallTool(context.Background(), "env", nil)
			if err != nil {
				t.Fatal(err)
			}
			env := res.Content[0].Text
			if strings.Contains(env, "must-not-leak") || strings.Contains(env, "DATACTL_PARENT_SECRET") {
				t.Fatal("the parent environment leaked into the child")
			}
			if !strings.Contains(env, "MCP_TEST_SERVER=1") {
				t.Fatalf("explicit environment missing: %q", env)
			}
			// no shell: metacharacters arrive as plain arguments
			res, err = cs.CallTool(context.Background(), "argv", nil)
			if err != nil || !strings.Contains(res.Content[0].Text, "a b|$(touch pwned)|;ls") {
				t.Fatalf("argv: %+v %v", res, err)
			}
		})
	}
}

func TestStdioInheritEnvIsExplicit(t *testing.T) {
	t.Setenv("DATACTL_INHERIT_ME", "visible")
	cs := connect(t, launcher(t, func(c *mcp.LaunchConfig) { c.InheritEnv = []string{"DATACTL_INHERIT_ME"} }), mcp.Rev20251125)
	res, err := cs.CallTool(context.Background(), "env", nil)
	if err != nil || !strings.Contains(res.Content[0].Text, "DATACTL_INHERIT_ME=visible") {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestStdioLauncherRefusals(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain.txt")
	if err := os.WriteFile(plain, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := map[string]mcp.LaunchConfig{
		"relative path":    {Path: "server"},
		"bare name":        {Path: "sh"},
		"dotdot":           {Path: dir + "/../" + filepath.Base(dir) + "/x"},
		"missing":          {Path: filepath.Join(dir, "nope")},
		"directory":        {Path: dir},
		"not executable":   {Path: plain},
		"nul in arg":       {Path: "/bin/sh", Args: []string{"a\x00b"}},
		"loader env":       {Path: "/bin/sh", Env: []string{"LD_PRELOAD=/tmp/x.so"}},
		"dyld env":         {Path: "/bin/sh", Env: []string{"DYLD_INSERT_LIBRARIES=/tmp/x"}},
		"loader inherit":   {Path: "/bin/sh", InheritEnv: []string{"LD_LIBRARY_PATH"}},
		"malformed env":    {Path: "/bin/sh", Env: []string{"NOEQUALS"}},
		"relative workdir": {Path: "/bin/sh", Dir: "rel"},
	}
	for name, c := range cases {
		if _, err := c.Connect(context.Background()); !errors.Is(err, mcp.ErrLaunch) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestStdioCloseTerminatesChild(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("signals")
	}
	conn, err := launcher(t, nil).Connect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = conn.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("Close did not return")
	}
	if _, err := conn.Recv(context.Background()); !errors.Is(err, io.EOF) {
		t.Fatalf("Recv after close: %v", err)
	}
}

// Transport adapter for an in-process stdio pair.
type pairTransport struct {
	in  io.Reader
	out io.Writer
}

func (p pairTransport) Connect(ctx context.Context) (mcp.Conn, error) {
	return mcp.NewStdioConn(p.in, p.out, mcp.Limits{}, nil), nil
}

func TestStdioFraming(t *testing.T) {
	var out bytes.Buffer
	c := mcp.NewStdioConn(strings.NewReader(strings.Join([]string{
		``,
		`{"jsonrpc":"2.0","id":1,"method":"ping"}`,
		`not json`,
		`{"jsonrpc":"2.0","method":"` + strings.Repeat("x", 300) + `"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
	}, "\n")+"\n"), &out, mcp.Limits{MaxMessageBytes: 200}, nil)
	ctx := context.Background()
	var kinds []string
	for {
		m, err := c.Recv(ctx)
		if errors.Is(err, io.EOF) {
			break
		}
		switch {
		case errors.Is(err, mcp.ErrBadFrame) && errors.Is(err, mcp.ErrTooLarge):
			kinds = append(kinds, "toolarge")
		case errors.Is(err, mcp.ErrBadFrame):
			kinds = append(kinds, "bad")
		case err != nil:
			t.Fatal(err)
		default:
			kinds = append(kinds, m.ID.String())
		}
	}
	if strings.Join(kinds, ",") != "1,bad,toolarge,2" {
		t.Fatalf("frames: %v", kinds)
	}
	// Send compacts messages that contain raw newlines
	pretty := raw(t, "{\n \"jsonrpc\": \"2.0\",\n \"method\": \"m\"\n}")
	if err := c.Send(ctx, pretty); err != nil {
		t.Fatal(err)
	}
	if bytes.Count(out.Bytes(), []byte("\n")) != 1 || !bytes.HasSuffix(out.Bytes(), []byte("\n")) {
		t.Fatalf("output must be exactly one line: %q", out.String())
	}
}

func TestStdioInProcessPairWithConcurrency(t *testing.T) {
	s := newTestServer(t, nil)
	cr, sw := io.Pipe()
	sr, cw := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); mcp.ServeStdio(ctx, s, sr, sw, mcp.Limits{}, nil) }()
	cs := connect(t, pairTransport{cr, cw}, mcp.Rev20251125)
	var cwg sync.WaitGroup
	for i := 0; i < 20; i++ {
		cwg.Add(1)
		go func() {
			defer cwg.Done()
			if res, err := cs.CallTool(ctx, "echo", map[string]any{"text": "z"}); err != nil || res.IsError {
				t.Errorf("%v %v", res, err)
			}
		}()
	}
	cwg.Wait()
	_ = cs.Close()
	_ = cw.Close()
	cancel()
	wg.Wait()
}
