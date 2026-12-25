package mcp_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/mcp"
)

type echoIn struct {
	Text string `json:"text" jsonschema:"text to echo"`
	N    int    `json:"n,omitempty"`
}

type echoOut struct {
	Echo string `json:"echo"`
	Len  int    `json:"len"`
}

func newTestServer(t testing.TB, opts *mcp.ServerOptions) *mcp.Server {
	t.Helper()
	s := mcp.NewServer(mcp.Implementation{Name: "testsrv", Version: "1.0"}, opts)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(mcp.AddTool(s, mcp.Tool{Name: "echo", Description: "echo text"}, func(ctx context.Context, r *mcp.Request, in echoIn) (*mcp.CallToolResult, echoOut, error) {
		return nil, echoOut{Echo: in.Text, Len: len(in.Text)}, nil
	}))
	must(mcp.AddTool(s, mcp.Tool{Name: "fail"}, func(ctx context.Context, r *mcp.Request, in struct{}) (*mcp.CallToolResult, any, error) {
		return nil, nil, errors.New("boom")
	}))
	must(mcp.AddTool(s, mcp.Tool{Name: "progress"}, func(ctx context.Context, r *mcp.Request, in struct{}) (*mcp.CallToolResult, any, error) {
		total := 3.0
		for i := 1; i <= 3; i++ {
			_ = r.Progress(ctx, float64(i), &total, "step")
		}
		return &mcp.CallToolResult{Content: []mcp.Content{mcp.TextContent("done")}}, nil, nil
	}))
	for _, n := range []string{"t1", "t2", "t3", "t4", "t5"} {
		must(mcp.AddTool(s, mcp.Tool{Name: n}, func(ctx context.Context, r *mcp.Request, in struct{}) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{mcp.TextContent("ok")}}, nil, nil
		}))
	}
	s.AddResource(mcp.Resource{URI: "mem://hello", Name: "hello", MIMEType: "text/plain"}, func(ctx context.Context, r *mcp.Request, uri string) (*mcp.ReadResourceResult, error) {
		txt := "hello world"
		return &mcp.ReadResourceResult{Contents: []mcp.ResourceContents{{URI: uri, MIMEType: "text/plain", Text: &txt}}}, nil
	})
	must(s.AddResourceTemplate(mcp.ResourceTemplate{URITemplate: "mem://users/{id}", Name: "user"}, func(ctx context.Context, r *mcp.Request, uri string) (*mcp.ReadResourceResult, error) {
		txt := "user for " + uri
		return &mcp.ReadResourceResult{Contents: []mcp.ResourceContents{{URI: uri, Text: &txt}}}, nil
	}))
	s.AddPrompt(mcp.Prompt{Name: "greet", Arguments: []mcp.PromptArgument{{Name: "who", Required: true}}}, func(ctx context.Context, r *mcp.Request, args map[string]string) (*mcp.GetPromptResult, error) {
		return &mcp.GetPromptResult{Messages: []mcp.PromptMessage{{Role: "user", Content: mcp.TextContent("hi " + args["who"])}}}, nil
	})
	return s
}

// slowProbe reports when a "slow" tool call starts and when its context ends.
type slowProbe struct{ started, cancelled chan struct{} }

// addSlow registers a tool that blocks until its context is cancelled.
func addSlow(t testing.TB, s *mcp.Server) *slowProbe {
	t.Helper()
	p := &slowProbe{started: make(chan struct{}, 4), cancelled: make(chan struct{}, 4)}
	err := mcp.AddTool(s, mcp.Tool{Name: "slow"}, func(ctx context.Context, r *mcp.Request, in struct{}) (*mcp.CallToolResult, any, error) {
		p.started <- struct{}{}
		<-ctx.Done()
		p.cancelled <- struct{}{}
		return nil, nil, ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

type httpEnv struct {
	srv *mcp.StreamableServer
	ts  *httptest.Server
	rt  http.RoundTripper
}

func startHTTP(t testing.TB, h mcp.Handler, o mcp.StreamableServerOptions) *httpEnv {
	t.Helper()
	srv := mcp.NewStreamableServer(h, o)
	ts := httptest.NewServer(srv)
	t.Cleanup(func() { ts.Close(); srv.Close() })
	return &httpEnv{srv: srv, ts: ts, rt: ts.Client().Transport}
}

func (e *httpEnv) transport(t testing.TB, mod func(*mcp.StreamableClientOptions)) *mcp.StreamableClient {
	t.Helper()
	o := mcp.StreamableClientOptions{URL: e.ts.URL, RoundTripper: e.rt, Sleep: func(ctx context.Context, d time.Duration) error { return ctx.Err() }}
	if mod != nil {
		mod(&o)
	}
	c, err := mcp.NewStreamableClient(o)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func connect(t testing.TB, tr mcp.Transport, revs ...mcp.Revision) *mcp.ClientSession {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c := mcp.NewClient(mcp.ClientOptions{Info: mcp.Implementation{Name: "testcli", Version: "1"}, Revisions: revs, RequestTimeout: 20 * time.Second})
	cs, err := c.Connect(ctx, tr)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func raw(t testing.TB, s string) *mcp.Message {
	t.Helper()
	m, err := mcp.Parse([]byte(s), mcp.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	return m
}
