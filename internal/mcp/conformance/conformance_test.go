package conformance

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/mcp"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

var streamableRevs = []mcp.Revision{mcp.Rev20250326, mcp.Rev20250618, mcp.Rev20251125, mcp.Rev20260728}

func ctx(t testing.TB) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return c
}

// ---- what the SDK client sees ----

func sdkExercise(t *testing.T, c context.Context, cs *sdk.ClientSession, rev mcp.Revision) {
	t.Helper()
	var names []string
	for tool, err := range cs.Tools(c, nil) { // paginated: page size is 2
		if err != nil {
			t.Fatalf("list tools: %v", err)
		}
		names = append(names, tool.Name)
	}
	if len(names) < 5 {
		t.Fatalf("tools across pages: %v", names)
	}
	res, err := cs.CallTool(c, &sdk.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "hello"}})
	if err != nil || res.IsError {
		t.Fatalf("echo: %+v %v", res, err)
	}
	if rev >= mcp.Rev20250618 {
		b, _ := json.Marshal(res.StructuredContent)
		if !strings.Contains(string(b), `"echo":"hello"`) || !strings.Contains(string(b), `"len":5`) {
			t.Fatalf("structured content: %s", b)
		}
	}
	rr, err := cs.ReadResource(c, &sdk.ReadResourceParams{URI: "mem://doc"})
	if err != nil || len(rr.Contents) != 1 || rr.Contents[0].Text != "document body" {
		t.Fatalf("resource: %+v %v", rr, err)
	}
	pr, err := cs.GetPrompt(c, &sdk.GetPromptParams{Name: "greet", Arguments: map[string]string{"who": "ann"}})
	if err != nil || len(pr.Messages) != 1 {
		t.Fatalf("prompt: %+v %v", pr, err)
	}
	if tc, ok := pr.Messages[0].Content.(*sdk.TextContent); !ok || tc.Text != "hello ann" {
		t.Fatalf("prompt content: %+v", pr.Messages[0].Content)
	}
	if _, err := cs.CallTool(c, &sdk.CallToolParams{Name: "no-such-tool"}); err == nil {
		t.Fatal("unknown tool must be an error")
	}
}

func sdkClient() *sdk.Client {
	return sdk.NewClient(&sdk.Implementation{Name: "sdk-client", Version: "1"}, nil)
}

// SDK client -> our Streamable HTTP server, one run per revision.
func TestSDKClientToOurServer(t *testing.T) {
	for _, rev := range streamableRevs {
		t.Run(string(rev), func(t *testing.T) {
			srv := mcp.NewStreamableServer(newOurServer(t), mcp.StreamableServerOptions{})
			ts := httptest.NewServer(srv)
			defer ts.Close()
			defer srv.Close()
			c := ctx(t)
			cs, err := sdkClient().Connect(c, &sdk.StreamableClientTransport{Endpoint: ts.URL, HTTPClient: ts.Client()}, &sdk.ClientSessionOptions{ProtocolVersion: string(rev)})
			if err != nil {
				t.Fatalf("connect: %v", err)
			}
			defer cs.Close()
			sdkExercise(t, c, cs, rev)
		})
	}
}

// SDK client -> our legacy 2024-11-05 HTTP+SSE server.
func TestSDKClientToOurLegacySSEServer(t *testing.T) {
	ts := httptest.NewServer(mcp.NewLegacySSEServer(newOurServer(t), mcp.LegacySSEServerOptions{}))
	defer ts.Close()
	c := ctx(t)
	cs, err := sdkClient().Connect(c, &sdk.SSEClientTransport{Endpoint: ts.URL, HTTPClient: ts.Client()}, &sdk.ClientSessionOptions{ProtocolVersion: string(mcp.Rev20241105)})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer cs.Close()
	sdkExercise(t, c, cs, mcp.Rev20241105)
}

// SDK client -> our server launched as a child process over stdio.
func TestSDKClientToOurStdioServer(t *testing.T) {
	for _, rev := range []mcp.Revision{mcp.Rev20241105, mcp.Rev20251125, mcp.Rev20260728} {
		t.Run(string(rev), func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^$")
			cmd.Env = []string{"MCP_CONF_CHILD=ours"}
			c := ctx(t)
			cs, err := sdkClient().Connect(c, &sdk.CommandTransport{Command: cmd}, &sdk.ClientSessionOptions{ProtocolVersion: string(rev)})
			if err != nil {
				t.Fatalf("connect: %v", err)
			}
			defer cs.Close()
			sdkExercise(t, c, cs, rev)
		})
	}
}

// ---- what our client sees ----

func oursExercise(t *testing.T, c context.Context, cs *mcp.ClientSession, rev mcp.Revision) {
	t.Helper()
	if cs.Revision() != rev {
		t.Fatalf("negotiated %s, want %s", cs.Revision(), rev)
	}
	tools, err := cs.Tools(c)
	if err != nil || len(tools) < 5 {
		t.Fatalf("tools: %d %v", len(tools), err)
	}
	res, err := cs.CallTool(c, "echo", map[string]any{"text": "hello"})
	if err != nil || res.IsError {
		t.Fatalf("echo: %+v %v", res, err)
	}
	if rev.HasStructuredOutput() {
		var out echoOut
		if err := json.Unmarshal(res.StructuredContent, &out); err != nil || out.Echo != "hello" || out.Len != 5 {
			t.Fatalf("structured: %s %v", res.StructuredContent, err)
		}
	}
	rr, err := cs.ReadResource(c, "mem://doc")
	if err != nil || len(rr.Contents) != 1 || rr.Contents[0].Text == nil || *rr.Contents[0].Text != "document body" {
		t.Fatalf("resource: %+v %v", rr, err)
	}
	pr, err := cs.GetPrompt(c, "greet", map[string]string{"who": "ann"})
	if err != nil || pr.Messages[0].Content.Text != "hello ann" {
		t.Fatalf("prompt: %+v %v", pr, err)
	}
	if _, err := cs.CallTool(c, "no-such-tool", nil); err == nil {
		t.Fatal("unknown tool must be an error")
	}
	var progress int
	pres, err := cs.CallTool(c, "progress", nil, mcp.WithProgress(func(mcp.ProgressParams) { progress++ }))
	if err == nil && pres != nil && progress != 3 {
		t.Fatalf("progress notifications: %d", progress)
	}
}

func newOurClient(rev mcp.Revision) *mcp.Client {
	return mcp.NewClient(mcp.ClientOptions{Info: mcp.Implementation{Name: "ours-client", Version: "1"}, Revisions: []mcp.Revision{rev}, RequestTimeout: 20 * time.Second})
}

// sdkHTTPServer serves the SDK server for one revision. The SDK serves
// 2026-07-28 only in its stateless mode and the older revisions in its
// session mode, so each run starts the matching one.
func sdkHTTPServer(rev mcp.Revision) *httptest.Server {
	srv := newSDKServer()
	return httptest.NewServer(sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server { return srv }, &sdk.StreamableHTTPOptions{Stateless: rev.Modern()}))
}

// Our client -> SDK Streamable HTTP server.
func TestOurClientToSDKServer(t *testing.T) {
	for _, rev := range streamableRevs {
		t.Run(string(rev), func(t *testing.T) {
			ts := sdkHTTPServer(rev)
			defer ts.Close()
			tr, err := mcp.NewStreamableClient(mcp.StreamableClientOptions{URL: ts.URL, RoundTripper: ts.Client().Transport})
			if err != nil {
				t.Fatal(err)
			}
			c := ctx(t)
			cs, err := newOurClient(rev).Connect(c, tr)
			if err != nil {
				t.Fatalf("connect: %v", err)
			}
			defer cs.Close()
			oursExercise(t, c, cs, rev)
		})
	}
}

// Our client -> SDK legacy SSE server.
func TestOurClientToSDKLegacySSEServer(t *testing.T) {
	srv := newSDKServer()
	ts := httptest.NewServer(sdk.NewSSEHandler(func(*http.Request) *sdk.Server { return srv }, nil))
	defer ts.Close()
	tr, err := mcp.NewLegacySSEClient(mcp.LegacySSEClientOptions{URL: ts.URL, RoundTripper: ts.Client().Transport})
	if err != nil {
		t.Fatal(err)
	}
	c := ctx(t)
	cs, err := newOurClient(mcp.Rev20241105).Connect(c, tr)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer cs.Close()
	oursExercise(t, c, cs, mcp.Rev20241105)
}

// Our launcher + client -> SDK server child process over stdio.
func TestOurLauncherToSDKStdioServer(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, rev := range []mcp.Revision{mcp.Rev20241105, mcp.Rev20251125, mcp.Rev20260728} {
		t.Run(string(rev), func(t *testing.T) {
			lc := mcp.LaunchConfig{Path: exe, Args: []string{"-test.run=^$"}, Env: []string{"MCP_CONF_CHILD=sdk"}, GracePeriod: 3 * time.Second}
			c := ctx(t)
			cs, err := newOurClient(rev).Connect(c, lc)
			if err != nil {
				t.Fatalf("connect: %v", err)
			}
			defer cs.Close()
			oursExercise(t, c, cs, rev)
		})
	}
}

// ---- pass-through proxy built from our two halves ----

// SDK client -> our server half -> our client half -> SDK server.
func TestSDKClientThroughOurProxyToSDKServer(t *testing.T) {
	for _, rev := range streamableRevs {
		t.Run(string(rev), func(t *testing.T) {
			up := sdkHTTPServer(rev)
			defer up.Close()
			ut, err := mcp.NewStreamableClient(mcp.StreamableClientOptions{URL: up.URL, RoundTripper: up.Client().Transport})
			if err != nil {
				t.Fatal(err)
			}
			var seen []string
			hook := mcp.HookFunc(func(_ context.Context, ev *mcp.Event) (mcp.Verdict, error) {
				if ev.Msg.Method != "" {
					seen = append(seen, ev.Dir.String()+" "+ev.Msg.Method)
				}
				return mcp.Pass(), nil
			})
			_ = seen
			front := mcp.NewStreamableServer(&mcp.Proxy{Upstream: ut}, mcp.StreamableServerOptions{Hook: hook})
			ts := httptest.NewServer(front)
			defer ts.Close()
			defer front.Close()
			c := ctx(t)
			cs, err := sdkClient().Connect(c, &sdk.StreamableClientTransport{Endpoint: ts.URL, HTTPClient: ts.Client()}, &sdk.ClientSessionOptions{ProtocolVersion: string(rev)})
			if err != nil {
				t.Fatalf("connect: %v", err)
			}
			defer cs.Close()
			sdkExercise(t, c, cs, rev)
		})
	}
}

// SDK client -> our proxy -> our stdio launcher -> SDK server child.
func TestSDKClientThroughOurProxyToStdioChild(t *testing.T) {
	exe, _ := os.Executable()
	lc := mcp.LaunchConfig{Path: exe, Args: []string{"-test.run=^$"}, Env: []string{"MCP_CONF_CHILD=sdk"}, GracePeriod: 3 * time.Second}
	for _, rev := range []mcp.Revision{mcp.Rev20251125} {
		t.Run(string(rev), func(t *testing.T) {
			front := mcp.NewStreamableServer(&mcp.Proxy{Upstream: lc}, mcp.StreamableServerOptions{})
			ts := httptest.NewServer(front)
			defer ts.Close()
			defer front.Close()
			c := ctx(t)
			cs, err := sdkClient().Connect(c, &sdk.StreamableClientTransport{Endpoint: ts.URL, HTTPClient: ts.Client()}, &sdk.ClientSessionOptions{ProtocolVersion: string(rev)})
			if err != nil {
				t.Fatalf("connect: %v", err)
			}
			defer cs.Close()
			sdkExercise(t, c, cs, rev)
		})
	}
}

// Cancelling in the SDK client reaches the SDK server's tool through the proxy.
func TestCancellationPropagatesThroughProxy(t *testing.T) {
	for _, rev := range []mcp.Revision{mcp.Rev20251125, mcp.Rev20260728} {
		t.Run(string(rev), func(t *testing.T) {
			// SDK v1.9.1 does not cancel a handler when a 2026-07-28 request
			// stream closes (the spec requires it), so the modern run uses our
			// server upstream to prove the proxy closes the upstream stream.
			var up *httptest.Server
			if rev.Modern() {
				ours := mcp.NewStreamableServer(newOurServer(t), mcp.StreamableServerOptions{})
				defer ours.Close()
				up = httptest.NewServer(ours)
			} else {
				up = sdkHTTPServer(rev)
			}
			defer up.Close()
			ut, _ := mcp.NewStreamableClient(mcp.StreamableClientOptions{URL: up.URL, RoundTripper: up.Client().Transport})
			front := mcp.NewStreamableServer(&mcp.Proxy{Upstream: ut}, mcp.StreamableServerOptions{})
			ts := httptest.NewServer(front)
			defer ts.Close()
			defer front.Close()
			c := ctx(t)
			cs, err := sdkClient().Connect(c, &sdk.StreamableClientTransport{Endpoint: ts.URL, HTTPClient: ts.Client()}, &sdk.ClientSessionOptions{ProtocolVersion: string(rev)})
			if err != nil {
				t.Fatalf("connect: %v", err)
			}
			defer cs.Close()
			for len(started) > 0 {
				<-started
			}
			for len(cancelled) > 0 {
				<-cancelled
			}
			callCtx, cancel := context.WithCancel(c)
			errc := make(chan error, 1)
			go func() { _, err := cs.CallTool(callCtx, &sdk.CallToolParams{Name: "slow"}); errc <- err }()
			<-started
			cancel()
			if err := <-errc; err == nil {
				t.Fatal("cancelled call returned no error")
			}
			select {
			case <-cancelled:
			case <-c.Done():
				t.Fatal("upstream handler never saw the cancellation")
			}
		})
	}
}

// A hook on the proxy refuses one tool before the SDK server ever sees it,
// and the SDK client receives a well-formed JSON-RPC error.
func TestProxyHookRefusesForSDKClient(t *testing.T) {
	reached := make(chan string, 8)
	upstream := newSDKServer()
	mw := func(next sdk.MethodHandler) sdk.MethodHandler {
		return func(c context.Context, method string, req sdk.Request) (sdk.Result, error) {
			if method == "tools/call" {
				if p, ok := req.GetParams().(*sdk.CallToolParamsRaw); ok {
					reached <- p.Name
				}
			}
			return next(c, method, req)
		}
	}
	upstream.AddReceivingMiddleware(mw)
	up := httptest.NewServer(sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server { return upstream }, nil))
	defer up.Close()
	ut, _ := mcp.NewStreamableClient(mcp.StreamableClientOptions{URL: up.URL, RoundTripper: up.Client().Transport})
	hook := mcp.HookFunc(func(_ context.Context, ev *mcp.Event) (mcp.Verdict, error) {
		if ev.Dir == mcp.ToServer && ev.Msg.Kind == mcp.KindRequest && ev.Msg.Method == mcp.MethodToolsCall && ev.Msg.MethodName() == "a" {
			return ev.Refuse(mcp.CodePolicyRefused, "blocked by policy", nil)
		}
		return mcp.Pass(), nil
	})
	front := mcp.NewStreamableServer(&mcp.Proxy{Upstream: ut}, mcp.StreamableServerOptions{Hook: hook})
	ts := httptest.NewServer(front)
	defer ts.Close()
	defer front.Close()
	c := ctx(t)
	cs, err := sdkClient().Connect(c, &sdk.StreamableClientTransport{Endpoint: ts.URL, HTTPClient: ts.Client()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	_, err = cs.CallTool(c, &sdk.CallToolParams{Name: "a"})
	if err == nil || !strings.Contains(err.Error(), "blocked by policy") {
		t.Fatalf("want a policy refusal, got %v", err)
	}
	if _, err := cs.CallTool(c, &sdk.CallToolParams{Name: "b"}); err != nil {
		t.Fatal(err)
	}
	select {
	case n := <-reached:
		if n != "b" {
			t.Fatalf("the refused tool reached the server: %s", n)
		}
	default:
		t.Fatal("allowed call never reached the server")
	}
	select {
	case n := <-reached:
		t.Fatalf("extra call reached the server: %s", n)
	default:
	}
}
