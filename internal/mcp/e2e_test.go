package mcp_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/mcp"
)

var allRevs = []mcp.Revision{mcp.Rev20241105, mcp.Rev20250326, mcp.Rev20250618, mcp.Rev20251125, mcp.Rev20260728}

func TestStreamableEveryRevision(t *testing.T) {
	for _, rev := range allRevs {
		if rev == mcp.Rev20241105 {
			continue // served by the legacy SSE transport; see legacy_test.go
		}
		t.Run(string(rev), func(t *testing.T) {
			s := newTestServer(t, &mcp.ServerOptions{PageSize: 3})
			env := startHTTP(t, s, mcp.StreamableServerOptions{})
			cs := connect(t, env.transport(t, nil), rev)
			if cs.Revision() != rev {
				t.Fatalf("negotiated %s, want %s", cs.Revision(), rev)
			}
			exerciseAPI(t, cs, rev)
		})
	}
}

func exerciseAPI(t *testing.T, cs *mcp.ClientSession, rev mcp.Revision) {
	ctx := context.Background()
	tools, err := cs.Tools(ctx) // paginates: 8 tools, page size 3
	if err != nil || len(tools) != 8 {
		t.Fatalf("tools: %d %v", len(tools), err)
	}
	res, err := cs.CallTool(ctx, "echo", map[string]any{"text": "hi"})
	if err != nil || res.IsError {
		t.Fatalf("echo: %+v %v", res, err)
	}
	if rev.HasStructuredOutput() {
		var out echoOut
		if err := json.Unmarshal(res.StructuredContent, &out); err != nil || out.Echo != "hi" || out.Len != 2 {
			t.Fatalf("structured: %s %v", res.StructuredContent, err)
		}
	}
	if len(res.Content) != 1 || res.Content[0].Type != "text" {
		t.Fatalf("content: %+v", res.Content)
	}
	// invalid input is a tool error the model can read, not a protocol error
	bad, err := cs.CallTool(ctx, "echo", map[string]any{"text": 5})
	if err != nil || !bad.IsError {
		t.Fatalf("bad args: %+v %v", bad, err)
	}
	fail, err := cs.CallTool(ctx, "fail", nil)
	if err != nil || !fail.IsError {
		t.Fatalf("fail: %+v %v", fail, err)
	}
	var re *mcp.RPCError
	if _, err := cs.CallTool(ctx, "nope", nil); !errors.As(err, &re) || re.Code != mcp.CodeInvalidParams {
		t.Fatalf("unknown tool: %v", err)
	}
	var got []mcp.ProgressParams
	var mu sync.Mutex
	if _, err := cs.CallTool(ctx, "progress", nil, mcp.WithProgress(func(p mcp.ProgressParams) { mu.Lock(); got = append(got, p); mu.Unlock() })); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if len(got) != 3 || got[2].Progress != 3 {
		t.Fatalf("progress: %+v", got)
	}
	mu.Unlock()
	rr, err := cs.ReadResource(ctx, "mem://hello")
	if err != nil || len(rr.Contents) != 1 || *rr.Contents[0].Text != "hello world" {
		t.Fatalf("read: %+v %v", rr, err)
	}
	if rr, err = cs.ReadResource(ctx, "mem://users/42"); err != nil || !strings.Contains(*rr.Contents[0].Text, "users/42") {
		t.Fatalf("template read: %+v %v", rr, err)
	}
	if _, err := cs.ReadResource(ctx, "mem://missing"); !errors.As(err, &re) {
		t.Fatalf("missing resource: %v", err)
	}
	wantCode := mcp.CodeResourceNotFoundLegacy
	if rev.Modern() {
		wantCode = mcp.CodeInvalidParams
	}
	if re.Code != wantCode {
		t.Fatalf("resource not found code %d, want %d", re.Code, wantCode)
	}
	lr, err := cs.ListResources(ctx, "")
	if err != nil || len(lr.Resources) != 1 {
		t.Fatalf("resources: %+v %v", lr, err)
	}
	lt, err := cs.ListResourceTemplates(ctx, "")
	if err != nil || len(lt.ResourceTemplates) != 1 {
		t.Fatalf("templates: %+v %v", lt, err)
	}
	p, err := cs.GetPrompt(ctx, "greet", map[string]string{"who": "bob"})
	if err != nil || p.Messages[0].Content.Text != "hi bob" {
		t.Fatalf("prompt: %+v %v", p, err)
	}
	if _, err := cs.GetPrompt(ctx, "greet", nil); !errors.As(err, &re) || re.Code != mcp.CodeInvalidParams {
		t.Fatalf("missing prompt arg: %v", err)
	}
	if !rev.Modern() {
		if err := cs.Ping(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCancellationPropagatesToHandler(t *testing.T) {
	for _, rev := range []mcp.Revision{mcp.Rev20251125, mcp.Rev20260728} {
		t.Run(string(rev), func(t *testing.T) {
			s := newTestServer(t, nil)
			probe := addSlow(t, s)
			env := startHTTP(t, s, mcp.StreamableServerOptions{})
			cs := connect(t, env.transport(t, nil), rev)
			ctx, cancel := context.WithCancel(context.Background())
			errc := make(chan error, 1)
			go func() { _, err := cs.CallTool(ctx, "slow", nil); errc <- err }()
			<-probe.started
			cancel()
			if err := <-errc; !errors.Is(err, context.Canceled) {
				t.Fatalf("call error: %v", err)
			}
			select {
			case <-probe.cancelled:
			case <-time.After(10 * time.Second):
				t.Fatal("handler context was never cancelled")
			}
		})
	}
}

func TestTimeoutCancelsHandler(t *testing.T) {
	s := newTestServer(t, nil)
	probe := addSlow(t, s)
	env := startHTTP(t, s, mcp.StreamableServerOptions{})
	cs := connect(t, env.transport(t, nil), mcp.Rev20251125)
	_, err := cs.CallTool(context.Background(), "slow", nil, mcp.WithTimeout(300*time.Millisecond))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
	select {
	case <-probe.cancelled:
	case <-time.After(10 * time.Second):
		t.Fatal("handler not cancelled after timeout")
	}
}

func TestEraFallbackToLegacyServer(t *testing.T) {
	// A server that only serves legacy revisions: the dual-era client's
	// discover probe fails and it falls back to initialize.
	s := newTestServer(t, &mcp.ServerOptions{Revisions: []mcp.Revision{mcp.Rev20250618}})
	env := startHTTP(t, s, mcp.StreamableServerOptions{Revisions: []mcp.Revision{mcp.Rev20250618}})
	cs := connect(t, env.transport(t, nil)) // default: all revisions
	if cs.Revision() != mcp.Rev20250618 {
		t.Fatalf("revision %s", cs.Revision())
	}
	if _, err := cs.Tools(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestModernClientRejectsLegacyOnlyServer(t *testing.T) {
	s := newTestServer(t, &mcp.ServerOptions{Revisions: []mcp.Revision{mcp.Rev20250618}})
	env := startHTTP(t, s, mcp.StreamableServerOptions{Revisions: []mcp.Revision{mcp.Rev20250618}})
	c := mcp.NewClient(mcp.ClientOptions{Info: mcp.Implementation{Name: "c", Version: "1"}, Revisions: []mcp.Revision{mcp.Rev20260728}})
	if _, err := c.Connect(context.Background(), env.transport(t, nil)); err == nil {
		t.Fatal("expected failure")
	}
}

func TestServerInitiatedRequestsAndNotifications(t *testing.T) {
	s := newTestServer(t, nil)
	if err := mcp.AddTool(s, mcp.Tool{Name: "ask"}, func(ctx context.Context, r *mcp.Request, in struct{}) (*mcp.CallToolResult, any, error) {
		res, err := r.Elicit(ctx, mcp.ElicitParams{Message: "name?", RequestedSchema: json.RawMessage(`{"type":"object","properties":{"name":{"type":"string"}}}`)})
		if err != nil {
			return nil, nil, err
		}
		return &mcp.CallToolResult{Content: []mcp.Content{mcp.TextContent(res.Action + ":" + string(res.Content))}}, nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	env := startHTTP(t, s, mcp.StreamableServerOptions{})
	notified := make(chan string, 4)
	c := mcp.NewClient(mcp.ClientOptions{
		Info:         mcp.Implementation{Name: "c", Version: "1"},
		Capabilities: mcp.ClientCapabilities{Elicitation: json.RawMessage(`{}`)},
		Revisions:    []mcp.Revision{mcp.Rev20251125},
		OnElicit: func(ctx context.Context, p *mcp.ElicitParams) (*mcp.ElicitResult, error) {
			return &mcp.ElicitResult{Action: "accept", Content: json.RawMessage(`{"name":"ann"}`)}, nil
		},
		OnNotification: func(m *mcp.Message) { notified <- m.Method },
	})
	cs, err := c.Connect(context.Background(), env.transport(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	res, err := cs.CallTool(context.Background(), "ask", nil)
	if err != nil || res.IsError || !strings.Contains(res.Content[0].Text, `accept:{"name":"ann"}`) {
		t.Fatalf("ask: %+v %v", res, err)
	}
	// list_changed arrives on the standalone GET stream
	if err := mcp.AddTool(s, mcp.Tool{Name: "late"}, func(ctx context.Context, r *mcp.Request, in struct{}) (*mcp.CallToolResult, any, error) {
		return nil, nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-notified:
		if m != mcp.NotifToolsChanged {
			t.Fatalf("notification %s", m)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no list_changed notification")
	}
}

func TestModernSubscriptionsListen(t *testing.T) {
	s := newTestServer(t, nil)
	env := startHTTP(t, s, mcp.StreamableServerOptions{})
	cs := connect(t, env.transport(t, nil), mcp.Rev20260728)
	got := make(chan string, 8)
	stop, err := cs.Listen(context.Background(), mcp.SubscriptionFilter{ToolsListChanged: true}, func(m *mcp.Message) { got <- m.Method })
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if m := <-got; m != mcp.NotifSubscriptionsAck {
		t.Fatalf("first message %s", m)
	}
	if err := mcp.AddTool(s, mcp.Tool{Name: "later"}, func(ctx context.Context, r *mcp.Request, in struct{}) (*mcp.CallToolResult, any, error) {
		return nil, nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-got:
		if m != mcp.NotifToolsChanged {
			t.Fatalf("got %s", m)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no notification")
	}
}

func TestModernInputRequiredRoundTrip(t *testing.T) {
	s := newTestServer(t, nil)
	if err := mcp.AddTool(s, mcp.Tool{Name: "ask"}, func(ctx context.Context, r *mcp.Request, in struct{}) (*mcp.CallToolResult, any, error) {
		p, _ := mcp.Unmarshal[mcp.CallToolParams](r.Msg.Params)
		if p.RequestState == "" {
			return nil, nil, &mcp.InputRequiredError{Result: mcp.InputRequiredResult{
				RequestState:  "st1",
				InputRequests: map[string]json.RawMessage{"who": json.RawMessage(`{"method":"elicitation/create","params":{"message":"who?","requestedSchema":{"type":"object"}}}`)},
			}}
		}
		return &mcp.CallToolResult{Content: []mcp.Content{mcp.TextContent(p.RequestState + string(p.InputResponses))}}, nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	env := startHTTP(t, s, mcp.StreamableServerOptions{})
	c := mcp.NewClient(mcp.ClientOptions{Info: mcp.Implementation{Name: "c", Version: "1"}, Revisions: []mcp.Revision{mcp.Rev20260728},
		OnElicit: func(ctx context.Context, p *mcp.ElicitParams) (*mcp.ElicitResult, error) {
			return &mcp.ElicitResult{Action: "accept"}, nil
		}})
	cs, err := c.Connect(context.Background(), env.transport(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	res, err := cs.CallTool(context.Background(), "ask", nil)
	if err != nil || !strings.HasPrefix(res.Content[0].Text, "st1") || !strings.Contains(res.Content[0].Text, "accept") {
		t.Fatalf("%+v %v", res, err)
	}
}
