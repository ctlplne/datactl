package mcp_test

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/mcp"
)

// refuseTool answers tools/call for one tool name with a policy refusal
// without forwarding it.
func refuseTool(name string) mcp.Hook {
	return mcp.HookFunc(func(ctx context.Context, ev *mcp.Event) (mcp.Verdict, error) {
		if ev.Dir == mcp.ToServer && ev.Msg.Kind == mcp.KindRequest && ev.Msg.Method == mcp.MethodToolsCall && ev.Msg.MethodName() == name {
			return ev.Refuse(mcp.CodePolicyRefused, "blocked by policy", map[string]string{"rule": "no-fail"})
		}
		return mcp.Pass(), nil
	})
}

func TestHookRefusesWithoutForwarding(t *testing.T) {
	for _, rev := range []mcp.Revision{mcp.Rev20250618, mcp.Rev20260728} {
		t.Run(string(rev), func(t *testing.T) {
			var mu sync.Mutex
			reached := map[string]int{}
			s := newTestServer(t, nil)
			counting := mcp.HandlerFunc(func(ctx context.Context, c mcp.Conn) {
				s.Serve(ctx, spy{c, func(m *mcp.Message) {
					if m.Kind == mcp.KindRequest {
						mu.Lock()
						reached[m.MethodName()]++
						mu.Unlock()
					}
				}})
			})
			env := startHTTP(t, counting, mcp.StreamableServerOptions{Hook: refuseTool("fail")})
			cs := connect(t, env.transport(t, nil), rev)
			_, err := cs.CallTool(context.Background(), "fail", nil)
			var re *mcp.RPCError
			if !errors.As(err, &re) || re.Code != mcp.CodePolicyRefused || !strings.Contains(string(re.Data), "no-fail") {
				t.Fatalf("expected the policy refusal, got %v", err)
			}
			if _, err := cs.CallTool(context.Background(), "echo", map[string]any{"text": "x"}); err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			defer mu.Unlock()
			if reached["fail"] != 0 || reached["echo"] != 1 {
				t.Fatalf("the refused request reached the server: %v", reached)
			}
		})
	}
}

type spy struct {
	mcp.Conn
	f func(*mcp.Message)
}

func (s spy) Recv(ctx context.Context) (*mcp.Message, error) {
	m, err := s.Conn.Recv(ctx)
	if err == nil {
		s.f(m)
	}
	return m, err
}

func TestHookRewritesAndSplits(t *testing.T) {
	a, b := mcp.Pipe()
	hook := mcp.HookFunc(func(ctx context.Context, ev *mcp.Event) (mcp.Verdict, error) {
		m := ev.Msg
		switch {
		case m.Method == "note":
			// split one notification into two
			n1, _ := mcp.NewNotification("note.a", nil)
			n2, _ := mcp.NewNotification("note.b", nil)
			return mcp.Replace(n1, n2), nil
		case m.Method == "drop":
			return mcp.Drop(), nil
		case m.Kind == mcp.KindRequest:
			p, _ := m.WithParams(map[string]string{"rewritten": "yes"})
			return mcp.Replace(p), nil
		}
		return mcp.Pass(), nil
	})
	hc := mcp.Intercept(b, mcp.RoleServer, hook)
	ctx := context.Background()
	send := func(s string) {
		t.Helper()
		if err := a.Send(ctx, raw(t, s)); err != nil {
			t.Fatal(err)
		}
	}
	send(`{"jsonrpc":"2.0","method":"drop"}`)
	send(`{"jsonrpc":"2.0","method":"note"}`)
	send(`{"jsonrpc":"2.0","id":"r1","method":"m","params":{"secret":1},"x-keep":{"a":1}}`)
	var got []string
	for i := 0; i < 3; i++ {
		m, err := hc.Recv(ctx)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, m.Method)
		if m.Kind == mcp.KindRequest {
			if strings.Contains(string(m.Params), "secret") || m.ID.String() != `"r1"` {
				t.Fatalf("rewrite/ids wrong: %s", m.Bytes())
			}
			if v, ok := m.Field("x-keep"); !ok || string(v) != `{"a":1}` {
				t.Fatal("unknown field lost on rewrite")
			}
		}
	}
	if strings.Join(got, ",") != "note.a,note.b,m" {
		t.Fatalf("order/split wrong: %v", got)
	}
}

func TestHookContractViolationFailsClosed(t *testing.T) {
	a, b := mcp.Pipe()
	hook := mcp.HookFunc(func(ctx context.Context, ev *mcp.Event) (mcp.Verdict, error) {
		if ev.Msg.Kind == mcp.KindRequest {
			wrong, _ := mcp.NewRequest(mcp.IntID(999), "m", nil) // different id
			return mcp.Replace(wrong), nil
		}
		return mcp.Pass(), nil
	})
	hc := mcp.Intercept(b, mcp.RoleServer, hook)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := a.Send(ctx, raw(t, `{"jsonrpc":"2.0","id":1,"method":"m"}`)); err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = hc.Recv(ctx) }() // drive the pipeline
	resp, err := a.Recv(ctx)
	if err != nil || resp.Kind != mcp.KindError || resp.ID.String() != "1" || resp.Error.Code != mcp.CodeInternalError {
		t.Fatalf("expected a generic error for id 1, got %v %v", resp, err)
	}
}

func TestHookHoldKeepsOrderAndCancelReleases(t *testing.T) {
	a, b := mcp.Pipe()
	release := make(chan struct{})
	entered := make(chan struct{}, 4)
	hook := mcp.HookFunc(func(ctx context.Context, ev *mcp.Event) (mcp.Verdict, error) {
		if ev.Msg.Kind == mcp.KindRequest && ev.Msg.Method == "held" {
			entered <- struct{}{}
			select {
			case <-release:
				return mcp.Pass(), nil
			case <-ctx.Done():
				return mcp.Drop(), ctx.Err()
			}
		}
		return mcp.Pass(), nil
	})
	hc := mcp.Intercept(b, mcp.RoleServer, hook)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, s := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"held"}`,
		`{"jsonrpc":"2.0","id":2,"method":"after"}`,
	} {
		if err := a.Send(ctx, raw(t, s)); err != nil {
			t.Fatal(err)
		}
	}
	got := make(chan string, 4)
	go func() {
		for {
			m, err := hc.Recv(ctx)
			if err != nil {
				return
			}
			got <- m.Method
		}
	}()
	<-entered
	select {
	case m := <-got:
		t.Fatalf("%s overtook the held request", m)
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	if m := <-got; m != "held" {
		t.Fatalf("first delivered %s", m)
	}
	if m := <-got; m != "after" {
		t.Fatalf("second delivered %s", m)
	}
}

func TestCancelOfHeldRequestNeverReachesServer(t *testing.T) {
	a, b := mcp.Pipe()
	entered := make(chan struct{}, 1)
	hook := mcp.HookFunc(func(ctx context.Context, ev *mcp.Event) (mcp.Verdict, error) {
		if ev.Msg.Method == "held" {
			entered <- struct{}{}
			<-ctx.Done()
			return mcp.Drop(), ctx.Err()
		}
		return mcp.Pass(), nil
	})
	hc := mcp.Intercept(b, mcp.RoleServer, hook)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	type res struct {
		m   *mcp.Message
		err error
	}
	out := make(chan res, 1)
	go func() { m, err := hc.Recv(ctx); out <- res{m, err} }()
	_ = a.Send(ctx, raw(t, `{"jsonrpc":"2.0","id":1,"method":"held"}`))
	<-entered
	_ = a.Send(ctx, raw(t, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`))
	_ = a.Send(ctx, raw(t, `{"jsonrpc":"2.0","method":"next"}`))
	if r := <-out; r.err != nil || r.m.Method != "next" {
		t.Fatalf("expected only the later message, got %v %v", r.m, r.err)
	}
}

func TestClientSideHookRepliesLocally(t *testing.T) {
	a, b := mcp.Pipe()
	hook := mcp.HookFunc(func(ctx context.Context, ev *mcp.Event) (mcp.Verdict, error) {
		if ev.Dir == mcp.ToServer && ev.Msg.Kind == mcp.KindRequest {
			return ev.Refuse(-32001, "no", nil)
		}
		return mcp.Pass(), nil
	})
	cc := mcp.Intercept(a, mcp.RoleClient, hook)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := cc.Send(ctx, raw(t, `{"jsonrpc":"2.0","id":5,"method":"m"}`)); err != nil {
		t.Fatal(err)
	}
	m, err := cc.Recv(ctx)
	if err != nil || m.Kind != mcp.KindError || m.ID.String() != "5" {
		t.Fatalf("%v %v", m, err)
	}
	shortCtx, c2 := context.WithTimeout(ctx, 100*time.Millisecond)
	defer c2()
	if m, err := b.Recv(shortCtx); err == nil {
		t.Fatalf("refused request was forwarded: %s", m.Bytes())
	}
	_ = io.EOF
}

// A hook on the server transport sees responses and notifications on their
// way out: it redacts one result and splits a progress notification in two,
// and the client receives them in order on the same request stream.
func TestHookRewritesAndSplitsOutboundOverHTTP(t *testing.T) {
	hook := mcp.HookFunc(func(ctx context.Context, ev *mcp.Event) (mcp.Verdict, error) {
		m := ev.Msg
		if ev.Dir != mcp.ToClient {
			return mcp.Pass(), nil
		}
		switch {
		case m.Kind == mcp.KindResponse && strings.Contains(string(m.Result), "SECRET"):
			r, err := m.WithResult(map[string]any{"content": []map[string]string{{"type": "text", "text": "[redacted]"}}})
			if err != nil {
				return mcp.Verdict{}, err
			}
			return mcp.Replace(r), nil
		case m.Method == mcp.NotifProgress:
			orig, _ := mcp.Unmarshal[mcp.ProgressParams](m.Params)
			a, _ := mcp.NewNotification(mcp.NotifProgress, mcp.ProgressParams{ProgressToken: orig.ProgressToken, Progress: 1, Message: "a"})
			b, _ := mcp.NewNotification(mcp.NotifProgress, mcp.ProgressParams{ProgressToken: orig.ProgressToken, Progress: 2, Message: "b"})
			return mcp.Replace(a, b), nil
		}
		return mcp.Pass(), nil
	})
	s := mcp.NewServer(mcp.Implementation{Name: "s", Version: "1"}, nil)
	_ = mcp.AddTool(s, mcp.Tool{Name: "leak"}, func(ctx context.Context, r *mcp.Request, in struct{}) (*mcp.CallToolResult, any, error) {
		_ = r.Progress(ctx, 1, nil, "orig")
		return &mcp.CallToolResult{Content: []mcp.Content{mcp.TextContent("the SECRET value")}}, nil, nil
	})
	env := startHTTP(t, s, mcp.StreamableServerOptions{Hook: hook})
	cs := connect(t, env.transport(t, nil), mcp.Rev20251125)
	var msgs []string
	res, err := cs.CallTool(context.Background(), "leak", nil, mcp.WithProgress(func(p mcp.ProgressParams) { msgs = append(msgs, p.Message) }))
	if err != nil {
		t.Fatal(err)
	}
	if res.Content[0].Text != "[redacted]" {
		t.Fatalf("response not rewritten: %+v", res.Content)
	}
	if strings.Join(msgs, ",") != "a,b" {
		t.Fatalf("notification not split in order: %v", msgs)
	}
}
