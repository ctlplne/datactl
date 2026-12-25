package conformance

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/mcp"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

type echoIn struct {
	Text string `json:"text" jsonschema:"text to echo"`
}

type echoOut struct {
	Echo string `json:"echo"`
	Len  int    `json:"len"`
}

// signals lets tests observe that a handler's context was cancelled.
var (
	started   = make(chan struct{}, 16)
	cancelled = make(chan struct{}, 16)
)

// newOurServer builds the product server with the shared fixture.
func newOurServer(t testing.TB) *mcp.Server {
	if t != nil {
		t.Helper()
	}
	s := mcp.NewServer(mcp.Implementation{Name: "ours", Version: "1.0"}, &mcp.ServerOptions{PageSize: 2})
	check := func(err error) {
		if err != nil {
			panic(err) // fixture registration cannot fail
		}
	}
	check(mcp.AddTool(s, mcp.Tool{Name: "echo", Description: "echo"}, func(ctx context.Context, r *mcp.Request, in echoIn) (*mcp.CallToolResult, echoOut, error) {
		return nil, echoOut{Echo: in.Text, Len: len(in.Text)}, nil
	}))
	for _, n := range []string{"a", "b", "c"} {
		check(mcp.AddTool(s, mcp.Tool{Name: n}, func(ctx context.Context, r *mcp.Request, in struct{}) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{mcp.TextContent("ok")}}, nil, nil
		}))
	}
	check(mcp.AddTool(s, mcp.Tool{Name: "slow"}, func(ctx context.Context, r *mcp.Request, in struct{}) (*mcp.CallToolResult, any, error) {
		started <- struct{}{}
		<-ctx.Done()
		cancelled <- struct{}{}
		return nil, nil, ctx.Err()
	}))
	s.AddResource(mcp.Resource{URI: "mem://doc", Name: "doc", MIMEType: "text/plain"}, func(ctx context.Context, r *mcp.Request, uri string) (*mcp.ReadResourceResult, error) {
		txt := "document body"
		return &mcp.ReadResourceResult{Contents: []mcp.ResourceContents{{URI: uri, MIMEType: "text/plain", Text: &txt}}}, nil
	})
	s.AddPrompt(mcp.Prompt{Name: "greet", Arguments: []mcp.PromptArgument{{Name: "who", Required: true}}}, func(ctx context.Context, r *mcp.Request, a map[string]string) (*mcp.GetPromptResult, error) {
		return &mcp.GetPromptResult{Messages: []mcp.PromptMessage{{Role: "user", Content: mcp.TextContent("hello " + a["who"])}}}, nil
	})
	return s
}

// newSDKServer builds the official SDK server with the same fixture.
func newSDKServer() *sdk.Server {
	s := sdk.NewServer(&sdk.Implementation{Name: "sdk", Version: "1.0"}, &sdk.ServerOptions{PageSize: 2})
	sdk.AddTool(s, &sdk.Tool{Name: "echo", Description: "echo"}, func(ctx context.Context, req *sdk.CallToolRequest, in echoIn) (*sdk.CallToolResult, echoOut, error) {
		return nil, echoOut{Echo: in.Text, Len: len(in.Text)}, nil
	})
	for _, n := range []string{"a", "b", "c"} {
		sdk.AddTool(s, &sdk.Tool{Name: n}, func(ctx context.Context, req *sdk.CallToolRequest, in struct{}) (*sdk.CallToolResult, any, error) {
			return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: "ok"}}}, nil, nil
		})
	}
	sdk.AddTool(s, &sdk.Tool{Name: "slow"}, func(ctx context.Context, req *sdk.CallToolRequest, in struct{}) (*sdk.CallToolResult, any, error) {
		started <- struct{}{}
		<-ctx.Done()
		cancelled <- struct{}{}
		return nil, nil, ctx.Err()
	})
	sdk.AddTool(s, &sdk.Tool{Name: "progress"}, func(ctx context.Context, req *sdk.CallToolRequest, in struct{}) (*sdk.CallToolResult, any, error) {
		for i := 1; i <= 3; i++ {
			_ = req.Session.NotifyProgress(ctx, &sdk.ProgressNotificationParams{ProgressToken: req.Params.GetProgressToken(), Progress: float64(i), Total: 3})
		}
		return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: "done"}}}, nil, nil
	})
	s.AddResource(&sdk.Resource{URI: "mem://doc", Name: "doc", MIMEType: "text/plain"}, func(ctx context.Context, req *sdk.ReadResourceRequest) (*sdk.ReadResourceResult, error) {
		return &sdk.ReadResourceResult{Contents: []*sdk.ResourceContents{{URI: "mem://doc", MIMEType: "text/plain", Text: "document body"}}}, nil
	})
	s.AddPrompt(&sdk.Prompt{Name: "greet", Arguments: []*sdk.PromptArgument{{Name: "who", Required: true}}}, func(ctx context.Context, req *sdk.GetPromptRequest) (*sdk.GetPromptResult, error) {
		return &sdk.GetPromptResult{Messages: []*sdk.PromptMessage{{Role: "user", Content: &sdk.TextContent{Text: "hello " + req.Params.Arguments["who"]}}}}, nil
	})
	return s
}

// The test binary doubles as a stdio server for either implementation.
func TestMain(m *testing.M) {
	switch os.Getenv("MCP_CONF_CHILD") {
	case "ours":
		mcp.ServeStdio(context.Background(), newOurServer(nil), os.Stdin, os.Stdout, mcp.Limits{}, nil)
		os.Exit(0)
	case "sdk":
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		_ = newSDKServer().Run(ctx, &sdk.StdioTransport{})
		os.Exit(0)
	}
	os.Exit(m.Run())
}
