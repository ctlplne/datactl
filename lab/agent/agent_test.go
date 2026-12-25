package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/ctlplne/datactl/lab/dataset"
	"github.com/ctlplne/datactl/lab/services/capture"
	"github.com/ctlplne/datactl/lab/services/estate"
	"github.com/ctlplne/datactl/lab/services/model"
	"github.com/ctlplne/datactl/lab/services/receiver"
	"github.com/ctlplne/datactl/lab/services/tools"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestAgent(t *testing.T) {
	root := t.TempDir()
	if err := dataset.Generate(filepath.Join(root, "out"), filepath.Join(root, "oracle"), 5); err != nil {
		t.Fatal(err)
	}
	dsn := estate.StartCluster(t, filepath.Join(root, "out", "tenant-a", "postgres"))
	ctx := context.Background()
	ts, err := tools.New(ctx, tools.Config{Tenant: "tenant-a", DSN: dsn, ExportDir: t.TempDir()}, quiet())
	if err != nil {
		t.Fatal(err)
	}
	defer ts.Close()
	mcpStore, _ := capture.Open(t.TempDir())
	defer mcpStore.Close()
	mcpAddr := capture.StartHTTP(t, ts.Handler(mcpStore, "mcp"))
	modelStore, _ := capture.Open(t.TempDir())
	defer modelStore.Close()
	ms, err := model.New(model.Config{}, modelStore, quiet())
	if err != nil {
		t.Fatal(err)
	}
	modelAddr := capture.StartHTTP(t, capture.Middleware(modelStore, capture.Options{Listener: "model"}, ms))
	rcvStore, _ := capture.Open(t.TempDir())
	defer rcvStore.Close()
	rcvAddr := capture.StartHTTP(t, capture.Middleware(rcvStore, capture.Options{Listener: "approved"}, receiver.Handler(rcvStore, receiver.Options{})))

	base := Config{MCPURL: "http://" + mcpAddr + "/mcp", ModelURL: "http://" + modelAddr + "/v1", Model: "double-summarize", OrderID: 4, Token: "tok-123"}

	styles := map[string]string{"openai": "/v1", "openai-responses": "/v1", "anthropic": "", "ollama": ""}
	for api, prefix := range styles {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("answer %s stream=%v", api, stream), func(t *testing.T) {
				cfg := base
				cfg.API, cfg.Stream = api, stream
				cfg.ModelURL = "http://" + modelAddr + prefix
				cfg.Headers = map[string]string{"Datactl-Grant": "grant-xyz"}
				res := Run(ctx, cfg)
				if res.ExitCode != ExitOK || res.Error != "" {
					t.Fatalf("exit %d: %+v", res.ExitCode, res)
				}
				var order map[string]any
				if err := json.Unmarshal([]byte(res.Tool.Text), &order); err != nil {
					t.Fatalf("tool result is not what the server returned: %v", err)
				}
				status := order["status"].(string)
				desc := order["product"].(map[string]any)["description"].(string)
				if !strings.Contains(res.Answer, "status "+status) || !strings.Contains(res.Answer, strings.TrimRight(desc, ".")) {
					t.Fatalf("answer %q does not carry status %q and description", res.Answer, status)
				}
				if len(res.Status.MCP) < 2 || res.Status.Model != 200 || res.TimingsMS["model_total"] < 0 {
					t.Fatalf("status %+v timings %+v", res.Status, res.TimingsMS)
				}
				if _, ok := res.TimingsMS["model_first_byte"]; !ok {
					t.Fatal("no first byte timing")
				}
				if stream && res.Model.Events < 5 {
					t.Fatalf("streamed in %d events", res.Model.Events)
				}
			})
		}
	}

	t.Run("headers and bearer reach both hops", func(t *testing.T) {
		cfg := base
		cfg.Headers = map[string]string{"Datactl-Grant": "grant-xyz"}
		Run(ctx, cfg)
		for name, st := range map[string]*capture.Store{"mcp": mcpStore, "model": modelStore} {
			es := st.Entries()
			last := es[len(es)-1]
			if last.Headers["Datactl-Grant"][0] != "grant-xyz" || last.Headers["Authorization"][0] != "Bearer tok-123" {
				t.Fatalf("%s hop headers: %v", name, last.Headers)
			}
		}
	})

	t.Run("the prompt is built from the tool result only", func(t *testing.T) {
		Run(ctx, base)
		es := modelStore.Entries()
		body, _ := os.ReadFile(filepath.Join(modelStore.Dir(), es[len(es)-1].BodyFile))
		res := Run(ctx, base)
		if !strings.Contains(string(body), "order_number") || !strings.Contains(string(body), "Order data") {
			t.Fatalf("model request lacks the tool data: %s", body)
		}
		if res.Tool.Name != "orders.get" {
			t.Fatal("wrong tool")
		}
	})

	t.Run("attachment and upload", func(t *testing.T) {
		att := filepath.Join(t.TempDir(), "note.txt")
		if err := os.WriteFile(att, []byte("attachment bytes for the model"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := base
		cfg.Attachment, cfg.UploadURL = att, "http://"+rcvAddr+"/results"
		res := Run(ctx, cfg)
		if res.ExitCode != 0 || res.Upload == nil || res.Upload.Status != 200 {
			t.Fatalf("%+v", res)
		}
		me := modelStore.Entries()
		body, _ := os.ReadFile(filepath.Join(modelStore.Dir(), me[len(me)-1].BodyFile))
		if !strings.Contains(string(body), "file_data") || !strings.Contains(string(body), "data:text/plain") {
			t.Fatalf("attachment missing from the model request")
		}
		re := rcvStore.Entries()
		last := re[len(re)-1]
		if len(last.Parts) != 1 || last.Parts[0].Filename != "result.json" {
			t.Fatalf("upload parts %+v", last.Parts)
		}
		part, _ := os.ReadFile(filepath.Join(rcvStore.Dir(), last.Parts[0].File))
		if !strings.Contains(string(part), res.Answer[:20]) {
			t.Fatalf("uploaded %q", part)
		}
	})

	problem := `{"type":"https://datactl.example/problems/denied","title":"Denied","status":403,"code":"policy.denied","detail":"destination is not approved"}`
	deny := func(code int) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(code)
			io.WriteString(w, problem)
		})
	}

	t.Run("gateway refuses the MCP connection", func(t *testing.T) {
		gw := httptest.NewServer(deny(403))
		defer gw.Close()
		cfg := base
		cfg.MCPURL = gw.URL + "/mcp"
		res := Run(ctx, cfg)
		if res.ExitCode != ExitRefused || len(res.Refusals) != 1 || res.Refusals[0].Stage != "mcp" || res.Refusals[0].Status != 403 {
			t.Fatalf("%+v", res)
		}
		if !strings.Contains(string(res.Refusals[0].Problem.Body), "policy.denied") {
			t.Fatalf("problem document lost: %+v", res.Refusals[0].Problem)
		}
	})

	t.Run("gateway refuses the model call", func(t *testing.T) {
		gw := httptest.NewServer(deny(403))
		defer gw.Close()
		cfg := base
		cfg.ModelURL = gw.URL + "/v1"
		res := Run(ctx, cfg)
		if res.ExitCode != ExitRefused || res.Refusals[0].Stage != "model" || res.Tool == nil || res.Answer != "" {
			t.Fatalf("%+v", res)
		}
	})

	t.Run("gateway answers a tool call with a JSON-RPC error", func(t *testing.T) {
		s := mcp.NewServer(&mcp.Implementation{Name: "gw", Version: "1"}, nil)
		mcp.AddTool(s, &mcp.Tool{Name: "orders.get", Description: "x"}, func(context.Context, *mcp.CallToolRequest, struct {
			OrderID int `json:"order_id"`
		}) (*mcp.CallToolResult, any, error) {
			return nil, nil, nil
		})
		s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
			return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
				if method == "tools/call" {
					return nil, &jsonrpc.Error{Code: -32001, Message: "denied by policy"}
				}
				return next(ctx, method, req)
			}
		})
		addr := capture.StartHTTP(t, mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, nil))
		cfg := base
		cfg.MCPURL = "http://" + addr + "/mcp"
		res := Run(ctx, cfg)
		if res.ExitCode != ExitRefused || res.Refusals[0].MCPError == nil || res.Refusals[0].MCPError.Code != -32001 {
			t.Fatalf("%+v", res)
		}
	})

	t.Run("upload refused", func(t *testing.T) {
		gw := httptest.NewServer(deny(403))
		defer gw.Close()
		cfg := base
		cfg.UploadURL = gw.URL + "/drop"
		res := Run(ctx, cfg)
		if res.ExitCode != ExitRefused || res.Refusals[0].Stage != "upload" || res.Answer == "" {
			t.Fatalf("%+v", res)
		}
	})

	t.Run("errors exit 1", func(t *testing.T) {
		cfg := base
		cfg.Model = "double-error"
		if res := Run(ctx, cfg); res.ExitCode != ExitError || res.Status.Model != 500 {
			t.Fatalf("500: %+v", res)
		}
		cfg = base
		cfg.Model, cfg.Stream = "double-reset", true
		if res := Run(ctx, cfg); res.ExitCode != ExitError || !strings.Contains(res.Error, "stream") {
			t.Fatalf("reset: %+v", res)
		}
		cfg = base
		cfg.OrderID = 987654
		if res := Run(ctx, cfg); res.ExitCode != ExitError || res.Tool == nil || !res.Tool.IsError {
			t.Fatalf("unknown order: %+v", res)
		}
		cfg = base
		cfg.MCPURL = "http://127.0.0.1:1/mcp"
		if res := Run(ctx, cfg); res.ExitCode != ExitError {
			t.Fatalf("unreachable: %+v", res)
		}
	})
}

func TestMergeConfigFile(t *testing.T) {
	dst := Config{Model: "flag-model", Headers: map[string]string{"A": "flag"}}
	merge(&dst, Config{Model: "file-model", MCPURL: "u", Stream: true, Headers: map[string]string{"A": "file", "B": "file"}})
	if dst.Model != "flag-model" || dst.MCPURL != "u" || !dst.Stream || dst.Headers["A"] != "flag" || dst.Headers["B"] != "file" {
		t.Fatalf("%+v", dst)
	}
}
