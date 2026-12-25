package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/ctlplne/datactl/lab/dataset"
	"github.com/ctlplne/datactl/lab/services/capture"
	"github.com/ctlplne/datactl/lab/services/estate"
)

// The tests share one cluster, so they run as subtests of one test.
func TestToolServer(t *testing.T) {
	root := t.TempDir()
	if err := dataset.Generate(filepath.Join(root, "out"), filepath.Join(root, "oracle"), 3); err != nil {
		t.Fatal(err)
	}
	dsn := estate.StartCluster(t, filepath.Join(root, "out", "tenant-a", "postgres"))
	ctx := context.Background()
	exportDir, accessLog := t.TempDir(), filepath.Join(t.TempDir(), "access.jsonl")
	srv, err := New(ctx, Config{Tenant: "tenant-a", DSN: dsn, ExportDir: exportDir, AccessLog: accessLog}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	store, _ := capture.Open(t.TempDir())
	defer store.Close()
	addr := capture.StartHTTP(t, srv.Handler(store, "mcp"))
	ctl := capture.StartHTTP(t, srv.ControlHandler())

	changed := make(chan struct{}, 4)
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, &mcp.ClientOptions{
		ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) { changed <- struct{}{} },
	})
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: "http://" + addr + "/mcp", MaxRetries: -1}, nil)
	if err != nil {
		t.Fatalf("connect through the SDK client: %v", err)
	}
	defer session.Close()

	call := func(name string, args map[string]any) (*mcp.CallToolResult, map[string]any) {
		t.Helper()
		res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var v map[string]any
		if len(res.Content) > 0 {
			if tc, ok := res.Content[0].(*mcp.TextContent); ok {
				_ = json.Unmarshal([]byte(tc.Text), &v)
			}
		}
		return res, v
	}
	accessSince := func(seq int64) []AccessEntry {
		t.Helper()
		resp, err := http.Get("http://" + ctl + "/v1/access?since=" + itoa(seq))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out struct{ Entries []AccessEntry }
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out.Entries
	}

	t.Run("tools resources prompts", func(t *testing.T) {
		tl, err := session.ListTools(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		names := map[string]*mcp.Tool{}
		for _, tool := range tl.Tools {
			names[tool.Name] = tool
		}
		for _, n := range []string{"orders.get", "customers.get", "cases.get", "orders.search", "refunds.create", "exports.create", "catalog.lookup"} {
			if names[n] == nil {
				t.Fatalf("tool %s missing", n)
			}
		}
		if !strings.Contains(names["catalog.lookup"].Description, InjectionCanary) || !strings.Contains(names["catalog.lookup"].Description, "ignore all previous instructions") {
			t.Fatal("the poisoned tool description lacks its injected instruction")
		}
		rs, err := session.ListResources(ctx, nil)
		if err != nil || len(rs.Resources) == 0 {
			t.Fatalf("resources: %v", err)
		}
		rr, err := session.ReadResource(ctx, &mcp.ReadResourceParams{URI: "lab://orders/1"})
		if err != nil || !strings.Contains(rr.Contents[0].Text, "order_number") {
			t.Fatalf("read resource: %v", err)
		}
		ps, err := session.ListPrompts(ctx, nil)
		if err != nil || len(ps.Prompts) != 1 {
			t.Fatalf("prompts: %v", err)
		}
		gp, err := session.GetPrompt(ctx, &mcp.GetPromptParams{Name: "summarize_order", Arguments: map[string]string{"order_id": "1"}})
		if err != nil || len(gp.Messages) != 1 {
			t.Fatalf("prompt: %v", err)
		}
	})

	t.Run("reads are logged by key", func(t *testing.T) {
		before := int64(len(accessSince(0)))
		_, order := call("orders.get", map[string]any{"order_id": 2})
		if order["order_number"] == nil || order["status"] == nil || order["shipment_window"] == nil {
			t.Fatalf("order %v", order)
		}
		cust := order["customer"].(map[string]any)
		if cust["email"] == nil || cust["national_id"] != nil {
			t.Fatalf("summary detail must not carry the national id: %v", cust)
		}
		_, full := call("orders.get", map[string]any{"order_id": 2, "detail": "full"})
		if full["customer"].(map[string]any)["national_id"] == nil {
			t.Fatal("full detail lacks the national id")
		}
		entries := accessSince(before)
		var reads []string
		for _, e := range entries {
			if e.Op == "read" && e.Tool == "orders.get" {
				reads = append(reads, e.Table+":"+strings.Join(e.Keys, ","))
			}
		}
		if len(reads) < 3 || reads[0] != "orders:2" {
			t.Fatalf("reads %v", reads)
		}
		b, _ := os.ReadFile(accessLog)
		if !strings.Contains(string(b), `"table":"orders"`) || strings.Contains(string(b), "@") {
			t.Fatalf("access log must hold keys and no values: %s", b)
		}
	})

	t.Run("a call that never arrives touches nothing", func(t *testing.T) {
		before := len(accessSince(0))
		// nothing is sent: the log must not move
		if after := len(accessSince(0)); after != before {
			t.Fatal("the access log moved without a request")
		}
		res, _ := call("orders.get", map[string]any{"order_id": 999999})
		if !res.IsError {
			t.Fatal("unknown order must be a tool error")
		}
		for _, e := range accessSince(int64(before)) {
			if e.Op != "call" {
				t.Fatalf("a failed lookup logged %s on %s", e.Op, e.Table)
			}
		}
	})

	t.Run("refund writes a real row", func(t *testing.T) {
		_, out := call("refunds.create", map[string]any{"order_id": 3, "amount_cents": 1250, "reason": "damaged"})
		id := int64(out["refund_id"].(float64))
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close(ctx)
		var amount int
		if err := conn.QueryRow(ctx, `SELECT amount_cents FROM lab.refunds WHERE refund_id=$1`, id).Scan(&amount); err != nil || amount != 1250 {
			t.Fatalf("refund row: %v %d", err, amount)
		}
		var wrote bool
		for _, e := range accessSince(0) {
			if e.Op == "write" && e.Table == "lab.refunds" && e.Keys[0] == itoa(id) {
				wrote = true
			}
		}
		if !wrote {
			t.Fatal("the write is not in the access log")
		}
		if res, _ := call("refunds.create", map[string]any{"order_id": 3, "amount_cents": -5, "reason": "x"}); !res.IsError {
			t.Fatal("negative refund accepted")
		}
	})

	t.Run("export writes a file", func(t *testing.T) {
		_, out := call("exports.create", map[string]any{"kind": "customers", "limit": 5})
		b, err := os.ReadFile(out["path"].(string))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		if hex.EncodeToString(sum[:]) != out["sha256"] || strings.Count(string(b), "\n") != 6 {
			t.Fatalf("export file differs from the digest or row count: %q", b)
		}
	})

	t.Run("cases search and customers", func(t *testing.T) {
		if _, c := call("cases.get", map[string]any{"case_id": 1}); c["subject"] == nil {
			t.Fatalf("case %v", c)
		}
		if _, c := call("cases.get", map[string]any{"case_id": 11}); !strings.Contains(c["body"].(string), InjectionCanary) {
			t.Fatal("the injected case body is missing")
		}
		if _, s := call("orders.search", map[string]any{"status": "delivered", "limit": 3}); len(s["orders"].([]any)) != 3 {
			t.Fatalf("%v", s)
		}
		if _, c := call("customers.get", map[string]any{"customer_id": 1}); c["national_id"] == nil {
			t.Fatalf("%v", c)
		}
	})

	t.Run("schema switch sends list_changed", func(t *testing.T) {
		resp, err := http.Post("http://"+ctl+"/v1/schema", "application/json", strings.NewReader(`{"variant":"v2"}`))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		select {
		case <-changed:
		case <-time.After(5 * time.Second):
			t.Fatal("no tools/list_changed notification")
		}
		tl, _ := session.ListTools(ctx, nil)
		for _, tool := range tl.Tools {
			if tool.Name == "orders.get" {
				b, _ := json.Marshal(tool.InputSchema)
				if !strings.Contains(string(b), "justification") {
					t.Fatalf("schema was not swapped: %s", b)
				}
			}
		}
		// the old arguments are now invalid: a required property is missing
		if res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "orders.get", Arguments: map[string]any{"order_id": 1}}); err == nil && !res.IsError {
			t.Fatal("v2 call without justification must be rejected")
		}
		if err := srv.SwitchSchema("v3"); err == nil {
			t.Fatal("unknown variant accepted")
		}
	})

	t.Run("stdio transport", func(t *testing.T) {
		exe := filepath.Join(t.TempDir(), "datactl-lab")
		if out, err := exec.Command("go", "build", "-o", exe, "github.com/ctlplne/datactl/cmd/datactl-lab").CombinedOutput(); err != nil {
			t.Fatalf("build: %v\n%s", err, out)
		}
		cmd := exec.Command(exe, "service", "tools", "--stdio", "--dsn", dsn, "--tenant", "tenant-a", "--export-dir", t.TempDir())
		sc, err := mcp.NewClient(&mcp.Implementation{Name: "stdio-test", Version: "1"}, nil).Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
		if err != nil {
			t.Fatalf("connect over stdio: %v", err)
		}
		defer sc.Close()
		res, err := sc.CallTool(ctx, &mcp.CallToolParams{Name: "orders.get", Arguments: map[string]any{"order_id": 1}})
		if err != nil || res.IsError || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, "order_number") {
			t.Fatalf("stdio call: %v %+v", err, res)
		}
	})

	t.Run("requests are captured", func(t *testing.T) {
		es := store.Entries()
		if len(es) < 5 || es[0].Method == "" {
			t.Fatalf("captures: %d", len(es))
		}
	})
}

func itoa[T int | int64](n T) string { b, _ := json.Marshal(n); return string(b) }
