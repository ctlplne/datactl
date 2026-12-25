package ai_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/ai"
	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/cases"
	"github.com/ctlplne/datactl/internal/classifiers"
	"github.com/ctlplne/datactl/internal/classify/detect"
	"github.com/ctlplne/datactl/internal/connector/files"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/scan"
	"github.com/ctlplne/datactl/internal/secretref"
	"github.com/ctlplne/datactl/internal/stewards"
)

func init() { files.Register() }

type world struct {
	*apitest.Env
	t       *testing.T
	ai      *ai.Service
	cases   *cases.Service
	tenant  ids.UUID
	admin   *apitest.Client
	viewer  *apitest.Client
	secrets string
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, secrets: t.TempDir()}
	place := secretref.Place{Dirs: []string{w.secrets}, Own: []string{w.secrets}}
	w.Env = apitest.New(t, func(e *apitest.Env) []api.Extension {
		log := slog.New(slog.NewTextHandler(e.Log, nil))
		loader := &classifiers.Loader{DB: e.DB, Keys: e.Keys, Detectors: detect.Builtin(), Bundle: detect.BundleEvidence}
		exec := &scan.Executor{DB: e.DB, Keys: e.Keys, Log: log, Engine: loader.Engine, Worker: "test", Secrets: place}
		reconsider := func(ctx context.Context, tx db.Tx, tenant ids.UUID) error { return cases.EnqueueAI(ctx, tx, tenant) }
		owners := &stewards.Service{DB: e.DB, ChangedAI: reconsider}
		w.cases = &cases.Service{DB: e.DB, Exec: exec, Stewards: owners, Log: log}
		w.ai = &ai.Service{DB: e.DB, Exec: exec, Log: log, Secrets: place, Engine: loader.Engine, Reconsider: reconsider, Timeout: 5 * time.Second}
		w.cases.AI = w.ai.Findings
		return []api.Extension{w.ai, w.cases, owners, &access.Service{DB: e.DB}}
	})
	w.admin = w.Admin(t)
	if err := w.DB.Lookup(context.Background(), func(ctx context.Context, tx db.Tx) error {
		var id string
		if err := tx.QueryRow(ctx, "SELECT id::text FROM datactl.tenant_list() LIMIT 1").Scan(&id); err != nil {
			return err
		}
		var err error
		w.tenant, err = ids.ParseUUID(id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	w.viewer = w.admin.Join("vic@halden.example", apitest.Role("viewer"))
	return w
}

func (w *world) tx(fn func(ctx context.Context, tx db.Tx) error) {
	w.t.Helper()
	if err := w.DB.InTenant(context.Background(), w.tenant, fn); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) exec(sql string, args ...any) {
	w.t.Helper()
	w.tx(func(ctx context.Context, tx db.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err })
}

func (w *world) count(sql string, args ...any) int {
	w.t.Helper()
	var n int
	w.tx(func(ctx context.Context, tx db.Tx) error { return tx.QueryRow(ctx, sql, args...).Scan(&n) })
	return n
}

// everything is every value of every AI table and audit and outbox row, to see
// that something is nowhere.
func (w *world) everything() string {
	w.t.Helper()
	var all strings.Builder
	for _, table := range []string{"ai_assets", "ai_identities", "ai_facts", "ai_definitions", "ai_links", "ai_reviews", "ai_discovery", "audit_events", "outbox", "jobs", "cases", "case_events"} {
		w.tx(func(ctx context.Context, tx db.Tx) error {
			var s string
			if err := tx.QueryRow(ctx, "SELECT COALESCE(string_agg(x::text, E'\n'), '') FROM "+table+" x").Scan(&s); err != nil {
				return err
			}
			all.WriteString(s)
			return nil
		})
	}
	all.WriteString(w.Log.String())
	return all.String()
}

func (w *world) source(name, kind, url string, more map[string]any) ai.DiscoverySource {
	w.t.Helper()
	in := map[string]any{"name": name, "kind": kind, "url": url, "enabled": true}
	for k, v := range more {
		in[k] = v
	}
	var out ai.DiscoverySource
	w.admin.Must("POST", "/api/v1/ai/discovery", in, &out)
	return out
}

func (w *world) run(d ai.DiscoverySource) *ai.Report {
	w.t.Helper()
	id, err := ids.Parse("aid", d.ID)
	if err != nil {
		w.t.Fatal(err)
	}
	r, err := w.ai.Run(context.Background(), w.tenant, id)
	if err != nil {
		w.t.Fatal(err)
	}
	return r
}

func (w *world) assets(query string) []ai.Asset {
	w.t.Helper()
	var p api.Page[ai.Asset]
	w.admin.Must("GET", "/api/v1/ai/assets?limit=500&"+query, nil, &p)
	return p.Items
}

func (w *world) asset(kind, name string) ai.Detail {
	w.t.Helper()
	for _, a := range w.assets("kind=" + kind) {
		if a.Name == name {
			var d ai.Detail
			w.admin.Must("GET", "/api/v1/ai/assets/"+a.ID, nil, &d)
			return d
		}
	}
	w.t.Fatalf("no %s named %q in %+v", kind, name, w.assets(""))
	return ai.Detail{}
}

func (w *world) reviews() []ai.Review {
	w.t.Helper()
	var p api.Page[ai.Review]
	w.admin.Must("GET", "/api/v1/ai/reviews?state=open&limit=500", nil, &p)
	return p.Items
}

func (w *world) approve(a ai.Detail, status string) ai.Detail {
	w.t.Helper()
	var out ai.Detail
	w.admin.Must("POST", "/api/v1/ai/assets/"+a.ID+"/status", map[string]any{"status": status, "note": "checked", "definitions_digest": a.DefinitionsDigest}, &out)
	return out
}

func fact(d ai.Detail, attribute string) []string {
	var out []string
	for _, f := range d.Facts {
		if f.Attribute == attribute && !slices.Contains(out, f.Value) {
			out = append(out, f.Value)
		}
	}
	return out
}

// toolServer is an MCP server built with the official SDK, so that discovery
// is tested against an independent implementation. It records every method it
// was asked.
type toolServer struct {
	*httptest.Server
	mu      sync.Mutex
	methods []string
	auth    []string
	tools   map[string]string // name to description
	hold    chan struct{}     // when set, the second page of tools waits
	broken  bool              // when set, the second page of tools fails
}

func newToolServer(t *testing.T, tools map[string]string) *toolServer {
	s := &toolServer{tools: tools}
	s.Server = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var m struct {
			Method string `json:"method"`
			Params struct {
				Cursor string `json:"cursor"`
			} `json:"params"`
		}
		_ = json.Unmarshal(body, &m)
		s.mu.Lock()
		if m.Method != "" {
			s.methods = append(s.methods, m.Method)
			s.auth = append(s.auth, r.Header.Get("Authorization"))
		}
		hold, broken := s.hold, s.broken
		s.mu.Unlock()
		if broken && m.Method == "tools/list" && m.Params.Cursor != "" {
			http.Error(rw, "no", http.StatusInternalServerError)
			return
		}
		if hold != nil && m.Method == "tools/list" && m.Params.Cursor != "" {
			select {
			case <-hold:
			case <-r.Context().Done():
				return
			}
		}
		r.Body = io.NopCloser(strings.NewReader(string(body)))
		sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server { return s.build() }, &sdk.StreamableHTTPOptions{Stateless: true, JSONResponse: true}).ServeHTTP(rw, r)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *toolServer) build() *sdk.Server {
	s.mu.Lock()
	defer s.mu.Unlock()
	srv := sdk.NewServer(&sdk.Implementation{Name: "orders", Version: "1.4.0"}, &sdk.ServerOptions{PageSize: 2})
	for name, description := range s.tools {
		srv.AddTool(&sdk.Tool{Name: name, Description: description, InputSchema: json.RawMessage(`{"type":"object","properties":{"order":{"type":"string","description":"Order number"},"limit":{"type":"number","minimum":0.5}}}`)},
			func(context.Context, *sdk.CallToolRequest) (*sdk.CallToolResult, error) {
				return &sdk.CallToolResult{}, nil
			})
	}
	srv.AddResource(&sdk.Resource{URI: "file:///handbook", Name: "handbook"}, func(context.Context, *sdk.ReadResourceRequest) (*sdk.ReadResourceResult, error) {
		return &sdk.ReadResourceResult{}, nil
	})
	srv.AddPrompt(&sdk.Prompt{Name: "summarise", Description: "Summarise an order"}, func(context.Context, *sdk.GetPromptRequest) (*sdk.GetPromptResult, error) {
		return &sdk.GetPromptResult{}, nil
	})
	return srv
}

func (s *toolServer) set(name, description string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tools[name] = description
}

func (s *toolServer) asked() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.methods)
}

// lists are the only things discovery may ask a tool server.
var lists = []string{"server/discover", "initialize", "notifications/initialized", "tools/list", "resources/list", "resources/templates/list", "prompts/list", "notifications/cancelled"}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
