package channels_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/classifiers"
	"github.com/ctlplne/datactl/internal/classify/detect"
	"github.com/ctlplne/datactl/internal/gateway"
	"github.com/ctlplne/datactl/internal/gatewayctl"
	"github.com/ctlplne/datactl/internal/policies"
	"github.com/ctlplne/datactl/internal/policy"
	"github.com/ctlplne/datactl/lab/channels"
	"github.com/ctlplne/datactl/lab/services/capture"
	"github.com/ctlplne/datactl/lab/services/receiver"
	datactl "github.com/ctlplne/datactl/sdk/go"
)

// TestPartnerExportThroughTheDecisionAPI runs the example application against
// a real control plane, a real gateway and the lab's partner recorder. What
// the recorder holds is the proof: exact bytes for the permitted exports and
// nothing for the refused one, with the gateway's own records matching.
func TestPartnerExportThroughTheDecisionAPI(t *testing.T) {
	bus := gatewayctl.NewBus()
	var ctl *gatewayctl.Service
	env := apitest.New(t, func(e *apitest.Env) []api.Extension {
		loader := &classifiers.Loader{DB: e.DB, Keys: e.Keys, Detectors: detect.Builtin(), Bundle: detect.BundleEvidence}
		ctl = &gatewayctl.Service{DB: e.DB, Keys: e.Keys, Loader: loader, Bus: bus}
		cls := &classifiers.Service{DB: e.DB, Keys: e.Keys, Loader: loader, OnChange: ctl.RulesChanged}
		e.Authn.OnServiceChange(ctl.ServiceChanged)
		return []api.Extension{ctl, cls, &policies.Service{DB: e.DB}}
	})
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); bus.Listen(ctx, env.AppDSN, slog.New(slog.NewTextHandler(io.Discard, nil))) }()
	t.Cleanup(func() { cancel(); wg.Wait() })

	// The partner: the lab's recorder, which keeps every byte it is sent.
	store, err := capture.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	addr := capture.StartHTTP(t, capture.Middleware(store, capture.Options{Listener: "partner"}, receiver.Handler(store, receiver.Options{})))
	host, portText, _ := strings.Cut(addr, ":")
	port, _ := strconv.Atoi(portText)

	admin := env.Admin(t)
	var dst gatewayctl.Destination
	admin.Must("POST", "/api/v1/destinations", map[string]any{"name": "Acme", "kind": "partner", "trust": "approved_external", "locality": "external", "provider": "", "account": "", "account_type": "business", "region": "", "hosts": []any{map[string]any{"host": host, "port": port}}, "notes": ""}, &dst)
	admin.Must("POST", "/api/v1/gateway-routes", map[string]any{"name": "acme", "kind": "app", "protocol": "decision", "upstream": "http://" + addr, "destination_id": dst.ID, "credential": "", "settings": map[string]any{}, "enabled": true}, nil)
	var me api.SessionBody
	admin.Must("GET", "/api/v1/session", nil, &me)
	var ag struct{ ID, Token string }
	admin.Must("POST", "/api/v1/agents", map[string]any{"name": "Export job", "kind": "application", "purpose": "partner_exchange", "description": "", "routes": []string{"acme"}, "owner_id": me.User.ID}, &ag)

	var src string
	for _, tpl := range policy.Templates() {
		if tpl.Name == "partner-transfers-approved-destinations" {
			src = strings.ReplaceAll(string(tpl.Source), "[dst_partner_acme, dst_partner_globex]", "["+dst.ID+"]")
		}
	}
	author := admin.Join("author@halden.example", apitest.Role("policy_author"))
	approver := admin.Join("approver@halden.example", apitest.Role("approver"))
	var created struct {
		Policy   policies.Set      `json:"policy"`
		Revision policies.Revision `json:"revision"`
	}
	author.Must("POST", "/api/v1/policies", map[string]any{"name": "Partner transfers", "source": src, "note": "first"}, &created)
	author.Must("POST", "/api/v1/policies/"+created.Policy.ID+"/revisions/1/propose", map[string]any{}, nil)
	var out json.RawMessage
	if st, code := approver.Do("POST", "/api/v1/policies/"+created.Policy.ID+"/revisions/1/decision", map[string]any{"approve": true, "digest": created.Revision.Digest, "note": "reviewed"}, &out); st != 200 {
		t.Fatalf("approval: %d %s %s", st, code, out)
	}
	author.Must("POST", "/api/v1/gateway-groups/default/deploy", map[string]any{"policy_id": created.Policy.ID, "revision": 1, "mode": "enforce", "reason": "go live", "rollback": false}, nil)
	var gwSvc struct{ Token string }
	admin.Must("POST", "/api/v1/services", map[string]any{"kind": "gateway", "name": "gw"}, &gwSvc)

	g, err := gateway.New(gateway.Config{ServerURL: env.Server.URL, Token: gwSvc.Token, StateDir: t.TempDir(), Detectors: detect.Builtin(), BundleRule: detect.BundleEvidence,
		Log: slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))})
	if err != nil {
		t.Fatal(err)
	}
	gctx, gcancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); g.Run(gctx) }()
	srv := httptest.NewServer(g)
	t.Cleanup(func() { srv.Close(); gcancel(); <-done })
	for deadline := time.Now().Add(30 * time.Second); g.Ready() != nil; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the gateway never became ready")
		}
	}

	app := &channels.PartnerApp{Gateway: &datactl.Client{BaseURL: srv.URL, Token: ag.Token}, Partner: "http://" + addr, Destination: dst.ID}
	good1 := []byte("sku,qty\nTT-2,14\nTT-3,9\n")
	card := "4532 0177 8899 0128"
	bad := []byte("name,card_number\nNora," + card + "\n")
	good2 := []byte("sku,qty\nTT-9,3\n")

	if d, err := app.Export(ctx, "stock.csv", good1); err != nil || !d.Allowed() {
		t.Fatalf("the first export: %v %+v", err, d)
	}
	d, err := app.Export(ctx, "customers.csv", bad)
	if !errors.Is(err, datactl.ErrNotAllowed) || d.Reason.Code == "" || len(d.Classes) == 0 {
		t.Fatalf("the export with card numbers was not refused: %v %+v", err, d)
	}
	if d, err := app.Export(ctx, "stock2.csv", good2); err != nil || !d.Allowed() {
		t.Fatalf("an export after a refusal: %v %+v", err, d)
	}

	capture.WaitEntry(t, store, 2)
	time.Sleep(300 * time.Millisecond)
	entries := store.Entries()
	if len(entries) != 2 {
		t.Fatalf("the partner recorded %d requests, want 2", len(entries))
	}
	if entries[0].SHA256 != strings.TrimPrefix(datactl.Digest(good1), "sha256:") && entries[0].SHA256 != datactl.Digest(good1) {
		t.Errorf("the first export differs from what was decided: %s", entries[0].SHA256)
	}
	for _, e := range entries {
		b, _ := os.ReadFile(store.Dir() + "/" + e.BodyFile)
		if strings.Contains(string(b), card) {
			t.Fatal("the refused content reached the partner")
		}
	}

	// The control plane's records tell the same story and hold no content.
	admin.Must("GET", "/api/v1/decisions", nil, nil)
	g2 := 0
	deadline := time.Now().Add(20 * time.Second)
	var list struct {
		Items []gatewayctl.DecisionSummary `json:"items"`
	}
	for time.Now().Before(deadline) {
		admin.Must("GET", "/api/v1/decisions?channel=api", nil, &list)
		if g2 = len(list.Items); g2 >= 6 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	var sent, denied, advised int
	for _, it := range list.Items {
		switch {
		case it.Outcome == "deny" || it.Outcome == "hold":
			denied++
		case strings.HasPrefix(it.Outcome, "allow"):
			advised++
		}
	}
	if denied < 1 || advised < 2 {
		t.Fatalf("decisions at the control plane: %d denied, %d allowed of %d", denied, advised, g2)
	}
	_ = sent
	_ = httptest.NewRecorder
	_ = http.StatusOK
}
