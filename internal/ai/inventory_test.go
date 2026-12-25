package ai_test

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/ai"
	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/cases"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// agent registers an agent as the gateway control plane stores it, with a
// model route and a tool route.
type gatewayWorld struct {
	*world
	agent, destination, other ids.UUID
}

func newGatewayWorld(t *testing.T, mcpURL string) *gatewayWorld {
	t.Helper()
	g := &gatewayWorld{world: newWorld(t), agent: ids.New(), destination: ids.New(), other: ids.New()}
	tn := g.tenant.String()
	g.exec("INSERT INTO service_identities (tenant_id, id, kind, name) VALUES ($1,$2,'agent','Order helper')", tn, g.agent.String())
	g.exec("INSERT INTO destinations (tenant_id, id, name, kind, trust, locality) VALUES ($1,$2,'Own model','model','approved','local')", tn, g.destination.String())
	g.exec("INSERT INTO destinations (tenant_id, id, name, kind) VALUES ($1,$2,'Somewhere else','model')", tn, g.other.String())
	g.exec(`INSERT INTO gateway_routes (tenant_id, id, name, kind, protocol, upstream, destination_id) VALUES ($1,$2,'llm','model','openai','http://models.internal:8000/v1',$3)`, tn, ids.New().String(), g.destination.String())
	g.exec(`INSERT INTO gateway_routes (tenant_id, id, name, kind, protocol, upstream, destination_id) VALUES ($1,$2,'orders','mcp','mcp',$4,$3)`, tn, ids.New().String(), g.destination.String(), mcpURL)
	g.exec("INSERT INTO agents (tenant_id, service_id, purpose, routes) VALUES ($1,$2,'order_support','{llm,orders}')", tn, g.agent.String())
	return g
}

// decided stores a decision record as a gateway reports it.
func (g *gatewayWorld) decided(at time.Time, channel, action, outcome string, destination ids.UUID, kind, ref string, classes ...string) {
	g.t.Helper()
	record, err := json.Marshal(map[string]any{"request": map[string]any{"resources": []map[string]any{{"kind": kind, "ref": ref}}}})
	if err != nil {
		g.t.Fatal(err)
	}
	if classes == nil {
		classes = []string{}
	}
	g.exec(`INSERT INTO decisions (tenant_id, id, at, channel, action, outcome, mode, subject_id, destination_id, classes, record) VALUES ($1,$2,$3,$4,$5,$6,'enforce',$7,$8,$9,$10)`,
		g.tenant.String(), ids.New().String(), at, channel, action, outcome, ids.Format("svc", g.agent), ids.Format("dst", destination), classes, record)
}

func (g *gatewayWorld) observe() {
	g.t.Helper()
	if _, err := g.ai.ObserveGateway(context.Background(), g.tenant); err != nil {
		g.t.Fatal(err)
	}
}

func (g *gatewayWorld) evaluate() []cases.Case {
	g.t.Helper()
	if err := g.ai.RefreshReach(context.Background(), g.tenant); err != nil {
		g.t.Fatal(err)
	}
	if _, err := g.cases.EvaluateAI(context.Background(), g.tenant); err != nil {
		g.t.Fatal(err)
	}
	var p api.Page[cases.Case]
	g.admin.Must("GET", "/api/v1/cases?kind=ai&state=unfinished&limit=200", nil, &p)
	return p.Items
}

func rulesOf(list []cases.Case) []string {
	var out []string
	for _, c := range list {
		out = append(out, c.Rule)
	}
	slices.Sort(out)
	return out
}

func names(list []ai.Asset) []string {
	out := []string{}
	for _, a := range list {
		out = append(out, a.Name)
	}
	slices.Sort(out)
	return out
}

func TestWhatTheGatewaySeesAndWhatWasApproved(t *testing.T) {
	server := newToolServer(t, map[string]string{"find_order": "Find an order"})
	g := newGatewayWorld(t, server.URL)
	before := time.Now().Add(-time.Minute)
	g.decided(before, "gateway.model", "model.submit", "allow", g.destination, "model", "qwen", "pii.email")
	g.decided(before, "gateway.mcp", "tool.call", "allow", g.destination, "tool", "orders/find_order")
	g.decided(before, "gateway.mcp", "tool.call", "deny", g.destination, "tool", "orders/drop_tables")
	g.observe()
	g.observe()

	agent := g.asset("agent", "Order helper")
	model := g.asset("model", "qwen")
	tool := g.asset("mcp_tool", "find_order")
	if agent.LastUsed == nil || agent.ServiceID != ids.Format("svc", g.agent) || !slices.Equal(fact(agent, "data_class"), []string{"pii.email"}) || !slices.Equal(fact(agent, "route"), []string{"llm", "orders"}) {
		t.Fatalf("agent: %+v", agent)
	}
	if n := g.count("SELECT count(*) FROM ai_assets WHERE name = 'drop_tables'"); n != 0 {
		t.Fatal("a refused call is not a use")
	}
	var uses int64
	for _, l := range agent.Links {
		if l.ID == model.ID && l.Kind == "uses" {
			uses = l.Uses
		}
	}
	if uses != 1 {
		t.Fatalf("volume after looking twice: %d in %+v", uses, agent.Links)
	}
	if got := g.reviews(); len(got) != 0 {
		t.Fatalf("a first look is not a change: %+v", got)
	}

	// The model that discovery finds at the address of the route is the one the
	// gateway saw; the tool server likewise.
	if !slices.Contains(model.Identities, "model:http://models.internal:8000/qwen") {
		t.Fatalf("model: %v", model.Identities)
	}
	g.run(g.source("Orders server", "mcp", server.URL, nil))
	if again := g.asset("mcp_tool", "find_order"); again.ID != tool.ID || again.Digest == "" {
		t.Fatalf("discovery and use are two entries: %+v %+v", tool.Asset, again.Asset)
	}

	var rec ai.Reconciliation
	g.admin.Must("GET", "/api/v1/ai/reconciliation", nil, &rec)
	if got := names(rec.Unapproved); !slices.Equal(got, []string{"Order helper", "llm", "orders", "qwen"}) {
		t.Fatalf("unapproved in use: %v", got)
	}
	open := g.evaluate()
	if got := rulesOf(open); !slices.Equal(got, []string{"ai.unapproved", "ai.unapproved", "ai.unapproved", "ai.unapproved"}) {
		t.Fatalf("cases: %v", got)
	}

	// Approving closes the case; an approved agent without owner opens another.
	g.approve(g.asset("agent", "Order helper"), "approved")
	g.approve(g.asset("model", "qwen"), "prohibited")
	open = g.evaluate()
	if got := rulesOf(open); !slices.Equal(got, []string{"ai.unapproved", "ai.unapproved", "ai.unowned"}) {
		t.Fatalf("cases: %v", got)
	}
	// The prohibited model is used again.
	g.decided(time.Now().Add(time.Second), "gateway.model", "model.submit", "allow", g.destination, "model", "qwen")
	g.observe()
	if got := rulesOf(g.evaluate()); !slices.Contains(got, "ai.prohibited") {
		t.Fatalf("cases: %v", got)
	}
	// Somebody accepts to own the agent.
	owner := g.admin.Join("olga@halden.example", apitest.Role("data_owner"))
	var me struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	}
	owner.Must("GET", "/api/v1/session", nil, &me)
	var st struct {
		ID string `json:"id"`
	}
	g.admin.Must("POST", "/api/v1/stewardships", map[string]any{"target_type": "ai", "target_id": g.asset("agent", "Order helper").ID, "role": "owner", "user_id": me.User.ID, "evidence": "Built it.", "answer_in_days": 0}, &st)
	owner.Must("POST", "/api/v1/stewardships/"+st.ID+"/answer", map[string]any{"accept": true, "note": ""}, nil)
	if a := g.asset("agent", "Order helper"); a.OwnerID != me.User.ID {
		t.Fatalf("owner: %+v", a.Asset)
	}
	if got := rulesOf(g.evaluate()); slices.Contains(got, "ai.unowned") {
		t.Fatalf("cases: %v", got)
	}

	// A new place for its data and a new class are changes.
	g.decided(before, "gateway.model", "model.submit", "allow", g.other, "model", "qwen", "pii.national_id")
	g.observe()
	g.observe()
	var kinds []string
	for _, r := range g.reviews() {
		if r.AssetName == "Order helper" {
			kinds = append(kinds, r.Kind)
		}
	}
	slices.Sort(kinds)
	if !slices.Equal(kinds, []string{"new_data_class", "new_destination"}) {
		t.Fatalf("reviews: %v", kinds)
	}
}

func TestReachJoinsAccountsWithTheAccessGraph(t *testing.T) {
	g := newGatewayWorld(t, "http://tools.internal:9000/mcp")
	g.observe()
	agent := g.asset("agent", "Order helper")
	var r ai.Reach
	g.admin.Must("GET", "/api/v1/ai/assets/"+agent.ID+"/reach", nil, &r)
	if r.Complete || len(r.Unknown) == 0 || !strings.Contains(strings.Join(r.Unknown, " "), "unknown") {
		t.Fatalf("without an account, reach is unknown and not empty: %+v", r)
	}

	// A source with a restricted file that everybody can read and a
	// confidential one that only the agent's account can.
	tn, source := g.tenant.String(), ids.New()
	account, everyone, open, closed, broad, own := ids.New(), ids.New(), ids.New(), ids.New(), ids.New(), ids.New()
	g.exec("INSERT INTO sources (tenant_id, id, kind, name, status, access_at) VALUES ($1,$2,'files','HR share','active',now())", tn, source.String())
	g.exec("INSERT INTO principals (tenant_id, id, source_id, provider_id, kind, name) VALUES ($1,$2,$3,'u1','user','svc-helper')", tn, account.String(), source.String())
	// An operator says that the account belongs to the registered agent.
	g.admin.Must("PUT", "/api/v1/principals/"+ids.Format("prn", account)+"/identity", map[string]any{"identity_id": "", "kind": "", "name": "", "email": "", "service_id": ids.Format("svc", g.agent)}, nil)
	g.exec("INSERT INTO principals (tenant_id, id, source_id, provider_id, kind, name) VALUES ($1,$2,$3,'all','everyone','Everyone')", tn, everyone.String(), source.String())
	for id, path := range map[ids.UUID]string{open: "payroll.csv", closed: "notes.txt"} {
		tier := "restricted"
		if id == closed {
			tier = "confidential"
		}
		g.exec("INSERT INTO objects (tenant_id, id, source_id, provider_id, kind, name, path, max_tier) VALUES ($1,$2,$3,$4,'file',$4,$4,$5)", tn, id.String(), source.String(), path, tier)
	}
	g.exec("INSERT INTO findings (tenant_id, id, source_id, object_id, class_id, tier, confidence, occurrences) VALUES ($1,$2,$3,$4,'pii.iban','restricted',0.9,3)", tn, ids.New().String(), source.String(), open.String())
	for _, x := range []struct{ id, object, principal ids.UUID }{{broad, open, everyone}, {own, closed, account}} {
		g.exec(`INSERT INTO grants (tenant_id, id, source_id, object_id, principal_id, actions, native, effect, change_ref, fingerprint) VALUES ($1,$2,$3,$4,$5,'{read}','r','allow',$6,$7)`,
			tn, x.id.String(), source.String(), x.object.String(), x.principal.String(), "ref-"+x.id.String(), []byte(x.id.String()))
	}
	g.admin.Must("GET", "/api/v1/ai/assets/"+agent.ID+"/reach", nil, &r)
	if r.Counts["restricted"] != 1 || r.Counts["confidential"] != 1 || !slices.Equal(r.Classes, []string{"pii.iban"}) || len(r.Items) != 2 || r.Items[0].How == "" {
		t.Fatalf("reach: %+v", r)
	}
	var over ai.Reach
	g.admin.Must("GET", "/api/v1/ai/assets/"+agent.ID+"/reach?overshared=true", nil, &over)
	if len(over.Items) != 1 || !over.Items[0].Overshared || over.Items[0].Path != "payroll.csv" || len(over.Fixes) != 1 || !slices.Equal(over.Fixes[0].Grants, []string{ids.Format("agr", broad)}) {
		t.Fatalf("overshared: %+v", over)
	}
	if len(r.Destinations) != 2 || r.Destinations[0].Name != "Own model" {
		t.Fatalf("destinations: %+v", r.Destinations)
	}

	// Restricted data without approval is a case until it is approved for it.
	if got := rulesOf(g.evaluate()); !slices.Contains(got, "ai.restricted_reach") {
		t.Fatalf("cases: %v", got)
	}
	a := g.asset("agent", "Order helper")
	if a.Restricted != 1 || a.Confidential != 1 {
		t.Fatalf("counts: %+v", a.Asset)
	}
	// A source whose permissions cannot be told does not make the case go away.
	g.exec("UPDATE sources SET access_at = NULL WHERE id = $1", source.String())
	if got := rulesOf(g.evaluate()); !slices.Contains(got, "ai.restricted_reach") {
		t.Fatalf("a blind spot closed the case: %v", got)
	}
	g.exec("UPDATE sources SET access_at = now() WHERE id = $1", source.String())
	g.evaluate()
	a = g.asset("agent", "Order helper")
	g.admin.Must("PUT", "/api/v1/ai/assets/"+a.ID, map[string]any{"version": a.Version, "name": a.Name, "description": "", "purpose": "order_support", "environment": "production",
		"approved_tiers": []string{"restricted", "confidential"}, "approved_destinations": []string{ids.Format("dst", g.destination)}, "account_ids": []string{}}, nil)
	if got := rulesOf(g.evaluate()); slices.Contains(got, "ai.restricted_reach") {
		t.Fatalf("cases: %v", got)
	}
}

func TestImportPreviewsAndNeverJoinsByName(t *testing.T) {
	w := newWorld(t)
	model := newToolServer(t, map[string]string{"a": "b"})
	w.run(w.source("Orders server", "mcp", model.URL, nil))
	csv := "kind,name,purpose,url\n" +
		"mcp_server,orders,order support,\n" +
		"mcp_server,Orders server,order support," + model.URL + "\n" +
		"training_dataset,tickets-2025,training,\n" +
		"spaceship,x,,\n"
	var pre ai.ImportResult
	w.admin.Must("POST", "/api/v1/ai/import", map[string]any{"format": "csv", "content": csv, "apply": false}, &pre)
	if pre.Applied || pre.Counts["create"] != 2 || pre.Counts["annotate"] != 1 || pre.Counts["invalid"] != 1 || pre.Rows[0].Warning == "" {
		t.Fatalf("preview: %+v", pre)
	}
	if n := w.count("SELECT count(*) FROM ai_assets WHERE declared"); n != 0 {
		t.Fatalf("a preview changed %d entries", n)
	}
	if status, code := w.admin.Do("POST", "/api/v1/ai/import", map[string]any{"format": "csv", "content": csv + "framework,x,,\n", "apply": true, "preview_digest": pre.Digest}, nil); status != http.StatusConflict || code != "changed" {
		t.Fatalf("%d %s", status, code)
	}
	var done ai.ImportResult
	w.admin.Must("POST", "/api/v1/ai/import", map[string]any{"format": "csv", "content": csv, "apply": true, "preview_digest": pre.Digest}, &done)
	if !done.Applied || done.Counts["create"] != 2 {
		t.Fatalf("%+v", done)
	}
	var observed, declared ai.Detail
	w.admin.Must("GET", "/api/v1/ai/assets/"+done.Rows[1].Entry, nil, &observed)
	w.admin.Must("GET", "/api/v1/ai/assets/"+done.Rows[0].Entry, nil, &declared)
	if observed.ID == declared.ID || declared.FirstSeen != nil || observed.FirstSeen == nil || !observed.Declared {
		t.Fatalf("declared and observed: %+v / %+v", declared.Asset, observed.Asset)
	}
	var rec ai.Reconciliation
	w.admin.Must("GET", "/api/v1/ai/reconciliation", nil, &rec)
	if len(rec.Duplicates) != 1 {
		t.Fatalf("duplicates: %+v", rec.Duplicates)
	}
	// Merging what was observed into the declared entry keeps its evidence, so
	// that the next run finds the same one.
	var merged ai.Detail
	w.admin.Must("POST", "/api/v1/ai/assets/"+observed.ID+"/merge", map[string]any{"into_id": declared.ID}, &merged)
	if merged.ID != declared.ID || len(merged.Identities) != 2 || merged.FirstSeen == nil {
		t.Fatalf("merged: %+v", merged)
	}
	before := len(w.assets(""))
	w.run(w.source("Again", "mcp", model.URL, nil))
	if after := len(w.assets("")); after != before {
		t.Fatalf("the merged entry was found as a new one: %d then %d", before, after)
	}
	w.admin.Must("GET", "/api/v1/ai/reconciliation", nil, &rec)
	if len(rec.Duplicates) != 0 {
		t.Fatalf("duplicates: %+v", rec.Duplicates)
	}
}

func TestPermissionsTenantsAndAudit(t *testing.T) {
	w := newWorld(t)
	var d ai.Detail
	w.admin.Must("POST", "/api/v1/ai/assets", map[string]any{"kind": "assistant", "name": "Support assistant", "purpose": "support"}, &d)
	w.viewer.Must("GET", "/api/v1/ai/assets", nil, nil)
	for _, c := range []struct {
		method, path string
		body         any
	}{
		{"POST", "/api/v1/ai/assets", map[string]any{"kind": "assistant", "name": "x"}},
		{"POST", "/api/v1/ai/assets/" + d.ID + "/status", map[string]any{"status": "approved", "note": ""}},
		{"POST", "/api/v1/ai/assets/" + d.ID + "/approval", map[string]any{"status": "approved", "note": ""}},
		{"POST", "/api/v1/ai/import", map[string]any{"format": "json", "content": "[]", "apply": false}},
		{"POST", "/api/v1/ai/discovery", map[string]any{"name": "x", "kind": "mcp", "url": "http://127.0.0.1:1", "enabled": true}},
		{"POST", "/api/v1/ai/reviews/air_00000000000000000000000000/decision", map[string]any{"accept": true, "note": ""}},
	} {
		if status, code := w.viewer.Do(c.method, c.path, c.body, nil); status != http.StatusForbidden || code != "forbidden" {
			t.Errorf("%s %s by a viewer: %d %s", c.method, c.path, status, code)
		}
	}
	// An analyst manages entries and cannot approve them.
	analyst := w.admin.Join("ana@halden.example", apitest.Role("security_analyst"))
	analyst.Must("POST", "/api/v1/ai/assets/"+d.ID+"/status", map[string]any{"status": "discovered", "note": ""}, nil)
	if status, code := analyst.Do("POST", "/api/v1/ai/assets/"+d.ID+"/status", map[string]any{"status": "approved", "note": ""}, nil); status != http.StatusForbidden || code != "forbidden" {
		t.Fatalf("an analyst approved: %d %s", status, code)
	}
	analyst.Must("GET", "/api/v1/ai/assets/"+d.ID, nil, &d)
	if status, code := analyst.Do("PUT", "/api/v1/ai/assets/"+d.ID, map[string]any{"version": d.Version, "name": d.Name, "description": "", "purpose": "", "environment": "unknown",
		"approved_tiers": []string{"restricted"}, "approved_destinations": []string{}, "account_ids": []string{}}, nil); status != http.StatusForbidden || code != "forbidden" {
		t.Fatalf("an analyst approved a tier: %d %s", status, code)
	}
	approver := w.admin.Join("pia@halden.example", apitest.Role("approver"))
	approver.Must("POST", "/api/v1/ai/assets/"+d.ID+"/approval", map[string]any{"status": "approved", "note": "", "approved_tiers": []string{"internal"}}, &d)
	if !slices.Equal(d.ApprovedTiers, []string{"internal"}) {
		t.Fatalf("tiers: %v", d.ApprovedTiers)
	}
	for _, action := range []string{"ai.register", "ai.status"} {
		if w.count("SELECT count(*) FROM audit_events WHERE action = $1", action) == 0 || w.count("SELECT count(*) FROM outbox WHERE topic = $1", action) == 0 {
			t.Fatalf("%s is not recorded", action)
		}
	}
	// Another tenant sees nothing and cannot write into this one.
	other := w.NewTenant(t, "other")
	for _, table := range []string{"ai_assets", "ai_identities", "ai_facts"} {
		var n int
		if err := w.DB.InTenant(context.Background(), other, func(ctx context.Context, tx db.Tx) error {
			return tx.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&n)
		}); err != nil || n != 0 {
			t.Fatalf("%s: another tenant sees %d rows, %v", table, n, err)
		}
	}
	err := w.DB.InTenant(context.Background(), other, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO ai_assets (tenant_id, id, kind, name, name_key) VALUES ($1,$2,'agent','x','x')", w.tenant.String(), ids.New().String())
		return err
	})
	if err == nil {
		t.Fatal("another tenant wrote into this one")
	}
}

func TestFilesThatShowAI(t *testing.T) {
	w := newWorld(t)
	root := t.TempDir()
	secret := looksLikeASecret()
	write(t, filepath.Join(root, "app/.mcp.json"), `{"mcpServers":{"crm":{"url":"https://user:pw@crm.internal/mcp?token=abc123"},"git":{"command":"/usr/bin/npx","args":["-y","@example/git-server","--token","`+secret+`"],"env":{"GITHUB_TOKEN":"`+secret+`"}}}}`)
	write(t, filepath.Join(root, "app/compose.yaml"), "services:\n  llm:\n    image: ollama/ollama:0.5\n  vectors:\n    image: qdrant/qdrant\n  web:\n    image: nginx\n")
	write(t, filepath.Join(root, "app/requirements.txt"), "flask==3.0\nlangchain==0.3.1\nopenai>=1.2\n")
	write(t, filepath.Join(root, "models/Modelfile"), "FROM llama3:8b\nSYSTEM be brief\n")
	gguf := "GGUF\x03\x00\x00\x00" + strings.Repeat("w", 200)
	write(t, filepath.Join(root, "models/tiny.gguf"), gguf)
	header := `{"__metadata__":{}}`
	st := binary.LittleEndian.AppendUint64(nil, uint64(len(header)))
	write(t, filepath.Join(root, "models/part.safetensors"), string(st)+header)
	write(t, filepath.Join(root, "models/fake.gguf"), "not a model at all, only named like one")

	source := ids.New()
	settings, err := json.Marshal(map[string]string{"roots": root})
	if err != nil {
		t.Fatal(err)
	}
	w.exec("INSERT INTO sources (tenant_id, id, kind, name, status, read_mode, settings) VALUES ($1,$2,'files','Projects','active','full',$3)", w.tenant.String(), source.String(), settings)
	d := w.source("Projects", "files", "", map[string]any{"source_id": ids.Format("src", source)})
	r := w.run(d)
	if r.State != "ok" {
		t.Fatalf("%+v", r)
	}
	got := map[string]string{}
	for _, a := range w.assets("") {
		got[a.Name] = a.Kind
	}
	for name, kind := range map[string]string{"crm": "mcp_server", "git": "mcp_server", "ollama": "model_runtime", "qdrant": "vector_store", "langchain": "framework", "openai": "framework",
		"models/Modelfile": "model", "tiny.gguf": "model_file", "part.safetensors": "model_file"} {
		if got[name] != kind {
			t.Errorf("%s: %q, want %s (%v)", name, got[name], kind, got)
		}
	}
	if len(got) != 9 {
		t.Errorf("entries: %v", got)
	}
	m := w.asset("model_file", "tiny.gguf")
	if len(fact(m, "digest")) != 1 || !strings.HasPrefix(fact(m, "digest")[0], "sha256:") || !slices.Equal(fact(m, "size_bytes"), []string{strconv.Itoa(len(gguf))}) {
		t.Errorf("model file: %+v", m.Facts)
	}
	git := w.asset("mcp_server", "git")
	found := fact(git, "secret_in_file")
	if len(found) == 0 || !strings.HasPrefix(found[0], "credential.") || !strings.Contains(found[0], "app/.mcp.json line 1") {
		t.Errorf("the secret is reported by class and place: %v", found)
	}
	for _, hidden := range []string{secret, "abc123", "user:pw"} {
		if strings.Contains(w.everything(), hidden) {
			t.Fatalf("%q was stored or logged", hidden[:3])
		}
	}
	// A folder that cannot be read is said.
	w.exec("UPDATE sources SET read_mode = 'metadata' WHERE id = $1", source.String())
	if r := w.run(d); r.State != "partial" || r.Problem == "" {
		t.Fatalf("metadata only: %+v", r)
	}
	w.exec("UPDATE sources SET settings = $1, read_mode = 'full' WHERE id = $2", `{"roots":"/does/not/exist"}`, source.String())
	if r := w.run(d); r.State == "ok" {
		t.Fatalf("a missing folder is not an empty one: %+v", r)
	}
}
