package activity_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/activity"
	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/cases"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/scan"
	"github.com/ctlplne/datactl/internal/stewards"
)

func TestSignedPushesImportsAndTheGatewayOverTheAPI(t *testing.T) {
	var svc *activity.Service
	env := apitest.New(t, func(e *apitest.Env) []api.Extension {
		exec := &scan.Executor{DB: e.DB, Keys: e.Keys, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
		cs := &cases.Service{DB: e.DB, Exec: exec, Stewards: &stewards.Service{DB: e.DB}}
		svc = &activity.Service{DB: e.DB, Keys: e.Keys, Exec: exec, Cases: cs}
		return []api.Extension{svc, cs}
	})
	admin := env.Admin(t)
	var tenant ids.UUID
	if err := env.DB.Lookup(context.Background(), func(ctx context.Context, tx db.Tx) error {
		var id string
		if err := tx.QueryRow(ctx, "SELECT id::text FROM datactl.tenant_list() LIMIT 1").Scan(&id); err != nil {
			return err
		}
		var err error
		tenant, err = ids.ParseUUID(id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	source, account, object, identity := ids.New(), ids.New(), ids.New(), ids.New()
	agent, other := func() (string, string) {
		p := &authn.Principal{Kind: "user", Tenant: tenant}
		a, tok, err := env.Authn.CreateService(context.Background(), p, authn.ServiceInput{Kind: "integration", Name: "siem"})
		if err != nil {
			t.Fatal(err)
		}
		_, tok2, err := env.Authn.CreateService(context.Background(), p, authn.ServiceInput{Kind: "integration", Name: "other"})
		if err != nil {
			t.Fatal(err)
		}
		return a.ID + "|" + tok, tok2
	}()
	senderID, token, _ := strings.Cut(agent, "|")
	sender, err := ids.Parse("svc", senderID)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.DB.InTenant(context.Background(), tenant, func(ctx context.Context, tx db.Tx) error {
		tn := tenant.String()
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{"INSERT INTO sources (tenant_id, id, kind, name, status) VALUES ($1,$2,'saas','crm','active')", []any{tn, source.String()}},
			{"INSERT INTO identities (tenant_id, id, kind, name, service_id) VALUES ($1,$2,'agent','Report agent',$3)", []any{tn, identity.String(), sender.String()}},
			{"INSERT INTO principals (tenant_id, id, source_id, provider_id, kind, name, identity_id) VALUES ($1,$2,$3,'crm:u:1','service','reporter',$4)", []any{tn, account.String(), source.String(), identity.String()}},
			{"INSERT INTO objects (tenant_id, id, source_id, provider_id, namespace, kind, name, path, max_tier) VALUES ($1,$2,$3,'crm:t:1','crm','table','contacts','contacts','restricted')", []any{tn, object.String(), source.String()}},
		} {
			if _, err := tx.Exec(ctx, q.sql, q.args...); err != nil {
				return err
			}
		}
		record := `{"request":{"resources":[{"ref":"` + ids.Format("obj", object) + `","source":"` + ids.Format("src", source) + `"}]},"release":{"status":"forwarded","bytes":2048}}`
		_, err := tx.Exec(ctx, `INSERT INTO decisions (tenant_id, id, at, channel, action, outcome, mode, subject_id, record) VALUES ($1,$2,$3,'mcp','read','allow','enforce',$4,$5)`,
			tn, ids.New().String(), time.Now().Add(-time.Minute).UTC(), ids.Format("svc", sender), record)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var feed activity.Feed
	admin.Must("POST", "/api/v1/sources/"+ids.Format("src", source)+"/activity-feeds", map[string]any{"kind": "push_datactl", "name": "siem", "sender_id": senderID}, &feed)
	if feed.Secret == "" || feed.State != "never" {
		t.Fatalf("%+v", feed)
	}
	now := time.Now().UTC().Truncate(time.Second)
	event := func(id, action string) map[string]any {
		return map[string]any{"id": id, "time": now.Add(-time.Minute).Format(time.RFC3339), "actor": map[string]any{"id": "crm:u:1"}, "action": action, "outcome": "success", "object": map[string]any{"id": "crm:t:1"}, "rows": 5}
	}
	body, err := json.Marshal(map[string]any{"through": now.Format(time.RFC3339), "events": []any{event("e1", "read"), event("e2", "delete"), event("e1", "read"),
		map[string]any{"id": "bad", "time": "yesterday"}}})
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/activity/ingest/" + feed.ID
	send := func(tok, signature string) (int, string, activity.Pushed) {
		c := env.Bearer(t, tok)
		c.Header = http.Header{"X-Datactl-Signature": {signature}}
		var out activity.Pushed
		status, code := c.Do("POST", path, json.RawMessage(body), &out)
		return status, code, out
	}
	sign := crypto.WebhookSignature([]byte(feed.Secret), time.Now(), body)
	if status, code, _ := send(token, crypto.WebhookSignature([]byte("wrong"), time.Now(), body)); status != 403 || code != "bad_signature" {
		t.Errorf("a wrong signature: %d %s", status, code)
	}
	if status, code, _ := send(token, crypto.WebhookSignature([]byte(feed.Secret), time.Now().Add(-time.Hour), body)); status != 403 || code != "bad_signature" {
		t.Errorf("an old signature: %d %s", status, code)
	}
	if status, code, _ := send(other, sign); status != 404 {
		t.Errorf("another integration: %d %s", status, code)
	}
	if status, _ := admin.Do("POST", path, json.RawMessage(body), nil); status != 400 && status != 403 && status != 422 {
		t.Errorf("a person: %d", status)
	}
	status, code, out := send(token, sign)
	if status != 200 || out.Stored != 2 || out.Duplicates != 1 || len(out.Rejected) != 1 || out.Rejected[0].Index != 3 {
		t.Fatalf("push: %d %s %+v", status, code, out)
	}
	if status, _, out := send(token, sign); status != 200 || out.Stored != 0 || out.Duplicates != 3 {
		t.Errorf("a replay: %d %+v", status, out)
	}

	// An event that comes again with another time is still the same event.
	moved := event("e1", "read")
	moved["time"] = now.Add(-2 * time.Minute).Format(time.RFC3339)
	body, err = json.Marshal(map[string]any{"events": []any{moved}})
	if err != nil {
		t.Fatal(err)
	}
	if status, _, out := send(token, crypto.WebhookSignature([]byte(feed.Secret), time.Now(), body)); status != 200 || out.Stored != 0 || out.Duplicates != 1 {
		t.Errorf("the same event with another time: %d %+v", status, out)
	}

	// What a sender puts into an event cannot stop the feed: a zero byte, a
	// name of a megabyte, a time in the year 9999.
	hostile := func(id, actor, path, when string) map[string]any {
		return map[string]any{"id": id, "time": when, "actor": map[string]any{"name": actor}, "action": "read", "outcome": "success", "object": map[string]any{"namespace": "crm", "path": path}}
	}
	at := now.Add(-time.Minute).Format(time.RFC3339)
	body, err = json.Marshal(map[string]any{"events": []any{hostile("h1", "a\x00b", "x\x00y", at), hostile("h2", strings.Repeat("n", 100_000), "p", at), hostile("h3", "c", "p", "9999-01-01T00:00:00Z")}})
	if err != nil {
		t.Fatal(err)
	}
	if status, code, out := send(token, crypto.WebhookSignature([]byte(feed.Secret), time.Now(), body)); status != 200 || out.Stored != 1 || len(out.Rejected) != 2 || out.Duplicates != 0 {
		t.Errorf("hostile events: %d %s %+v", status, code, out)
	}
	if err := env.DB.InTenant(context.Background(), tenant, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "DELETE FROM activity WHERE principal_id IS NULL")
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// The timeline of the identity joins the source and the gateway.
	var ans activity.Answer
	admin.Must("GET", "/api/v1/activity?identity_id="+ids.Format("idn", identity), nil, &ans)
	origins := map[string]int{}
	for _, e := range ans.Items {
		origins[e.Origin]++
	}
	if origins["source"] != 2 || origins["gateway"] != 1 {
		t.Errorf("identity timeline: %v", origins)
	}
	if len(ans.Coverage) != 1 || ans.Coverage[0].Feeds[0].State != "ok" || ans.Coverage[0].Feeds[0].KnownThrough == nil {
		t.Errorf("coverage: %s", jsonText(ans.Coverage))
	}
	admin.Must("GET", "/api/v1/activity?object_id="+ids.Format("obj", object), nil, &ans)
	if len(ans.Items) != 3 {
		t.Errorf("who used the object: %d", len(ans.Items))
	}
	admin.Must("GET", "/api/v1/activity/gateway", nil, &ans)
	if len(ans.Items) != 1 || !ans.Items[0].Transferred || *ans.Items[0].Volume != 2048 {
		t.Errorf("what left through the gateway: %s", jsonText(ans.Items))
	}
	if status, code := admin.Do("GET", "/api/v1/activity?after=nonsense", nil, nil); status != 400 || code != "invalid_request" {
		t.Errorf("a broken cursor: %d %s", status, code)
	}
	// Somebody without the permission sees nothing.
	viewer := admin.Join("vera@example.test", authn.RoleGrant{Role: "viewer"})
	for _, p := range []string{"/api/v1/activity", "/api/v1/activity/alerts", "/api/v1/activity/settings"} {
		if status, _ := viewer.Do("GET", p, nil, nil); status != 403 {
			t.Errorf("viewer at %s: %d", p, status)
		}
	}
	if status, _ := viewer.Do("PUT", "/api/v1/activity/settings", map[string]any{"bulk_rows": 1}, nil); status != 403 {
		t.Errorf("viewer tunes: %d", status)
	}
}

func TestImportFoldersReadTheDocumentedSchemaAndOCSF(t *testing.T) {
	w := newWorld(t)
	src := w.source(w.tenant, "saas", "crm")
	w.account(w.tenant, src, "user", "u-1", "kim@example.test")
	w.object(w.tenant, src, "o-1", "crm", "contacts", "restricted")
	w.write("in/events.jsonl", `{"id":"a","time":"2026-03-02T08:00:00Z","actor":{"name":"kim@example.test"},"action":"read","outcome":"success","object":{"namespace":"crm","path":"contacts"},"rows":7,"source_address":"10.0.0.1"}
{"id":"b","time":"2026-03-02T08:00:01Z","actor":{"id":"u-9"},"action":"read","outcome":"denied","object":{"id":"o-1"}}
{"id":"c","time":"2026-03-02T08:00:02Z","actor":{"id":"u-1"},"action":"fly","outcome":"success","object":{}}
{"id":"a","time":"2026-03-02T08:00:00Z","actor":{"name":"kim@example.test"},"action":"read","outcome":"success","object":{"namespace":"crm","path":"contacts"},"rows":7}
`)
	w.write("ocsf/events.json", `[{"class_uid":6005,"activity_name":"Read","time":1772438400000,"status_id":1,"metadata":{"uid":"x1"},"actor":{"user":{"uid":"u-1"}},"resources":[{"uid":"o-1"}],"traffic":{"bytes_out":4096}},
{"class_uid":6003,"activity_id":4,"time":"2026-03-02T08:00:05Z","status_id":2,"metadata":{"uid":"x2"},"actor":{"user":{"email_addr":"nobody@example.test"}},"resources":[{"name":"contacts","namespace":"crm"}]}]`)
	a := w.folderFeed(src, activity.FeedImportDatactl, "in")
	b := w.folderFeed(src, activity.FeedImportOCSF, "ocsf")
	if r := w.collect(a); r.Stored != 2 || r.Unreadable != 1 {
		t.Errorf("datactl schema: %+v", r)
	}
	if r := w.collect(b); r.Stored != 2 {
		t.Errorf("ocsf: %+v", r)
	}
	ans := w.timeline(activity.Query{Source: src})
	same(t, observed(ans), map[string]int{
		"kim@example.test contacts read success":     2,
		"u-9 contacts read denied":                   1,
		"nobody@example.test contacts delete denied": 1,
	}, "imports")
}
