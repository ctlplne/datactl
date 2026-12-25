package gateway_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/gatewayctl"
	"github.com/ctlplne/datactl/internal/policies"
	"github.com/ctlplne/datactl/internal/policy"
)

// TestAFirstPolicyLetsWorkGoOn puts each template that is meant for a gateway
// alone on one, as somebody does on the first day. Ordinary work has to pass,
// answers included, and what the template is about has to stop. The receivers
// tell what happened.
func TestAFirstPolicyLetsWorkGoOn(t *testing.T) {
	w := start(t)
	author := w.admin.Join("author3@halden.example", apitest.Role("policy_author"))
	approver := w.admin.Join("approver3@halden.example", apitest.Role("approver"))
	const reply = "Shake it dry, fold it in thirds and roll it up."
	model := newReceiver(t, answerJSON(reply))
	partner := newReceiver(t, func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusCreated) })
	for name, x := range map[string]struct {
		kind, route, protocol string
		r                     *receiver
	}{"vendor-model": {"model", "model", "openai", model}, "vendor-files": {"partner", "file", "http", partner}} {
		var d gatewayctl.Destination
		w.admin.Must("POST", "/api/v1/destinations", map[string]any{"name": name, "kind": x.kind, "trust": "approved_external", "locality": "external", "provider": "", "account": "", "account_type": "business", "region": "", "hosts": []any{hostOf(t, x.r.URL)}, "notes": ""}, &d)
		w.admin.Must("POST", "/api/v1/gateway-routes", map[string]any{"name": name, "kind": x.route, "protocol": x.protocol, "upstream": x.r.URL, "destination_id": d.ID, "credential": "", "settings": map[string]any{}, "enabled": true}, nil)
	}
	// An application that works for itself: no person has delegated anything.
	var me api.SessionBody
	w.admin.Must("GET", "/api/v1/session", nil, &me)
	var app struct{ ID, Token string }
	w.admin.Must("POST", "/api/v1/agents", map[string]any{"name": "Product help", "kind": "application", "purpose": "product_help", "description": "", "routes": []string{"orders", "vendor-model", "vendor-files", "outside-model"}, "owner_id": me.User.ID}, &app)
	w.token, w.grant = app.Token, ""

	deploy := func(name string) {
		t.Helper()
		src := ""
		for _, tpl := range policy.Templates() {
			if tpl.Name == name {
				src = string(tpl.Source)
			}
		}
		var made struct {
			Policy   policies.Set      `json:"policy"`
			Revision policies.Revision `json:"revision"`
		}
		author.Must("POST", "/api/v1/policies", map[string]any{"name": name, "source": src, "note": "as it comes"}, &made)
		author.Must("POST", "/api/v1/policies/"+made.Policy.ID+"/revisions/1/propose", map[string]any{}, nil)
		approver.Must("POST", "/api/v1/policies/"+made.Policy.ID+"/revisions/1/decision", map[string]any{"approve": true, "digest": made.Revision.Digest, "note": "reviewed"}, nil)
		author.Must("POST", "/api/v1/gateway-groups/default/deploy", map[string]any{"policy_id": made.Policy.ID, "revision": 1, "mode": "enforce", "reason": "first day", "rollback": false}, nil)
		w.eventually("the gateway follows "+name, func() bool {
			g := w.group("default")
			return g.PolicyID == made.Policy.ID && len(g.Gateways) == 1 && g.Gateways[0].Current
		})
	}
	ask := func(content string) answer {
		return w.post("/model/vendor-model/v1/chat/completions", chat(content), "application/json")
	}
	works := func(content string) {
		t.Helper()
		before := model.count()
		if a := ask(content); a.status != http.StatusOK || !strings.Contains(a.body, reply) || model.count() != before+1 {
			t.Errorf("an ordinary question did not get its answer: %d %s, the model was asked %d times", a.status, a.code, model.count()-before)
		}
	}
	stops := func(what, content, code string) {
		t.Helper()
		before := model.count()
		if a := ask(content); a.code != code || model.count() != before {
			t.Errorf("%s: %d %s, want %s; the model was asked %d times", what, a.status, a.code, code, model.count()-before)
		}
	}
	token := "ghp_" + strings.Repeat("aB3dE5gH7", 4) // looks like a key and opens nothing

	t.Run("credentials-never-leave", func(t *testing.T) {
		deploy("credentials-never-leave")
		works("How do I fold a two-person tent?")
		stops("a token", "Why does this not work? curl -H 'Authorization: Bearer "+token+"' https://api.example.com", "restricted_class")
	})
	t.Run("no-restricted-to-external-models", func(t *testing.T) {
		deploy("no-restricted-to-external-models")
		works("How do I fold a two-person tent?")
		stops("a card number", "Charge the card "+card+" again.", "restricted_class")
	})
	t.Run("first-gateway", func(t *testing.T) {
		deploy("first-gateway")
		works("How do I fold a two-person tent?")
		works("Answer Nora Lindqvist kindly.")
		stops("a card number", "Charge the card "+card+" again.", "restricted_class")
		stops("a token", "Why does this not work? curl -H 'Authorization: Bearer "+token+"' https://api.example.com", "restricted_class")

		sent := partner.count()
		if a := w.post("/file/vendor-files/leaflet.txt", []byte("Our tents dry within an hour.\n"), "text/plain"); a.status >= 300 || partner.count() != sent+1 {
			t.Errorf("an ordinary file did not arrive: %d %s", a.status, a.code)
		}
		if a := w.post("/file/vendor-files/cards.csv", []byte("name,card\nNora Lindqvist,"+card+"\n"), "text/csv"); a.code != "restricted_class" || partner.count() != sent+1 {
			t.Errorf("a file with a card number: %d %s, %d files arrived", a.status, a.code, partner.count()-sent)
		}
		if a := w.post("/file/vendor-files/noise.bin", content(2000), "application/octet-stream"); a.code != "content_uninspectable" || partner.count() != sent+1 {
			t.Errorf("a file that nobody can read: %d %s, %d files arrived", a.status, a.code, partner.count()-sent)
		}
		asked := w.outside.count()
		if a := w.post("/model/outside-model/v1/chat/completions", chat("How do I fold a two-person tent?"), "application/json"); a.code != "destination_unapproved" || w.outside.count() != asked {
			t.Errorf("an unapproved model: %d %s", a.status, a.code)
		}
		// The approved tool inside works, and its answer comes without the card.
		res, err := w.mcpSession().CallTool(context.Background(), &sdk.CallToolParams{Name: "orders.get", Arguments: map[string]any{"order_id": "HO-1001"}})
		if err != nil || res.IsError {
			t.Fatalf("the approved tool: %v %+v", err, res)
		}
		seen, _ := json.Marshal(res)
		if !strings.Contains(string(seen), "in transit") {
			t.Errorf("the tool's answer is useless: %s", seen)
		}
		mustNotContain(t, "the tool's answer", string(seen), card)
		// An auditor sees at once which policy decided.
		w.eventually("the records name the policy", func() bool {
			var page api.Page[gatewayctl.DecisionSummary]
			w.admin.Must("GET", "/api/v1/decisions?limit=5", nil, &page)
			return len(page.Items) == 5 && page.Items[0].Policy == "first-gateway" && page.Items[0].PolicyRev == 1
		})
	})
}

// content is data in no format.
func content(n int) []byte {
	b := make([]byte, n)
	x := uint32(2463534242)
	for i := range b {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		b[i] = byte(x)
	}
	return b
}
