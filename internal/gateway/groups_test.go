package gateway_test

import (
	"net/http"
	"testing"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/gatewayctl"
)

func (w *world) group(name string) gatewayctl.Group {
	w.t.Helper()
	var page api.Page[gatewayctl.Group]
	w.admin.Must("GET", "/api/v1/gateway-groups", nil, &page)
	for _, g := range page.Items {
		if g.Name == name {
			return g
		}
	}
	w.t.Fatalf("there is no group %s", name)
	return gatewayctl.Group{}
}

// TestAGatewayTriesAPolicyInAGroupOfItsOwn moves a gateway to a group that
// only observes and back. What the outside model received tells which policy
// was in force, not what the API says.
func TestAGatewayTriesAPolicyInAGroupOfItsOwn(t *testing.T) {
	w := start(t)
	ask := func() answer {
		return w.post("/model/outside-model/v1/chat/completions", chat("Where is order HO-1001?"), "application/json")
	}
	if a := ask(); a.code != "destination_unapproved" || w.outside.count() != 0 {
		t.Fatalf("before: %+v, %d requests outside", a, w.outside.count())
	}
	home := w.group("default")
	if len(home.Gateways) != 1 {
		t.Fatalf("%d gateways in the group", len(home.Gateways))
	}
	move := "/api/v1/gateways/" + home.Gateways[0].ID + "/group"
	to := func(group string) map[string]any { return map[string]any{"group": group, "reason": "try it first"} }

	author := w.admin.Join("author2@halden.example", apitest.Role("policy_author"))
	viewer := w.admin.Join("viewer@halden.example", apitest.Role("viewer"))
	if status, code := author.Do("PUT", move, to("canary"), nil); status != http.StatusNotFound {
		t.Errorf("a group that does not exist: %d %s", status, code)
	}
	settings := map[string]any{"on_stale": "continue", "stale_after_seconds": 7200}
	if status, _ := viewer.Do("PUT", "/api/v1/gateway-groups/canary", settings, nil); status != http.StatusForbidden {
		t.Errorf("a viewer made a group: %d", status)
	}
	var made gatewayctl.Group
	author.Must("PUT", "/api/v1/gateway-groups/canary", settings, &made)
	if made.OnStale != "continue" || made.StaleAfter != 7200 || len(made.Gateways) != 0 {
		t.Errorf("the new group: %+v", made)
	}
	// Without a policy the gateway would refuse everything.
	if status, code := author.Do("PUT", move, to("canary"), nil); status != http.StatusConflict || code != "conflict" {
		t.Errorf("a group without a policy: %d %s", status, code)
	}
	deploy := func(group, mode string) {
		t.Helper()
		author.Must("POST", "/api/v1/gateway-groups/"+group+"/deploy", map[string]any{"policy_id": home.PolicyID, "revision": 1, "mode": mode, "reason": "try it first", "rollback": false}, nil)
	}
	deploy("canary", "observe")
	// The old group is far ahead in counting its bundles.
	for range 4 {
		deploy("default", "coach")
		deploy("default", "enforce")
	}
	if a, b := w.group("canary").Sequence, w.group("default").Sequence; a >= b {
		t.Fatalf("the test needs a group that is behind: %d, %d", a, b)
	}
	if status, _ := viewer.Do("PUT", move, to("canary"), nil); status != http.StatusForbidden {
		t.Errorf("a viewer moved a gateway: %d", status)
	}
	author.Must("PUT", move, to("canary"), nil)
	w.eventually("the gateway observes", func() bool { return ask().status == http.StatusOK })
	if w.outside.count() == 0 {
		t.Error("the outside model received nothing while the gateway only observes")
	}
	w.eventually("the group shows its gateway as current", func() bool {
		g := w.group("canary")
		return len(g.Gateways) == 1 && g.Gateways[0].Current && g.Gateways[0].Protection == "degraded"
	})
	if n := len(w.group("default").Gateways); n != 0 {
		t.Errorf("the old group still has %d gateways", n)
	}
	if status, code := author.Do("PUT", move, to("canary"), nil); status != http.StatusConflict {
		t.Errorf("moved where it is: %d %s", status, code)
	}

	author.Must("PUT", move, to("default"), nil)
	w.eventually("the gateway enforces again", func() bool { return ask().code == "destination_unapproved" })
	reached := w.outside.count()
	if a := ask(); a.code != "destination_unapproved" || w.outside.count() != reached {
		t.Errorf("after the way back: %+v", a)
	}
	// An agent is no gateway.
	if status, _ := author.Do("PUT", "/api/v1/gateways/"+w.agent+"/group", to("canary"), nil); status != http.StatusNotFound {
		t.Errorf("an agent was moved: %d", status)
	}
}
