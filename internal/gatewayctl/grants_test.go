package gatewayctl_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/bundle"
	"github.com/ctlplne/datactl/internal/classifiers"
	"github.com/ctlplne/datactl/internal/classify/detect"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/gatewayctl"
)

// TestTheFirstGrantIsSignedWithAKeyThatGatewaysHave: an agent uses its grant
// the moment it gets it. A key that comes with a later bundle is too late then,
// so the bundle before the first grant must carry it.
func TestTheFirstGrantIsSignedWithAKeyThatGatewaysHave(t *testing.T) {
	e := apitest.New(t, func(e *apitest.Env) []api.Extension {
		loader := &classifiers.Loader{DB: e.DB, Keys: e.Keys, Detectors: detect.Builtin(), Bundle: detect.BundleEvidence}
		ctl := &gatewayctl.Service{DB: e.DB, Keys: e.Keys, Loader: loader, Bus: gatewayctl.NewBus()}
		e.Authn.OnServiceChange(ctl.ServiceChanged)
		return []api.Extension{ctl}
	})
	admin := e.Admin(t)
	conn, err := pgx.Connect(context.Background(), e.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	newest := func() (b bundle.Bundle) {
		t.Helper()
		var payload string
		if err := conn.QueryRow(context.Background(), "SELECT payload FROM datactl.gateway_bundles WHERE group_name = 'default' ORDER BY sequence DESC LIMIT 1").Scan(&payload); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(payload), &b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	var me api.SessionBody
	admin.Must("GET", "/api/v1/session", nil, &me)
	var agent, orders struct{ ID string }
	admin.Must("POST", "/api/v1/destinations", map[string]any{"name": "orders", "kind": "tool", "trust": "approved", "locality": "local", "provider": "", "account": "", "account_type": "business", "region": "",
		"hosts": []any{map[string]any{"host": "orders.halden.example", "port": 443}}, "notes": ""}, &orders)
	admin.Must("POST", "/api/v1/agents", map[string]any{"name": "Support assistant", "kind": "agent", "purpose": "order_support", "description": "", "routes": []string{}, "owner_id": me.User.ID}, &agent)
	before := newest()
	if len(before.GrantKeys) != 1 {
		t.Fatalf("before the first grant a gateway knows %d keys for grants", len(before.GrantKeys))
	}
	key, err := crypto.ParsePublicKey(before.GrantKeys[0])
	if err != nil {
		t.Fatal(err)
	}
	dev := admin.Join("dev@halden.example", apitest.Role("ai_developer"))
	var grant struct{ ID, Token string }
	dev.Must("POST", "/api/v1/grants", map[string]any{"agent_id": agent.ID, "purpose": "order_support", "resource_type": "order", "resource_id": "HO-1001", "case_ref": "",
		"actions": []string{"tool.call"}, "destinations": []string{orders.ID}, "minutes": 5}, &grant)
	var claims gatewayctl.GrantClaims
	if err := crypto.VerifyToken(grant.Token, gatewayctl.GrantTokenType, []crypto.PublicKey{key}, &claims); err != nil || claims.ID != grant.ID {
		t.Errorf("a gateway that has the bundle from before the grant refuses it: %v (%+v)", err, claims)
	}
	if after := newest(); after.Sequence != before.Sequence {
		t.Errorf("the first grant needed another bundle: %d, then %d", before.Sequence, after.Sequence)
	}
}
