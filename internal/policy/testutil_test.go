package policy

import (
	"crypto/sha256"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/decision"
)

// testSum is allowed here: the architecture rule restricts product code, and
// the policy package itself receives its hash function from the caller.
func testSum(b []byte) [32]byte { return sha256.Sum256(b) }

var t0 = time.Date(2026, 12, 22, 10, 30, 0, 0, time.UTC) // a Tuesday

func mustParse(t testing.TB, src string) *Document {
	t.Helper()
	d, err := Parse([]byte(src))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return d
}

func mustCompile(t testing.TB, src string) *Policy {
	t.Helper()
	p, err := Compile(mustParse(t, src), CompileOptions{Sum: testSum})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return p
}

func baseReq() *decision.Request {
	tm := true
	return &decision.Request{
		Schema: decision.Schema, ID: "req-1", Tenant: "t1",
		Action: decision.ActionModelSubmit, Channel: decision.ChannelGatewayModel,
		Subject: decision.Subject{Kind: "human", ID: "usr_ada", Groups: []string{"support"}, Roles: []string{"agent"},
			DeviceTrust: "managed", AccountType: "business", Assurance: "oidc"},
		Purpose:     "support",
		Resources:   []decision.Resource{{Ref: "tbl_orders", Kind: "table", Source: "src_1", Classes: []string{"personal.email"}, Tier: "internal", TenantMatch: &tm, Environment: "production"}},
		Destination: decision.Destination{ID: "dst_model", Kind: "model", Trust: "approved", Provider: "acme", AccountType: "business", Region: "eu", Locality: "local"},
		Content: &decision.Content{Bytes: 100, Inspection: "complete", Fields: []string{"order.status"},
			Classes: []decision.ClassSummary{{Class: "personal.email", Tier: "internal", Count: 1, MaxConfidence: 0.9, State: "production"}}},
		Context: decision.Context{Time: t0, Region: "eu"},
	}
}
