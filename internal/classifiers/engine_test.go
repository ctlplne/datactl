package classifiers_test

import (
	"context"
	"testing"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/classifiers"
	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/db/dbtest"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/keys"
)

// TestExportedRulesClassifyTheSame proves that a gateway that only has the
// exported rule set reaches the same result as the server.
func TestExportedRulesClassifyTheSame(t *testing.T) {
	e := dbtest.New(t)
	root, _ := crypto.GenerateKey()
	km, err := keys.New(root)
	if err != nil {
		t.Fatal(err)
	}
	tenant, user := e.NewTenant(t, "rules"), ids.New()
	ctx := context.Background()
	if err := e.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO users (tenant_id, id, email, display_name) VALUES ($1,$2,'s@halden.example','S')", tenant.String(), user.String())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	loader := &classifiers.Loader{DB: e.DB, Keys: km}
	svc := &classifiers.Service{DB: e.DB, Keys: km, Loader: loader}
	p := &authn.Principal{Kind: "user", Tenant: tenant, ID: user, Access: authz.Resolve(nil, false, user.Time())}
	badges := []string{"HB-10021", "HB-10022", "hb 10023", "x"}
	r, err := svc.CreateRule(ctx, p, classifiers.RuleInput{Kind: "exact", Name: "Badges", Values: badges, NewClass: &classifiers.NewClass{Name: "Badge number", Tier: "confidential"}})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := ids.Parse("rul", r.ID)
	if _, err := svc.Activate(ctx, p, id); err != nil {
		t.Fatal(err)
	}
	server, err := loader.Engine(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	var rs *classifiers.RuleSet
	if err := e.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) (err error) {
		rs, err = loader.Export(ctx, tx, tenant)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	gateway, err := classifiers.BuildEngine(rs, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if server.Version() != gateway.Version() {
		t.Fatalf("engine versions differ: %s and %s", server.Version(), gateway.Version())
	}
	for _, text := range []string{"Badge HB10021 at the door", "hb-10023 and HB-99999", "nothing"} {
		a, b := server.Scan(&classify.Input{Text: text}), gateway.Scan(&classify.Input{Text: text})
		if len(a) != len(b) {
			t.Errorf("%q: %d and %d matches", text, len(a), len(b))
		}
	}
	if got := server.Scan(&classify.Input{Text: "HB-10022, HB-10023 and HB-10099"}); len(got) != 2 || got[0].Class != "custom.badge_number" {
		t.Fatalf("matches: %+v", got)
	}
	if server.TierOf("custom.badge_number") != "confidential" {
		t.Fatal("custom tier missing")
	}
	// The stored list holds no readable value.
	for _, b := range badges[:3] {
		if containsBytes(rs.Rules[0].Hashes, b) {
			t.Fatal("a badge number is stored in clear text")
		}
	}
}

func containsBytes(hay []byte, needle string) bool {
	for i := 0; i+len(needle) <= len(hay); i++ {
		if string(hay[i:i+len(needle)]) == needle {
			return true
		}
	}
	return false
}
