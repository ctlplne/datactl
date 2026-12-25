package authz

import (
	"slices"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/ids"
)

func TestSeparationOfDuties(t *testing.T) {
	has := func(role string, p Permission) bool {
		r, ok := LookupRole(role)
		if !ok {
			t.Fatalf("role %s is missing", role)
		}
		return slices.Contains(r.Permissions, p)
	}
	conflicts := []struct {
		role string
		p    Permission
		why  string
	}{
		{"tenant_admin", ContentView, "administration must not include content"},
		{"platform_admin", InventoryRead, "the platform operator must not see findings"},
		{"platform_admin", ContentView, "the platform operator must not see content"},
		{"policy_author", PoliciesApprove, "an author must not approve"},
		{"approver", PoliciesAuthor, "an approver must not author"},
		{"approver", ChangesPropose, "an approver must not propose"},
		{"auditor", ChangesPropose, "an auditor must not change anything"},
		{"privacy_officer", PrivacyFulfil, "approval and fulfilment are separate"},
	}
	for _, c := range conflicts {
		if has(c.role, c.p) {
			t.Errorf("%s holds %s: %s", c.role, c.p, c.why)
		}
	}
}

func TestResolveScopesAndExpiry(t *testing.T) {
	now := time.Now()
	past := now.Add(-time.Second)
	src, other, site := ids.New(), ids.New(), ids.New()
	a := Resolve([]Binding{
		{Role: "data_engineer", Scope: Scope{Type: "source", ID: src}},
		{Role: "viewer", Scope: Scope{Type: "site", ID: site}},
		{Role: "tenant_admin", Scope: Scope{Type: "tenant"}, ExpiresAt: &past},
		{Role: "platform_admin", Scope: Scope{Type: "tenant"}},
		{Role: "invented", Scope: Scope{Type: "tenant"}},
	}, false, now)
	if a.Can(UsersManage) || a.Can(PlatformTenants) || a.Can(SourcesManage) {
		t.Fatal("expired, platform or scoped bindings leaked into tenant-wide access")
	}
	if !a.CanOn(SourcesManage, src, ids.Nil) || a.CanOn(SourcesManage, other, ids.Nil) || a.CanOn(SourcesManage, other, site) {
		t.Fatal("source scope is wrong")
	}
	if !a.CanOn(InventoryRead, other, site) || a.CanOn(InventoryRead, other, ids.Nil) {
		t.Fatal("site scope is wrong")
	}
	all, sources, sites := a.Filter(InventoryRead)
	if all || len(sources) != 1 || len(sites) != 1 {
		t.Fatalf("filter: %v %v %v", all, sources, sites)
	}
	var none *Access
	if none.Can(SourcesRead) || none.CanSomewhere(SourcesRead) {
		t.Fatal("a missing principal must have no access")
	}
}

func TestPlatformRoleOnlyInPlatformTenant(t *testing.T) {
	b := []Binding{{Role: "platform_admin", Scope: Scope{Type: "tenant"}}}
	if Resolve(b, false, time.Now()).Can(PlatformTenants) {
		t.Fatal("a tenant administrator could become a platform administrator")
	}
	if !Resolve(b, true, time.Now()).Can(PlatformTenants) {
		t.Fatal("the platform tenant must be able to hold platform administrators")
	}
}

func TestRestrictForTokens(t *testing.T) {
	a := Resolve([]Binding{{Role: "tenant_admin", Scope: Scope{Type: "tenant"}}}, false, time.Now()).Restrict([]Permission{SourcesRead, ContentView})
	if !a.Can(SourcesRead) || a.Can(UsersManage) || a.Can(ContentView) {
		t.Fatal("a token must be the intersection of its owner's access and its own list")
	}
}
