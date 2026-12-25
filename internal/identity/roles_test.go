package identity_test

import (
	"strings"
	"testing"

	"github.com/ctlplne/datactl/lab/idp"
)

func TestRoleMappingPreviewAndTheLastAdministrator(t *testing.T) {
	r := newRig(t)
	p := idp.NewOIDC("datactl-client", clientSecret)
	defer p.Close()
	p.Person.Groups = []string{"admins", "readers"}
	v := r.active(p, nil)
	admins := []map[string]string{{"group": "admins", "role": "tenant_admin"}, {"group": "readers", "role": "viewer"}}
	r.admin.Must("PUT", "/api/v1/identity-mappings/"+v.ID, map[string]any{"mappings": admins}, nil)

	// Platform roles are refused by the API and, as a second line, by the database.
	if _, code := r.admin.Do("PUT", "/api/v1/identity-mappings/"+v.ID, map[string]any{"mappings": []map[string]string{{"group": "x", "role": "platform_admin"}}}, nil); code != "platform_scope" {
		t.Fatalf("%q", code)
	}
	if _, code := r.admin.Do("PUT", "/api/v1/identity-mappings/"+v.ID, map[string]any{"mappings": []map[string]string{{"group": "x", "role": "no_such_role"}}}, nil); code != "invalid_request" {
		t.Fatalf("%q", code)
	}
	if _, code := r.admin.Do("PUT", "/api/v1/identity-mappings/"+v.ID, map[string]any{"mappings": []map[string]string{{"group": "x", "role": "viewer"}, {"group": "x", "role": "viewer"}}}, nil); code != "invalid_request" {
		t.Fatalf("a mapping listed twice: %q", code)
	}
	dana, _ := r.signIn(v.ID)
	if s, _, _ := r.session(dana); len(s.Roles) != 2 {
		t.Fatalf("roles %+v", s.Roles)
	}
	dana.Enroll()
	if err := r.ownerErr("INSERT INTO datactl.idp_role_grants (tenant_id, user_id, role, origin) SELECT tenant_id, id, 'platform_admin', 'x' FROM datactl.users LIMIT 1"); err == nil || !strings.Contains(err.Error(), "idp_role_grants_role_check") {
		t.Fatalf("the database accepted a platform role from a provider: %v", err)
	}

	// The preview names the people and what each would lose.
	var prev struct {
		People  int `json:"people_checked"`
		Changed int `json:"people_changed"`
		Losses  int `json:"roles_lost"`
		Gains   int `json:"roles_gained"`
		Changes []struct {
			Email string
			Loses []string
			Gains []string
		}
	}
	r.admin.Must("POST", "/api/v1/identity-mappings/"+v.ID+"/preview", map[string]any{"mappings": []map[string]string{{"group": "admins", "role": "tenant_admin"}}}, &prev)
	if prev.Changed != 1 || prev.Losses != 1 || prev.Gains != 0 || len(prev.Changes) != 1 || prev.Changes[0].Email != "dana@halden.example" || prev.Changes[0].Loses[0] != "viewer" {
		t.Fatalf("preview %+v", prev)
	}
	r.admin.Must("POST", "/api/v1/identity-mappings/"+v.ID+"/preview", map[string]any{"mappings": []map[string]string{{"group": "admins", "role": "tenant_admin"}, {"group": "admins", "role": "approver"}, {"group": "readers", "role": "viewer"}}}, &prev)
	if prev.Gains != 1 || prev.Changes[0].Gains[0] != "approver" {
		t.Fatalf("gain preview %+v", prev)
	}
	// Saving recomputes at once, without a new sign-in.
	r.admin.Must("PUT", "/api/v1/identity-mappings/"+v.ID, map[string]any{"mappings": admins[:1]}, nil)
	if s, _, _ := r.session(dana); len(s.Roles) != 1 || s.Roles[0] != "tenant_admin" {
		t.Fatalf("roles after the mapping changed: %+v", s.Roles)
	}
	var audit struct {
		Items []struct{ Action, Reason string }
	}
	r.admin.Must("GET", "/api/v1/audit/events?action=role.change", nil, &audit)
	seen := false
	for _, a := range audit.Items {
		seen = seen || a.Reason == "identity_provider"
	}
	if !seen {
		t.Fatal("the role change by the mapping is not in the audit log")
	}

	// Make the provider's group the only source of administrators, and try to take it away.
	r.ownerExec("DELETE FROM datactl.role_bindings WHERE role = 'tenant_admin' AND principal_id IN (SELECT id FROM datactl.users WHERE email_norm = 'mira@halden.example')")
	var lock struct {
		Locked bool `json:"would_lock_out"`
	}
	dana.Must("POST", "/api/v1/identity-mappings/"+v.ID+"/preview", map[string]any{"mappings": []map[string]string{}}, &lock)
	if !lock.Locked {
		t.Fatal("the preview did not say that the tenant would be left without an administrator")
	}
	if _, code := dana.Do("PUT", "/api/v1/identity-mappings/"+v.ID, map[string]any{"mappings": []map[string]string{}}, nil); code != "last_administrator" {
		t.Fatalf("removing the last administrator: %q", code)
	}
	if s, _, _ := r.session(dana); len(s.Roles) != 1 {
		t.Fatalf("the refused change took effect: %+v", s.Roles)
	}
}
