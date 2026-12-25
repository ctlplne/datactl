package api_test

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/api/apitest"
)

func TestSignInLifecycle(t *testing.T) {
	e := apitest.New(t, nil)
	anon := e.Anonymous(t)
	if status, code := anon.Do("GET", "/api/v1/session", nil, nil); status != http.StatusUnauthorized || code != "sign_in_required" {
		t.Fatalf("anonymous session: %d %s", status, code)
	}
	admin := e.Admin(t)
	var me api.SessionBody
	admin.Must("GET", "/api/v1/session", nil, &me)
	if me.SecondFactor != "verified" || !me.StepUpFresh || !slices.Contains(me.Roles, "platform_admin") {
		t.Fatalf("administrator session: %+v", me)
	}
	if status, code := anon.Do("POST", "/api/v1/session", map[string]any{"email": "mira@halden.example", "password": "wrong password 1"}, nil); status != http.StatusUnauthorized || code != "wrong_credentials" {
		t.Fatalf("wrong password: %d %s", status, code)
	}

	// A password alone gives no permissions for a privileged role.
	second := e.Anonymous(t)
	var s api.SessionBody
	second.Must("POST", "/api/v1/session", map[string]any{"email": "mira@halden.example", "password": apitest.Password}, &s)
	second.CSRF = s.CSRF
	if s.SecondFactor != "required" || len(s.Permissions) != 0 {
		t.Fatalf("session before the second factor: %+v", s)
	}
	if status, code := second.Do("GET", "/api/v1/users", nil, nil); status != http.StatusForbidden || code != "second_factor_required" {
		t.Fatalf("list users before the second factor: %d %s", status, code)
	}
	second.CSRF = ""
	if status, code := second.Do("DELETE", "/api/v1/session", nil, nil); status != http.StatusForbidden || code != "csrf" {
		t.Fatalf("unsafe request without a CSRF token: %d %s", status, code)
	}
	// A page that was loaded again asks for the token. Another session has another.
	var again api.SessionBody
	second.Must("GET", "/api/v1/session", nil, &again)
	if again.CSRF != s.CSRF || again.CSRF == "" || again.CSRF == me.CSRF {
		t.Fatalf("the token of a session: %q, then %q; of another one %q", s.CSRF, again.CSRF, me.CSRF)
	}
	second.CSRF = me.CSRF
	if status, code := second.Do("DELETE", "/api/v1/session", nil, nil); status != http.StatusForbidden || code != "csrf" {
		t.Fatalf("the token of another session: %d %s", status, code)
	}
	second.CSRF = again.CSRF
	second.Must("DELETE", "/api/v1/session", nil, nil)
	if status, _ := second.Do("GET", "/api/v1/session", nil, nil); status != http.StatusUnauthorized {
		t.Fatalf("a signed-out session still works: %d", status)
	}
}

func TestPermissionsAndAuditOfDenials(t *testing.T) {
	e := apitest.New(t, nil)
	admin := e.Admin(t)
	viewer := admin.Join("viewer@halden.example", apitest.Role("viewer"))
	auditor := admin.Join("auditor@halden.example", apitest.Role("auditor"))

	if status, code := viewer.Do("GET", "/api/v1/users", nil, nil); status != http.StatusForbidden || code != "forbidden" {
		t.Fatalf("viewer lists people: %d %s", status, code)
	}
	var page api.Page[struct {
		Action string `json:"action"`
		Reason string `json:"reason"`
	}]
	auditor.Must("GET", "/api/v1/audit/events?action=api.denied", nil, &page)
	if len(page.Items) != 1 || page.Items[0].Reason != "users.read" {
		t.Fatalf("the denial was not audited: %+v", page.Items)
	}
	var verify struct {
		Intact  bool  `json:"intact"`
		Checked int64 `json:"checked"`
	}
	auditor.Must("GET", "/api/v1/audit/verify", nil, &verify)
	if !verify.Intact || verify.Checked < 5 {
		t.Fatalf("audit chain: %+v", verify)
	}
	if status, code := auditor.Do("POST", "/api/v1/users", map[string]any{"email": "x@halden.example", "name": "X", "roles": []any{}}, nil); status != http.StatusForbidden || code != "forbidden" {
		t.Fatalf("auditor invites: %d %s", status, code)
	}
}

func TestValidationNeverEchoesValues(t *testing.T) {
	e := apitest.New(t, nil)
	anon := e.Anonymous(t)
	secret := "short-secret"[:8]
	var raw json.RawMessage
	status, code := anon.Do("POST", "/api/v1/invites/accept", map[string]any{"token": "dctl_inv_x", "password": secret}, &raw)
	if status != http.StatusUnprocessableEntity || code != "invalid_request" {
		t.Fatalf("short password: %d %s", status, code)
	}
	if strings.Contains(string(raw), secret) || strings.Contains(e.Log.String(), secret) {
		t.Fatal("the rejected value was echoed or logged")
	}
	if status, code := anon.Do("POST", "/api/v1/session", map[string]any{"email": "a@b.example", "password": "x", "extra": true}, nil); status != http.StatusUnprocessableEntity || code != "invalid_request" {
		t.Fatalf("unknown members must be refused: %d %s", status, code)
	}
}

func TestStepUpIsRequiredForSensitiveActions(t *testing.T) {
	e := apitest.New(t, nil)
	admin := e.Admin(t)
	var tok struct {
		Value string `json:"value"`
	}
	admin.Must("POST", "/api/v1/me/tokens", map[string]any{"name": "automation", "permissions": []string{"users.read", "users.manage"}, "days": 7}, &tok)
	bot := e.Bearer(t, tok.Value)
	bot.Must("GET", "/api/v1/users", nil, nil)
	if status, code := bot.Do("POST", "/api/v1/users", map[string]any{"email": "x@halden.example", "name": "X", "roles": []any{}}, nil); status != http.StatusForbidden || code != "step_up_required" {
		t.Fatalf("a token performed a step-up action: %d %s", status, code)
	}
}

// TestAnAuditorGetsTheKeysBeforeTheFirstEvidence: a key that arrives together
// with what it signs proves nothing, so it must be there earlier.
func TestAnAuditorGetsTheKeysBeforeTheFirstEvidence(t *testing.T) {
	e := apitest.New(t, nil)
	admin := e.Admin(t)
	var first, again api.Page[struct {
		ID      string `json:"id"`
		Purpose string `json:"purpose"`
		Public  string `json:"public_key"`
	}]
	admin.Must("GET", "/api/v1/audit/keys", nil, &first)
	var purposes []string
	for _, k := range first.Items {
		if purposes = append(purposes, k.Purpose); k.ID == "" || k.Public == "" {
			t.Errorf("a key without content: %+v", k)
		}
	}
	if slices.Sort(purposes); !slices.Equal(purposes, []string{"audit-checkpoint", "evidence-manifest", "policy-bundle", "task-grant"}) {
		t.Fatalf("published before the first use: %v", purposes)
	}
	admin.Must("GET", "/api/v1/audit/keys", nil, &again)
	if !slices.Equal(first.Items, again.Items) {
		t.Errorf("asking twice gives other keys: %+v, then %+v", first.Items, again.Items)
	}
}
