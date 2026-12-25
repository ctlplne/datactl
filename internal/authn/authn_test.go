package authn_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db/dbtest"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/keys"
)

const password = "copper kettle 9 swims"

type clock struct{ t atomic.Int64 }

func (c *clock) now() time.Time          { return time.Unix(0, c.t.Load()).UTC() }
func (c *clock) advance(d time.Duration) { c.t.Add(int64(d)) }

func setup(t *testing.T) (*authn.Service, *clock, dbtest.Env) {
	t.Helper()
	e := dbtest.New(t)
	root, _ := crypto.GenerateKey()
	km, err := keys.New(root)
	if err != nil {
		t.Fatal(err)
	}
	c := &clock{}
	c.t.Store(time.Now().UnixNano())
	return authn.New(e.DB, km, authn.DefaultConfig(), c.now), c, e
}

func claim(t *testing.T, s *authn.Service) *authn.SignedIn {
	t.Helper()
	ctx := context.Background()
	code, err := s.OpenClaim(ctx)
	if err != nil {
		t.Fatal(err)
	}
	in, err := s.Claim(ctx, authn.ClaimInput{Code: code, Company: "Halden Outfitters", Name: "Mira Voss", Email: "Mira@halden.example", Password: password, RemoteAddr: "192.0.2.1:9"})
	if err != nil {
		t.Fatal(err)
	}
	return in
}

// enroll sets up an authenticator and returns its secret.
func enroll(t *testing.T, s *authn.Service, c *clock, p *authn.Principal) (string, []string) {
	t.Helper()
	ctx := context.Background()
	en, err := s.StartFactor(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	code, err := crypto.TOTPCode(en.Secret, c.now())
	if err != nil {
		t.Fatal(err)
	}
	codes, err := s.ConfirmFactor(ctx, p, code)
	if err != nil || len(codes) != 10 {
		t.Fatalf("confirm: %v, %d codes", err, len(codes))
	}
	return en.Secret, codes
}

func TestFirstAdministratorAndSecondFactor(t *testing.T) {
	s, c, _ := setup(t)
	ctx := context.Background()
	if _, err := s.Claim(ctx, authn.ClaimInput{Code: crypto.NewToken(authn.TokenClaim), Company: "X", Name: "Y", Email: "y@x.example", Password: password}); !errors.Is(err, authn.ErrClaim) {
		t.Fatalf("a claim without an open code must fail, got %v", err)
	}
	first := claim(t, s)
	if _, err := s.OpenClaim(ctx); !errors.Is(err, authn.ErrClaimed) {
		t.Fatalf("a claimed installation must not reopen, got %v", err)
	}
	p, err := s.Authenticate(ctx, first.Token)
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(p.Ready(), authn.ErrMFAEnrollment) {
		t.Fatal("an administrator without a second factor must not get in")
	}
	secret, recovery := enroll(t, s, c, p)
	p, err = s.Authenticate(ctx, first.Token)
	if err != nil || p.Ready() != nil || !p.Access.Can(authz.PlatformTenants) || !s.Fresh(p) {
		t.Fatalf("after enrolment the administrator must be ready: %v", err)
	}

	// A new sign-in needs the second factor, each code works once, and a
	// recovery code works once.
	c.advance(time.Minute)
	again, err := s.SignIn(ctx, authn.SignInInput{Email: "mira@HALDEN.example", Password: password, RemoteAddr: "192.0.2.2:1"})
	if err != nil {
		t.Fatal(err)
	}
	q, err := s.Authenticate(ctx, again.Token)
	if err != nil || !errors.Is(q.Ready(), authn.ErrMFARequired) {
		t.Fatalf("second factor must be required, got %v %v", err, q.Ready())
	}
	code, _ := crypto.TOTPCode(secret, c.now())
	if err := s.VerifyFactor(ctx, q, code); err != nil {
		t.Fatal(err)
	}
	third, err := s.SignIn(ctx, authn.SignInInput{Email: "mira@halden.example", Password: password})
	if err != nil {
		t.Fatal(err)
	}
	r, _ := s.Authenticate(ctx, third.Token)
	if err := s.VerifyFactor(ctx, r, code); !errors.Is(err, authn.ErrCredentials) {
		t.Fatalf("a used code must not work twice, got %v", err)
	}
	if err := s.VerifyFactor(ctx, r, recovery[0]); err != nil {
		t.Fatal(err)
	}
	fourth, _ := s.SignIn(ctx, authn.SignInInput{Email: "mira@halden.example", Password: password})
	x, _ := s.Authenticate(ctx, fourth.Token)
	if err := s.VerifyFactor(ctx, x, recovery[0]); !errors.Is(err, authn.ErrCredentials) {
		t.Fatalf("a used recovery code must not work twice, got %v", err)
	}
	c.advance(11 * time.Minute)
	p, err = s.Authenticate(ctx, first.Token)
	if err != nil {
		t.Fatal(err)
	}
	if s.Fresh(p) {
		t.Fatal("step-up must expire")
	}
	c.advance(31 * time.Minute)
	if _, err := s.Authenticate(ctx, first.Token); !errors.Is(err, authn.ErrUnauthorized) {
		t.Fatalf("an idle session must end, got %v", err)
	}
}

func TestSignInFailuresLockAndDoNotEnumerate(t *testing.T) {
	s, _, _ := setup(t)
	claim(t, s)
	ctx := context.Background()
	for i := range 5 {
		_, err := s.SignIn(ctx, authn.SignInInput{Email: "mira@halden.example", Password: "wrong password here", RemoteAddr: "192.0.2.9:1"})
		if !errors.Is(err, authn.ErrCredentials) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if _, err := s.SignIn(ctx, authn.SignInInput{Email: "mira@halden.example", Password: password, RemoteAddr: "198.51.100.1:1"}); !errors.Is(err, authn.ErrLocked) {
		t.Fatalf("the account must be locked even for the right password, got %v", err)
	}
	if _, err := s.SignIn(ctx, authn.SignInInput{Email: "nobody@halden.example", Password: password, RemoteAddr: "198.51.100.2:1"}); !errors.Is(err, authn.ErrCredentials) {
		t.Fatalf("an unknown account must look like a wrong password, got %v", err)
	}
}

func TestInvitationsRolesAndOffboarding(t *testing.T) {
	s, c, _ := setup(t)
	ctx := context.Background()
	admin, err := s.Authenticate(ctx, claim(t, s).Token)
	if err != nil {
		t.Fatal(err)
	}
	enroll(t, s, c, admin)

	inv, err := s.Invite(ctx, admin, authn.InviteInput{Email: "jonas@halden.example", Name: "Jonas Lind", Roles: []authn.RoleGrant{{Role: "tenant_admin"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Invite(ctx, admin, authn.InviteInput{Email: "JONAS@halden.example", Name: "Other"}); !errors.Is(err, authn.ErrConflict) {
		t.Fatalf("a duplicate email must be refused, got %v", err)
	}
	in, err := s.AcceptInvite(ctx, inv.Token, "a different long phrase", "192.0.2.3:1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AcceptInvite(ctx, inv.Token, "a different long phrase", "", ""); !errors.Is(err, authn.ErrInvite) {
		t.Fatalf("an invitation must work once, got %v", err)
	}
	jonas, err := s.Authenticate(ctx, in.Token)
	if err != nil {
		t.Fatal(err)
	}
	enroll(t, s, c, jonas)
	jonas, _ = s.Authenticate(ctx, in.Token)

	// A tenant administrator cannot raise anyone to platform administrator,
	// cannot change own roles, and the last administrator cannot be removed.
	if _, err := s.SetRoles(ctx, jonas, admin.ID, []authn.RoleGrant{{Role: "platform_admin"}, {Role: "tenant_admin"}}); err != nil && !errors.Is(err, authn.ErrPlatformScope) {
		t.Fatalf("unexpected error: %v", err)
	}
	inv2, err := s.Invite(ctx, jonas, authn.InviteInput{Email: "eva@halden.example", Name: "Eva Brandt", Roles: []authn.RoleGrant{{Role: "platform_admin"}}})
	if !errors.Is(err, authn.ErrPlatformScope) || inv2 != nil {
		t.Fatalf("a tenant administrator granted a platform role: %v", err)
	}
	if _, err := s.SetRoles(ctx, jonas, jonas.ID, nil); !errors.Is(err, authn.ErrOwnPrivileges) {
		t.Fatalf("own roles must not be editable, got %v", err)
	}
	if _, err := s.SetStatus(ctx, admin, jonas.ID, "departed", "left the company"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(ctx, in.Token); !errors.Is(err, authn.ErrUnauthorized) {
		t.Fatalf("offboarding must end sessions, got %v", err)
	}
	eva, err := s.Invite(ctx, admin, authn.InviteInput{Email: "eva@halden.example", Name: "Eva Brandt", Roles: []authn.RoleGrant{{Role: "viewer"}}})
	if err != nil {
		t.Fatal(err)
	}
	evaIn, err := s.AcceptInvite(ctx, eva.Token, "yet another long phrase", "", "")
	if err != nil {
		t.Fatal(err)
	}
	evaP, _ := s.Authenticate(ctx, evaIn.Token)
	if evaP.Ready() != nil {
		t.Fatal("an unprivileged role may work without a second factor")
	}
}

func TestLastAdministratorStays(t *testing.T) {
	s, c, _ := setup(t)
	ctx := context.Background()
	admin, _ := s.Authenticate(ctx, claim(t, s).Token)
	enroll(t, s, c, admin)
	inv, err := s.Invite(ctx, admin, authn.InviteInput{Email: "ops@halden.example", Name: "Ops Lead", Roles: []authn.RoleGrant{{Role: "tenant_admin"}}})
	if err != nil {
		t.Fatal(err)
	}
	in, err := s.AcceptInvite(ctx, inv.Token, "operations long phrase", "", "")
	if err != nil {
		t.Fatal(err)
	}
	ops, _ := s.Authenticate(ctx, in.Token)
	if _, err := s.SetStatus(ctx, ops, admin.ID, "suspended", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetStatus(ctx, admin, ops.ID, "suspended", "test"); !errors.Is(err, authn.ErrLastAdmin) {
		t.Fatalf("the last active administrator must stay, got %v", err)
	}
}

func TestAPITokensNeverExceedTheirOwner(t *testing.T) {
	s, c, _ := setup(t)
	ctx := context.Background()
	admin, _ := s.Authenticate(ctx, claim(t, s).Token)
	enroll(t, s, c, admin)
	admin, _ = s.Authenticate(ctx, claimToken(t, s, admin))
	if _, _, err := s.CreateAPIToken(ctx, admin, "ci", []authz.Permission{authz.ContentView}, time.Hour); !errors.Is(err, authn.ErrTokenAuthority) {
		t.Fatalf("a token with more authority than its owner was created: %v", err)
	}
	tok, value, err := s.CreateAPIToken(ctx, admin, "ci", []authz.Permission{authz.SourcesRead}, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.Authenticate(ctx, value)
	if err != nil || !p.Access.Can(authz.SourcesRead) || p.Access.Can(authz.UsersManage) || s.Fresh(p) {
		t.Fatalf("token access is wrong: %v", err)
	}
	id, _ := ids.Parse("tok", tok.ID)
	if err := s.RevokeAPIToken(ctx, admin, id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(ctx, value); !errors.Is(err, authn.ErrUnauthorized) {
		t.Fatalf("a revoked token must stop, got %v", err)
	}
}

// claimToken signs the administrator in again and returns the token.
func claimToken(t *testing.T, s *authn.Service, p *authn.Principal) string {
	t.Helper()
	in, err := s.SignIn(context.Background(), authn.SignInInput{Email: p.Email, Password: password})
	if err != nil {
		t.Fatal(err)
	}
	return in.Token
}

func TestSamePersonInTwoTenants(t *testing.T) {
	s, c, e := setup(t)
	ctx := context.Background()
	admin, _ := s.Authenticate(ctx, claim(t, s).Token)
	enroll(t, s, c, admin)
	b := e.NewTenant(t, "marlowe")
	// Invite the same address into the second tenant with the same password.
	other := &authn.Principal{Kind: "user", Tenant: b, ID: ids.New(), Access: authz.Resolve([]authz.Binding{{Role: "tenant_admin", Scope: authz.Scope{Type: "tenant"}}}, false, time.Now())}
	inv, err := s.Invite(ctx, other, authn.InviteInput{Email: "mira@halden.example", Name: "Mira Voss", Roles: []authn.RoleGrant{{Role: "viewer"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AcceptInvite(ctx, inv.Token, password, "", ""); err != nil {
		t.Fatal(err)
	}
	var choose *authn.ChooseTenant
	if _, err := s.SignIn(ctx, authn.SignInInput{Email: "mira@halden.example", Password: password}); !errors.As(err, &choose) || len(choose.Tenants) != 2 {
		t.Fatalf("two matching tenants must ask for a choice, got %v", err)
	}
	in, err := s.SignIn(ctx, authn.SignInInput{Email: "mira@halden.example", Password: password, Tenant: "marlowe"})
	if err != nil {
		t.Fatal(err)
	}
	p, _ := s.Authenticate(ctx, in.Token)
	if p.Tenant != b || p.Access.Can(authz.UsersManage) {
		t.Fatal("signing in to tenant B must not carry roles from tenant A")
	}
	users, err := s.Users(ctx, p, "", "", 100)
	if err != nil || len(users) != 1 {
		t.Fatalf("tenant B lists %d users, want 1 (%v)", len(users), err)
	}
}

func TestServiceIdentities(t *testing.T) {
	s, c, _ := setup(t)
	ctx := context.Background()
	admin, _ := s.Authenticate(ctx, claim(t, s).Token)
	enroll(t, s, c, admin)
	svc, token, err := s.CreateService(ctx, admin, authn.ServiceInput{Kind: "gateway", Name: "gw-1"})
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.Authenticate(ctx, token)
	if err != nil || p.ServiceKind != "gateway" || p.Kind != "service" {
		t.Fatalf("service sign-in: %+v %v", p, err)
	}
	id, _ := ids.Parse("svc", svc.ID)
	next, err := s.RotateServiceToken(ctx, admin, id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(ctx, token); !errors.Is(err, authn.ErrUnauthorized) {
		t.Fatal("a rotated token must stop at once")
	}
	if err := s.SetServiceStatus(ctx, admin, id, "suspended", "maintenance"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(ctx, next); !errors.Is(err, authn.ErrUnauthorized) {
		t.Fatal("a suspended service must stop")
	}
}
