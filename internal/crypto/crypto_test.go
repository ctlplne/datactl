package crypto

import (
	"context"
	"encoding/base32"
	"strings"
	"testing"
	"time"
)

func TestTokensCarryChecksum(t *testing.T) {
	tok := NewToken("ses")
	if !ValidToken("ses", tok) {
		t.Fatal("a fresh token must validate")
	}
	last := byte('A')
	if tok[len(tok)-10] == last {
		last = 'B'
	}
	bad := tok[:len(tok)-10] + string(last) + tok[len(tok)-9:]
	if ValidToken("ses", bad) || ValidToken("api", tok) || ValidToken("ses", "") {
		t.Fatal("changed or foreign tokens must not validate")
	}
}

func TestSealBindsToRecordAndKey(t *testing.T) {
	k, text := GenerateKey()
	parsed, err := ParseKey(text)
	if err != nil || parsed.ID() != k.ID() {
		t.Fatalf("key text does not round trip: %v", err)
	}
	sealed, err := k.Seal([]byte("source password"), "credential/1")
	if err != nil {
		t.Fatal(err)
	}
	plain, err := parsed.Open(sealed, "credential/1")
	if err != nil || string(plain) != "source password" {
		t.Fatalf("open: %q %v", plain, err)
	}
	if _, err := k.Open(sealed, "credential/2"); err == nil {
		t.Fatal("a sealed value must not open for another record")
	}
	other, _ := GenerateKey()
	if _, err := other.Open(sealed, "credential/1"); err == nil {
		t.Fatal("another key must not open the value")
	}
	sealed[len(sealed)-1] ^= 1
	if _, err := k.Open(sealed, "credential/1"); err == nil {
		t.Fatal("a changed value must not open")
	}
	if a, b := k.Derive("x"), k.Derive("y"); string(a.raw) == string(b.raw) {
		t.Fatal("derived keys must differ by purpose")
	}
}

func TestPasswordHashing(t *testing.T) {
	ctx := context.Background()
	h, err := HashPassword(ctx, "a sturdy phrase 42")
	if err != nil {
		t.Fatal(err)
	}
	ok, upgrade, err := VerifyPassword(ctx, "a sturdy phrase 42", h)
	if err != nil || !ok || upgrade {
		t.Fatalf("verify: %v %v %v", ok, upgrade, err)
	}
	if ok, _, _ := VerifyPassword(ctx, "a sturdy phrase 43", h); ok {
		t.Fatal("a wrong password must not verify")
	}
	weak := strings.Replace(h, "t=3", "t=1", 1)
	if _, upgrade, err := VerifyPassword(ctx, "x", weak); err != nil || !upgrade {
		t.Fatalf("old parameters must request an upgrade: %v", err)
	}
	if _, _, err := VerifyPassword(ctx, "x", strings.Replace(h, "m=65536", "m=99999999", 1)); err == nil {
		t.Fatal("hostile parameters must be refused")
	}
	for _, p := range []string{"short", "password-password", "mira.halden99!!", "aaaaaaaaaaaaaaaa"} {
		if PasswordPolicy(p, "mira.halden@halden.example") == nil {
			t.Errorf("policy accepted %q", p)
		}
	}
	if err := PasswordPolicy("copper kettle 9 swims", "mira@halden.example"); err != nil {
		t.Error(err)
	}
}

// RFC 6238 appendix B uses the ASCII secret 12345678901234567890 with SHA-1.
func TestTOTPMatchesRFC6238(t *testing.T) {
	secret := base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))
	cases := map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037"}
	for ts, want := range cases {
		got, err := TOTPCode(secret, time.Unix(ts, 0))
		if err != nil || got != want {
			t.Errorf("time %d: got %s want %s (%v)", ts, got, want, err)
		}
		if step, ok := VerifyTOTP(secret, want, time.Unix(ts+25, 0)); !ok || step != ts/30 {
			t.Errorf("time %d: skewed verification failed", ts)
		}
		if _, ok := VerifyTOTP(secret, want, time.Unix(ts+120, 0)); ok {
			t.Errorf("time %d: an old code must not verify", ts)
		}
	}
}

func TestSignaturesAreBoundToPurpose(t *testing.T) {
	k := NewSigningKey(PurposeAudit)
	msg := []byte("checkpoint 42")
	sig := k.Sign(msg)
	pub, err := ParsePublicKey(k.Public().Text())
	if err != nil || !pub.Verify(msg, sig) {
		t.Fatalf("signature must verify: %v", err)
	}
	wrong := pub
	wrong.Purpose = PurposeBundle
	if wrong.Verify(msg, sig) {
		t.Fatal("a signature must not verify for another purpose")
	}
	if pub.Verify([]byte("checkpoint 43"), sig) {
		t.Fatal("a changed message must not verify")
	}
}

func TestSignedTokens(t *testing.T) {
	k := NewSigningKey(PurposeGrant)
	type claims struct{ Sub string }
	tok, err := k.SignToken("datactl-grant+jwt", claims{Sub: "agent"})
	if err != nil {
		t.Fatal(err)
	}
	var c claims
	if err := VerifyToken(tok, "datactl-grant+jwt", []PublicKey{k.Public()}, &c); err != nil || c.Sub != "agent" {
		t.Fatalf("verify: %v %+v", err, c)
	}
	if VerifyToken(tok, "datactl-receipt+jwt", []PublicKey{k.Public()}, &c) == nil {
		t.Fatal("the token type must match")
	}
	if VerifyToken(tok, "datactl-grant+jwt", []PublicKey{NewSigningKey(PurposeGrant).Public()}, &c) == nil {
		t.Fatal("an unknown key must not verify")
	}
	parts := strings.Split(tok, ".")
	if VerifyToken(parts[0]+"."+parts[1]+"x."+parts[2], "datactl-grant+jwt", []PublicKey{k.Public()}, &c) == nil {
		t.Fatal("a changed payload must not verify")
	}
}

func TestWebhookSignature(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	h := WebhookSignature([]byte("s"), now, []byte(`{"a":1}`))
	if err := VerifyWebhookSignature([]byte("s"), h, []byte(`{"a":1}`), now.Add(time.Minute), 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	if VerifyWebhookSignature([]byte("s"), h, []byte(`{"a":2}`), now, 5*time.Minute) == nil {
		t.Fatal("a changed body must fail")
	}
	if VerifyWebhookSignature([]byte("s"), h, []byte(`{"a":1}`), now.Add(time.Hour), 5*time.Minute) == nil {
		t.Fatal("an old delivery must fail")
	}
}
