package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Purpose restricts what a signing key may sign. A signature made for one
// purpose never verifies for another.
type Purpose string

const (
	PurposeAudit    Purpose = "audit-checkpoint"
	PurposeBundle   Purpose = "policy-bundle"
	PurposeGrant    Purpose = "task-grant"
	PurposeEvidence Purpose = "evidence-manifest"
	PurposeReceipt  Purpose = "decision-receipt"
	PurposeRelease  Purpose = "release-manifest"
	PurposeBackup   Purpose = "backup-manifest"
)

// SigningKey is an Ed25519 key bound to one purpose.
type SigningKey struct {
	Purpose Purpose
	private ed25519.PrivateKey
}

// NewSigningKey creates a random key.
func NewSigningKey(p Purpose) SigningKey {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic("crypto: system random source failed: " + err.Error())
	}
	return SigningKey{Purpose: p, private: priv}
}

// Seed returns the private seed for sealed storage.
func (k SigningKey) Seed() []byte { return k.private.Seed() }

// SigningKeyFromSeed restores a key.
func SigningKeyFromSeed(p Purpose, seed []byte) (SigningKey, error) {
	if len(seed) != ed25519.SeedSize {
		return SigningKey{}, errors.New("crypto: invalid signing key")
	}
	return SigningKey{Purpose: p, private: ed25519.NewKeyFromSeed(seed)}, nil
}

// Public returns the verification key.
func (k SigningKey) Public() PublicKey {
	return PublicKey{Purpose: k.Purpose, raw: k.private.Public().(ed25519.PublicKey)}
}

// PublicKey verifies signatures for one purpose.
type PublicKey struct {
	Purpose Purpose
	raw     ed25519.PublicKey
}

// ID is a short fingerprint of the key and its purpose.
func (p PublicKey) ID() string {
	sum := sha256.Sum256(append([]byte(p.Purpose+"\x00"), p.raw...))
	return hex.EncodeToString(sum[:8])
}

// Text returns the portable form, for example "ed25519:policy-bundle:…".
func (p PublicKey) Text() string {
	return "ed25519:" + string(p.Purpose) + ":" + base64.StdEncoding.EncodeToString(p.raw)
}

// ParsePublicKey reads the portable form.
func ParsePublicKey(text string) (PublicKey, error) {
	parts := strings.SplitN(strings.TrimSpace(text), ":", 3)
	if len(parts) != 3 || parts[0] != "ed25519" {
		return PublicKey{}, errors.New("crypto: public key must look like ed25519:<purpose>:<base64>")
	}
	raw, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return PublicKey{}, errors.New("crypto: invalid public key bytes")
	}
	return PublicKey{Purpose: Purpose(parts[1]), raw: raw}, nil
}

// signed prefixes the purpose so that a signature cannot be replayed in a
// different protocol.
func signed(p Purpose, message []byte) []byte {
	return append([]byte("datactl/"+string(p)+"/v1\x00"), message...)
}

// Sign signs message for the key's purpose.
func (k SigningKey) Sign(message []byte) []byte {
	return ed25519.Sign(k.private, signed(k.Purpose, message))
}

// Verify checks a signature made by Sign.
func (p PublicKey) Verify(message, sig []byte) bool {
	return len(p.raw) == ed25519.PublicKeySize && len(sig) == ed25519.SignatureSize && ed25519.Verify(p.raw, signed(p.Purpose, message), sig)
}

// Token is a compact signed statement (a JWS with EdDSA) used for task grants
// and decision receipts. The type is part of the protected header and must
// match on verification.
type tokenHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

// SignToken serialises claims and signs them.
func (k SigningKey) SignToken(typ string, claims any) (string, error) {
	h, err := json.Marshal(tokenHeader{Alg: "EdDSA", Typ: typ, Kid: k.Public().ID()})
	if err != nil {
		return "", err
	}
	c, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	input := enc.EncodeToString(h) + "." + enc.EncodeToString(c)
	return input + "." + enc.EncodeToString(k.Sign([]byte(input))), nil
}

// ErrToken means a token is malformed, has the wrong type or a bad signature.
var ErrToken = errors.New("crypto: token is not valid")

// VerifyToken checks the signature with one of the keys and decodes claims.
// Validity times are the caller's job, because the caller owns the clock.
func VerifyToken(token, typ string, keys []PublicKey, claims any) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ErrToken
	}
	enc := base64.RawURLEncoding
	hb, err := enc.DecodeString(parts[0])
	if err != nil {
		return ErrToken
	}
	var h tokenHeader
	if err := json.Unmarshal(hb, &h); err != nil || h.Alg != "EdDSA" || h.Typ != typ {
		return ErrToken
	}
	sig, err := enc.DecodeString(parts[2])
	if err != nil {
		return ErrToken
	}
	for _, k := range keys {
		if k.ID() == h.Kid && k.Verify([]byte(parts[0]+"."+parts[1]), sig) {
			cb, err := enc.DecodeString(parts[1])
			if err != nil {
				return ErrToken
			}
			if err := json.Unmarshal(cb, claims); err != nil {
				return fmt.Errorf("%w: claims", ErrToken)
			}
			return nil
		}
	}
	return ErrToken
}

// WebhookSignature returns the header value "t=<unix>,v1=<hex>" for a body.
func WebhookSignature(secret []byte, at time.Time, body []byte) string {
	t := fmt.Sprintf("%d", at.Unix())
	return "t=" + t + ",v1=" + hex.EncodeToString(MAC(secret, append([]byte(t+"."), body...)))
}

// VerifyWebhookSignature checks a header made by WebhookSignature within the
// tolerance. Receivers can copy this function.
func VerifyWebhookSignature(secret []byte, header string, body []byte, now time.Time, tolerance time.Duration) error {
	var ts int64
	var macHex string
	for _, part := range strings.Split(header, ",") {
		k, v, _ := strings.Cut(part, "=")
		switch k {
		case "t":
			if _, err := fmt.Sscanf(v, "%d", &ts); err != nil {
				return errors.New("crypto: webhook timestamp is missing")
			}
		case "v1":
			macHex = v
		}
	}
	got, err := hex.DecodeString(macHex)
	if err != nil || ts == 0 {
		return errors.New("crypto: webhook signature is malformed")
	}
	at := time.Unix(ts, 0)
	if at.Before(now.Add(-tolerance)) || at.After(now.Add(tolerance)) {
		return errors.New("crypto: webhook timestamp is outside the accepted window")
	}
	want := MAC(secret, append([]byte(fmt.Sprintf("%d.", ts)), body...))
	if !EqualHash(got, want) {
		return errors.New("crypto: webhook signature does not match")
	}
	return nil
}
