package crypto

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"runtime"
	"strings"

	"golang.org/x/crypto/argon2"
)

// passwordParams follow the OWASP Argon2id guidance with more memory.
type passwordParams struct {
	memory  uint32 // KiB
	time    uint32
	threads uint8
}

var currentParams = passwordParams{memory: 64 * 1024, time: 3, threads: 2}

// passwordSlots bounds concurrent hashing, because each hash uses 64 MiB. A
// flood of sign-in attempts therefore queues instead of exhausting memory.
var passwordSlots = make(chan struct{}, max(2, runtime.NumCPU()/2))

// HashPassword returns an Argon2id hash in PHC string format.
func HashPassword(ctx context.Context, password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	sum, err := derivePassword(ctx, password, salt, currentParams, 32)
	if err != nil {
		return "", err
	}
	enc := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version,
		currentParams.memory, currentParams.time, currentParams.threads, enc.EncodeToString(salt), enc.EncodeToString(sum)), nil
}

// VerifyPassword checks a password against a hash. The second result says the
// hash uses old parameters and should be replaced after a successful sign-in.
func VerifyPassword(ctx context.Context, password, encoded string) (ok, upgrade bool, err error) {
	p, salt, sum, err := parsePHC(encoded)
	if err != nil {
		return false, false, err
	}
	got, err := derivePassword(ctx, password, salt, p, uint32(len(sum)))
	if err != nil {
		return false, false, err
	}
	return subtle.ConstantTimeCompare(got, sum) == 1, p != currentParams, nil
}

// VerifyAbsentPassword spends the same time as a real verification so that a
// missing account is not distinguishable by timing.
func VerifyAbsentPassword(ctx context.Context, password string) error {
	_, err := derivePassword(ctx, password, make([]byte, 16), currentParams, 32)
	return err
}

func derivePassword(ctx context.Context, password string, salt []byte, p passwordParams, n uint32) ([]byte, error) {
	select {
	case passwordSlots <- struct{}{}:
		defer func() { <-passwordSlots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return argon2.IDKey([]byte(password), salt, p.time, p.memory, p.threads, n), nil
}

func parsePHC(s string) (p passwordParams, salt, sum []byte, err error) {
	bad := errors.New("crypto: unsupported password hash")
	parts := strings.Split(s, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != fmt.Sprintf("v=%d", argon2.Version) {
		return p, nil, nil, bad
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.memory, &p.time, &p.threads); err != nil {
		return p, nil, nil, bad
	}
	if p.memory > 1<<21 || p.time > 64 || p.threads == 0 {
		return p, nil, nil, bad // refuse parameters that could exhaust the host
	}
	if salt, err = base64.RawStdEncoding.DecodeString(parts[4]); err != nil {
		return p, nil, nil, bad
	}
	if sum, err = base64.RawStdEncoding.DecodeString(parts[5]); err != nil || len(sum) < 16 || len(sum) > 64 {
		return p, nil, nil, bad
	}
	return p, salt, sum, nil
}

// PasswordPolicy checks a new password. Length matters most; the short list
// blocks the most common choices.
func PasswordPolicy(password, email string) error {
	switch {
	case len(password) < 12:
		return errors.New("use at least 12 characters")
	case len(password) > 1024:
		return errors.New("use at most 1024 characters")
	}
	lower := strings.ToLower(password)
	if local, _, ok := strings.Cut(strings.ToLower(email), "@"); ok && len(local) >= 4 && strings.Contains(lower, local) {
		return errors.New("do not include your email name in the password")
	}
	for _, common := range []string{"password", "123456789012", "qwertyuiop", "letmein", "administrator", "datactl"} {
		if strings.Contains(lower, common) {
			return errors.New("this password contains a very common phrase; choose something less predictable")
		}
	}
	distinct := map[rune]bool{}
	for _, r := range lower {
		distinct[r] = true
	}
	if len(distinct) < 5 {
		return errors.New("use more different characters")
	}
	return nil
}

// SCRAMVerifier returns the PostgreSQL SCRAM-SHA-256 verifier for a password.
// Setting a role password with a verifier keeps the clear text out of server
// logs and statement history.
func SCRAMVerifier(password string) (string, error) {
	const iterations = 4096
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	salted, err := pbkdf2.Key(sha256.New, password, salt, iterations, sha256.Size)
	if err != nil {
		return "", err
	}
	mac := func(key []byte, text string) []byte {
		m := hmac.New(sha256.New, key)
		m.Write([]byte(text))
		return m.Sum(nil)
	}
	stored := sha256.Sum256(mac(salted, "Client Key"))
	enc := base64.StdEncoding
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", iterations, enc.EncodeToString(salt),
		enc.EncodeToString(stored[:]), enc.EncodeToString(mac(salted, "Server Key"))), nil
}
