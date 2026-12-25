package crypto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 authenticator apps require HMAC-SHA-1
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// TOTPSecretSize follows RFC 4226 section 4, which recommends 160 bits.
const TOTPSecretSize = 20

const (
	totpStep   = 30
	totpDigits = 6
)

// NewTOTPSecret returns a random secret in the base32 form authenticator apps
// accept.
func NewTOTPSecret() string {
	raw := make([]byte, TOTPSecretSize)
	if _, err := rand.Read(raw); err != nil {
		panic("crypto: system random source failed: " + err.Error())
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
}

// TOTPURI returns the otpauth address that a QR code encodes.
func TOTPURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{"secret": {secret}, "issuer": {issuer}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// TOTPCode returns the code for a time. It exists for tests and for clients
// that act as an authenticator.
func TOTPCode(secret string, at time.Time) (string, error) {
	key, err := decodeTOTP(secret)
	if err != nil {
		return "", err
	}
	return hotp(key, at.Unix()/totpStep), nil
}

// VerifyTOTP accepts the current code and one step on either side for clock
// skew. It returns the matched time step; the caller must refuse a step that is
// not greater than the last accepted one, so that a code works only once.
func VerifyTOTP(secret, code string, now time.Time) (step int64, ok bool) {
	key, err := decodeTOTP(secret)
	if err != nil {
		return 0, false
	}
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != totpDigits {
		return 0, false
	}
	current := now.Unix() / totpStep
	matched := int64(-1)
	for d := int64(-1); d <= 1; d++ {
		if subtle.ConstantTimeCompare([]byte(hotp(key, current+d)), []byte(code)) == 1 {
			matched = current + d
		}
	}
	return matched, matched >= 0
}

func decodeTOTP(secret string) ([]byte, error) {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimRight(secret, "=")))
	if err != nil || len(key) < 16 {
		return nil, fmt.Errorf("crypto: invalid authenticator secret")
	}
	return key, nil
}

func hotp(key []byte, counter int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(counter))
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1_000_000)
}

// recoveryAlphabet has no characters that are easy to confuse on paper.
const recoveryAlphabet = "abcdefghjkmnpqrstuvwxyz23456789"

// RecoveryCode returns a random single-use code with about 59 bits of entropy,
// grouped for reading aloud.
func RecoveryCode() string {
	out := make([]byte, 0, 14)
	buf := make([]byte, 1)
	for len(out) < 14 {
		if len(out) == 4 || len(out) == 9 {
			out = append(out, '-')
			continue
		}
		if _, err := rand.Read(buf); err != nil {
			panic("crypto: system random source failed: " + err.Error())
		}
		if int(buf[0]) >= 256-256%len(recoveryAlphabet) {
			continue // keep every character equally likely
		}
		out = append(out, recoveryAlphabet[int(buf[0])%len(recoveryAlphabet)])
	}
	return string(out)
}
