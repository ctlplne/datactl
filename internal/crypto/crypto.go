// Package crypto is the only product package that uses cryptographic
// primitives. See docs/architecture/decisions/0007-cryptography.md.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"strings"
)

// Digest returns the SHA-256 digest of data with its algorithm prefix.
func Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// HashBytes returns the raw SHA-256 hash of data.
func HashBytes(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}

// NewDigest returns an incremental SHA-256 state for large content.
func NewDigest() hash.Hash { return sha256.New() }

// FormatDigest renders the sum of a state from NewDigest.
func FormatDigest(sum []byte) string { return "sha256:" + hex.EncodeToString(sum) }

// HashToken returns the lookup hash of a random token. It is not for
// passwords or guessable values.
func HashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// NewToken returns a random secret such as "dctl_ses_…". The text ends with a
// checksum so that secret scanners and support staff can recognise a real
// token without contacting the server.
func NewToken(kind string) string {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		panic("crypto: system random source failed: " + err.Error())
	}
	body := "dctl_" + kind + "_" + base64.RawURLEncoding.EncodeToString(raw[:])
	return body + checksum(body)
}

// SubToken derives a second secret from a token, for one purpose. Whoever has
// the token can always derive it again, and nobody gets from it to the token.
func SubToken(token, purpose string) string {
	m := hmac.New(sha256.New, []byte(token))
	m.Write([]byte("datactl/" + purpose + "/v1"))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// ValidToken reports whether text has the shape and checksum of a token of the
// given kind. It lets a server reject junk before a database lookup.
func ValidToken(kind, token string) bool {
	if !strings.HasPrefix(token, "dctl_"+kind+"_") || len(token) != len("dctl_"+kind+"_")+43+6 {
		return false
	}
	body, sum := token[:len(token)-6], token[len(token)-6:]
	return subtle.ConstantTimeCompare([]byte(checksum(body)), []byte(sum)) == 1
}

func checksum(body string) string {
	sum := crc32.ChecksumIEEE([]byte(body))
	return base64.RawURLEncoding.EncodeToString([]byte{byte(sum >> 24), byte(sum >> 16), byte(sum >> 8), byte(sum)})
}

// EqualHash compares two hashes in constant time.
func EqualHash(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }

// Key is a symmetric root from which purpose-bound keys are derived.
type Key struct {
	id  string
	raw []byte
}

// KeySize is the required length of a root key in bytes.
const KeySize = 32

// ParseKey reads a base64 or hexadecimal 256-bit key supplied by the customer.
func ParseKey(text string) (Key, error) {
	text = strings.TrimSpace(text)
	var raw []byte
	var err error
	switch {
	case len(text) == KeySize*2:
		raw, err = hex.DecodeString(text)
	default:
		raw, err = base64.StdEncoding.DecodeString(text)
		if err != nil {
			raw, err = base64.RawURLEncoding.DecodeString(text)
		}
	}
	if err != nil || len(raw) != KeySize {
		return Key{}, errors.New("crypto: the key must be 32 random bytes in base64 or hexadecimal")
	}
	return newKey(raw), nil
}

// GenerateKey returns a new random root key and its base64 text.
func GenerateKey() (Key, string) {
	raw := make([]byte, KeySize)
	if _, err := rand.Read(raw); err != nil {
		panic("crypto: system random source failed: " + err.Error())
	}
	return newKey(raw), base64.StdEncoding.EncodeToString(raw)
}

func newKey(raw []byte) Key {
	sum := sha256.Sum256(append([]byte("datactl key id\x00"), raw...))
	return Key{id: hex.EncodeToString(sum[:8]), raw: raw}
}

// KeyFromBytes restores a key that was wrapped by another key.
func KeyFromBytes(raw []byte) (Key, error) {
	if len(raw) != KeySize {
		return Key{}, errors.New("crypto: a key must be 32 bytes")
	}
	return newKey(append([]byte(nil), raw...)), nil
}

// Bytes returns the raw key for wrapping. Never store or log it.
func (k Key) Bytes() []byte { return append([]byte(nil), k.raw...) }

// ID identifies the key without revealing it.
func (k Key) ID() string { return k.id }

// Valid reports whether the key is usable.
func (k Key) Valid() bool { return len(k.raw) == KeySize }

// Derive returns an independent key for one purpose.
func (k Key) Derive(purpose string) Key {
	out, err := hkdf.Key(sha256.New, k.raw, nil, "datactl/"+purpose, KeySize)
	if err != nil {
		panic("crypto: derive: " + err.Error())
	}
	return Key{id: k.id + "/" + purpose, raw: out}
}

const sealVersion = 1

// Seal encrypts plaintext with AES-256-GCM. The associated data binds the
// ciphertext to its record, so a value cannot be moved to another row.
func (k Key) Seal(plaintext []byte, associated string) ([]byte, error) {
	if !k.Valid() {
		return nil, errors.New("crypto: no key configured")
	}
	aead, err := k.aead()
	if err != nil {
		return nil, err
	}
	out := make([]byte, 1, 1+aead.NonceSize()+len(plaintext)+aead.Overhead())
	out[0] = sealVersion
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out = append(out, nonce...)
	return aead.Seal(out, nonce, plaintext, []byte(associated)), nil
}

// Open reverses Seal.
func (k Key) Open(sealed []byte, associated string) ([]byte, error) {
	if !k.Valid() {
		return nil, errors.New("crypto: no key configured")
	}
	aead, err := k.aead()
	if err != nil {
		return nil, err
	}
	if len(sealed) < 1+aead.NonceSize()+aead.Overhead() || sealed[0] != sealVersion {
		return nil, errors.New("crypto: sealed value has an unknown format")
	}
	body := sealed[1:]
	plain, err := aead.Open(nil, body[:aead.NonceSize()], body[aead.NonceSize():], []byte(associated))
	if err != nil {
		return nil, fmt.Errorf("crypto: cannot open sealed value with key %s: it was sealed with another key or changed", k.id)
	}
	return plain, nil
}

func (k Key) aead() (cipher.AEAD, error) {
	block, err := aes.NewCipher(k.raw)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Lookup returns a keyed hash that lets the holder of the key test equality of
// sensitive values without storing them. The domain separates uses.
func (k Key) Lookup(domain, value string) []byte {
	m := hmac.New(sha256.New, k.raw)
	m.Write([]byte(domain))
	m.Write([]byte{0})
	m.Write([]byte(value))
	return m.Sum(nil)
}

// MAC authenticates a message, for example a webhook body.
func MAC(secret, message []byte) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write(message)
	return m.Sum(nil)
}
