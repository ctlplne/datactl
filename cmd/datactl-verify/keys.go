package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"time"
)

const (
	purposeManifest   = "evidence-manifest"
	purposeCheckpoint = "audit-checkpoint"
	clockTolerance    = 5 * time.Minute
)

// publicKey is an Ed25519 verification key bound to one purpose.
type publicKey struct {
	purpose string
	raw     ed25519.PublicKey
}

func parseKey(text string) (publicKey, error) {
	parts := strings.SplitN(strings.TrimSpace(text), ":", 3)
	if len(parts) != 3 || parts[0] != "ed25519" || parts[1] == "" {
		return publicKey{}, errors.New("a key looks like ed25519:<purpose>:<base64>")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(parts[2])
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return publicKey{}, errors.New("the key bytes are not a 32-byte Ed25519 key in standard base64")
	}
	return publicKey{purpose: parts[1], raw: raw}, nil
}

func (k publicKey) id() string {
	h := sha256.New()
	h.Write([]byte(k.purpose))
	h.Write([]byte{0})
	h.Write(k.raw)
	return hex.EncodeToString(h.Sum(nil)[:8])
}

// verify checks a signature over message with the purpose prefix.
func (k publicKey) verify(message, sig []byte) bool {
	if len(sig) != ed25519.SignatureSize {
		return false
	}
	input := append([]byte("datactl/"+k.purpose+"/v1\x00"), message...)
	return ed25519.Verify(k.raw, input, sig)
}

// loadKeys reads keys given as text or as the name of a file with one key per
// line. Empty lines and lines that start with # are ignored.
func loadKeys(args []string) ([]publicKey, error) {
	var out []publicKey
	for _, a := range args {
		if strings.HasPrefix(strings.TrimSpace(a), "ed25519:") {
			k, err := parseKey(a)
			if err != nil {
				return nil, err
			}
			out = append(out, k)
			continue
		}
		f, err := os.Open(a)
		if err != nil {
			return nil, errors.New("the key is neither key text nor a readable file: " + a)
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 4096), 1<<16)
		n := 0
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			k, err := parseKey(line)
			if err != nil {
				_ = f.Close()
				return nil, errors.New(a + ": " + err.Error())
			}
			out = append(out, k)
			n++
		}
		err = sc.Err()
		_ = f.Close()
		if err != nil {
			return nil, errors.New(a + ": " + err.Error())
		}
		if n == 0 {
			return nil, errors.New(a + " holds no key")
		}
	}
	return out, nil
}

// keyRecord is an entry of keys.json.
type keyRecord struct {
	ID        string `json:"id"`
	Purpose   string `json:"purpose"`
	PublicKey string `json:"public_key"`
	CreatedAt string `json:"created_at"`
	RetiredAt string `json:"retired_at"`
	RevokedAt string `json:"revoked_at"`

	key     publicKey
	created time.Time
	retired *time.Time
	revoked *time.Time
}

// usableAt applies the validity rule of section 3. The text explains why not.
func (r *keyRecord) usableAt(t time.Time) (bool, string) {
	switch {
	case t.Before(r.created.Add(-clockTolerance)):
		return false, "the key did not exist yet (created " + r.CreatedAt + ")"
	case r.retired != nil && t.After(r.retired.Add(clockTolerance)):
		return false, "the key had been retired (" + r.RetiredAt + ")"
	case r.revoked != nil && !t.Before(*r.revoked):
		return false, "the key had been revoked (" + r.RevokedAt + ")"
	}
	return true, ""
}
