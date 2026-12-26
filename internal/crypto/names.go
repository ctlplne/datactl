package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"regexp"
	"strings"
)

// NameKey seals names so that equal names give equal seals. A site that keeps
// its names to itself holds one, and whoever stores the seals can still tell
// that two of them are the same without being able to read them.
//
// The construction is a synthetic IV: the first twelve bytes of an HMAC-SHA-256
// of the padded name are the IV of AES-256 in counter mode, and at the same time
// the proof that a seal was made with this key. Names are padded to steps of 16
// bytes, so a seal tells the length of a name only roughly.
type NameKey struct {
	mac, enc, dig []byte
	id            string
}

const nameIV = 12

// SealMark begins every seal.
const SealMark = "~"

var (
	nameText = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)
	// Seals finds seals in a text. The shortest holds one block.
	Seals = regexp.MustCompile(`~[a-z2-7]{45,}`)
	// ErrSeal means that a text is no seal of this key.
	ErrSeal = errors.New("crypto: this name was not sealed with this key")
)

// NameKeyFrom derives the parts from the key of a site.
func NameKeyFrom(k Key) NameKey {
	return NameKey{mac: k.Derive("site names mac").Bytes(), enc: k.Derive("site names enc").Bytes(), dig: k.Derive("site names digest").Bytes(), id: k.Derive("site names id").ID()}
}

// ID tells two keys apart and says nothing about them.
func (k NameKey) ID() string { return k.id }

func (k NameKey) iv(padded []byte) []byte {
	m := hmac.New(sha256.New, k.mac)
	m.Write(padded)
	return m.Sum(nil)[:nameIV]
}

func (k NameKey) stream(iv, in []byte) []byte {
	b, err := aes.NewCipher(k.enc)
	if err != nil {
		panic("crypto: the key of a site has a wrong length") // Derive gives 32 bytes
	}
	out := make([]byte, len(in))
	cipher.NewCTR(b, append(append(make([]byte, 0, aes.BlockSize), iv...), 0, 0, 0, 0)).XORKeyStream(out, in)
	return out
}

// Seal hides a name. An empty name stays empty.
func (k NameKey) Seal(name string) string {
	if name == "" {
		return ""
	}
	padded := append(make([]byte, 0, len(name)+aes.BlockSize), name...)
	padded = append(padded, 1)
	for len(padded)%aes.BlockSize != 0 {
		padded = append(padded, 0)
	}
	iv := k.iv(padded)
	return SealMark + nameText.EncodeToString(append(iv, k.stream(iv, padded)...))
}

// Open gives a sealed name back. Anything that was not sealed with this key is
// ErrSeal.
func (k NameKey) Open(seal string) (string, error) {
	text, ok := strings.CutPrefix(seal, SealMark)
	raw, err := nameText.DecodeString(text)
	if !ok || err != nil || len(raw) < nameIV+aes.BlockSize || (len(raw)-nameIV)%aes.BlockSize != 0 {
		return "", ErrSeal
	}
	padded := k.stream(raw[:nameIV], raw[nameIV:])
	if !hmac.Equal(k.iv(padded), raw[:nameIV]) {
		return "", ErrSeal
	}
	end := len(padded) - 1
	for end >= 0 && padded[end] == 0 {
		end--
	}
	if end < 0 || padded[end] != 1 {
		return "", ErrSeal
	}
	return string(padded[:end]), nil
}

// Digest replaces a digest of content by one that only this key can make, so
// that nobody else can test a guess against it. It has n bytes, 32 at most.
func (k NameKey) Digest(of []byte, n int) []byte {
	m := hmac.New(sha256.New, k.dig)
	m.Write(of)
	return m.Sum(nil)[:min(n, sha256.Size)]
}

// Reveal opens every seal of this key in a text and leaves the rest as it is.
// write turns a name into what may stand at its place, for example inside JSON.
func (k NameKey) Reveal(text string, write func(string) string) string {
	return Seals.ReplaceAllStringFunc(text, func(s string) string {
		name, err := k.Open(s)
		if err != nil {
			return s
		}
		if write != nil {
			return write(name)
		}
		return name
	})
}
