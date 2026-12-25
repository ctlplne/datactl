package crypto

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// A recovery key can be split so that several people have to come together to
// use it. The scheme is Shamir's: each byte of the seed is the value at zero of
// a random polynomial over GF(2^8), and a share holds the values at one point.
// Fewer shares than needed say nothing about the seed.

const shareText = "dctl_share_"

const (
	shareVersion = 1
	shareHead    = 1 + 8 + 1 + 1 // version, key ID, shares needed, point
)

// Split returns the shares of a recovery key, any need of which restore it.
func (k RecoveryKey) Split(shares, need int) ([]string, error) {
	if need < 2 || shares < need || shares > 20 {
		return nil, errors.New("crypto: split a recovery key into up to 20 shares, of which at least 2 are needed")
	}
	id := k.Recipient().rawID()
	out := make([][]byte, shares)
	for i := range out {
		out[i] = append(append([]byte{shareVersion}, id...), byte(need), byte(i+1)) //nolint:gosec // at most 20
	}
	poly := make([]byte, need)
	for _, secret := range k.seed {
		if _, err := rand.Read(poly); err != nil {
			return nil, err
		}
		poly[0] = secret
		for i := range out {
			x := byte(i + 1) //nolint:gosec // at most 20
			var y byte
			for j := need - 1; j >= 0; j-- { // Horner
				y = gfMul(y, x) ^ poly[j]
			}
			out[i] = append(out[i], y)
		}
	}
	texts := make([]string, shares)
	for i, s := range out {
		body := shareText + base64.RawURLEncoding.EncodeToString(s)
		texts[i] = body + checksum(body)
	}
	return texts, nil
}

// Combine restores a recovery key from its shares.
func Combine(texts []string) (RecoveryKey, error) {
	var need int
	var id string
	points := map[byte][]byte{}
	for i, t := range texts {
		t = strings.TrimSpace(t)
		if !strings.HasPrefix(t, shareText) || len(t) < len(shareText)+6 {
			return RecoveryKey{}, fmt.Errorf("crypto: share %d is not a share; it starts with %s", i+1, shareText)
		}
		body, sum := t[:len(t)-6], t[len(t)-6:]
		raw, err := base64.RawURLEncoding.DecodeString(body[len(shareText):])
		if subtle.ConstantTimeCompare([]byte(checksum(body)), []byte(sum)) != 1 || err != nil || len(raw) != shareHead+32 || raw[0] != shareVersion || raw[10] == 0 || raw[9] < 2 {
			return RecoveryKey{}, fmt.Errorf("crypto: share %d has a typing error", i+1)
		}
		if id == "" {
			id, need = string(raw[1:9]), int(raw[9])
		}
		if string(raw[1:9]) != id || int(raw[9]) != need {
			return RecoveryKey{}, fmt.Errorf("crypto: share %d belongs to another recovery key", i+1)
		}
		points[raw[10]] = raw[shareHead:]
	}
	if len(points) < need || need == 0 {
		return RecoveryKey{}, fmt.Errorf("crypto: %d different shares are needed; %d were given", need, len(points))
	}
	xs := make([]byte, 0, need)
	for x := range points {
		if xs = append(xs, x); len(xs) == need {
			break
		}
	}
	seed := make([]byte, 32)
	for _, x := range xs {
		// The Lagrange basis polynomial of x, at zero.
		num, den := byte(1), byte(1)
		for _, o := range xs {
			if o != x {
				num, den = gfMul(num, o), gfMul(den, o^x)
			}
		}
		weight := gfMul(num, gfInverse(den))
		for i, y := range points[x] {
			seed[i] ^= gfMul(y, weight)
		}
	}
	k, err := recoveryFromSeed(seed)
	if err != nil {
		return RecoveryKey{}, err
	}
	if string(k.Recipient().rawID()) != id {
		return RecoveryKey{}, errors.New("crypto: the shares do not give the recovery key they were made from")
	}
	return k, nil
}

// gfMul multiplies in GF(2^8) with the polynomial of AES. It takes the same
// steps for all values.
func gfMul(a, b byte) byte {
	var p byte
	for range 8 {
		p ^= a & -(b & 1)
		a = a<<1 ^ 0x1b&-(a>>7)
		b >>= 1
	}
	return p
}

// gfInverse returns a^254, which is the inverse of every a except zero.
func gfInverse(a byte) byte {
	r := byte(1)
	for i := 7; i >= 0; i-- {
		r = gfMul(r, r)
		if 254>>i&1 == 1 {
			r = gfMul(r, a)
		}
	}
	return r
}
