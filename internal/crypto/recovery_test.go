package crypto

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

func sealBytes(t *testing.T, body []byte, to ...RecipientKey) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := NewSealedWriter(&out, to, func(k []SealedFor) ([]byte, error) { return json.Marshal(k) })
	if err != nil {
		t.Fatal(err)
	}
	for b := body; len(b) > 0; { // in pieces that do not fit the chunks
		n := min(len(b), 1+rand.IntN(100_000))
		if _, err := w.Write(b[:n]); err != nil {
			t.Fatal(err)
		}
		b = b[n:]
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("x")); err == nil {
		t.Error("a closed stream takes more")
	}
	return out.Bytes()
}

func openBytes(b []byte, key RecoveryKey) ([]byte, error) {
	r := bytes.NewReader(b)
	head, prefix, err := ReadSealedHeader(r)
	if err != nil {
		return nil, err
	}
	var keys []SealedFor
	if err := json.Unmarshal(head, &keys); err != nil {
		return nil, err
	}
	body, err := OpenSealed(r, prefix, keys, key)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(body)
}

func TestSealedStream(t *testing.T) {
	a, b, other := NewRecoveryKey(), NewRecoveryKey(), NewRecoveryKey()
	for _, n := range []int{0, 1, streamChunk - 1, streamChunk, streamChunk + 1, 2 * streamChunk, 3*streamChunk + 12345} {
		body := make([]byte, n)
		for i := range body {
			body[i] = byte(rand.Uint32()) //nolint:gosec // test data
		}
		sealed := sealBytes(t, body, a.Recipient(), b.Recipient())
		for _, k := range []RecoveryKey{a, b} {
			if got, err := openBytes(sealed, k); err != nil || !bytes.Equal(got, body) {
				t.Fatalf("%d bytes: %v", n, err)
			}
		}
		if _, err := openBytes(sealed, other); !errors.Is(err, ErrNotForThisKey) {
			t.Errorf("another key: %v", err)
		}
		if n > 100 && bytes.Contains(sealed, body[:32]) {
			t.Error("the body is readable")
		}
	}
	if _, err := NewSealedWriter(io.Discard, nil, nil); err == nil {
		t.Error("a stream for nobody")
	}
}

// TestSealedStreamDamage changes, cuts and rearranges a stream. No byte of a
// damaged chunk may come out, and the end may never be reached.
func TestSealedStreamDamage(t *testing.T) {
	key := NewRecoveryKey()
	body := bytes.Repeat([]byte("0123456789abcdef"), 3*streamChunk/16)
	body = append(body, "the end"...)
	good := sealBytes(t, body, key.Recipient())
	_, prefix, err := ReadSealedHeader(bytes.NewReader(good))
	if err != nil {
		t.Fatal(err)
	}
	h, c := len(prefix), streamChunk+16
	bad := func(name string, b []byte) {
		t.Helper()
		got, err := openBytes(b, key)
		if err == nil {
			t.Errorf("%s: opened", name)
		}
		if len(got) > 0 && !bytes.HasPrefix(body, got) {
			t.Errorf("%s: wrong bytes came out", name)
		}
	}
	for range 300 {
		i := rand.IntN(len(good))
		x := slices.Clone(good)
		x[i] ^= 1 << rand.IntN(8)
		bad("a changed bit", x)
	}
	for _, n := range []int{0, 5, len(streamMagic) + 2, h - 1, h, h + 1, h + c - 1, h + c, h + c + 1, h + 3*c, len(good) - 1} {
		bad("cut off", good[:n])
	}
	bad("more at the end", append(slices.Clone(good), 0))
	bad("the first two chunks swapped", slices.Concat(good[:h], good[h+c:h+2*c], good[h:h+c], good[h+2*c:]))
	bad("a chunk left out", slices.Concat(good[:h], good[h+c:]))
	bad("a chunk twice", slices.Concat(good[:h+c], good[h:]))
	// The head of one file on the body of another one for the same key.
	second := sealBytes(t, []byte("something else"), key.Recipient())
	_, p2, _ := ReadSealedHeader(bytes.NewReader(second))
	bad("a body from another file", slices.Concat(good[:h], second[len(p2):]))
}

func TestRecoveryKeyText(t *testing.T) {
	k := NewRecoveryKey()
	back, err := ParseRecoveryKey("  " + k.Text() + "\n")
	if err != nil || back.Recipient().ID() != k.Recipient().ID() {
		t.Fatalf("a key as text: %v", err)
	}
	pub, err := ParseRecipientKey(k.Recipient().Text() + "\n")
	if err != nil || pub.ID() != k.Recipient().ID() {
		t.Fatalf("a public key as text: %v", err)
	}
	if strings.Contains(k.Recipient().Text(), strings.TrimPrefix(k.Text(), recoverySecret)[:20]) {
		t.Error("the public key contains the secret")
	}
	typo := []byte(k.Text())
	typo[30]++
	if _, err := ParseRecoveryKey(string(typo)); err == nil {
		t.Error("a typing error was accepted")
	}
	if _, err := ParseRecipientKey(k.Text()); err == nil || !strings.Contains(err.Error(), "secret recovery key") {
		t.Errorf("the secret where the public key belongs: %v", err)
	}
	for _, s := range []string{"", "datactl-recovery:", "datactl-recovery:AAAA", "ed25519:x:y"} {
		if _, err := ParseRecipientKey(s); err == nil {
			t.Errorf("%q was accepted", s)
		}
	}
}

func TestShares(t *testing.T) {
	k := NewRecoveryKey()
	shares, err := k.Split(5, 3)
	if err != nil || len(shares) != 5 {
		t.Fatal(err)
	}
	// Every three of five restore the key, in any order.
	for a := range 5 {
		for b := range 5 {
			for c := range 5 {
				got, err := Combine([]string{shares[a], shares[b], shares[c]})
				if distinct := a != b && b != c && a != c; !distinct {
					if err == nil {
						t.Fatalf("shares %d %d %d are not three", a, b, c)
					}
				} else if err != nil || got.Text() != k.Text() {
					t.Fatalf("shares %d %d %d: %v", a, b, c, err)
				}
			}
		}
	}
	if got, err := Combine(shares); err != nil || got.Text() != k.Text() {
		t.Errorf("all shares: %v", err)
	}
	if _, err := Combine(shares[:2]); err == nil || !strings.Contains(err.Error(), "3 different shares are needed; 2 were given") {
		t.Errorf("two shares: %v", err)
	}
	other, _ := NewRecoveryKey().Split(3, 3)
	if _, err := Combine([]string{shares[0], shares[1], other[2]}); err == nil || !strings.Contains(err.Error(), "share 3 belongs to another recovery key") {
		t.Errorf("a share of another key: %v", err)
	}
	typo := []byte(shares[0])
	typo[25] ^= 1
	if _, err := Combine([]string{string(typo), shares[1], shares[2]}); err == nil || !strings.Contains(err.Error(), "share 1") {
		t.Errorf("a typing error: %v", err)
	}
	// Splitting again gives other shares, which do not mix with the first ones.
	again, _ := k.Split(5, 3)
	if again[0] == shares[0] {
		t.Error("the shares are not random")
	}
	if _, err := Combine([]string{shares[0], shares[1], again[2]}); err == nil {
		t.Error("shares of two splits gave a key")
	}
	for _, x := range [][2]int{{1, 1}, {3, 1}, {2, 3}, {21, 2}} {
		if _, err := k.Split(x[0], x[1]); err == nil {
			t.Errorf("%d shares of which %d are needed", x[0], x[1])
		}
	}
}

func TestFieldArithmetic(t *testing.T) {
	// Known products from FIPS 197, section 4.2.
	if gfMul(0x57, 0x83) != 0xc1 || gfMul(0x57, 0x13) != 0xfe {
		t.Fatalf("%x %x", gfMul(0x57, 0x83), gfMul(0x57, 0x13))
	}
	for a := 1; a < 256; a++ {
		if gfMul(byte(a), gfInverse(byte(a))) != 1 {
			t.Fatalf("%x has no inverse", a)
		}
	}
}
