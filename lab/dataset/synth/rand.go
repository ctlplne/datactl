// Package synth generates invented people, contact details, identifiers and
// run-time credentials for the evaluation lab. Every identifier is valid by
// construction (its check digits are computed), and the independent validators
// in package verify exist so that tests never trust the generator to grade
// itself. Nothing here reads product code or product output.
package synth

import (
	"hash/fnv"
	"math/rand/v2"
)

// Rand is a deterministic random source. Two Rands built from the same seed
// and label produce the same stream, and different labels are independent, so
// adding a new consumer never shifts the output of an existing one.
type Rand struct{ r *rand.Rand }

// New returns the stream for seed and label.
func New(seed uint64, label string) *Rand {
	h := fnv.New64a()
	h.Write([]byte(label))
	return &Rand{rand.New(rand.NewPCG(seed, h.Sum64()))}
}

// Intn returns a value in [0,n).
func (r *Rand) Intn(n int) int { return r.r.IntN(n) }

// Range returns a value in [lo,hi].
func (r *Rand) Range(lo, hi int) int { return lo + r.r.IntN(hi-lo+1) }

// Chance reports true with probability num/den.
func (r *Rand) Chance(num, den int) bool { return r.r.IntN(den) < num }

// Shuffle permutes n items.
func (r *Rand) Shuffle(n int, swap func(i, j int)) { r.r.Shuffle(n, swap) }

// Bytes returns n random bytes.
func (r *Rand) Bytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.r.IntN(256))
	}
	return b
}

// Chars returns n characters drawn from alphabet.
func (r *Rand) Chars(n int, alphabet string) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[r.r.IntN(len(alphabet))]
	}
	return string(b)
}

// Digits returns n decimal digits.
func (r *Rand) Digits(n int) string { return r.Chars(n, "0123456789") }

// Alphabets used by generators.
const (
	Upper    = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	Lower    = "abcdefghijklmnopqrstuvwxyz"
	Num      = "0123456789"
	Base62   = Num + Upper + Lower
	UpperNum = Upper + Num
	Hex      = "0123456789abcdef"
)

// Pick returns a random element of s.
func Pick[T any](r *Rand, s []T) T { return s[r.Intn(len(s))] }
