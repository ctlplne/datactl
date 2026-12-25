package classify

import (
	"hash/fnv"
	"hash/maphash"
	"math"
	"math/bits"
	"unicode"
)

// distinct estimates how many different values were seen. It counts exactly up
// to a small limit and then switches to a HyperLogLog sketch with a standard
// error of about 1.6 percent. Hashes use a random seed per process and are
// never stored, so they cannot be used to look values up.
type distinct struct {
	exact map[uint64]struct{}
	regs  []uint8
}

var hashSeed = maphash.MakeSeed()

const (
	exactLimit = 1024
	hllBits    = 12
)

func (d *distinct) add(value string) {
	h := maphash.String(hashSeed, value)
	if d.regs == nil {
		if d.exact == nil {
			d.exact = make(map[uint64]struct{}, 8)
		}
		d.exact[h] = struct{}{}
		if len(d.exact) > exactLimit {
			d.regs = make([]uint8, 1<<hllBits)
			for x := range d.exact {
				d.sketch(x)
			}
			d.exact = nil
		}
		return
	}
	d.sketch(h)
}

func (d *distinct) sketch(h uint64) {
	i := h >> (64 - hllBits)
	rank := uint8(bits.LeadingZeros64(h<<hllBits|1<<(hllBits-1)) + 1)
	if rank > d.regs[i] {
		d.regs[i] = rank
	}
}

func (d *distinct) count() (int64, bool) {
	if d.regs == nil {
		return int64(len(d.exact)), true
	}
	m := float64(len(d.regs))
	sum, zeros := 0.0, 0
	for _, r := range d.regs {
		sum += math.Ldexp(1, -int(r))
		if r == 0 {
			zeros++
		}
	}
	est := 0.7213 / (1 + 1.079/m) * m * m / sum
	if est <= 2.5*m && zeros > 0 {
		est = m * math.Log(m/float64(zeros))
	}
	return int64(est + 0.5), false
}

type versionHash struct{ h uint64 }

func newVersionHash() *versionHash { return &versionHash{} }

func (v *versionHash) add(parts ...string) {
	f := fnv.New64a()
	for _, p := range parts {
		_, _ = f.Write([]byte(p))
		_, _ = f.Write([]byte{0})
	}
	v.h = bits.RotateLeft64(v.h, 7) ^ f.Sum64()
}

func (v *versionHash) sum() string {
	const digits = "0123456789abcdefghjkmnpqrstvwxyz"
	out := make([]byte, 13)
	x := v.h
	for i := range out {
		out[i] = digits[x&31]
		x >>= 5
	}
	return string(out)
}

func isWord(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }
