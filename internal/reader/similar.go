package reader

import (
	"bytes"
	"encoding/binary"
	"hash/fnv"
	"math"
	"strings"
	"unicode"
)

// similarity computes MinHash bands over word shingles. Two documents that
// share most of their text share at least one band with high probability, which
// finds edited copies without storing any text.
type similarity struct {
	words []uint64
	mins  [numHashes]uint64
	seen  bool
	total int
}

const (
	numHashes = 64
	bandSize  = 4
	shingle   = 5
	maxTokens = 2_000_000
)

func newSimilarity() *similarity {
	s := &similarity{}
	for i := range s.mins {
		s.mins[i] = math.MaxUint64
	}
	return s
}

func (s *similarity) add(text string) {
	if s.total >= maxTokens {
		return
	}
	for w := range strings.FieldsFuncSeq(text, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		h := fnv.New64a()
		_, _ = h.Write(bytes.ToLower([]byte(w)))
		s.words = append(s.words, h.Sum64())
		s.total++
		if len(s.words) == shingle {
			x := uint64(14695981039346656037)
			for _, v := range s.words {
				x = (x ^ v) * 1099511628211
			}
			for i := range s.mins {
				// Cheap independent permutations: multiply by odd constants.
				y := (x ^ uint64(i)*0x9E3779B97F4A7C15) * (0xff51afd7ed558ccd + 2*uint64(i))
				y ^= y >> 33
				s.mins[i] = min(s.mins[i], y)
			}
			s.seen = true
			copy(s.words, s.words[1:])
			s.words = s.words[:shingle-1]
		}
	}
}

// bands returns the band keys, or nothing for texts too short to compare.
func (s *similarity) bands() [][]byte {
	if !s.seen || s.total < 40 {
		return nil
	}
	var out [][]byte
	for b := 0; b < numHashes; b += bandSize {
		key := make([]byte, 1, 1+8*bandSize)
		key[0] = byte(b / bandSize)
		for _, v := range s.mins[b : b+bandSize] {
			key = binary.BigEndian.AppendUint64(key, v)
		}
		out = append(out, key)
	}
	return out
}
