package redis

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Key patterns. A key is split at the delimiters. A segment that is a plain
// word stays as it is; any other segment (digits, identifiers, e-mail
// addresses, hashes, anything with a character other than a letter, underscore
// or hyphen) becomes *. Words that take many different values at one position
// are then also replaced by *, so that a key space that names users or tenants
// by word does not become one collection per name.

var word = regexp.MustCompile(`^[A-Za-z][A-Za-z_-]{0,31}$`)

const (
	maxDistinctWords = 12
	maxSegments      = 12
)

// segments splits a key. The delimiters stay in the pattern, so that "a:b/c"
// and "a/b:c" differ.
func segments(key, delims string) (parts, seps []string) {
	start := 0
	for i := 0; i < len(key); i++ {
		if strings.IndexByte(delims, key[i]) >= 0 {
			parts = append(parts, key[start:i])
			seps = append(seps, key[i:i+1])
			start = i + 1
		}
	}
	return append(parts, key[start:]), seps
}

func wordsOnly(parts []string) []string {
	out := make([]string, len(parts))
	for i, p := range parts {
		if word.MatchString(p) {
			out[i] = p
		} else {
			out[i] = "*"
		}
	}
	return out
}

func join(parts, seps []string) string {
	var b strings.Builder
	for i, p := range parts {
		b.WriteString(p)
		if i < len(seps) {
			b.WriteString(seps[i])
		}
	}
	return b.String()
}

// patternOf is the pattern of one key before words are merged.
func patternOf(key, delims string) string {
	parts, seps := segments(key, delims)
	if len(parts) > maxSegments {
		parts, seps = append(slices.Clone(parts[:maxSegments-1]), strings.Join(parts[maxSegments-1:], "")), seps[:maxSegments-1]
	}
	return join(wordsOnly(parts), seps)
}

// merger learns which positions vary. Feed every pattern of a database, then
// ask for the final pattern of each.
type merger struct {
	delims string
	// values[shape][position] is the set of words seen at the position, where
	// shape is the pattern with that position replaced by a marker.
	seen map[string]map[string]bool
	wild map[string]bool // shape|position keys that are wild
}

func newMerger(delims string) *merger {
	return &merger{delims: delims, seen: map[string]map[string]bool{}, wild: map[string]bool{}}
}

func shapeKey(parts, seps []string, i int) string {
	c := slices.Clone(parts)
	c[i] = "\x00"
	return fmt.Sprintf("%d|%s", i, join(c, seps))
}

func (m *merger) add(pattern string) {
	parts, seps := segments(pattern, m.delims)
	for i, p := range parts {
		if p == "*" {
			continue
		}
		k := shapeKey(parts, seps, i)
		if m.seen[k] == nil {
			m.seen[k] = map[string]bool{}
		}
		m.seen[k][p] = true
		if len(m.seen[k]) > maxDistinctWords {
			m.wild[k] = true
		}
	}
}

// final returns the pattern with the wild positions replaced.
func (m *merger) final(pattern string) string {
	parts, seps := segments(pattern, m.delims)
	out := slices.Clone(parts)
	for i, p := range parts {
		if p != "*" && m.wild[shapeKey(parts, seps, i)] {
			out[i] = "*"
		}
	}
	return join(out, seps)
}

// glob turns a pattern into a SCAN MATCH glob, escaping what the pattern does
// not mean as a wildcard.
func glob(pattern string) string {
	var b strings.Builder
	for _, r := range pattern {
		switch r {
		case '*':
			b.WriteRune('*')
		case '?', '[', ']', '\\':
			b.WriteRune('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
