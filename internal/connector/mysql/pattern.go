package mysql

import "strings"

// matchDB reports whether a database name matches the pattern of a
// database-level grant. In the privilege tables a backslash makes the next
// character literal, "_" matches one character and "%" any run of characters.
// With wildcards false (MySQL with partial_revokes on) the whole pattern is a
// literal name, backslashes included.
func matchDB(pattern, name string, wildcards, foldCase bool) bool {
	if foldCase {
		pattern, name = strings.ToLower(pattern), strings.ToLower(name)
	}
	if !wildcards {
		return pattern == name
	}
	type tok struct {
		lit  byte
		kind byte // 0 literal, '_' one char, '%' any run
	}
	var toks []tok
	for i := 0; i < len(pattern); i++ {
		switch c := pattern[i]; {
		case c == '\\' && i+1 < len(pattern):
			i++
			toks = append(toks, tok{lit: pattern[i]})
		case c == '_' && wildcards:
			toks = append(toks, tok{kind: '_'})
		case c == '%' && wildcards:
			toks = append(toks, tok{kind: '%'})
		default:
			toks = append(toks, tok{lit: c})
		}
	}
	// Iterative wildcard match with backtracking to the last "%".
	p, n, star, mark := 0, 0, -1, 0
	for n < len(name) {
		switch {
		case p < len(toks) && toks[p].kind == '%':
			star, mark = p, n
			p++
		case p < len(toks) && (toks[p].kind == '_' || (toks[p].kind == 0 && toks[p].lit == name[n])):
			p++
			n++
		case star >= 0:
			p = star + 1
			mark++
			n = mark
		default:
			return false
		}
	}
	for p < len(toks) && toks[p].kind == '%' {
		p++
	}
	return p == len(toks)
}

// hasWildcard reports whether a stored database pattern contains an unescaped
// "_" or "%".
func hasWildcard(pattern string) bool {
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '\\':
			i++
		case '_', '%':
			return true
		}
	}
	return false
}

// unescapeDB resolves the backslash escapes of a pattern that has no wildcards.
func unescapeDB(pattern string) string {
	var b strings.Builder
	for i := 0; i < len(pattern); i++ {
		if pattern[i] == '\\' && i+1 < len(pattern) {
			i++
		}
		b.WriteByte(pattern[i])
	}
	return b.String()
}

// patternRank is the sort value MySQL gives a database pattern: the account
// privilege tables are searched most specific entry first and the first entry
// that matches a database supplies all of the database-level privileges, so an
// entry for a database by exact name hides a wildcard entry that also matches
// it. The rank is 128 for a pattern without wildcards and otherwise the
// position of the first unescaped wildcard, at most 127; a higher rank is
// searched first.
func patternRank(pattern string, wildcards bool) int {
	if !wildcards {
		return 128
	}
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '\\':
			if i+1 < len(pattern) {
				i++
			}
		case '_', '%':
			return min(i+1, 127)
		}
	}
	return 128
}
