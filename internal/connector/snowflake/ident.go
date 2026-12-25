package snowflake

import (
	"errors"
	"strings"
)

// quote writes a name as a quoted identifier. A quoted identifier keeps its
// case, may hold any character, and a double quote inside it is doubled
// (identifiers-syntax). Every name in a statement goes through this function.
func quote(name string) string { return `"` + strings.ReplaceAll(name, `"`, `""`) + `"` }

func qualified(parts ...string) string {
	q := make([]string, len(parts))
	for i, p := range parts {
		q[i] = quote(p)
	}
	return strings.Join(q, ".")
}

var errName = errors.New("snowflake: unreadable object name")

// splitName splits a qualified name as the SHOW commands print it. A quoted
// part keeps its content. An unquoted part is taken as it is printed: SHOW
// prints stored names, which are already folded. The documentation does not
// say when SHOW puts quotes around a part, so both forms are accepted.
func splitName(s string) ([]string, error) {
	var out []string
	for i := 0; ; {
		var part strings.Builder
		if i < len(s) && s[i] == '"' {
			i++
			for {
				if i >= len(s) {
					return nil, errName
				}
				if s[i] == '"' {
					if i+1 < len(s) && s[i+1] == '"' {
						part.WriteByte('"')
						i += 2
						continue
					}
					i++
					break
				}
				part.WriteByte(s[i])
				i++
			}
			if i < len(s) && s[i] != '.' {
				return nil, errName
			}
		} else {
			for i < len(s) && s[i] != '.' {
				part.WriteByte(s[i])
				i++
			}
		}
		if part.Len() == 0 {
			return nil, errName
		}
		out = append(out, part.String())
		if i >= len(s) {
			return out, nil
		}
		i++ // the dot
	}
}

var segmentEscaper = strings.NewReplacer("%", "%25", "/", "%2F")
var segmentUnescaper = strings.NewReplacer("%2F", "/", "%25", "%")

// objectPath is the path of an object. A slash inside a name is escaped, so
// that the names can be taken apart again.
func objectPath(names ...string) string {
	p := make([]string, len(names))
	for i, n := range names {
		p[i] = segmentEscaper.Replace(n)
	}
	return strings.Join(p, "/")
}

func pathNames(p string) []string {
	parts := strings.Split(p, "/")
	for i := range parts {
		parts[i] = segmentUnescaper.Replace(parts[i])
	}
	return parts
}
