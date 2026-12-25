package activity

import (
	"strings"
	"unicode"
)

// Reading statement text is needed to say which table a logged statement used.
// The tokens of string literals, numbers and comments are dropped as they are
// read; only words and quoted identifiers survive, and only as names of
// relations that are then looked up in the inventory.

type dialect int

const (
	dialectPostgres dialect = iota
	dialectMySQL
)

type token struct {
	text   string
	quoted bool // a quoted identifier, never a key word
	punct  byte
}

func (t token) word() string {
	if t.quoted || t.punct != 0 {
		return ""
	}
	return strings.ToUpper(t.text)
}

// maxStatement bounds how much of a statement is read. What a longer statement
// uses beyond it stays unresolved.
const (
	maxStatement = 64 << 10
	maxRelations = 16
)

func tokens(sql string, d dialect) []token {
	if len(sql) > maxStatement {
		sql = sql[:maxStatement]
	}
	var out []token
	i, n := 0, len(sql)
	skipQuoted := func(quote byte, backslash bool) {
		for i++; i < n; i++ {
			switch {
			case backslash && sql[i] == '\\':
				i++
			case sql[i] == quote:
				if i+1 < n && sql[i+1] == quote {
					i++
					continue
				}
				i++
				return
			}
		}
	}
	quotedName := func(quote byte) {
		var b strings.Builder
		for i++; i < n; i++ {
			if sql[i] == quote {
				if i+1 < n && sql[i+1] == quote {
					b.WriteByte(quote)
					i++
					continue
				}
				i++
				break
			}
			b.WriteByte(sql[i])
		}
		out = append(out, token{text: b.String(), quoted: true})
	}
	isStart := func(c byte) bool { return c == '_' || c >= 0x80 || unicode.IsLetter(rune(c)) }
	isPart := func(c byte) bool { return isStart(c) || c == '$' || c >= '0' && c <= '9' }
	for i < n {
		c := sql[i]
		switch {
		case c == '-' && i+1 < n && sql[i+1] == '-', c == '#' && d == dialectMySQL:
			for i < n && sql[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < n && sql[i+1] == '*':
			depth := 0
			for i < n {
				if sql[i] == '/' && i+1 < n && sql[i+1] == '*' && (d == dialectPostgres || depth == 0) {
					depth++
					i += 2
				} else if sql[i] == '*' && i+1 < n && sql[i+1] == '/' {
					i += 2
					if depth--; depth <= 0 {
						break
					}
				} else {
					i++
				}
			}
		case c == '\'':
			skipQuoted('\'', d == dialectMySQL)
		case c == '"' && d == dialectMySQL:
			skipQuoted('"', true) // a string in MySQL unless ANSI_QUOTES is on
		case c == '"':
			quotedName('"')
		case c == '`' && d == dialectMySQL:
			quotedName('`')
		case c == '$' && d == dialectPostgres:
			// $tag$ ... $tag$ is a string; $1 is a parameter.
			j := i + 1
			for j < n && sql[j] != '$' && isPart(sql[j]) {
				j++
			}
			if j < n && sql[j] == '$' && (j == i+1 || isStart(sql[i+1])) {
				tag := sql[i : j+1]
				end := strings.Index(sql[j+1:], tag)
				if end < 0 {
					i = n
				} else {
					i = j + 1 + end + len(tag)
				}
			} else {
				i = j
			}
		case c >= '0' && c <= '9':
			for i < n && (isPart(sql[i]) || sql[i] == '.') {
				i++
			}
		case isStart(c):
			j := i
			for j < n && isPart(sql[j]) {
				j++
			}
			// E'..', B'..', X'..', N'..' and U&'..' are strings.
			if j < n && sql[j] == '\'' && j-i == 1 && strings.ContainsRune("eEbBxXnN", rune(sql[i])) {
				escapes := sql[i] == 'e' || sql[i] == 'E' || d == dialectMySQL
				i = j
				skipQuoted('\'', escapes)
				continue
			}
			out = append(out, token{text: sql[i:j]})
			i = j
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		default:
			out = append(out, token{punct: c})
			i++
		}
	}
	return out
}

// relation is a table or view that a statement names.
type relation struct{ schema, name string }

// statement is what one statement did, without its values.
type statement struct {
	verb      string // upper case key word
	relations []relation
	leaves    bool // the result was written outside the server
}

var verbs = map[string]string{
	"SELECT": ActionRead, "WITH": ActionRead, "TABLE": ActionRead, "VALUES": ActionRead, "FETCH": ActionRead, "DECLARE": ActionRead, "SHOW": ActionRead, "EXPLAIN": ActionRead,
	"COPY": ActionRead, "INSERT": ActionWrite, "UPDATE": ActionWrite, "MERGE": ActionWrite, "REPLACE": ActionWrite, "LOAD": ActionWrite,
	"DELETE": ActionDelete, "TRUNCATE": ActionDelete, "DROP": ActionDelete, "GRANT": ActionShare, "REVOKE": ActionAdmin,
	"CREATE": ActionAdmin, "ALTER": ActionAdmin, "RENAME": ActionAdmin, "CALL": ActionAdmin, "DO": ActionAdmin, "SET": ActionAdmin,
}

// readStatement finds the relations of a statement. A name it misses stays
// unresolved; a name it takes wrongly is dropped unless the inventory has it.
func readStatement(sql string, d dialect) statement {
	toks := tokens(sql, d)
	var st statement
	for _, t := range toks {
		if w := t.word(); w != "" {
			if _, known := verbs[w]; known {
				st.verb = w
			}
			break
		}
	}
	seen := map[relation]bool{}
	// name reads a possibly qualified name at i and returns where it ended.
	name := func(i int) (relation, int, bool) {
		var parts []string
		for i < len(toks) {
			t := toks[i]
			if t.punct != 0 || !t.quoted && clause[t.word()] {
				break
			}
			parts = append(parts, fold(t, d))
			i++
			if i < len(toks) && toks[i].punct == '.' {
				i++
				continue
			}
			break
		}
		switch len(parts) {
		case 0:
			return relation{}, i, false
		case 1:
			return relation{name: parts[0]}, i, true
		}
		return relation{schema: parts[len(parts)-2], name: parts[len(parts)-1]}, i, true
	}
	add := func(r relation) {
		// The endpoints of COPY are not relations.
		if st.verb == "COPY" && r.schema == "" && (r.name == "stdin" || r.name == "stdout" || r.name == "program") {
			return
		}
		if len(st.relations) < maxRelations && !seen[r] {
			seen[r] = true
			st.relations = append(st.relations, r)
		}
	}
	for i := 0; i < len(toks); i++ {
		w := toks[i].word()
		switch w {
		case "FROM", "JOIN", "INTO", "UPDATE", "TABLE", "TRUNCATE", "COPY", "DESCRIBE", "ON":
		default:
			continue
		}
		if w == "ON" && st.verb != "GRANT" && st.verb != "REVOKE" {
			continue
		}
		if w == "UPDATE" && i > 0 && st.verb != "UPDATE" && st.verb != "WITH" {
			continue
		}
		j := i + 1
		for j < len(toks) && (toks[j].word() == "ONLY" || toks[j].word() == "TABLE" || toks[j].word() == "IF" || toks[j].word() == "EXISTS" || toks[j].word() == "LATERAL") {
			j++
		}
		// INTO OUTFILE writes a file on the server.
		if w == "INTO" && j < len(toks) && (toks[j].word() == "OUTFILE" || toks[j].word() == "DUMPFILE") {
			st.leaves = true
			continue
		}
		for {
			r, next, ok := name(j)
			if !ok {
				break
			}
			// A name followed by ( is a function, except after INTO and COPY,
			// where a column list follows the table.
			if (w == "FROM" || w == "JOIN") && next < len(toks) && toks[next].punct == '(' {
				break
			}
			add(r)
			// Skip an alias, then continue a list of relations.
			k := next
			if k < len(toks) && toks[k].word() == "AS" {
				k++
			}
			if k < len(toks) && toks[k].punct == 0 && (toks[k].quoted || !clause[toks[k].word()]) {
				k++
			}
			if (w != "FROM" && w != "TRUNCATE") || k >= len(toks) || toks[k].punct != ',' {
				break
			}
			j = k + 1
		}
	}
	if st.verb == "COPY" {
		// COPY ... TO STDOUT, a file or a program sends rows away; COPY ... FROM
		// brings them in. The target is at the top level of the statement.
		depth := 0
		for _, t := range toks {
			switch {
			case t.punct == '(':
				depth++
			case t.punct == ')':
				depth--
			case depth == 0 && t.word() == "TO":
				st.leaves = true
			}
		}
	}
	return st
}

// fold gives a name the spelling the catalog has.
func fold(t token, d dialect) string {
	if d == dialectPostgres && !t.quoted {
		return strings.ToLower(t.text)
	}
	return t.text
}

var clause = map[string]bool{
	"SELECT": true, "WHERE": true, "FROM": true, "JOIN": true, "ON": true, "GROUP": true, "ORDER": true, "LIMIT": true, "OFFSET": true, "SET": true, "VALUES": true,
	"LEFT": true, "RIGHT": true, "INNER": true, "OUTER": true, "FULL": true, "CROSS": true, "NATURAL": true, "UNION": true, "EXCEPT": true, "INTERSECT": true,
	"HAVING": true, "WINDOW": true, "FOR": true, "RETURNING": true, "USING": true, "TO": true, "WITH": true, "DEFAULT": true, "OVERRIDING": true, "INTO": true,
	"CASCADE": true, "RESTRICT": true, "RESTART": true, "CONTINUE": true,
}

// qualified splits a name as the server writes it, such as public."Order Items".
func qualified(s string) relation {
	toks := tokens(s, dialectPostgres)
	var parts []string
	for _, t := range toks {
		if t.punct == 0 {
			parts = append(parts, t.text)
		}
	}
	switch len(parts) {
	case 0:
		return relation{}
	case 1:
		return relation{name: parts[0]}
	}
	return relation{schema: parts[len(parts)-2], name: parts[len(parts)-1]}
}
