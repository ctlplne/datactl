package parse

import (
	"bufio"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// SQL dumps hold their data in INSERT and COPY statements. Reading them as
// plain text loses the column of each value, which is what tells a name from a
// product and a salary from a quantity. parseSQL follows the CREATE TABLE
// column lists and emits each value as a cell under its column. Everything
// that is not a data row stays code text, in order.

var (
	sqlCreateRe = regexp.MustCompile(`(?i)^\s*create\s+(?:temporary\s+|unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?([^\s(]+)\s*\(?(.*)$`)
	sqlInsertRe = regexp.MustCompile(`(?i)^\s*insert\s+(?:ignore\s+)?into\s+([^\s(]+)\s*(\([^)]*\))?\s*(?:values|value)\s*(.*)$`)
	sqlCopyRe   = regexp.MustCompile(`(?i)^\s*copy\s+([^\s(]+)\s*(\([^)]*\))?\s+from\s+stdin`)
)

const maxSQLColumns = 512

func sqlName(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '.'); i >= 0 {
		s = s[i+1:]
	}
	return strings.Trim(s, "`\"[]'")
}

func sqlColumns(list string) []string {
	list = strings.TrimSpace(list)
	list = strings.TrimSuffix(strings.TrimPrefix(list, "("), ")")
	var out []string
	for _, c := range strings.Split(list, ",") {
		if c = sqlName(c); c != "" {
			out = append(out, c)
		}
	}
	return out
}

// sqlRows reads the rows of an INSERT statement, "(1,'a'),(2,'b');", which may
// go over many lines, as may the text in quotes. Quotes may hold commas,
// parentheses and semicolons; a doubled quote is one quote.
type sqlRows struct {
	cur    []string
	val    strings.Builder
	depth  int
	quote  byte
	quoted bool // the value has quotes, so its spaces count
	any    bool // the current row has begun
}

func (p *sqlRows) end() {
	v := p.val.String()
	if !p.quoted {
		v = strings.TrimSpace(v)
	}
	p.cur = append(p.cur, v)
	p.val.Reset()
	p.quoted = false
}

// feed takes the next piece of the statement. It calls row for every row that
// is complete, and returns what stands between and after the rows, and what
// follows the semicolon.
func (p *sqlRows) feed(s string, row func([]string) error) (between, rest string, done bool, err error) {
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if p.quote != 0 {
			switch {
			case ch == '\\' && i+1 < len(s):
				i++
				p.val.WriteByte(s[i])
			case ch == p.quote && i+1 < len(s) && s[i+1] == p.quote:
				i++
				p.val.WriteByte(ch)
			case ch == p.quote:
				p.quote = 0
			default:
				p.val.WriteByte(ch)
			}
			continue
		}
		switch {
		case p.depth > 0 && (ch == '\'' || ch == '"'):
			p.quote, p.quoted = ch, true
		case ch == '(':
			if p.depth++; p.depth == 1 {
				p.cur, p.any = nil, true
				p.val.Reset()
				continue
			}
			p.val.WriteByte(ch)
		case ch == ')' && p.depth > 0:
			if p.depth--; p.depth == 0 {
				p.end()
				p.any = false
				if err := row(p.cur); err != nil {
					return "", "", false, err
				}
				p.cur = nil
				continue
			}
			p.val.WriteByte(ch)
		case ch == ',' && p.depth == 1:
			p.end()
		case p.depth > 0:
			p.val.WriteByte(ch)
		case ch == ';':
			return out.String(), s[i+1:], true, nil
		case ch != ',':
			out.WriteByte(ch)
		}
	}
	return out.String(), "", false, nil
}

// left returns the values of a row that a dump stopped in.
func (p *sqlRows) left() []string {
	if !p.any {
		return nil
	}
	p.end()
	return p.cur
}

func (r *run) parseSQL(rd io.Reader) error {
	sc := bufio.NewScanner(rd)
	sc.Buffer(make([]byte, 64<<10), int(min(r.lim.MaxInputBytes, 64<<20)))
	cols := map[string][]string{}
	code := r.newChunker(KindCode, "", Location{Part: "body"})
	var (
		creating string
		copying  string
		copyCols []string
		line     int
	)
	row := func(table string, names []string, vals []string, ln int) error {
		rec := r.nextRecord()
		for i, v := range vals {
			v = strings.TrimSpace(v)
			if v == "" || strings.EqualFold(v, "null") || v == "\\N" {
				continue
			}
			f := "column_" + strconv.Itoa(i+1)
			if i < len(names) {
				f = names[i]
			}
			if err := r.emit(Segment{Kind: KindCell, Field: f, Text: v, Record: rec, Loc: Location{Part: table, Row: int64(ln)}}); err != nil {
				return err
			}
		}
		return nil
	}
	var (
		ins      *sqlRows // the INSERT statement that is being read
		into     string
		intoCols []string
	)
	// insert takes a piece of an INSERT statement. What is not a row, and what
	// follows the statement on its line, stays code.
	insert := func(piece string) error {
		between, rest, done, err := ins.feed(piece, func(v []string) error { return row(into, intoCols, v, line) })
		if err != nil {
			return err
		}
		if done {
			ins = nil
		}
		if t := strings.TrimSpace(between + " " + rest); t != "" {
			return code.add(t + "\n")
		}
		return nil
	}
	for sc.Scan() {
		line++
		raw := sc.Text()
		if ins != nil {
			if err := insert(raw + "\n"); err != nil {
				return err
			}
			continue
		}
		if copying != "" {
			if strings.TrimSpace(raw) == `\.` {
				copying = ""
				continue
			}
			if err := row(copying, copyCols, strings.Split(raw, "\t"), line); err != nil {
				return err
			}
			continue
		}
		if creating != "" {
			t := strings.TrimSpace(raw)
			if strings.HasPrefix(t, ")") {
				creating = ""
			} else if t != "" && len(cols[creating]) < maxSQLColumns {
				first := strings.Fields(t)[0]
				switch strings.ToUpper(strings.Trim(first, "`\"[](,")) {
				case "PRIMARY", "KEY", "CONSTRAINT", "UNIQUE", "FOREIGN", "INDEX", "CHECK", "FULLTEXT":
				default:
					if n := sqlName(strings.TrimRight(first, ",")); n != "" {
						cols[creating] = append(cols[creating], n)
					}
				}
			}
			if err := code.add(raw + "\n"); err != nil {
				return err
			}
			continue
		}
		if m := sqlCreateRe.FindStringSubmatch(raw); m != nil {
			name := sqlName(m[1])
			cols[name] = nil
			rest := strings.TrimSpace(m[2])
			if rest == "" || !strings.Contains(raw, ")") {
				creating = name
				// "CREATE TABLE t (a int, b text);" on one line is handled below.
				if rest != "" {
					for _, d := range strings.Split(rest, ",") {
						if f := strings.Fields(d); len(f) > 0 {
							cols[name] = append(cols[name], sqlName(f[0]))
						}
					}
				}
			} else {
				body := rest
				if i := strings.LastIndexByte(body, ')'); i >= 0 {
					body = body[:i]
				}
				depth, start := 0, 0
				var defs []string
				for i := 0; i < len(body); i++ {
					switch body[i] {
					case '(':
						depth++
					case ')':
						depth--
					case ',':
						if depth == 0 {
							defs = append(defs, body[start:i])
							start = i + 1
						}
					}
				}
				defs = append(defs, body[start:])
				for _, d := range defs {
					if f := strings.Fields(d); len(f) > 0 && len(cols[name]) < maxSQLColumns {
						switch strings.ToUpper(f[0]) {
						case "PRIMARY", "KEY", "CONSTRAINT", "UNIQUE", "FOREIGN", "INDEX", "CHECK":
						default:
							cols[name] = append(cols[name], sqlName(f[0]))
						}
					}
				}
			}
			if err := code.add(raw + "\n"); err != nil {
				return err
			}
			continue
		}
		if m := sqlInsertRe.FindStringSubmatch(raw); m != nil {
			table := sqlName(m[1])
			names := cols[table]
			if m[2] != "" {
				names = sqlColumns(m[2])
			}
			ins, into, intoCols = &sqlRows{}, table, names
			if err := insert(m[3]); err != nil {
				return err
			}
			continue
		}
		if m := sqlCopyRe.FindStringSubmatch(raw); m != nil {
			copying = sqlName(m[1])
			copyCols = cols[copying]
			if m[2] != "" {
				copyCols = sqlColumns(m[2])
			}
			if err := code.add(raw + "\n"); err != nil {
				return err
			}
			continue
		}
		if err := code.add(raw + "\n"); err != nil {
			return err
		}
	}
	if ins != nil {
		if v := ins.left(); v != nil {
			if err := row(into, intoCols, v, line); err != nil {
				return err
			}
			r.degrade("unfinished_statement", "body", "the file ends inside a row of data")
		}
	}
	if err := sc.Err(); err != nil {
		r.readFailure(err, "body")
	}
	return code.flush()
}
