package mysql

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// valueCap is the number of characters (bytes for binary columns) kept of one
// value. The server cuts the value, so a huge text column does not cross the
// network.
const valueCap = 1 << 18

// colKind says how a column is selected and rendered.
type colKind int

const (
	kindPlain    colKind = iota // numbers and temporal types: the server's text form
	kindText                    // char, varchar, text, enum, set
	kindBinary                  // binary, varbinary, blob: text when it is text, else its size
	kindBit                     // bit(n): the bits
	kindGeometry                // spatial types: well-known text
	kindOther                   // anything else, cast to text
)

// colMeta is what ReadTable knows about one column.
type colMeta struct {
	name     string
	dataType string
	colType  string
	charset  string
	readable bool
	extra    string
}

func kindOf(dataType string) colKind {
	switch strings.ToLower(dataType) {
	case "tinyint", "smallint", "mediumint", "int", "integer", "bigint", "decimal", "numeric", "float", "double", "real", "year",
		"date", "time", "datetime", "timestamp":
		return kindPlain
	case "char", "varchar", "tinytext", "text", "mediumtext", "longtext", "enum", "set", "json":
		return kindText
	case "binary", "varbinary", "tinyblob", "blob", "mediumblob", "longblob":
		return kindBinary
	case "bit":
		return kindBit
	case "geometry", "point", "linestring", "polygon", "multipoint", "multilinestring", "multipolygon", "geometrycollection":
		return kindGeometry
	}
	return kindOther
}

func isNumeric(dataType string) bool {
	switch strings.ToLower(dataType) {
	case "tinyint", "smallint", "mediumint", "int", "integer", "bigint", "decimal", "numeric", "float", "double", "real", "year":
		return true
	}
	return false
}

func (c colMeta) kind() colKind { return kindOf(c.dataType) }

// width returns n of bit(n), or 1.
func (c colMeta) width() int {
	t := strings.ToLower(c.colType)
	if i := strings.IndexByte(t, '('); i > 0 {
		if j := strings.IndexByte(t[i:], ')'); j > 0 {
			if n, err := strconv.Atoi(t[i+1 : i+j]); err == nil && n > 0 {
				return n
			}
		}
	}
	return 1
}

// selectExprs returns the expressions that select the column, one or two.
func (c colMeta) selectExprs() []string {
	q := quoteIdent(c.name)
	cp := strconv.Itoa(valueCap)
	switch {
	case !c.readable:
		return []string{"NULL"}
	}
	switch c.kind() {
	case kindPlain:
		if isNumeric(c.dataType) {
			// The driver turns numbers into Go numbers; casting keeps the text the server prints.
			return []string{"CAST(" + q + " AS CHAR)"}
		}
		return []string{q}
	case kindText:
		if strings.EqualFold(c.dataType, "json") {
			return []string{"LEFT(CAST(" + q + " AS CHAR), " + cp + ")"}
		}
		return []string{"LEFT(" + q + ", " + cp + ")"}
	case kindBinary:
		return []string{"SUBSTRING(" + q + ", 1, " + cp + ")", "OCTET_LENGTH(" + q + ")"}
	case kindBit:
		return []string{"LPAD(BIN(CAST(" + q + " AS UNSIGNED)), " + strconv.Itoa(c.width()) + ", '0')"}
	case kindGeometry:
		return []string{"LEFT(ST_AsText(" + q + "), " + cp + ")"}
	}
	return []string{"LEFT(CAST(" + q + " AS CHAR), " + cp + ")"}
}

func (c colMeta) outWidth() int {
	if c.readable && c.kind() == kindBinary {
		return 2
	}
	return 1
}

// renderStats counts what rendering changed, for the read's note.
type renderStats struct {
	invalidUTF8 int64
	truncated   int64
	binary      int64
}

// render turns the selected values of one column into the row value.
func (c colMeta) render(vals []nullStr, st *renderStats) *string {
	v := vals[0]
	if !v.Valid {
		return nil
	}
	s := v.s
	switch c.kind() {
	case kindBinary:
		size := vals[len(vals)-1].s // the second selected expression is the byte length
		if looksLikeText(s) && len(s) < valueCap {
			return &s
		}
		if len(s) >= valueCap {
			st.truncated++
		}
		st.binary++
		out := "<binary " + size + " bytes>"
		return &out
	case kindPlain, kindBit:
		return &s
	}
	if !utf8.ValidString(s) {
		st.invalidUTF8++
		s = strings.ToValidUTF8(s, "�")
	}
	if utf8.RuneCountInString(s) >= valueCap {
		st.truncated++
	}
	return &s
}

// looksLikeText says whether the bytes of a binary column are UTF-8 text with
// no control characters other than tab and line breaks. Applications often
// store text, JSON and serialised documents in BLOB columns, and those are
// worth classifying; anything else is reported by its size only.
func looksLikeText(s string) bool {
	if s == "" || !utf8.ValidString(s) {
		return s == ""
	}
	for _, r := range s {
		if r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
			return false
		}
		if r == 0x7f {
			return false
		}
	}
	return true
}

// nullStr is a nullable string without the database/sql wrapper.
type nullStr struct {
	s     string
	Valid bool
}

// Scan implements sql.Scanner for text-protocol values.
func (n *nullStr) Scan(v any) error {
	switch x := v.(type) {
	case nil:
		n.s, n.Valid = "", false
	case []byte:
		n.s, n.Valid = string(x), true
	case string:
		n.s, n.Valid = x, true
	case int64:
		n.s, n.Valid = strconv.FormatInt(x, 10), true
	case uint64:
		n.s, n.Valid = strconv.FormatUint(x, 10), true
	case float32:
		n.s, n.Valid = strconv.FormatFloat(float64(x), 'g', -1, 32), true
	case float64:
		n.s, n.Valid = strconv.FormatFloat(x, 'g', -1, 64), true
	default:
		n.s, n.Valid = "", false
	}
	return nil
}
