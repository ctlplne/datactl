package privacy

// Matching compares a record of a source with the identifiers of a request.
// It works on keyed hashes of normalised values, so that the same code serves
// the search, the look after completion and the watch for data that comes back
// after the values of the requester were deleted.

import (
	"bytes"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/ctlplne/datactl/internal/classify"
)

// Kinds of identifiers.
var IdentifierKinds = []string{"name", "former_name", "email", "phone", "customer_number", "birth_date"}

var (
	mailIn  = regexp.MustCompile(`[\p{L}\p{N}._%+'-]+@[\p{L}\p{N}.-]+\.\p{L}{2,}`)
	phoneIn = regexp.MustCompile(`\+?\(?[0-9][0-9 ()/.\-]{5,18}[0-9]`)
	wordIn  = regexp.MustCompile(`[\p{L}\p{N}][\p{L}\p{N}_-]{2,}`)
)

// normalise brings a value of one kind into the form that is compared. An
// empty result means that the text is no such value.
func normalise(kind, v string) string {
	v = strings.TrimSpace(v)
	switch kind {
	case "email":
		v = strings.ToLower(v)
		if mailIn.FindString(v) != v {
			return ""
		}
	case "phone":
		var b strings.Builder
		for _, r := range v {
			if r >= '0' && r <= '9' {
				b.WriteRune(r)
			}
		}
		// The last nine digits, so that +49 30 … and 030 … are one number.
		if v = b.String(); len(v) < 7 {
			return ""
		}
		if len(v) > 9 {
			v = v[len(v)-9:]
		}
	case "customer_number":
		v = strings.ToUpper(strings.ReplaceAll(v, " ", ""))
	case "name", "former_name":
		words := strings.FieldsFunc(strings.ToLower(v), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsNumber(r) })
		slices.Sort(words) // "Weber, Jonas" and "Jonas Weber" are one name
		v = strings.Join(words, " ")
	case "birth_date":
		d := dates(v)
		if len(d) == 0 {
			return ""
		}
		v = d[0]
	}
	return v
}

// dates reads a date in the usual spellings. A spelling such as 04/03/1980 has
// two readings, and both are returned.
func dates(v string) []string {
	v = strings.TrimSpace(v)
	if len(v) > 10 && v[10] == 'T' {
		v = v[:10]
	}
	var out []string
	for _, layout := range []string{"2006-01-02", "2.1.2006", "2006/01/02", "2/1/2006", "1/2/2006", "2 January 2006", "January 2, 2006", "2-Jan-2006"} {
		if t, err := time.Parse(layout, v); err == nil {
			if d := t.Format(time.DateOnly); !slices.Contains(out, d) {
				out = append(out, d)
			}
		}
	}
	return out
}

// role says which identifier a column holds, from its name.
func role(column string) string {
	f := classify.NormalizeField(column)
	if i := strings.LastIndexByte(f, '.'); i >= 0 {
		f = f[i+1:]
	}
	words := strings.Split(f, "_")
	has := func(w ...string) bool {
		return slices.ContainsFunc(words, func(x string) bool { return slices.Contains(w, x) })
	}
	switch {
	case strings.Contains(f, "email") || f == "mail" || has("mail") && has("e"):
		return "email"
	case has("phone", "tel", "telephone", "mobile", "telefon") || strings.Contains(f, "phone"):
		return "phone"
	case has("birth", "dob", "born", "birthdate", "birthday") || strings.Contains(f, "birth"):
		return "birth_date"
	case has("customer", "cust", "client", "member") && has("no", "nr", "number", "id", "ref", "num"):
		return "customer_number"
	case f == "customerid" || f == "customerno" || f == "custid" || f == "custno":
		return "customer_number"
	case has("first", "given", "forename", "vorname") && (has("name") || len(words) == 1):
		return "first_name"
	case has("last", "family", "surname", "nachname") && (has("name") || len(words) == 1):
		return "last_name"
	case f == "name" || f == "fullname" || has("name") && has("full", "customer", "contact", "person", "display"):
		return "name"
	}
	return ""
}

// field is one value of a record. Name is empty for running text.
type field struct {
	Name  string
	Value string
}

// values are the identifiers that a record holds, by kind, normalised.
func values(fields []field, hints profile) map[string][]string {
	out := map[string][]string{}
	add := func(kind, v string) {
		if v != "" && !slices.Contains(out[kind], v) {
			out[kind] = append(out[kind], v)
		}
	}
	var first, last string
	for _, f := range fields {
		r := role(f.Name)
		switch r {
		case "first_name":
			first = f.Value
		case "last_name":
			last = f.Value
		case "name":
			add("name", normalise("name", f.Value))
		case "birth_date":
			for _, d := range dates(f.Value) {
				add("birth_date", d)
			}
		case "customer_number", "phone":
			add(r, normalise(r, f.Value))
		}
		for _, m := range mailIn.FindAllString(f.Value, 32) {
			add("email", normalise("email", m))
		}
		if f.Name == "" {
			// Running text names no columns: numbers and names are looked for.
			for _, m := range phoneIn.FindAllString(f.Value, 32) {
				add("phone", normalise("phone", m))
			}
			for _, w := range wordIn.FindAllString(f.Value, 2000) {
				if n := normalise("customer_number", w); hints.holds("customer_number", n) {
					add("customer_number", n)
				}
			}
			for _, n := range hints.names {
				if containsName(f.Value, n) {
					add("name", n)
				}
			}
		} else if r == "" {
			if n := normalise("customer_number", f.Value); hints.holds("customer_number", n) {
				add("customer_number", n)
			}
		}
	}
	if first != "" && last != "" {
		add("name", normalise("name", first+" "+last))
	}
	return out
}

// containsName reports whether every word of a normalised name stands in a text.
func containsName(text, name string) bool {
	words := strings.FieldsFunc(strings.ToLower(text), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsNumber(r) })
	want := strings.Fields(name)
	if len(want) == 0 {
		return false
	}
	for _, w := range want {
		if !slices.Contains(words, w) {
			return false
		}
	}
	return true
}

// profile is what a request knows about its person.
type profile struct {
	hashes map[string][][]byte // by kind; former names count as names
	names  []string            // normalised, only while the values are there
	k      sealer
}

func (p profile) holds(kind, normalised string) bool {
	if normalised == "" {
		return false
	}
	h := p.k.hash(kind, normalised)
	return slices.ContainsFunc(p.hashes[kind], func(x []byte) bool { return bytes.Equal(x, h) })
}

// hashKind is the domain under which values of an identifier kind are hashed.
func hashKind(kind string) string {
	if kind == "former_name" {
		return "name"
	}
	return kind
}

// judgement is how a record compares with a request.
type judgement struct {
	For     []string
	Against []string
	Strong  bool
}

// judge compares the identifiers of a record with those of a request. It
// returns false when nothing speaks for the person. A birth date alone does
// not, and neither does anything against without something for.
func (p profile) judge(rec map[string][]string) (judgement, bool) {
	var j judgement
	for _, kind := range []string{"email", "customer_number", "phone", "name", "birth_date"} {
		have, want := rec[kind], p.hashes[kind]
		if len(have) == 0 || len(want) == 0 {
			continue
		}
		if slices.ContainsFunc(have, func(v string) bool { return p.holds(kind, v) }) {
			j.For = append(j.For, "same_"+kind)
		} else {
			j.Against = append(j.Against, "different_"+kind)
		}
	}
	if !slices.ContainsFunc(j.For, func(c string) bool { return c != "same_birth_date" }) {
		return j, false
	}
	// Strong needs something that only one person has, and nothing against but
	// a second phone number. A name is never enough.
	unique := slices.Contains(j.For, "same_email") || slices.Contains(j.For, "same_customer_number")
	j.Strong = unique && !slices.ContainsFunc(j.Against, func(c string) bool { return c != "different_phone" })
	return j, true
}
