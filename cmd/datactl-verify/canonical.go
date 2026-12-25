package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

// canonicalize rewrites a JSON document in the canonical form of section 2 of
// the format document. It refuses duplicate member names, numbers that are not
// finite and nesting deeper than 128 levels.
func canonicalize(doc []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	var out bytes.Buffer
	if err := emit(dec, &out, 0); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("data after the document")
	}
	return out.Bytes(), nil
}

func emit(dec *json.Decoder, out *bytes.Buffer, depth int) error {
	if depth > 128 {
		return errors.New("nested too deeply")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch t := tok.(type) {
	case json.Delim:
		if t == '[' {
			out.WriteByte('[')
			for first := true; dec.More(); first = false {
				if !first {
					out.WriteByte(',')
				}
				if err := emit(dec, out, depth+1); err != nil {
					return err
				}
			}
			if _, err := dec.Token(); err != nil {
				return err
			}
			out.WriteByte(']')
			return nil
		}
		type member struct {
			name  string
			value []byte
		}
		var members []member
		seen := map[string]bool{}
		for dec.More() {
			nt, err := dec.Token()
			if err != nil {
				return err
			}
			name, _ := nt.(string)
			if seen[name] {
				return fmt.Errorf("member %q occurs twice", name)
			}
			seen[name] = true
			var v bytes.Buffer
			if err := emit(dec, &v, depth+1); err != nil {
				return err
			}
			members = append(members, member{name, v.Bytes()})
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
		sort.Slice(members, func(i, j int) bool {
			return compareUTF16(members[i].name, members[j].name) < 0
		})
		out.WriteByte('{')
		for i, m := range members {
			if i > 0 {
				out.WriteByte(',')
			}
			writeString(out, m.name)
			out.WriteByte(':')
			out.Write(m.value)
		}
		out.WriteByte('}')
	case string:
		writeString(out, t)
	case bool:
		out.WriteString(strconv.FormatBool(t))
	case nil:
		out.WriteString("null")
	case json.Number:
		s, err := number(t)
		if err != nil {
			return err
		}
		out.WriteString(s)
	default:
		return errors.New("unexpected token")
	}
	return nil
}

func compareUTF16(a, b string) int {
	x, y := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(x) && i < len(y); i++ {
		if x[i] != y[i] {
			if x[i] < y[i] {
				return -1
			}
			return 1
		}
	}
	return len(x) - len(y)
}

func writeString(out *bytes.Buffer, s string) {
	out.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			out.WriteString(`\"`)
		case r == '\\':
			out.WriteString(`\\`)
		case r == '\b':
			out.WriteString(`\b`)
		case r == '\f':
			out.WriteString(`\f`)
		case r == '\n':
			out.WriteString(`\n`)
		case r == '\r':
			out.WriteString(`\r`)
		case r == '\t':
			out.WriteString(`\t`)
		case r < 0x20:
			fmt.Fprintf(out, `\u%04x`, r)
		default:
			out.WriteRune(r)
		}
	}
	out.WriteByte('"')
}

func number(n json.Number) (string, error) {
	f, err := strconv.ParseFloat(n.String(), 64)
	if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
		return "", fmt.Errorf("number %s is not finite", n)
	}
	if i, err := strconv.ParseInt(n.String(), 10, 64); err == nil && i > -(1<<53) && i < 1<<53 {
		return strconv.FormatInt(i, 10), nil
	}
	return ecmaNumber(f), nil
}

// ecmaNumber is Number::toString of ECMAScript for a finite double.
func ecmaNumber(f float64) string {
	if f == 0 {
		return "0"
	}
	sign := ""
	if f < 0 {
		sign, f = "-", -f
	}
	mant, exp, _ := strings.Cut(strconv.FormatFloat(f, 'e', -1, 64), "e")
	e, _ := strconv.Atoi(exp)
	digits := strings.Replace(mant, ".", "", 1)
	k, n := len(digits), e+1
	switch {
	case k <= n && n <= 21:
		return sign + digits + strings.Repeat("0", n-k)
	case 0 < n && n <= 21:
		return sign + digits[:n] + "." + digits[n:]
	case -6 < n && n <= 0:
		return sign + "0." + strings.Repeat("0", -n) + digits
	}
	es := "+"
	if n-1 < 0 {
		es = "-"
	}
	mag := n - 1
	if mag < 0 {
		mag = -mag
	}
	if k == 1 {
		return sign + digits + "e" + es + strconv.Itoa(mag)
	}
	return sign + digits[:1] + "." + digits[1:] + "e" + es + strconv.Itoa(mag)
}
