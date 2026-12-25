package detect

import (
	"net/netip"
	"strings"

	"github.com/ctlplne/datactl/internal/classify"
)

// digitCand is a run of digit groups that could be one identifier: either a
// single group or several groups joined by one kind of separator.
type digitCand struct {
	gi, gk     int  // first and last group index
	start, end int  // byte span in the text
	off, n     int  // digits in the shared digit arena
	sep        byte // 0 for a single group, else ' ', '-', '.', '/', or 'm' when mixed
	partial    bool // linked to further groups before or after
	slice      bool // a window of a longer chain joined by the same separator
}

type candCache struct {
	cands []digitCand
	arena string
}

const (
	minCandDigits = 7
	maxCandDigits = 20
	maxCandGroups = 8
)

// digitCands lists every digit-group window with 7 to 20 digits. Detectors
// filter it by length and grouping, so the groups are walked once per input.
func (c *ctx) digitCands() []digitCand {
	if c.cc != nil {
		return c.cc.cands
	}
	cc := &candCache{}
	c.cc = cc
	gs := c.s.Groups
	var arena []byte
	for i := 0; i < len(gs); i++ {
		total := 0
		var sep byte
		for k := i; k < len(gs) && k-i < maxCandGroups; k++ {
			g := gs[k]
			if k > i {
				switch g.Sep {
				case ' ', '-', '.', '/':
				default:
					k = len(gs)
					continue
				}
				if k == i+1 {
					sep = g.Sep
				} else if sep != g.Sep {
					sep = 'm'
				}
			}
			total += g.N
			if total > maxCandDigits {
				break
			}
			if total < minCandDigits {
				continue
			}
			off := len(arena)
			for j := i; j <= k; j++ {
				arena = c.s.AppendDigits(arena, gs[j])
			}
			prevLink := i > 0 && sepJoin(gs[i].Sep)
			nextLink := k+1 < len(gs) && sepJoin(gs[k+1].Sep)
			slice := k > i && (prevLink && gs[i].Sep == sep || nextLink && gs[k+1].Sep == sep)
			cc.cands = append(cc.cands, digitCand{gi: i, gk: k, start: gs[i].Start, end: g.End, off: off, n: total, sep: sep, partial: prevLink || nextLink, slice: slice})
		}
	}
	cc.arena = string(arena)
	return cc.cands
}

func sepJoin(b byte) bool { return b == ' ' || b == '-' || b == '.' || b == '/' }

func (c *ctx) digitsOf(d digitCand) string { return c.cc.arena[d.off : d.off+d.n] }

// shape reports whether the candidate's groups have exactly the given digit
// counts. A single-group candidate matches shape(n).
func (c *ctx) shape(d digitCand, lens ...int) bool {
	if d.gk-d.gi+1 != len(lens) {
		return false
	}
	for i, l := range lens {
		if c.s.Groups[d.gi+i].N != l {
			return false
		}
	}
	return true
}

// seps returns the separators between the groups of d, in order.
func (c *ctx) seps(d digitCand) string {
	var b [8]byte
	n := 0
	for i := d.gi + 1; i <= d.gk; i++ {
		b[n] = c.s.Groups[i].Sep
		n++
	}
	return string(b[:n])
}

// glued reports whether the span touches letters, digits or underscores.
func (c *ctx) glued(start, end int) bool { return !c.boundary(start, end) }

// gluedEv adds contrary evidence for a value stuck to surrounding letters.
func (c *ctx) gluedEv(e *ev, d digitCand) {
	if c.glued(d.start, d.end) {
		e.neg("format", "value is attached to letters or digits, which suggests a code", wGlued)
	}
	if d.slice {
		e.neg("format", "value is a window of a longer run of grouped numbers", wSlice)
	} else if d.partial {
		e.neg("format", "value is followed or preceded by more numbers", wGlued/2)
	}
}

// fillerEv marks sequential or repeated digit strings.
func (c *ctx) fillerEv(e *ev, digits string) bool {
	if isFiller(digits) {
		e.test("test_value", "digits are sequential or repeated filler")
		e.setState(classify.StateTest)
		return true
	}
	return false
}

// isFiller reports sequential runs (123456789, 9876543210), repeated digits
// (111111111) and short repeating blocks (121212121, 123123123).
func isFiller(d string) bool {
	if len(d) < 6 || !isDigits(d) {
		return false
	}
	if allSame(d) {
		return true
	}
	if len(d) >= 12 {
		var cnt [10]int
		for i := 0; i < len(d); i++ {
			cnt[d[i]-'0']++
		}
		for _, n := range cnt {
			if n*10 >= len(d)*9 {
				return true
			}
		}
	}
	asc, desc := true, true
	for i := 1; i < len(d); i++ {
		if d[i] != '0'+(d[i-1]-'0'+1)%10 {
			asc = false
		}
		if d[i] != '0'+(d[i-1]-'0'+9)%10 {
			desc = false
		}
	}
	if asc || desc {
		return true
	}
	for p := 2; p <= 4 && p*3 <= len(d); p++ {
		ok := true
		for i := p; i < len(d); i++ {
			if d[i] != d[i-p] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func isAlnum(ch byte) bool {
	return ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z'
}

func isUpper(ch byte) bool { return ch >= 'A' && ch <= 'Z' }
func isDigit(ch byte) bool { return ch >= '0' && ch <= '9' }

// trimSpan trims spaces from [a,b) in t.
func trimSpan(t string, a, b int) (int, int) {
	for a < b && (t[a] == ' ' || t[a] == '\t' || t[a] == '\n' || t[a] == '\r') {
		a++
	}
	for b > a && (t[b-1] == ' ' || t[b-1] == '\t' || t[b-1] == '\n' || t[b-1] == '\r') {
		b--
	}
	return a, b
}

// lineOf returns the span of the line containing offset p.
func (c *ctx) lineOf(p int) (int, int) {
	ls := c.s.Lines
	lo, hi := 0, len(ls)
	for lo < hi {
		m := (lo + hi) / 2
		if ls[m] <= p {
			lo = m + 1
		} else {
			hi = m
		}
	}
	a := ls[lo-1]
	b := len(c.text)
	if lo < len(ls) {
		b = ls[lo] - 1
	}
	return a, b
}

func containsAny(s string, subs ...string) bool {
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}

func sliceHas(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// valueShape names what a whole value is when its shape alone says so: an
// e-mail address, a URL, an IP address, a plain number, or a host or code
// token. Detectors of postal addresses and names use it to leave such values
// alone whatever the column is called: an IP address under "address" is an IP
// address.
type valueShape uint8

const (
	shapeOther valueShape = iota
	shapeEmail
	shapeURL
	shapeIP
	shapeNumber
	shapeHost // a dotted name such as db01.corp or example.org
	shapeCode // one ASCII token with digits and no spaces, such as AB-1234 or app12
)

func shapeOf(s string) valueShape {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 300 {
		return shapeOther
	}
	sp := strings.ContainsAny(s, " \t\n")
	if !sp {
		if k := strings.IndexByte(s, '@'); k > 0 && k < len(s)-3 && strings.IndexByte(s[k:], '.') > 0 {
			return shapeEmail
		}
		if strings.Contains(s, "://") || strings.HasPrefix(s, "www.") || strings.HasPrefix(s, "mailto:") {
			return shapeURL
		}
		if _, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
			return shapeIP
		}
		if k := strings.IndexByte(s, '/'); k > 0 {
			if _, err := netip.ParsePrefix(s); err == nil {
				return shapeIP
			}
		}
	}
	digits, letters, other := 0, 0, 0
	for i := 0; i < len(s); i++ {
		switch ch := s[i]; {
		case ch >= '0' && ch <= '9':
			digits++
		case ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z':
			letters++
		case ch >= 0x80:
			return shapeOther
		case strings.IndexByte(" .,-+()/\t", ch) >= 0:
		default:
			other++
		}
	}
	switch {
	case digits > 0 && letters == 0 && other == 0:
		return shapeNumber
	case sp:
		return shapeOther
	case other == 0 && letters > 0 && strings.Contains(s, ".") && !strings.HasPrefix(s, ".") && !strings.HasSuffix(s, ".") && !strings.Contains(s, "..") && !strings.ContainsAny(s, ",()") && hostCase(s):
		return shapeHost
	case digits > 0 && letters > 0 && !strings.ContainsAny(s, ",()"):
		return shapeCode
	case other > 0 && letters > 0 && digits > 0:
		return shapeCode
	}
	return shapeOther
}

// excludedByShape reports whether the whole value is of a shape that the
// class cannot be: a postal address or a person's name is never an e-mail
// address, URL, IP address or plain number, whatever the column is called.
func excludedByShape(class string, s string) bool {
	switch class {
	case "personal.address", "personal.name", "personal.phone", "personal.dob", "personal.age":
	default:
		return false
	}
	sh := shapeOf(s)
	switch class {
	case "personal.address", "personal.name":
		return sh == shapeEmail || sh == shapeURL || sh == shapeIP || sh == shapeNumber || sh == shapeHost || sh == shapeCode
	case "personal.phone":
		return sh == shapeEmail || sh == shapeURL || sh == shapeIP || sh == shapeHost || sh == shapeCode
	case "personal.dob", "personal.age":
		return sh == shapeEmail || sh == shapeURL || sh == shapeIP || sh == shapeHost
	}
	return false
}

// wholeValue reports whether [start,end) is everything the structured value
// holds: a cell or field of its own, without other text around the match.
func (c *ctx) wholeValue(start, end int) bool {
	if c.in.Kind != "cell" && c.in.Kind != "field" && c.in.Field == "" {
		return false
	}
	a, b := c.trimmed()
	return start == a && end == b
}

// hostCase reports a name written the way host names are: all lower case, all
// upper case, or with digits or hyphens. "Anna.B" is not one.
func hostCase(s string) bool {
	lower, upper := false, false
	for i := 0; i < len(s); i++ {
		switch ch := s[i]; {
		case ch >= 'a' && ch <= 'z':
			lower = true
		case ch >= 'A' && ch <= 'Z':
			upper = true
		case ch >= '0' && ch <= '9' || ch == '-':
			return true
		}
	}
	return !lower || !upper
}
