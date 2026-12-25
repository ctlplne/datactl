package detect

import (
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
		e.neg("test_value", "digits are sequential or repeated filler", wFiller)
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

// before returns the text of up to n bytes before p, folded.
func (c *ctx) before(p, n int) string {
	a := p - n
	if a < 0 {
		a = 0
	}
	return c.s.Lower[a:p]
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
