package classify

import (
	"slices"
	"unicode"
	"unicode/utf8"
)

// Scan is a lazily built index over Input.Text. Building it costs one pass
// over the text; every detector then reads the index instead of scanning the
// text again, so running a hundred detectors stays close to one pass.
//
// The index holds:
//   - digit groups with the separator that joins each group to the previous one,
//     covering ASCII, full-width, Devanagari and Arabic-Indic digits;
//   - word tokens with simple shape counts;
//   - the positions of '@' and the start of every line;
//   - a case-folded copy of the text with the same byte length as the text, so
//     offsets found in it are valid in Text;
//   - hits from multi-pattern matchers, cached per matcher.
//
// Underscores are folded to spaces in Lower, so "social_security_number"
// matches the pattern "social security number".
//
// A Scan is read-only after construction except for the hit cache and Ext, so
// one goroutine at a time may use it.
type Scan struct {
	Text  string
	Lower string // ASCII and Latin-1 letters folded; same length as Text
	// Groups lists every maximal run of digits in order.
	Groups []Group
	// Tokens lists every maximal run of letters, digits, '_' and non-ASCII bytes.
	Tokens []Token
	// Ats holds the offset of every '@'.
	Ats []int
	// Lines holds the offset at which each line starts; Lines[0] is 0.
	Lines []int

	hits map[*Matcher][]Hit
	// Ext lets the detector package keep its own per-input analysis next to
	// the index. Nothing else reads it.
	Ext any
}

// Group is a maximal run of digits.
type Group struct {
	Start, End int  // byte offsets in Text
	N          int  // number of digits
	Sep        byte // joins this group to the previous one: ' ', '-', '.', '/' or 'p' (parenthesis); 0 starts a new chain
	Wide       bool // contains non-ASCII digits
}

// Token is a maximal run of word characters.
type Token struct {
	Start, End int
	Digits     int // ASCII digits
	Letters    int // ASCII letters
	Upper      int // ASCII upper-case letters
}

// Len returns the token length in bytes.
func (t Token) Len() int { return t.End - t.Start }

// Scan returns the index for the input, building it on first use. It is
// rebuilt when Text changed since the last call. An Input must not be used by
// two goroutines at once.
func (in *Input) Scan() *Scan {
	if in.scan != nil && in.scan.Text == in.Text {
		return in.scan
	}
	in.scan = NewScan(in.Text)
	return in.scan
}

// NewScan builds the index for text.
func NewScan(text string) *Scan {
	n := len(text)
	s := &Scan{Text: text}
	fold := needsFold(text)
	var b []byte
	if fold {
		b = make([]byte, n)
	}
	s.Groups = make([]Group, 0, n/8+1)
	s.Tokens = make([]Token, 0, n/5+1)
	s.Lines = append(make([]int, 0, n/40+2), 0)

	var (
		gOpen  bool
		gStart int
		gN     int
		gWide  bool
		tOpen  bool
		tcls   byte
		tok    Token
	)
	closeGroup := func(end int) {
		g := Group{Start: gStart, End: end, N: gN, Wide: gWide}
		if k := len(s.Groups); k > 0 {
			g.Sep = sepKind(text[s.Groups[k-1].End:gStart])
		}
		s.Groups = append(s.Groups, g)
		gOpen = false
	}
	closeTok := func(end int) {
		tok.End = end
		s.Tokens = append(s.Tokens, tok)
		tOpen = false
	}
	for i := 0; i < n; {
		c := text[i]
		w := 1
		isDigit := false
		isWord := false
		cls := byte(1) // 1: letters of alphabetic scripts and ASCII; 2: Han, kana, Hangul
		switch {
		case c < 0x80:
			if fold {
				b[i] = lowerASCII[c]
			}
			switch {
			case c >= '0' && c <= '9':
				isDigit, isWord = true, true
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '_':
				isWord = true
			case c == '@':
				s.Ats = append(s.Ats, i)
			case c == '\n':
				s.Lines = append(s.Lines, i+1)
			}
		default:
			w = utf8Width(c)
			if i+w > n {
				w = 1
			}
			r, _ := utf8.DecodeRuneInString(text[i:])
			switch {
			case r == utf8.RuneError:
				isWord = true
			case isCJKRune(r):
				isWord, cls = true, 2
			case unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r):
				isWord = true
			}
			if wd := nonASCIIDigit(text[i:]); wd > 0 {
				isDigit, isWord, w = true, true, wd
			}
			if fold {
				copy(b[i:i+w], text[i:i+w])
				if w == 2 && c == 0xC3 && text[i+1] >= 0x80 && text[i+1] <= 0x9E && text[i+1] != 0x97 {
					b[i+1] = text[i+1] + 0x20 // Latin-1 capital letters fold in place
				}
			}
		}
		if isDigit {
			if !gOpen {
				gOpen, gStart, gN, gWide = true, i, 0, false
			}
			gN++
			if c >= 0x80 {
				gWide = true
			}
		} else if gOpen {
			closeGroup(i)
		}
		if isWord && tOpen && cls != tcls {
			closeTok(i)
		}
		if isWord {
			if !tOpen {
				tOpen = true
				tcls = cls
				tok = Token{Start: i}
			}
			if c < 0x80 {
				switch {
				case c >= '0' && c <= '9':
					tok.Digits++
				case c >= 'A' && c <= 'Z':
					tok.Letters++
					tok.Upper++
				case c >= 'a' && c <= 'z':
					tok.Letters++
				}
			}
		} else if tOpen {
			closeTok(i)
		}
		i += w
	}
	if gOpen {
		closeGroup(n)
	}
	if tOpen {
		closeTok(n)
	}
	if fold {
		s.Lower = string(b)
	} else {
		s.Lower = text
	}
	s.Lower = readThroughOCR(s.Lower)
	return s
}

// readThroughOCR writes the letter for a lone 1 or 0 inside a word ("c1ínica",
// "Te1éfono", "n0mbre"), as a scanner misreads them. Only the folded copy that
// words are matched in changes, never the text values are read from, and the
// length stays the same.
func readThroughOCR(low string) string {
	var b []byte
	letter := func(c byte) bool { return c >= 'a' && c <= 'z' || c >= 0x80 }
	digit := func(c byte) bool { return c >= '0' && c <= '9' }
	for i := 1; i+1 < len(low); i++ {
		if low[i] != '0' && low[i] != '1' || !letter(low[i-1]) || !letter(low[i+1]) {
			continue
		}
		// Another digit in the word makes it a code, not a word.
		lone := true
		for j := i - 1; j >= 0 && (letter(low[j]) || digit(low[j])); j-- {
			lone = lone && !digit(low[j])
		}
		for j := i + 1; j < len(low) && (letter(low[j]) || digit(low[j])); j++ {
			lone = lone && !digit(low[j])
		}
		if !lone {
			continue
		}
		if b == nil {
			b = []byte(low)
		}
		if low[i] == '1' {
			b[i] = 'l'
		} else {
			b[i] = 'o'
		}
	}
	if b == nil {
		return low
	}
	return string(b)
}

// needsFold reports whether folding changes the text: it holds an ASCII capital
// or a Latin-1 capital letter.
func needsFold(t string) bool {
	for i := 0; i < len(t); i++ {
		c := t[i]
		if c >= 'A' && c <= 'Z' || c == 0xC3 || c == '_' {
			return true
		}
	}
	return false
}

var lowerASCII = func() (t [128]byte) {
	for i := range t {
		t[i] = byte(i)
		if i >= 'A' && i <= 'Z' {
			t[i] = byte(i) + 32
		}
		if i == '_' {
			t[i] = ' ' // snake_case keys then match the words of a label
		}
	}
	return
}()

// isCJKRune reports Han, kana and Hangul characters, which run together with
// words of other scripts without spaces.
func isCJKRune(r rune) bool {
	return r >= 0x4E00 && r <= 0x9FFF || r >= 0x3400 && r <= 0x4DBF || r >= 0x3040 && r <= 0x30FF || r >= 0xAC00 && r <= 0xD7AF || r >= 0x1100 && r <= 0x11FF || r >= 0x3130 && r <= 0x318F || r >= 0xF900 && r <= 0xFAFF
}

func utf8Width(c byte) int {
	switch {
	case c >= 0xF0:
		return 4
	case c >= 0xE0:
		return 3
	case c >= 0xC0:
		return 2
	}
	return 1
}

// nonASCIIDigit returns the byte width of a full-width, Devanagari or
// Arabic-Indic digit at the start of s, or 0.
func nonASCIIDigit(s string) int {
	switch {
	case len(s) >= 3 && s[0] == 0xEF && s[1] == 0xBC && s[2] >= 0x90 && s[2] <= 0x99:
		return 3
	case len(s) >= 3 && s[0] == 0xE0 && s[1] == 0xA5 && s[2] >= 0xA6 && s[2] <= 0xAF:
		return 3
	case len(s) >= 2 && s[0] == 0xD9 && s[1] >= 0xA0 && s[1] <= 0xA9:
		return 2
	case len(s) >= 2 && s[0] == 0xDB && s[1] >= 0xB0 && s[1] <= 0xB9:
		return 2
	}
	return 0
}

// digitValue returns the value of the digit at the start of s and its width.
func digitValue(s string) (byte, int) {
	c := s[0]
	if c >= '0' && c <= '9' {
		return c - '0', 1
	}
	switch c {
	case 0xEF:
		return s[2] - 0x90, 3
	case 0xE0:
		return s[2] - 0xA6, 3
	case 0xD9:
		return s[1] - 0xA0, 2
	default:
		return s[1] - 0xB0, 2
	}
}

// sepKind classifies the text between two digit groups. Anything else breaks
// the chain.
func sepKind(gap string) byte {
	switch len(gap) {
	case 0:
		return 0
	case 1:
		switch gap[0] {
		case ' ', '-', '.', '/':
			return gap[0]
		case '(', ')':
			return 'p'
		}
		return 0
	case 2:
		switch gap {
		case ") ", ")-", " (", "-(", ").", "/ ":
			return 'p'
		case " "[:2]:
			return ' '
		}
		return 0
	case 3:
		switch gap {
		case " / ":
			return '/'
		case " - ", " – ":
			return '-'
		case "‐", "‑", "‒", "–", "—", "−", "－":
			return '-'
		case "　", " ", " ", "  ", "  ":
			return ' '
		case "．":
			return '.'
		}
	}
	return 0
}

// AppendDigits appends the digits of g as ASCII.
func (s *Scan) AppendDigits(dst []byte, g Group) []byte {
	if !g.Wide {
		return append(dst, s.Text[g.Start:g.End]...)
	}
	for i := g.Start; i < g.End; {
		v, w := digitValue(s.Text[i:])
		dst = append(dst, '0'+v)
		i += w
	}
	return dst
}

// Digits returns the digits of groups first..last inclusive as one ASCII
// string with separators removed.
func (s *Scan) Digits(first, last int) string {
	var buf [32]byte
	d := buf[:0]
	for i := first; i <= last; i++ {
		d = s.AppendDigits(d, s.Groups[i])
	}
	return string(d)
}

// ChainEnd returns the index of the last group that is linked to group i
// through separators of one kind. A mixed chain stops at the first change.
func (s *Scan) ChainEnd(i int, maxGroups int) int {
	j := i
	if j+1 >= len(s.Groups) || s.Groups[j+1].Sep == 0 {
		return j
	}
	sep := s.Groups[j+1].Sep
	for j+1 < len(s.Groups) && j-i+1 < maxGroups && s.Groups[j+1].Sep == sep {
		j++
	}
	return j
}

// Matcher finds many patterns in one pass (Aho-Corasick over the folded text).
type Matcher struct {
	pats   []Pattern
	class  [256]uint8
	ncls   int
	next   []int32 // state*ncls+class
	out    [][]int32
	hasOut []bool
}

// Pattern flags.
const (
	// CaseSensitive requires the original text to equal the pattern exactly.
	CaseSensitive uint8 = 1 << iota
	// WordStart requires a non-word character (or the text start) before the
	// hit. Letters, digits and non-ASCII bytes are word characters; the
	// underscore is not, so "db_password" contains the word "password".
	WordStart
	// WordEnd requires a non-word character (or the text end) after the hit.
	WordEnd
)

// Pattern is one entry of a Matcher.
type Pattern struct {
	Text  string
	Flags uint8
}

// Hit is one pattern occurrence. Pat indexes the slice given to NewMatcher.
type Hit struct {
	Start, End int
	Pat        int
}

// NewMatcher compiles patterns. Matching runs on the folded text, so a
// pattern's letters are folded the same way; CaseSensitive patterns are then
// checked against the original text. Empty patterns are ignored.
func NewMatcher(pats []Pattern) *Matcher {
	m := &Matcher{pats: slices.Clone(pats)}
	var used [256]bool
	folded := make([]string, len(pats))
	for i, p := range pats {
		f := foldString(p.Text)
		folded[i] = f
		for j := 0; j < len(f); j++ {
			used[f[j]] = true
		}
	}
	m.ncls = 1
	for c := 0; c < 256; c++ {
		if used[c] {
			m.class[c] = uint8(m.ncls)
			m.ncls++
			if m.ncls > 255 {
				panic("classify: matcher alphabet too large")
			}
		}
	}
	type node struct {
		child map[uint8]int32
		fail  int32
		pats  []int32
	}
	nodes := []node{{}}
	for i, f := range folded {
		if f == "" {
			continue
		}
		cur := int32(0)
		for j := 0; j < len(f); j++ {
			c := m.class[f[j]]
			nx, ok := nodes[cur].child[c]
			if !ok {
				nodes = append(nodes, node{})
				nx = int32(len(nodes) - 1)
				if nodes[cur].child == nil {
					nodes[cur].child = map[uint8]int32{}
				}
				nodes[cur].child[c] = nx
			}
			cur = nx
		}
		nodes[cur].pats = append(nodes[cur].pats, int32(i))
	}
	ns := len(nodes)
	m.next = make([]int32, ns*m.ncls)
	m.out = make([][]int32, ns)
	m.hasOut = make([]bool, ns)
	queue := make([]int32, 0, ns)
	for c := 0; c < m.ncls; c++ {
		if nx, ok := nodes[0].child[uint8(c)]; ok {
			m.next[c] = nx
			queue = append(queue, nx)
		}
	}
	m.out[0] = nil
	for qi := 0; qi < len(queue); qi++ {
		u := queue[qi]
		f := nodes[u].fail
		out := slices.Clone(nodes[u].pats)
		out = append(out, m.out[f]...)
		if len(out) > 0 {
			m.out[u] = out
			m.hasOut[u] = true
		}
		for c := 0; c < m.ncls; c++ {
			if v, ok := nodes[u].child[uint8(c)]; ok {
				nodes[v].fail = m.next[int(f)*m.ncls+c]
				m.next[int(u)*m.ncls+c] = v
				queue = append(queue, v)
			} else {
				m.next[int(u)*m.ncls+c] = m.next[int(f)*m.ncls+c]
			}
		}
	}
	return m
}

func foldString(s string) string {
	b := []byte(s)
	for i := 0; i < len(b); i++ {
		c := b[i]
		switch {
		case c < 0x80:
			b[i] = lowerASCII[c]
		case c == 0xC3 && i+1 < len(b) && b[i+1] >= 0x80 && b[i+1] <= 0x9E && b[i+1] != 0x97:
			b[i+1] += 0x20
			i++
		}
	}
	return string(b)
}

// wordBefore reports whether the character before offset p belongs to a word.
// Han, kana and Hangul characters do not: Chinese and Japanese text runs words
// of other scripts directly into them ("SINは", "ITIN 123"), and punctuation
// such as a full-width colon ends a word.
func wordBefore(t string, p int) bool {
	if t[p-1] < 0x80 {
		return isWordByte(t[p-1])
	}
	r, _ := utf8.DecodeLastRuneInString(t[:p])
	return wordRune(r)
}

func wordAfter(t string, p int) bool {
	if t[p] < 0x80 {
		return isWordByte(t[p])
	}
	r, _ := utf8.DecodeRuneInString(t[p:])
	return wordRune(r)
}

func wordRune(r rune) bool {
	if r == utf8.RuneError {
		return true
	}
	if isCJKRune(r) {
		return false
	}
	return unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r)
}

func isWordByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

// Hits returns every occurrence of m's patterns, ordered by end offset and
// then by pattern index. The result is cached on the scan.
func (s *Scan) Hits(m *Matcher) []Hit {
	if h, ok := s.hits[m]; ok {
		return h
	}
	var res []Hit
	st := int32(0)
	l := s.Lower
	for i := 0; i < len(l); i++ {
		st = m.next[int(st)*m.ncls+int(m.class[l[i]])]
		if !m.hasOut[st] {
			continue
		}
		for _, pi := range m.out[st] {
			p := m.pats[pi]
			start := i + 1 - len(p.Text)
			if start < 0 {
				continue
			}
			if p.Flags&CaseSensitive != 0 && s.Text[start:i+1] != p.Text {
				continue
			}
			if p.Flags&WordStart != 0 && start > 0 && wordBefore(s.Text, start) {
				continue
			}
			if p.Flags&WordEnd != 0 && i+1 < len(s.Text) && wordAfter(s.Text, i+1) {
				continue
			}
			res = append(res, Hit{Start: start, End: i + 1, Pat: int(pi)})
		}
	}
	// Hits come out ordered by end offset already, and the order within one
	// end offset follows the pattern table, so the result is deterministic.
	if s.hits == nil {
		s.hits = map[*Matcher][]Hit{}
	}
	s.hits[m] = res
	return res
}
