package detect

import (
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// recordWindow is how far after a name the rest of a record about that person
// is looked for: the end of its line and the line that follows.
const recordWindow = 90

// houseLineRe is a next line that begins with a house number and a street,
// with a comma and more after it.
var houseLineRe = regexp.MustCompile(`^\r?\n\s*[0-9]{1,4}[a-z]?,? \p{Lu}[^\n]{2,60},`)

var ageAfterNameRe = regexp.MustCompile(`^,\s?[0-9]{1,3}\s?(?:años|years?\b|ans\b|Jahre|jaar|år\b|lat\b|anni|anos|歳|岁)`)

// recordNeighbour reports why a given name followed by a family name is a
// person's: what stands beside it is part of a record about them. A dictionary
// alone cannot tell "Megan Harlow" from a brand; a date of birth, an
// identifier, an address or their own mailbox beside it can.
func (c *ctx) recordNeighbour(start, end int) string {
	t := c.text
	if c.partOfLongerName(start) {
		return ""
	}
	words := strings.Fields(t[start:end])
	last := words[len(words)-1]
	if r, _ := utf8.DecodeRuneInString(last); unicode.IsLower(r) {
		return ""
	}
	rest := t[end:min(len(t), end+recordWindow)]
	if ageAfterNameRe.MatchString(rest) {
		return "an age follows the name"
	}
	if strings.HasPrefix(rest, "'s ") || strings.HasPrefix(rest, "’s ") || strings.HasSuffix(last, "'s") || strings.HasSuffix(last, "’s") {
		return "something belongs to the named person"
	}
	// The mailbox of the person may stand anywhere in the text.
	if family := foldLatin(last); len(family) >= 4 {
		for _, at := range c.s.Ats {
			a := at
			for a > 0 && at-a < 64 && isMailByte(t[a-1]) {
				a--
			}
			if strings.Contains(strings.ToLower(t[a:at]), family) {
				return "a mailbox in the text carries the family name"
			}
		}
	}
	// Only what is set off from the name belongs to its record: a separator
	// or a line end, not the rest of a sentence.
	i := 0
	for i < len(rest) && rest[i] == ' ' {
		i++
	}
	if i == len(rest) {
		return ""
	}
	r, _ := utf8.DecodeRuneInString(rest[i:])
	if !strings.ContainsRune(",;·•|(\t\n\r–—-", r) {
		return ""
	}
	if houseLineRe.MatchString(rest[i:]) {
		return "a street address stands on the line below the name"
	}
	digits, lines := 0, 0
	for j := i; j < len(rest); j++ {
		switch b := rest[j]; {
		case b >= '0' && b <= '9':
			digits++
			if digits >= 6 {
				return "a number, date or address of the same record follows the name"
			}
		case b == '@':
			return "a mailbox of the same record follows the name"
		case b == '\n':
			if lines++; lines > 2 {
				return ""
			}
		case b == '.' && j+1 < len(rest) && rest[j+1] == ' ' && j >= 3 && isLowerByte(rest[j-1]) && isLowerByte(rest[j-2]) && isLowerByte(rest[j-3]):
			return "" // a sentence ended: what follows is something else
		}
	}
	return ""
}

// partOfLongerName reports a capitalised word just before, so that the pair is
// the tail of a title, a company or a place.
func (c *ctx) partOfLongerName(start int) bool {
	t := c.text
	if start < 2 || t[start-1] != ' ' {
		return false
	}
	a := start - 1
	for a > 0 && t[a-1] != ' ' && t[a-1] != '\n' && t[a-1] != '\t' {
		a--
	}
	r, _ := utf8.DecodeRuneInString(t[a : start-1])
	prev := t[a : start-1]
	// A label or a salutation ends in punctuation or is a role word.
	return unicode.IsUpper(r) && !strings.ContainsAny(prev, ":,.;)") && !nonNameWords[strings.ToLower(prev)] && !c.hitEndsAt("attr.person", start-1) && !c.hitEndsAt(ctxSet("personal.name"), start-1)
}

func (c *ctx) hitEndsAt(set string, p int) bool {
	for _, h := range c.hitsOf(set) {
		if h.End == p {
			return true
		}
	}
	return false
}

// personOnLine reports a given name followed by a capitalised word earlier on
// the line that holds p.
func (c *ctx) personOnLine(p int) bool {
	t := c.text
	ls := max(strings.LastIndexByte(t[:p], '\n')+1, p-160)
	toks := c.s.Tokens
	first := names().first
	for i := sort.Search(len(toks), func(i int) bool { return toks[i].Start >= ls }); i+1 < len(toks) && toks[i+1].End <= p; i++ {
		x, y := toks[i], toks[i+1]
		if y.Start == x.End+1 && t[x.End] == ' ' && first[c.s.Lower[x.Start:x.End]] && isCapWord(t, x.Start, x.End) && isCapWord(t, y.Start, y.End) && !businessWords[c.s.Lower[y.Start:y.End]] {
			return true
		}
	}
	return false
}

func isMailByte(b byte) bool {
	return isAlnum(b) || b == '.' || b == '_' || b == '-' || b == '+'
}

func isLowerByte(b byte) bool { return b >= 'a' && b <= 'z' }

var latinFold = strings.NewReplacer("á", "a", "à", "a", "ä", "ae", "â", "a", "ã", "a", "å", "a", "é", "e", "è", "e", "ê", "e", "ë", "e", "í", "i", "ì", "i", "î", "i", "ï", "i",
	"ó", "o", "ò", "o", "ö", "oe", "ô", "o", "õ", "o", "ø", "o", "ú", "u", "ù", "u", "ü", "ue", "û", "u", "ñ", "n", "ç", "c", "ß", "ss", "ł", "l", "ń", "n", "ś", "s", "ź", "z", "ż", "z", "ą", "a", "ę", "e", "ć", "c")

// foldLatin lowers a word and writes its accented letters the way mail
// addresses usually do.
func foldLatin(s string) string { return latinFold.Replace(strings.ToLower(s)) }
