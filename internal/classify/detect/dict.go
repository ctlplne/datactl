package detect

import (
	"embed"
	"strings"
	"sync"
)

// Embedded dictionaries.
//
// Source and licence: every list under data/ was written for datactl from
// general knowledge (common given names and family names across several
// cultures, demonyms, belief systems, generic political terms, orientation
// terms, medical condition and medication names). No list is scraped from a
// register, a website or a data set about real people, and none contains an
// individual's data. They are released under the repository's licence. The
// lists are deliberately short; they raise or lower confidence and never make
// a finding on their own.
//
//go:embed data/*.txt
var dictFS embed.FS

func loadLines(name string) []string {
	b, err := dictFS.ReadFile("data/" + name + ".txt")
	if err != nil {
		panic("detect: missing dictionary " + name)
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		out = append(out, strings.ToLower(l))
	}
	return out
}

// phraseDicts are matched in running text by the shared matcher.
var phraseDicts = []string{"nationalities", "religions", "politics", "orientation", "conditions", "medications", "care"}

type nameDicts struct {
	first, last map[string]bool
	cjk         map[string]bool // Han-script family names
}

var names = sync.OnceValue(func() nameDicts {
	n := nameDicts{first: map[string]bool{}, last: map[string]bool{}, cjk: map[string]bool{}}
	for _, w := range loadLines("surnames_cjk") {
		n.cjk[w] = true
	}
	for _, name := range []string{"first_names", "first_names_more", "first_names_world"} {
		for _, w := range loadLines(name) {
			n.first[foldKey(w)] = true
		}
	}
	for _, name := range []string{"surnames", "surnames_more"} {
		for _, w := range loadLines(name) {
			n.last[foldKey(w)] = true
		}
	}
	return n
})

// foldKey lower-cases and folds the Latin-1 capitals that the scan folds, so
// dictionary keys equal substrings of Scan.Lower.
func foldKey(s string) string {
	b := []byte(strings.ToLower(s))
	return string(b)
}

func dictSetName(d string) string { return "dict." + d }
