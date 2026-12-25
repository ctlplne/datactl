package documents

import (
	"fmt"
	"sort"
	"strings"

	"github.com/ctlplne/datactl/internal/taxonomy"
	"github.com/ctlplne/datactl/lab/dataset/synth"
)

// G is the state of one document while it is written. Every sensitive value
// that reaches the document passes through G, which records it with the class
// and the place it was written, so the labels come from construction and never
// from running a detector.
type G struct {
	R        *synth.Rand
	Split    string
	Type     string
	Lang     string
	L        *Loc
	Fmt      string
	I        int
	Reserved bool

	Org, Domain, Zone string

	recs     map[string]*recd
	order    []string
	mustNot  []MustNot
	notes    []string
	region   string
	slots    map[string]string
	idents   map[string]synth.Name
	usedName map[string]bool
	typos    bool
	enc      string
	crlf     bool
	baseTier taxonomy.Tier
	Ext      string
}

type recd struct {
	class, value string
	count        int
	where        []string
}

// Val is one distinct value of a class and how often it was written.
type Val struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

// Expect is the exact expectation for one class in one file.
type Expect struct {
	Class  string   `json:"class"`
	Count  int      `json:"count"`
	Where  []string `json:"where"`
	Values []Val    `json:"values"`
}

// MustNot names a class that must not be reported, and why.
//
// Values lists the look-alike values the file contains. A product must not
// report any of them as the class; when the file also has expected values of
// that class, only these listed values are excluded.
type MustNot struct {
	Class  string   `json:"class"`
	Reason string   `json:"reason"`
	Values []string `json:"values,omitempty"`
}

// Rec records one written value.
func (g *G) Rec(class, value string) {
	key := class + "\x00" + value
	r, ok := g.recs[key]
	if !ok {
		r = &recd{class: class, value: value}
		g.recs[key] = r
		g.order = append(g.order, key)
	}
	r.count++
	reg := g.region
	if reg == "" {
		reg = "body"
	}
	for _, w := range r.where {
		if w == reg {
			return
		}
	}
	r.where = append(r.where, reg)
}

// Not registers a class that must not be reported for this file.
func (g *G) Not(class, reason, value string) {
	for i, m := range g.mustNot {
		if m.Class == class && m.Reason == reason {
			if value != "" && !contains(m.Values, value) {
				g.mustNot[i].Values = append(m.Values, value)
			}
			return
		}
	}
	mn := MustNot{Class: class, Reason: reason}
	if value != "" {
		mn.Values = []string{value}
	}
	g.mustNot = append(g.mustNot, mn)
}

// Note adds a free text note to the labels.
func (g *G) Note(s string) {
	for _, n := range g.notes {
		if n == s {
			return
		}
	}
	g.notes = append(g.notes, s)
}

// Tier raises the base tier of the document above its classes.
func (g *G) Tier(t taxonomy.Tier) { g.baseTier = taxonomy.MaxTier(g.baseTier, t) }

func (g *G) expects() []Expect {
	byClass := map[string]*Expect{}
	var classes []string
	for _, k := range g.order {
		r := g.recs[k]
		e, ok := byClass[r.class]
		if !ok {
			e = &Expect{Class: r.class}
			byClass[r.class] = e
			classes = append(classes, r.class)
		}
		e.Count += r.count
		e.Values = append(e.Values, Val{r.value, r.count})
		for _, w := range r.where {
			if !contains(e.Where, w) {
				e.Where = append(e.Where, w)
			}
		}
	}
	sort.Strings(classes)
	out := make([]Expect, 0, len(classes))
	for _, c := range classes {
		e := byClass[c]
		sort.Strings(e.Where)
		out = append(out, *e)
	}
	return out
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func (g *G) tier() string {
	t := g.baseTier
	if t == "" {
		t = taxonomy.TierInternal
	}
	for _, e := range g.expects() {
		t = taxonomy.MaxTier(t, taxonomy.TierOf(e.Class))
	}
	return string(t)
}

// ident returns the n-th invented person of the document.
func (g *G) ident(n string) synth.Name {
	if p, ok := g.idents[n]; ok {
		return p
	}
	for try := 0; ; try++ {
		p := nameFor(g.R, g.L)
		if !g.usedName[p.Display] || try > 40 {
			g.usedName[p.Display] = true
			g.idents[n] = p
			return p
		}
	}
}

// S expands the tokens of a text. A token is written between two section
// signs: "§email§", "§person#2§" for a second distinct person, or
// "§!class:passage§" for a plain passage that is itself the sensitive content.
// A passage that contains tokens is written "⟦class|text⟧". Text outside
// tokens may receive typos; values never do.
func (g *G) S(text string) string {
	var sb strings.Builder
	for {
		i := strings.Index(text, "⟦")
		if i < 0 {
			sb.WriteString(g.expand(text, true))
			return sb.String()
		}
		j := strings.Index(text[i:], "⟧")
		if j < 0 {
			panic(fmt.Sprintf("documents: unbalanced passage brackets in %.60q", text))
		}
		sb.WriteString(g.expand(text[:i], true))
		class, body, ok := strings.Cut(text[i+len("⟦"):i+j], "|")
		if !ok {
			panic("documents: passage needs class|text: " + body)
		}
		passage := g.expand(body, false)
		if rest, neg := strings.CutPrefix(class, "~"); neg {
			c, why, _ := strings.Cut(rest, "~")
			g.Not(c, why, passage)
		} else {
			g.Rec(class, passage)
		}
		sb.WriteString(passage)
		text = text[i+j+len("⟧"):]
	}
}

// expand replaces the section sign tokens of a text. Two section signs in a
// row stand for one literal section sign.
func (g *G) expand(text string, typos bool) string {
	parts := strings.Split(text, "§")
	if len(parts)%2 == 0 {
		panic(fmt.Sprintf("documents: unbalanced section sign in %.60q", text))
	}
	var sb strings.Builder
	for i, p := range parts {
		if i%2 == 0 {
			if typos {
				p = g.typo(p)
			}
			sb.WriteString(p)
			continue
		}
		sb.WriteString(g.token(p))
	}
	return sb.String()
}

func (g *G) token(t string) string {
	if t == "" {
		return "§"
	}
	if rest, ok := strings.CutPrefix(t, "!"); ok {
		class, passage, ok := strings.Cut(rest, ":")
		if !ok {
			panic("documents: anchor token needs class:text: " + t)
		}
		g.Rec(class, passage)
		return passage
	}
	if rest, ok := strings.CutPrefix(t, "~"); ok {
		parts := strings.SplitN(rest, "|", 3)
		if len(parts) != 3 {
			panic("documents: look-alike token needs class|reason|text: " + t)
		}
		g.Not(parts[0], parts[1], parts[2])
		return parts[2]
	}
	name, n, _ := strings.Cut(t, "#")
	if n == "" {
		n = "1"
	}
	if name == "gid" {
		name = g.L.Gid
	}
	k, ok := kinds[name]
	if !ok {
		panic("documents: unknown slot kind " + name)
	}
	key := name + "#" + n
	v, cached := g.slots[key]
	if !cached {
		v = k.gen(g, n)
		g.slots[key] = v
	}
	g.account(k, v)
	return v
}

// V creates a fresh value of a kind each time it is called, for tables.
func (g *G) V(name string) string {
	if name == "gid" {
		name = g.L.Gid
	}
	k, ok := kinds[name]
	if !ok {
		panic("documents: unknown slot kind " + name)
	}
	v := k.gen(g, fmt.Sprint(g.R.Intn(1<<30)))
	g.account(k, v)
	return v
}

func (g *G) account(k kind, v string) {
	switch {
	case k.class != "":
		if k.rec != nil {
			v = k.rec(v)
		}
		g.Rec(k.class, v)
	case k.not != "":
		g.Not(k.not, k.why, v)
	}
}

// typo damages a few long words of prose; it runs before values are placed.
func (g *G) typo(p string) string {
	if !g.typos || len(p) < 40 {
		return p
	}
	words := strings.Split(p, " ")
	for tries := 0; tries < 2; tries++ {
		i := g.R.Intn(len(words))
		w := words[i]
		if len(w) < 6 || !isLetters(w) {
			continue
		}
		b := []byte(w)
		j := g.R.Range(1, len(b)-3)
		switch g.R.Intn(3) {
		case 0:
			b[j], b[j+1] = b[j+1], b[j]
		case 1:
			b = append(b[:j], b[j+1:]...)
		default:
			b = append(b[:j+1], b[j:]...)
		}
		words[i] = string(b)
	}
	return strings.Join(words, " ")
}

func isLetters(w string) bool {
	for _, c := range []byte(w) {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return false
		}
	}
	return true
}

// Rot picks by the file index first, so that every option is used before a
// random one repeats.
func (g *G) Rot(n int, salt int) int { return (g.I + salt) % n }

// Date returns a recent date in the locale, not recorded as sensitive.
func (g *G) Date() string {
	d := synth.Date{Y: g.R.Range(2023, 2025), M: g.R.Range(1, 12), D: g.R.Range(1, 28)}
	return g.L.date(d, g.R.Chance(1, 3))
}

// Money returns an amount in the locale, not recorded.
func (g *G) Money(lo, hi int) string { return g.L.money(g.R.Range(lo, hi)) }

// Lines joins the lines produced by f.
func (g *G) Lines(n int, f func(i int) string) string {
	var sb strings.Builder
	for i := 0; i < n; i++ {
		sb.WriteString(f(i))
		sb.WriteByte('\n')
	}
	return sb.String()
}
