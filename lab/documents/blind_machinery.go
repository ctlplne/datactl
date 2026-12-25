package documents

// Do not read this file if you work on detectors. The blind split of the
// document corpus measures detectors on documents nobody tuned them against.
// This file and every other blind_*.go file hold that split's prose, its
// frames and its look-alikes. Reading them, even once, spoils the measurement.
// The only way to learn from the blind split is the score it gives, once.

import (
	"strings"

	"github.com/ctlplne/datactl/lab/dataset/synth"
)

// F maps a language to the frames written for it. The key "en" serves the
// three English tags; an exact tag such as "en-GB" wins over it.
type F map[string][]string

func (f F) tags() []string {
	var out []string
	for _, t := range Tags {
		if len(f[t]) > 0 || (strings.HasPrefix(t, "en-") && len(f["en"]) > 0) {
			out = append(out, t)
		}
	}
	return out
}

func (f F) of(tag string) []string {
	if fs := f[tag]; len(fs) > 0 {
		return fs
	}
	return f["en"]
}

// bt is one blind document type written from hand made frames.
type bt struct {
	ID, Dept, Tier string
	N              int
	Fmts           []string
	Fr             F
	Raw            bool // the frame is the file, not a document to be laid out
	Note           string
}

func fm(s string) []string { return strings.Fields(s) }

func (t bt) spec() *Spec {
	langs := t.Fr.tags()
	if len(langs) == 0 {
		panic("documents: blind type without frames: " + t.ID)
	}
	n := t.N
	if n == 0 {
		n = len(langs) * 3
	}
	n = max(len(langs), n*3/4)
	s := &Spec{ID: t.ID, Dept: t.Dept, Slug: strings.ReplaceAll(t.ID, "_", "-"), Split: "blind", N: n, Langs: langs, Formats: t.Fmts, Prose: true, Tier: tierOf(t.Tier)}
	s.Gen = func(g *G) []byte {
		fs := t.Fr.of(g.Lang)
		frame := fs[(g.I/len(langs))%len(fs)]
		if t.Note != "" {
			g.Note(t.Note)
		}
		if t.Raw {
			g.typos = false
			g.region = "body"
			return g.Text(g.S(frame))
		}
		return g.Render(g.Doc(frame))
	}
	return s
}

// blind registers types of the blind split.
func blind(ts ...bt) {
	for _, t := range ts {
		reg(t.spec())
	}
}

// bcustom registers a blind type with its own writer.
func bcustom(id, dept, tier string, n int, langs, formats []string, gen func(g *G) []byte) {
	reg(&Spec{ID: id, Dept: dept, Slug: strings.ReplaceAll(id, "_", "-"), Split: "blind", N: n, Langs: langs, Formats: formats, Prose: true, Tier: tierOf(tier), Gen: gen})
}

// pick chooses one of the options with the document's own random source.
func (g *G) pickOf(opts ...string) string { return synth.Pick(g.R, opts) }
