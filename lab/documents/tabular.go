package documents

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/lab/dataset/synth"
)

// tab describes a table type. Cols is a small description language, one entry
// per column: "Header=kind", "Header=kind:argument" and a trailing "?N" that
// leaves N percent of the cells empty. Kinds are slot kinds ("person",
// "iban", "order") or one of seq, n:lo-hi, amt:lo-hi, d, w:a|b|c, t:frame^frame
// (a free text cell that may carry values through tokens), ref, blank.
type tab struct {
	ID, Dept, Slug, Tier string
	N                    int
	Langs, Formats       []string
	Cols                 []string
	Heads                map[string][]string // localised header names by language tag; "" is the default
	Rows                 [2]int
	Pre, Post            []string
	Name                 string
	Sheets               int // more than one makes a multi-sheet workbook
}

type colDef struct {
	head, kind, arg string
	miss            int
}

func parseCols(cols []string) []colDef {
	out := make([]colDef, len(cols))
	for i, c := range cols {
		head, rest, _ := strings.Cut(c, "=")
		d := colDef{head: head}
		if j := strings.LastIndex(rest, "?"); j >= 0 {
			if n, err := strconv.Atoi(rest[j+1:]); err == nil {
				d.miss = n
				rest = rest[:j]
			}
		}
		d.kind, d.arg, _ = strings.Cut(rest, ":")
		out[i] = d
	}
	return out
}

func (g *G) numFmt(v float64) string {
	s := fmt.Sprintf("%.2f", v)
	switch g.L.Base {
	case "de", "fr", "es", "pt", "it", "nl", "pl", "sv":
		return strings.Replace(s, ".", ",", 1)
	}
	return s
}

func (g *G) cell(c colDef, row int) string {
	if c.miss > 0 && g.R.Chance(c.miss, 100) {
		return synth.Pick(g.R, []string{"", "", "-", "N/A", "n.a.", "NULL"})
	}
	switch c.kind {
	case "seq":
		return fmt.Sprint(row + 1)
	case "blank":
		return ""
	case "n":
		lo, hi, _ := strings.Cut(c.arg, "-")
		a, _ := strconv.Atoi(lo)
		b, _ := strconv.Atoi(hi)
		return fmt.Sprint(g.R.Range(a, b))
	case "amt":
		lo, hi, _ := strings.Cut(c.arg, "-")
		a, _ := strconv.Atoi(lo)
		b, _ := strconv.Atoi(hi)
		return g.numFmt(float64(g.R.Range(a*100, b*100)) / 100)
	case "d":
		return g.Date()
	case "w":
		return synth.Pick(g.R, strings.Split(c.arg, "|"))
	case "t":
		return g.S(synth.Pick(g.R, strings.Split(c.arg, "^")))
	}
	name, n, hasN := strings.Cut(c.kind, "#")
	if !hasN {
		n = "1"
	}
	if _, ok := kinds[name]; ok || name == "gid" {
		return g.Vn(name, n)
	}
	panic("documents: unknown column kind " + c.kind)
}

// Vn creates a value of a kind tied to the person n of the current row.
func (g *G) Vn(name, n string) string {
	if name == "gid" {
		name = g.L.Gid
	}
	k, ok := kinds[name]
	if !ok {
		panic("documents: unknown slot kind " + name)
	}
	v := k.gen(g, n)
	g.account(k, v)
	return v
}

var unhelpful = []string{"val", "ref", "x", "data", "info", "f", "id2", "code", "misc", "attr", "fld", "tmp"}

func (g *G) headers(t tab, cols []colDef) []string {
	names := make([]string, len(cols))
	for i, c := range cols {
		names[i] = c.head
	}
	if loc, ok := t.Heads[g.Lang]; ok && len(loc) == len(cols) && g.I%2 == 0 {
		names = loc
	}
	switch g.I % 4 {
	case 1:
		g.Note("column names carry no meaning (colN)")
		for i := range names {
			names[i] = fmt.Sprintf("col%d", i+1)
		}
	case 2:
		g.Note("some column names are unhelpful (val, ref, x)")
		for i := range names {
			if g.R.Chance(1, 2) {
				names[i] = unhelpful[(i*5+g.I)%len(unhelpful)] + fmt.Sprint(i%3)
			}
		}
	}
	seen := map[string]bool{}
	for i, n := range names {
		for seen[n] {
			n += fmt.Sprint(i)
		}
		seen[n] = true
		names[i] = n
	}
	return names
}

func tabSpec(split string, t tab) *Spec {
	cols := parseCols(t.Cols)
	if t.N == 0 {
		t.N = 10
	}
	if t.Rows == [2]int{} {
		t.Rows = [2]int{12, 40}
	}
	if t.Name == "" {
		t.Name = strings.ReplaceAll(t.ID, "-", "_")
	}
	s := &Spec{ID: t.ID, Dept: t.Dept, Slug: t.Slug, Split: split, N: t.N, Langs: t.Langs, Formats: t.Formats, Tier: tierOf(t.Tier)}
	s.Gen = func(g *G) []byte {
		g.typos = false
		heads := g.headers(t, cols)
		tb := &Table{Name: t.Name, Cols: heads}
		for _, p := range t.Pre {
			g.region = "body"
			tb.Preamble = append(tb.Preamble, g.S(p))
		}
		n := g.R.Range(t.Rows[0], t.Rows[1])
		for r := 0; r < n; r++ {
			clear(g.slots)
			g.idents = map[string]synth.Name{}
			row := make([]string, len(cols))
			for i, c := range cols {
				g.region = "column:" + heads[i]
				row[i] = g.cell(c, r)
			}
			tb.Rows = append(tb.Rows, row)
		}
		for _, p := range t.Post {
			g.region = "body"
			tb.Trailer = append(tb.Trailer, g.S(p))
		}
		if t.Sheets > 1 && (g.Fmt == "xlsx" || g.Fmt == "ods") {
			return g.workbook(tb)
		}
		return g.RenderTable(tb)
	}
	return s
}

// workbook writes the table as a workbook of several sheets: the main sheet
// and a notes sheet that carries values in passing.
func (g *G) workbook(main *Table) []byte {
	notes := &Table{Cols: []string{"Notes"}}
	for i := 0; i < 3; i++ {
		clear(g.slots)
		g.region = "column:Notes"
		notes.Rows = append(notes.Rows, []string{g.S(synth.Pick(g.R, []string{
			"Questions to §person#1§ (§email#1§) before the file goes out.",
			"Corrected by §person#1§ after the call, see the mail from §date§.",
			"Do not forward. Contact §person#1§ on §phone#1§ for access.",
		}))})
	}
	sheets := []Sheet{sheetOf(main, "Data", true), {Name: "Notes", Rows: append([][]string{{"Notes"}}, notes.Rows...)}}
	if g.Fmt == "ods" {
		return renderODS(sheets)
	}
	return renderXLSX(sheets, g.R.Chance(1, 2))
}

func itoa2(n int) string { return fmt.Sprintf("%02d", n) }
