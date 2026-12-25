package documents

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/ctlplne/datactl/lab/dataset/docfmt"
)

// pickEnc chooses how a text format is encoded on disk.
func (g *G) pickEnc() string {
	switch g.Fmt {
	case "csv", "tsv", "txt", "log":
	default:
		return "utf8"
	}
	switch n := g.R.Intn(10); {
	case n < 5:
		return "utf8"
	case n == 5:
		return "utf8bom"
	case n == 6:
		return "utf16le"
	case n == 7 && g.R.Chance(1, 2):
		return "utf16be"
	case g.L.Latin1:
		return "cp1252"
	}
	return "utf8"
}

// Text encodes text for the document: line ends and byte encoding follow the
// choices made for this file. A cp1252 file falls back to UTF-8 when a
// character cannot be written.
func (g *G) Text(s string) []byte {
	if g.enc == "" {
		g.enc = g.pickEnc()
	}
	if g.crlf && (g.Fmt == "csv" || g.Fmt == "tsv" || g.Fmt == "txt" || g.Fmt == "log") {
		s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\n", "\r\n")
	}
	b, err := encodeText(s, g.enc)
	if err != nil {
		g.enc = "utf8"
		b, _ = encodeText(s, "utf8")
	}
	if g.enc == "cp1252" && utf8.Valid(b) {
		g.enc = "utf8" // pure ASCII: the bytes are the same in both
	}
	return b
}

// Render writes a rich document in the file's format.
func (g *G) Render(d *Doc) []byte {
	switch g.Fmt {
	case "txt", "log":
		return g.Text(renderTXT(d))
	case "md":
		return []byte(renderMD(d))
	case "html":
		return []byte(renderHTML(d, g))
	case "rtf":
		return []byte(renderRTF(d))
	case "docx":
		return renderDOCX(d, g)
	case "odt":
		return renderODT(d)
	case "pptx":
		return renderPPTX(d)
	case "pdf":
		b, err := renderPDF(d)
		if err != nil {
			panic(fmt.Sprintf("documents: %s: %v", g.Type, err))
		}
		return b
	case "eml", "mbox":
		return g.renderMailDoc(d)
	}
	panic("documents: no renderer for format " + g.Fmt)
}

func (g *G) renderMailDoc(d *Doc) []byte {
	g.region = "header"
	from, fromAddr := g.S("§person#7§"), g.S("§email#7§")
	to, toAddr := g.S("§person#8§"), g.S("§email#8§")
	g.region = "body"
	subj := d.Title
	if subj == "" {
		subj = strings.ReplaceAll(g.Type, "_", " ")
	}
	m := Mail{FromName: from, From: fromAddr, ToName: to, To: toAddr, Subject: subj, Days: g.R.Intn(300), Body: renderTXT(d)}
	if g.Fmt == "eml" && g.R.Chance(1, 3) {
		saved := g.Fmt
		g.Fmt = "docx"
		m.AttachData = renderDOCX(d, g)
		g.Fmt = saved
		m.AttachName = strings.ReplaceAll(strings.ToLower(subj), " ", "_") + ".docx"
		m.AttachType = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
		m.Body = g.S(packFor(g.Split, g.Lang).note)
	}
	first := renderEML(g, m)
	if g.Fmt == "eml" {
		return first
	}
	g.region = "header"
	to2, toAddr2 := g.S("§person#8§"), g.S("§email#8§")
	from2, fromAddr2 := g.S("§person#7§"), g.S("§email#7§")
	reply := g.Doc(packFor(g.Split, g.Lang).quote)
	rm := Mail{FromName: to2, From: toAddr2, ToName: from2, To: fromAddr2, Subject: "Re: " + subj, Days: m.Days - 1, Body: renderTXT(reply)}
	if rm.Days < 0 {
		rm.Days = 0
	}
	return renderMbox([][]byte{first, renderEML(g, rm)}, []string{fromAddr, toAddr2})
}

func (g *G) delim() rune {
	switch g.Fmt {
	case "tsv":
		return '\t'
	}
	if strings.ContainsAny(g.L.Tag, "") {
		return ','
	}
	switch g.L.Base {
	case "de", "fr", "es", "pt", "it", "nl", "pl", "sv":
		if g.R.Chance(3, 5) {
			return ';'
		}
	}
	if g.R.Chance(1, 8) {
		return '|'
	}
	return ','
}

// RenderTable writes a table in the file's format.
func (g *G) RenderTable(t *Table) []byte {
	eol := "\n"
	if len(t.Preamble)+len(t.Trailer) > 0 {
		switch g.Fmt {
		case "json":
			inner := renderJSON(t, g.R.Intn(5), g.R.Chance(1, 2))
			return jsonBytes(map[string]any{"preamble": t.Preamble, "content": json.RawMessage(bytes.TrimSpace(inner)), "trailer": t.Trailer}, true)
		case "ndjson":
			var b bytes.Buffer
			for _, p := range t.Preamble {
				b.Write(jsonBytes(map[string]any{"header": p}, false))
			}
			b.Write(renderNDJSON(t))
			for _, p := range t.Trailer {
				b.Write(jsonBytes(map[string]any{"footer": p}, false))
			}
			return b.Bytes()
		case "xml":
			x := renderXML(t, g.R.Chance(1, 3))
			var pre string
			for _, p := range t.Preamble {
				pre += "<preamble>" + xesc(p) + "</preamble>\n"
			}
			for _, p := range t.Trailer {
				x += "<trailer>" + xesc(p) + "</trailer>\n"
			}
			return []byte(strings.Replace(x, "\n", "\n"+pre, 1))
		case "yaml":
			var pre string
			for _, p := range t.Preamble {
				pre += "# " + p + "\n"
			}
			x := pre + renderYAML(t)
			for _, p := range t.Trailer {
				x += "# " + p + "\n"
			}
			return []byte(x)
		case "sql":
			var pre string
			for _, p := range t.Preamble {
				pre += "-- " + p + "\n"
			}
			x := pre + renderSQL(t, g.R.Chance(1, 2))
			for _, p := range t.Trailer {
				x += "-- " + p + "\n"
			}
			return []byte(x)
		case "html":
			var pre, post string
			for _, p := range t.Preamble {
				pre += "<p>" + xesc(p) + "</p>\n"
			}
			for _, p := range t.Trailer {
				post += "<p>" + xesc(p) + "</p>\n"
			}
			return []byte(strings.Replace(strings.Replace(renderTableHTML(t), "<table", pre+"<table", 1), "</table>", "</table>\n"+post, 1))
		}
	}
	switch g.Fmt {
	case "csv", "tsv":
		return g.Text(renderDelimited(t, g.delim(), g.R.Chance(1, 4), !g.R.Chance(1, 12), eol))
	case "json":
		return renderJSON(t, g.R.Intn(5), g.R.Chance(1, 2))
	case "ndjson":
		return renderNDJSON(t)
	case "xml":
		return []byte(renderXML(t, g.R.Chance(1, 3)))
	case "yaml":
		return []byte(renderYAML(t))
	case "sql":
		return []byte(renderSQL(t, g.R.Chance(1, 2)))
	case "html":
		return []byte(renderTableHTML(t))
	case "xlsx":
		return renderXLSX([]Sheet{sheetOf(t, "Sheet1", true)}, g.R.Chance(1, 2))
	case "ods":
		return renderODS([]Sheet{sheetOf(t, "Sheet1", true)})
	}
	panic("documents: no table renderer for format " + g.Fmt)
}

// zipOf packs named files into an archive.
func zipOf(files map[string][]byte, order []string) []byte {
	var es []docfmt.Entry
	for _, n := range order {
		es = append(es, docfmt.Entry{Name: n, Data: files[n]})
	}
	return docfmt.Zip(es...)
}

// pack holds the pieces added around a document: a signature, a legal
// footer, a quoted reply, and the note that accompanies an attachment.
type pack struct{ sig, disc, quote, note string }

var packs = map[string]map[string]pack{}

func registerPacks(split string, m map[string]pack) { packs[split] = m }

func packFor(split, lang string) pack {
	if p, ok := packs[split][lang]; ok {
		return p
	}
	return packs[split]["en-GB"]
}

// proseSpec builds a spec whose files are made from hand written frames.
func proseSpec(split, id, dept, slug string, tier string, n int, formats []string, fr map[string][]string) *Spec {
	var langs []string
	for _, t := range Tags {
		if len(fr[t]) > 0 {
			langs = append(langs, t)
		}
	}
	s := &Spec{ID: id, Dept: dept, Slug: slug, Split: split, N: n, Langs: langs, Formats: formats, Prose: true, Tier: tierOf(tier)}
	s.Gen = func(g *G) []byte {
		fs := fr[g.Lang]
		frame := fs[(g.I+g.R.Intn(2))%len(fs)]
		pk := packFor(g.Split, g.Lang)
		if g.R.Chance(3, 5) {
			frame += "\n\n" + pk.quote
		} else if g.R.Chance(1, 6) {
			other := packFor(g.Split, synthOther(g))
			frame += "\n\n" + other.quote
			g.Note("quoted thread in a second language")
		}
		if g.R.Chance(2, 3) {
			frame += "\n\n" + pk.sig
		}
		if g.R.Chance(1, 2) {
			frame += "\n\n" + pk.disc
		}
		d := g.Doc(frame)
		return g.Render(d)
	}
	return s
}

func synthOther(g *G) string {
	for {
		t := Tags[g.R.Intn(len(Tags))]
		if t != g.Lang && (g.Fmt != "pdf" || Locs[t].Latin1) {
			return t
		}
	}
}

var todos = map[string]map[string]string{}

// textSpec builds a spec for plain text files made from frames: source code,
// configuration, logs. Typos are never applied. The marker %%TODO%% in a frame
// becomes a note in the language of the file, written by someone on the team.
//
//nolint:unparam // the department is a label that the call sites state
func textSpec(split, id, dept, slug, ext, tier string, n int, langs []string, frames []string) *Spec {
	s := &Spec{ID: id, Dept: dept, Slug: slug, Split: split, N: n, Langs: langs, Formats: []string{ext}, Tier: tierOf(tier)}
	s.Gen = func(g *G) []byte {
		g.typos = false
		frame := frames[(g.I+g.R.Intn(2))%len(frames)]
		frame = strings.ReplaceAll(frame, "%%TODO%%", todos[g.Split][g.Lang])
		g.region = "body"
		return g.Text(g.S(frame))
	}
	return s
}

var allTags = Tags
