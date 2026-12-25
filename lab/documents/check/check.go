// Package check re-reads every document of the evaluation corpus and verifies
// its labels. It uses the standard library only and shares no code with the
// generator or with the product's parsers: each format is decoded here, with
// its own small reader, so that a mistake in a writer cannot hide behind the
// same mistake in a reader.
//
// It proves that each labelled value is present in the decoded text of the
// file the stated number of times, that the file hash and size match, and
// that values of classes with a check digit pass that check. It cannot prove
// that a value is the only sensitive thing in the file, that a label's
// reading of "sensitive" is right, or that a product-grade parser would
// decode the format the same way.
package check

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// Label is the part of a labels.jsonl line the checker reads.
type Label struct {
	Path     string `json:"path"`
	SHA256   string `json:"sha256"`
	Size     int    `json:"size"`
	Format   string `json:"format"`
	Encoding string `json:"encoding"`
	Expected []struct {
		Class  string `json:"class"`
		Count  int    `json:"count"`
		Values []struct {
			Value string `json:"value"`
			Count int    `json:"count"`
		} `json:"values"`
	} `json:"expected_classes"`
	MustNot []struct {
		Class  string   `json:"class"`
		Values []string `json:"values"`
	} `json:"must_not_report"`
}

// ReadLabels reads a labels.jsonl file.
func ReadLabels(path string) ([]Label, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var out []Label
	dec := json.NewDecoder(f)
	for dec.More() {
		var l Label
		if err := dec.Decode(&l); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, nil
}

// Verify checks every label against the files under root and returns one
// message per problem. An empty result means every label held.
func Verify(root string, labels []Label) []string {
	var problems []string
	for _, l := range labels {
		problems = append(problems, File(root, l)...)
	}
	return problems
}

// File checks one label.
func File(root string, l Label) []string {
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(l.Path)))
	if err != nil {
		return []string{l.Path + ": " + err.Error()}
	}
	var out []string
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != l.SHA256 {
		out = append(out, l.Path+": sha256 differs from the label")
	}
	if len(data) != l.Size {
		out = append(out, fmt.Sprintf("%s: size %d, label says %d", l.Path, len(data), l.Size))
	}
	segs := Extract(l.Path, data, 0)
	text := strings.Join(segs, "\n")
	if l.Format == "pdf" || strings.HasSuffix(l.Path, ".pdf") || l.Format == "rtf" {
		text = strings.Join(strings.Fields(text), " ")
	}
	if enc := detectEncoding(data); l.Encoding != "" && enc != "" && enc != l.Encoding && (l.Encoding != "utf8" || enc != "ascii") {
		out = append(out, fmt.Sprintf("%s: encoding %s detected, label says %s", l.Path, enc, l.Encoding))
	}
	for _, e := range l.Expected {
		total := 0
		for _, v := range e.Values {
			total += v.Count
			got := countValue(text, v.Value)
			// A bare number of up to four digits (a card security code) can
			// also occur as an unrelated number, so only presence is proven.
			if shortNumber(v.Value) && got >= v.Count {
				continue
			}
			if got != v.Count {
				out = append(out, fmt.Sprintf("%s: class %s: a value of length %d appears %d times, label says %d", l.Path, e.Class, utf8.RuneCountInString(v.Value), got, v.Count))
			}
			if bad := validate(e.Class, v.Value); bad != "" {
				out = append(out, fmt.Sprintf("%s: class %s: value fails its own check: %s", l.Path, e.Class, bad))
			}
		}
		if total != e.Count {
			out = append(out, fmt.Sprintf("%s: class %s: value counts sum to %d, label says %d", l.Path, e.Class, total, e.Count))
		}
	}
	for _, m := range l.MustNot {
		for _, v := range m.Values {
			if countValue(text, v) == 0 {
				out = append(out, fmt.Sprintf("%s: look-alike of class %s is not in the file", l.Path, m.Class))
			}
			for _, e := range l.Expected {
				for _, ev := range e.Values {
					if e.Class == m.Class && ev.Value == v {
						out = append(out, fmt.Sprintf("%s: a value is both expected and must-not-report for class %s", l.Path, m.Class))
					}
				}
			}
		}
	}
	return out
}

func detectEncoding(data []byte) string {
	switch {
	case bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}):
		return "utf8bom"
	case bytes.HasPrefix(data, []byte{0xFF, 0xFE}):
		return "utf16le"
	case bytes.HasPrefix(data, []byte{0xFE, 0xFF}):
		return "utf16be"
	case bytes.HasPrefix(data, []byte("PK")) || bytes.HasPrefix(data, []byte("%PDF")):
		return ""
	case utf8.Valid(data):
		return "utf8"
	}
	return "cp1252"
}

// wordOf classifies a rune that can be part of a word written with spaces:
// "latin" (letters of the Latin script and ASCII digits), "arabic" or
// "devanagari". Other runes, including Han and kana, return "".
func wordOf(r rune) string {
	switch {
	case r >= '0' && r <= '9', unicode.Is(unicode.Latin, r):
		return "latin"
	case unicode.Is(unicode.Arabic, r):
		return "arabic"
	case unicode.Is(unicode.Devanagari, r):
		return "devanagari"
	}
	return ""
}

func touches(edge, neighbour rune) bool {
	w := wordOf(edge)
	return w != "" && w == wordOf(neighbour)
}

// countValue counts non-overlapping occurrences. An edge of the value that is
// a letter or digit of a script written with spaces must not touch another
// character of the same script, so that a short code or name never counts
// inside a longer one.
func countValue(text, v string) int {
	if v == "" {
		return 0
	}
	first, _ := utf8.DecodeRuneInString(v)
	last, _ := utf8.DecodeLastRuneInString(v)
	n := 0
	for i := 0; i <= len(text)-len(v); {
		j := strings.Index(text[i:], v)
		if j < 0 {
			break
		}
		p := i + j
		ok := true
		if p > 0 {
			r, _ := utf8.DecodeLastRuneInString(text[:p])
			ok = !touches(first, r)
		}
		if ok && p+len(v) < len(text) {
			r, _ := utf8.DecodeRuneInString(text[p+len(v):])
			ok = !touches(last, r)
		}
		if ok {
			n++
			i = p + len(v)
		} else {
			i = p + 1
		}
	}
	return n
}

var cp1252High = map[byte]rune{0x80: '€', 0x82: '‚', 0x83: 'ƒ', 0x84: '„', 0x85: '…', 0x86: '†', 0x87: '‡', 0x88: 'ˆ', 0x89: '‰', 0x8A: 'Š', 0x8B: '‹', 0x8C: 'Œ', 0x8E: 'Ž',
	0x91: '‘', 0x92: '’', 0x93: '“', 0x94: '”', 0x95: '•', 0x96: '–', 0x97: '—', 0x98: '˜', 0x99: '™', 0x9A: 'š', 0x9B: '›', 0x9C: 'œ', 0x9E: 'ž', 0x9F: 'Ÿ'}

func cp1252(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		if r, ok := cp1252High[c]; ok {
			sb.WriteRune(r)
		} else {
			sb.WriteRune(rune(c))
		}
	}
	return sb.String()
}

func decodeText(b []byte) string {
	switch {
	case bytes.HasPrefix(b, []byte{0xEF, 0xBB, 0xBF}):
		return string(b[3:])
	case bytes.HasPrefix(b, []byte{0xFF, 0xFE}), bytes.HasPrefix(b, []byte{0xFE, 0xFF}):
		le := b[0] == 0xFF
		b = b[2:]
		u := make([]uint16, len(b)/2)
		for i := range u {
			if le {
				u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
			} else {
				u[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
			}
		}
		return string(utf16.Decode(u))
	case utf8.Valid(b):
		return string(b)
	}
	return cp1252(b)
}

// Extract returns the text segments of a file, descending into archives,
// attachments and nested documents.
func Extract(name string, data []byte, depth int) []string {
	if depth > 5 {
		return nil
	}
	switch {
	case bytes.HasPrefix(data, []byte("PK\x03\x04")):
		return extractZip(data, depth)
	case bytes.HasPrefix(data, []byte("%PDF")):
		return extractPDF(data)
	case bytes.HasPrefix(data, []byte("{\\rtf")):
		return []string{rtfText(string(data))}
	}
	text := decodeText(data)
	switch strings.ToLower(filepath.Ext(name)) {
	case ".json", ".ipynb":
		return jsonText(text)
	case ".ndjson", ".jsonl":
		var out []string
		for _, l := range strings.Split(text, "\n") {
			if strings.TrimSpace(l) != "" {
				out = append(out, jsonText(l)...)
			}
		}
		return out
	case ".html", ".htm":
		return []string{htmlText(text)}
	case ".xml":
		return xmlText([]byte(text))
	case ".eml":
		return extractMail(text, depth)
	case ".mbox":
		var out []string
		for _, m := range splitMbox(text) {
			out = append(out, extractMail(m, depth)...)
		}
		return out
	}
	return []string{text}
}

func extractZip(data []byte, depth int) []string {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil
	}
	var out []string
	var sst []string
	for _, f := range zr.File {
		if f.Name == "xl/sharedStrings.xml" {
			rc, err := f.Open()
			if err == nil {
				b, _ := io.ReadAll(io.LimitReader(rc, 64<<20))
				rc.Close()
				sst = sharedStrings(b)
			}
		}
	}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(rc, 64<<20))
		rc.Close()
		switch {
		case f.Name == "mimetype", strings.HasSuffix(f.Name, ".rels"), f.Name == "[Content_Types].xml", f.Name == "xl/sharedStrings.xml", f.Name == "META-INF/manifest.xml":
		case strings.HasPrefix(f.Name, "xl/worksheets/") && strings.HasSuffix(f.Name, ".xml"):
			out = append(out, sheetCells(b, sst)...)
		case strings.HasSuffix(f.Name, ".xml"):
			out = append(out, xmlText(b)...)
		default:
			out = append(out, Extract(f.Name, b, depth+1)...)
		}
	}
	return out
}

func xmlText(b []byte) []string {
	dec := xml.NewDecoder(bytes.NewReader(b))
	dec.Strict = false
	var out []string
	for {
		t, err := dec.Token()
		if err != nil {
			return out
		}
		switch t := t.(type) {
		case xml.CharData:
			if s := strings.TrimSpace(string(t)); s != "" {
				out = append(out, string(t))
			}
		case xml.StartElement:
			for _, a := range t.Attr {
				if strings.HasPrefix(a.Name.Space, "xmlns") || a.Name.Local == "xmlns" {
					continue
				}
				// office:value repeats the text of an OpenDocument number cell.
				if a.Name.Local == "value" && strings.Contains(a.Name.Space, "opendocument") {
					continue
				}
				{
					out = append(out, a.Value)
				}
			}
		}
	}
}

func jsonText(s string) []string {
	var v any
	dec := json.NewDecoder(strings.NewReader(s))
	if err := dec.Decode(&v); err != nil {
		return []string{s}
	}
	var out []string
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(v))
			for k := range v {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				out = append(out, k)
				walk(v[k])
			}
		case []any:
			for _, x := range v {
				walk(x)
			}
		case string:
			out = append(out, v)
		}
	}
	walk(v)
	return out
}

func htmlText(s string) string {
	for _, tag := range []string{"style", "script"} {
		for {
			i := strings.Index(strings.ToLower(s), "<"+tag)
			if i < 0 {
				break
			}
			j := strings.Index(strings.ToLower(s[i:]), "</"+tag+">")
			if j < 0 {
				break
			}
			s = s[:i] + s[i+j+len(tag)+3:]
		}
	}
	var sb strings.Builder
	in := false
	for _, r := range s {
		switch {
		case r == '<':
			in = true
			sb.WriteByte('\n')
		case r == '>' && in:
			in = false
			sb.WriteByte('\n')
		case !in:
			sb.WriteRune(r)
		}
	}
	return html.UnescapeString(sb.String())
}

func splitMbox(s string) []string {
	var msgs []string
	var cur []string
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(l, "From ") {
			if cur != nil {
				msgs = append(msgs, strings.Join(cur, "\n"))
			}
			cur = []string{}
			continue
		}
		if strings.HasPrefix(strings.TrimLeft(l, ">"), "From ") && strings.HasPrefix(l, ">") {
			l = l[1:]
		}
		cur = append(cur, l)
	}
	if cur != nil {
		msgs = append(msgs, strings.Join(cur, "\n"))
	}
	return msgs
}

func extractMail(s string, depth int) []string {
	msg, err := mail.ReadMessage(strings.NewReader(s))
	if err != nil {
		return []string{s}
	}
	var out []string
	dec := new(mime.WordDecoder)
	for _, h := range []string{"From", "To", "Cc", "Subject"} {
		if v := msg.Header.Get(h); v != "" {
			if d, err := dec.DecodeHeader(v); err == nil {
				v = d
			}
			out = append(out, v)
		}
	}
	return append(out, mailBody(msg.Header.Get("Content-Type"), msg.Header.Get("Content-Transfer-Encoding"), msg.Body, depth)...)
}

func mailBody(ctype, cte string, body io.Reader, depth int) []string {
	mt, params, err := mime.ParseMediaType(ctype)
	if err != nil {
		mt = "text/plain"
	}
	if strings.HasPrefix(mt, "multipart/") {
		mr := multipart.NewReader(body, params["boundary"])
		var out []string
		for {
			p, err := mr.NextRawPart()
			if err != nil {
				return out
			}
			name := p.FileName()
			if name == "" {
				name = "body.txt"
			}
			out = append(out, partText(name, p.Header.Get("Content-Type"), p.Header.Get("Content-Transfer-Encoding"), p, depth)...)
		}
	}
	return partText("body.txt", ctype, cte, body, depth)
}

func partText(name, ctype, cte string, r io.Reader, depth int) []string {
	raw, _ := io.ReadAll(r)
	switch strings.ToLower(strings.TrimSpace(cte)) {
	case "quoted-printable":
		raw, _ = io.ReadAll(quotedprintable.NewReader(bytes.NewReader(raw)))
	case "base64":
		clean := strings.Map(func(r rune) rune {
			if r == '\r' || r == '\n' || r == ' ' {
				return -1
			}
			return r
		}, string(raw))
		raw, _ = base64.StdEncoding.DecodeString(clean)
	}
	mt, _, _ := mime.ParseMediaType(ctype)
	if strings.HasPrefix(mt, "multipart/") {
		return mailBody(ctype, cte, bytes.NewReader(raw), depth+1)
	}
	return Extract(name, raw, depth+1)
}

func extractPDF(data []byte) []string {
	var out []string
	rest := data
	for {
		i := bytes.Index(rest, []byte("stream\n"))
		if i < 0 {
			break
		}
		rest = rest[i+7:]
		j := bytes.Index(rest, []byte("endstream"))
		if j < 0 {
			break
		}
		out = append(out, pdfStrings(rest[:j])...)
		rest = rest[j:]
	}
	return out
}

func pdfStrings(b []byte) []string {
	var out []string
	for i := 0; i < len(b); i++ {
		if b[i] != '(' {
			continue
		}
		var cur []byte
		depth := 1
		for i++; i < len(b) && depth > 0; i++ {
			c := b[i]
			switch {
			case c == '\\' && i+1 < len(b):
				i++
				switch n := b[i]; {
				case n >= '0' && n <= '7':
					v := int(n - '0')
					for k := 0; k < 2 && i+1 < len(b) && b[i+1] >= '0' && b[i+1] <= '7'; k++ {
						i++
						v = v*8 + int(b[i]-'0')
					}
					cur = append(cur, byte(v))
				case n == 'n':
					cur = append(cur, '\n')
				case n == 'r':
					cur = append(cur, '\r')
				case n == 't':
					cur = append(cur, '\t')
				default:
					cur = append(cur, n)
				}
			case c == '(':
				depth++
				cur = append(cur, c)
			case c == ')':
				depth--
				if depth > 0 {
					cur = append(cur, c)
				}
			default:
				cur = append(cur, c)
			}
		}
		i--
		out = append(out, cp1252(cur))
	}
	return out
}

func rtfText(s string) string {
	var sb strings.Builder
	skipDepth := 0
	depth := 0
	var pendingHigh rune
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '{':
			depth++
			rest := s[i+1:]
			if skipDepth == 0 && (strings.HasPrefix(rest, "\\fonttbl") || strings.HasPrefix(rest, "\\*")) {
				skipDepth = depth
			}
		case '}':
			if skipDepth == depth {
				skipDepth = 0
			}
			depth--
		case '\\':
			if i+1 >= len(s) {
				continue
			}
			n := s[i+1]
			switch n {
			case '\\', '{', '}':
				if skipDepth == 0 {
					sb.WriteByte(n)
				}
				i++
			case '\'':
				if i+3 < len(s) {
					v, _ := strconv.ParseInt(s[i+2:i+4], 16, 32)
					if skipDepth == 0 {
						sb.WriteString(cp1252([]byte{byte(v)}))
					}
					i += 3
				}
			default:
				j := i + 1
				for j < len(s) && (s[j] >= 'a' && s[j] <= 'z' || s[j] >= 'A' && s[j] <= 'Z') {
					j++
				}
				word := s[i+1 : j]
				k := j
				if k < len(s) && (s[k] == '-' || s[k] >= '0' && s[k] <= '9') {
					k++
					for k < len(s) && s[k] >= '0' && s[k] <= '9' {
						k++
					}
				}
				param := s[j:k]
				if k < len(s) && s[k] == ' ' {
					k++
				}
				if skipDepth == 0 {
					switch word {
					case "par", "line":
						sb.WriteByte('\n')
					case "tab":
						sb.WriteByte('\t')
					case "bullet":
						sb.WriteRune('•')
					case "u":
						v, _ := strconv.ParseInt(param, 10, 16)
						r := rune(uint16(v))
						switch {
						case r >= 0xD800 && r < 0xDC00:
							pendingHigh = r
						case r >= 0xDC00 && r < 0xE000 && pendingHigh != 0:
							sb.WriteRune(utf16.DecodeRune(pendingHigh, r))
							pendingHigh = 0
						default:
							sb.WriteRune(r)
						}
						if k < len(s) {
							k++ // the substitute character that follows \uN
						}
					}
				}
				i = k - 1
			}
		default:
			if skipDepth == 0 && c != '\r' && c != '\n' {
				sb.WriteByte(c)
			}
		}
	}
	return sb.String()
}

func sharedStrings(b []byte) []string {
	dec := xml.NewDecoder(bytes.NewReader(b))
	var out []string
	var cur strings.Builder
	inSI := false
	for {
		t, err := dec.Token()
		if err != nil {
			return out
		}
		switch t := t.(type) {
		case xml.StartElement:
			if t.Name.Local == "si" {
				inSI = true
				cur.Reset()
			}
		case xml.CharData:
			if inSI {
				cur.Write(t)
			}
		case xml.EndElement:
			if t.Name.Local == "si" {
				inSI = false
				out = append(out, cur.String())
			}
		}
	}
}

// sheetCells returns one segment per cell, resolving shared strings, so that
// a string used in many cells counts once per cell.
func sheetCells(b []byte, sst []string) []string {
	dec := xml.NewDecoder(bytes.NewReader(b))
	var out []string
	var typ string
	var txt strings.Builder
	inCell := false
	for {
		t, err := dec.Token()
		if err != nil {
			return out
		}
		switch t := t.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "c":
				inCell, typ = true, ""
				txt.Reset()
				for _, a := range t.Attr {
					if a.Name.Local == "t" {
						typ = a.Value
					}
				}
			case "mergeCell":
			}
		case xml.CharData:
			if inCell {
				txt.Write(t)
			}
		case xml.EndElement:
			if t.Name.Local == "c" && inCell {
				inCell = false
				s := txt.String()
				if typ == "s" {
					if i, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && i >= 0 && i < len(sst) {
						s = sst[i]
					}
				}
				out = append(out, s)
			}
		}
	}
}

func shortNumber(v string) bool {
	if len(v) > 4 || v == "" {
		return false
	}
	for _, r := range v {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
