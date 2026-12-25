package parse

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"strings"

	"go.yaml.in/yaml/v3"
	"golang.org/x/net/html"
)

// --- XML ---------------------------------------------------------------------

func newXMLDecoder(rd io.Reader) *xml.Decoder {
	dec := xml.NewDecoder(rd)
	// Lenient on purpose: real documents have stray entities. encoding/xml
	// never expands DTD entities or fetches external subsets, so entity
	// bombs and XXE cannot happen. The input is already decoded to UTF-8.
	dec.Strict = false
	dec.Entity = xml.HTMLEntity
	dec.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	return dec
}

func (r *run) parseXML(rd io.Reader) error {
	dec := newXMLDecoder(rd)
	var paths []string
	skip := 0
	warned := false
	var rec, row int64
	for {
		if err := r.ctxErr(); err != nil {
			return err
		}
		tok, err := dec.Token()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				return r.xmlFailure(err)
			}
			break
		}
		line, _ := dec.InputPos()
		switch t := tok.(type) {
		case xml.StartElement:
			if skip > 0 || len(paths) >= r.lim.MaxDepth {
				if skip == 0 && !warned {
					r.degrade("max_depth", "body", "nesting deeper than the limit was skipped")
					warned = true
				}
				skip++
				continue
			}
			parent := ""
			if len(paths) > 0 {
				parent = paths[len(paths)-1]
			}
			p := joinPath(parent, t.Name.Local)
			paths = append(paths, p)
			if len(paths) == 2 {
				rec = r.nextRecord()
				row++
			}
			for _, a := range t.Attr {
				if a.Name.Space == "xmlns" || a.Name.Local == "xmlns" {
					continue
				}
				if err := r.emit(Segment{Kind: KindField, Field: p + ".@" + normalizeKey(a.Name.Local), Text: a.Value,
					Record: rec, Loc: Location{Part: "body", Row: row, Line: line}}); err != nil {
					return err
				}
			}
		case xml.EndElement:
			if skip > 0 {
				skip--
				continue
			}
			if len(paths) > 0 {
				paths = paths[:len(paths)-1]
			}
		case xml.CharData:
			if skip > 0 || len(bytes.TrimSpace(t)) == 0 {
				continue
			}
			field := ""
			if len(paths) > 0 {
				field = paths[len(paths)-1]
			}
			if err := r.emit(Segment{Kind: KindField, Field: field, Text: string(t), Record: rec,
				Loc: Location{Part: "body", Row: row, Line: line}}); err != nil {
				return err
			}
		case xml.Comment:
			if err := r.emit(Segment{Kind: KindText, Field: "comment", Text: string(t), Loc: Location{Part: "comment", Line: line}}); err != nil {
				return err
			}
		case xml.Directive:
			if bytes.Contains(bytes.ToUpper(t), []byte("<!ENTITY")) {
				r.degrade("xml_entities_not_expanded", "body", "entity declarations are never expanded or fetched")
			}
		}
	}
	if len(paths) == 0 && r.res.Segments == 0 && !r.partial && r.status == "" {
		r.status = StatusEmpty
	}
	return nil
}

func (r *run) xmlFailure(err error) error {
	if errors.Is(err, errHalt) || r.ctx.Err() != nil {
		return err
	}
	if errors.Is(err, errLimit) {
		return nil
	}
	if r.res.Segments == 0 {
		r.fail(StatusCorrupt, "malformed_xml", "", "the content could not be parsed")
	} else {
		r.degrade("malformed_xml", "", "the content could not be parsed to the end")
	}
	return nil
}

// --- HTML --------------------------------------------------------------------

var htmlBlock = map[string]bool{"p": true, "div": true, "br": true, "li": true, "tr": true, "h1": true, "h2": true,
	"h3": true, "h4": true, "h5": true, "h6": true, "table": true, "ul": true, "ol": true, "section": true,
	"article": true, "header": true, "footer": true, "pre": true, "blockquote": true, "hr": true, "form": true,
	"title": true, "dt": true, "dd": true, "option": true, "textarea": true}

var htmlDataAttr = map[string]bool{"value": true, "placeholder": true, "alt": true, "title": true, "label": true,
	"content": true, "aria-label": true, "data": true}

// parseHTML extracts visible text, script and style as code, comments and the
// attributes that carry data. It uses the tokenizer only: no tree, no
// recursion, and no URL is ever followed.
func (r *run) parseHTML(rd io.Reader, part string) error {
	z := html.NewTokenizer(rd)
	z.SetMaxBuf(max(r.lim.MaxSegmentBytes*4, 1<<20))
	text := r.newChunker(KindText, "", Location{Part: part})
	code := r.newChunker(KindCode, "", Location{Part: "script"})
	style := r.newChunker(KindCode, "", Location{Part: "style"})
	comment := r.newChunker(KindText, "comment", Location{Part: "comment"})
	flush := func() error {
		for _, c := range []*chunker{text, code, style, comment} {
			if err := c.flush(); err != nil {
				return err
			}
		}
		return nil
	}
	var rawTag string
	for {
		if err := r.ctxErr(); err != nil {
			return err
		}
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			err := z.Err()
			if !errors.Is(err, io.EOF) {
				if errors.Is(err, html.ErrBufferExceeded) {
					r.degrade("html_token_too_large", part, "a tag or text run exceeded the buffer and the rest was not read")
				} else {
					r.readFailure(err, part)
				}
			}
			return flush()
		case html.TextToken:
			t := string(z.Text())
			var err error
			switch rawTag {
			case "script":
				err = code.add(t)
			case "style":
				err = style.add(t)
			default:
				err = text.add(t)
			}
			if err != nil {
				return err
			}
		case html.CommentToken:
			if err := comment.add(string(z.Text()) + "\n"); err != nil {
				return err
			}
		case html.StartTagToken, html.SelfClosingTagToken, html.EndTagToken:
			nameB, hasAttr := z.TagName()
			name := string(nameB)
			if tt == html.EndTagToken {
				if name == rawTag {
					rawTag = ""
				}
			} else if name == "script" || name == "style" {
				rawTag = name
			}
			if htmlBlock[name] {
				if err := text.add("\n"); err != nil {
					return err
				}
			} else if err := text.add(" "); err != nil {
				return err
			}
			if tt == html.EndTagToken || !hasAttr {
				continue
			}
			for {
				k, v, more := z.TagAttr()
				key := strings.ToLower(string(k))
				val := string(v)
				if val != "" && attrCarriesData(name, key, val) {
					if err := r.emit(Segment{Kind: KindField, Field: normalizeKey(name) + ".@" + normalizeKey(key), Text: val,
						Loc: Location{Part: part}}); err != nil {
						return err
					}
				}
				if !more {
					break
				}
			}
		}
	}
}

func attrCarriesData(tag, key, val string) bool {
	switch key {
	case "href", "src", "action", "formaction", "cite", "poster":
		l := strings.ToLower(strings.TrimSpace(val))
		return strings.HasPrefix(l, "mailto:") || strings.HasPrefix(l, "tel:") || strings.HasPrefix(l, "sms:")
	case "content":
		return tag == "meta"
	}
	return htmlDataAttr[key] || strings.HasPrefix(key, "data-")
}

// --- YAML --------------------------------------------------------------------

func (r *run) parseYAML(rd io.Reader) error {
	data := r.loadBytes(rd, "body")
	if r.status != "" || len(bytes.TrimSpace(data)) == 0 {
		if len(bytes.TrimSpace(data)) == 0 && r.status == "" {
			r.status = StatusEmpty
		}
		return nil
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	w := &yamlWalker{r: r}
	docs := 0
	for {
		var n yaml.Node
		err := dec.Decode(&n)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			if errors.Is(err, errHalt) {
				return err
			}
			if docs == 0 {
				// Not structured after all: the text is still inspected.
				r.prop("structure", "text_fallback")
				return r.plainText(bytes.NewReader(data), KindCode)
			}
			r.degrade("malformed_yaml", "body", "the document could not be parsed to the end")
			return nil
		}
		docs++
		w.rec, w.row = 0, 0
		if err := w.node(&n, "", 0); err != nil {
			return err
		}
		if err := r.ctxErr(); err != nil {
			return err
		}
	}
	return nil
}

type yamlWalker struct {
	r      *run
	rec    int64
	row    int64
	visits int
	warned bool
}

const yamlMaxVisits = 2_000_000

func (w *yamlWalker) node(n *yaml.Node, path string, depth int) error {
	w.visits++
	if w.visits > yamlMaxVisits {
		if !w.warned {
			w.r.degrade("yaml_expansion_limit", "body", "alias expansion exceeded the node limit")
			w.warned = true
		}
		return nil
	}
	if depth > w.r.lim.MaxDepth+1 {
		if !w.warned {
			w.r.degrade("max_depth", "body", "nesting deeper than the limit was skipped")
			w.warned = true
		}
		return nil
	}
	if err := w.comments(n); err != nil {
		return err
	}
	switch n.Kind {
	case yaml.DocumentNode:
		for _, c := range n.Content {
			if err := w.node(c, path, depth); err != nil {
				return err
			}
		}
	case yaml.MappingNode:
		if depth <= 1 && w.rec == 0 {
			w.rec = w.r.nextRecord()
			w.row++
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if _, isData := fieldKey(k.Value); isData {
				if err := w.r.emit(Segment{Kind: KindField, Field: joinPath(path, k.Value), Text: k.Value, Record: w.rec, Loc: Location{Part: "body", Row: w.row, Line: k.Line}}); err != nil {
					return err
				}
			}
			if err := w.node(v, joinPath(path, k.Value), depth+1); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for _, c := range n.Content {
			if depth <= 1 {
				w.rec = w.r.nextRecord()
				w.row++
			}
			if err := w.node(c, path, depth+1); err != nil {
				return err
			}
		}
	case yaml.AliasNode:
		if n.Alias != nil {
			return w.node(n.Alias, path, depth+1)
		}
	case yaml.ScalarNode:
		if n.Tag == "!!null" || n.Value == "" {
			return nil
		}
		return w.r.emit(Segment{Kind: KindField, Field: path, Text: n.Value, Record: w.rec,
			Loc: Location{Part: "body", Row: w.row, Line: n.Line}})
	}
	return nil
}

func (w *yamlWalker) comments(n *yaml.Node) error {
	for _, c := range []string{n.HeadComment, n.LineComment, n.FootComment} {
		if strings.TrimSpace(c) != "" {
			if err := w.r.emit(Segment{Kind: KindText, Field: "comment", Text: strings.ReplaceAll(c, "#", " "),
				Loc: Location{Part: "comment", Line: n.Line}}); err != nil {
				return err
			}
		}
	}
	return nil
}
