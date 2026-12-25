package parse

import (
	"archive/zip"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	mediaDOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	mediaXLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
	mediaPPTX = "application/vnd.openxmlformats-officedocument.presentationml.presentation"
)

func attrOf(se xml.StartElement, local string) string {
	for _, a := range se.Attr {
		if a.Name.Local == local {
			return a.Value
		}
	}
	return ""
}

// partReader returns a guarded XML decoder for one zip entry, or nil when the
// entry is missing or was skipped (reason recorded).
func (r *run) partDecoder(zf *zip.File, label string) (*xml.Decoder, func()) {
	if zf == nil {
		return nil, func() {}
	}
	if err := r.entry(label); err != nil {
		return nil, func() {}
	}
	rc, g := r.openEntry(zf, label)
	if rc == nil {
		return nil, func() {}
	}
	return newXMLDecoder(g), func() { rc.Close() }
}

// xmlFault classifies an XML decode error inside a part.
func (r *run) xmlFault(err error, part string) error {
	switch {
	case errors.Is(err, io.EOF):
		return nil
	case errors.Is(err, errHalt) || r.ctx.Err() != nil:
		return err
	case errors.Is(err, errLimit):
		return nil
	}
	r.degrade("malformed_xml", part, "the part could not be parsed to the end")
	return nil
}

type officeOpts struct {
	textElems  map[string]bool // elements whose character data is text
	breakAfter map[string]bool // elements after which a line break is added
	kind       Kind
}

var (
	docOpts = officeOpts{
		textElems:  map[string]bool{"t": true, "delText": true},
		breakAfter: map[string]bool{"p": true, "tr": true},
		kind:       KindText,
	}
	commentOpts = officeOpts{
		textElems:  map[string]bool{"t": true, "delText": true, "text": true},
		breakAfter: map[string]bool{"p": true, "tr": true, "comment": true, "cm": true},
		kind:       KindText,
	}
	chartOpts = officeOpts{
		textElems:  map[string]bool{"t": true, "v": true},
		breakAfter: map[string]bool{"p": true, "pt": true, "v": true},
		kind:       KindText,
	}
)

// officeText extracts the text of a WordprocessingML, PresentationML or
// DrawingML part. Deleted text (tracked changes) goes to its own part name so
// that an operator can see it was not visible in the final document.
func (r *run) officeText(dec *xml.Decoder, part string, opt officeOpts) error {
	main := r.newChunker(opt.kind, "", Location{Part: part})
	del := r.newChunker(opt.kind, "", Location{Part: part + " (tracked deletions)"})
	var stack []string
	authors := map[string]bool{}
	for {
		if err := r.ctxErr(); err != nil {
			return err
		}
		tok, err := dec.Token()
		if err != nil {
			if ferr := r.xmlFault(err, part); ferr != nil {
				return ferr
			}
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			name := t.Name.Local
			stack = append(stack, name)
			if len(stack) > r.lim.MaxDepth*8 {
				r.degrade("max_depth", part, "nesting deeper than the limit")
				return r.flushAll(main, del)
			}
			switch name {
			case "tab":
				if err := main.add("\t"); err != nil {
					return err
				}
			case "br", "cr":
				if err := main.add("\n"); err != nil {
					return err
				}
			case "docPr", "cNvPr":
				if d := attrOf(t, "descr"); d != "" {
					if err := r.emit(Segment{Kind: KindText, Field: "alt_text", Text: d, Loc: Location{Part: part}}); err != nil {
						return err
					}
				}
			}
			if a := attrOf(t, "author"); a != "" && !authors[a] {
				authors[a] = true
				field := "comment_author"
				switch name {
				case "ins", "del", "moveFrom", "moveTo", "rPrChange", "pPrChange":
					field = "tracked_change_author"
				}
				if err := r.meta(part, field, a); err != nil {
					return err
				}
			}
		case xml.EndElement:
			if len(stack) == 0 {
				continue
			}
			name := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if opt.breakAfter[name] {
				if err := main.add("\n"); err != nil {
					return err
				}
			} else if name == "tc" || name == "tcW" {
				if err := main.add("\t"); err != nil {
					return err
				}
			}
		case xml.CharData:
			if len(stack) == 0 {
				continue
			}
			cur := stack[len(stack)-1]
			if !opt.textElems[cur] {
				continue
			}
			s := string(t)
			if cur == "text" && strings.TrimSpace(s) == "" {
				continue
			}
			target := main
			if cur == "delText" {
				target = del
			}
			if err := target.add(s); err != nil {
				return err
			}
		}
	}
	return r.flushAll(main, del)
}

func (r *run) flushAll(cs ...*chunker) error {
	for _, c := range cs {
		if err := c.flush(); err != nil {
			return err
		}
	}
	return nil
}

var vtTypes = map[string]bool{"lpstr": true, "lpwstr": true, "i4": true, "i2": true, "i8": true, "r8": true,
	"bool": true, "filetime": true, "variant": true, "vector": true, "array": true, "bstr": true, "date": true}

// ooxmlProps emits core, app and custom properties as metadata segments. They
// are never put in Result.Properties because author names are personal data.
func (r *run) ooxmlProps(byName map[string]*zip.File) error {
	for _, p := range []string{"docProps/core.xml", "docProps/app.xml", "docProps/custom.xml"} {
		dec, closeFn := r.partDecoder(byName[p], p)
		if dec == nil {
			continue
		}
		err := r.propsXML(dec, p)
		closeFn()
		if err != nil {
			return err
		}
	}
	return nil
}

func (r *run) propsXML(dec *xml.Decoder, part string) error {
	var stack []string
	custom := ""
	for {
		tok, err := dec.Token()
		if err != nil {
			return r.xmlFault(err, part)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			stack = append(stack, t.Name.Local)
			if t.Name.Local == "property" {
				custom = attrOf(t, "name")
			}
		case xml.EndElement:
			if len(stack) > 0 {
				if stack[len(stack)-1] == "property" {
					custom = ""
				}
				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			v := strings.TrimSpace(string(t))
			if v == "" || len(stack) < 2 {
				continue
			}
			field := ""
			if custom != "" {
				field = "custom." + normalizeKey(custom)
			} else {
				for i := len(stack) - 1; i >= 1; i-- {
					if !vtTypes[stack[i]] {
						field = normalizeKey(stack[i])
						break
					}
				}
			}
			if field == "" {
				continue
			}
			if err := r.emit(Segment{Kind: KindMetadata, Field: field, Text: v, Loc: Location{Part: "properties"}}); err != nil {
				return err
			}
		}
	}
}

var slideNum = regexp.MustCompile(`(\d+)\.xml$`)

func numberOf(name string) int {
	m := slideNum.FindStringSubmatch(name)
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

func sortedMatches(files []*zip.File, prefix string) []*zip.File {
	var out []*zip.File
	for _, f := range files {
		if strings.HasPrefix(f.Name, prefix) && strings.HasSuffix(f.Name, ".xml") && !strings.Contains(f.Name[len(prefix):], "/") {
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := numberOf(out[i].Name), numberOf(out[j].Name)
		if a != b {
			return a < b
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func (r *run) parseOOXML(files []*zip.File, byName map[string]*zip.File) error {
	kind := "docx"
	switch {
	case byName["xl/workbook.xml"] != nil:
		kind = "xlsx"
	case byName["ppt/presentation.xml"] != nil:
		kind = "pptx"
	}
	hasMacros := false
	for _, f := range files {
		if strings.HasSuffix(strings.ToLower(f.Name), "vbaproject.bin") {
			hasMacros = true
		}
	}
	media := map[string]string{"docx": mediaDOCX, "xlsx": mediaXLSX, "pptx": mediaPPTX}[kind]
	if hasMacros {
		media = map[string]string{
			"docx": "application/vnd.ms-word.document.macroEnabled.12",
			"xlsx": "application/vnd.ms-excel.sheet.macroEnabled.12",
			"pptx": "application/vnd.ms-powerpoint.presentation.macroEnabled.12",
		}[kind]
	}
	r.setMedia(media)
	r.prop("format", kind)
	if hasMacros {
		r.prop("has_macros", "true")
	}
	if byName["EncryptedPackage"] != nil || byName["encryptioninfo"] != nil {
		r.fail(StatusEncrypted, "encrypted_document", "", "the document needs a password")
		return nil
	}
	if err := r.ooxmlProps(byName); err != nil {
		return err
	}
	var err error
	switch kind {
	case "docx":
		err = r.docxBody(files, byName)
	case "pptx":
		err = r.pptxBody(files, byName)
	case "xlsx":
		err = r.xlsxBody(files, byName)
	}
	if err != nil {
		return err
	}
	return r.ooxmlExtras(files)
}

func (r *run) docxBody(files []*zip.File, byName map[string]*zip.File) error {
	type partSpec struct {
		file *zip.File
		part string
		opt  officeOpts
	}
	var specs []partSpec
	specs = append(specs, partSpec{byName["word/document.xml"], "body", docOpts})
	for _, f := range sortedMatches(files, "word/header") {
		specs = append(specs, partSpec{f, "header", docOpts})
	}
	for _, f := range sortedMatches(files, "word/footer") {
		specs = append(specs, partSpec{f, "footer", docOpts})
	}
	specs = append(specs,
		partSpec{byName["word/footnotes.xml"], "footnotes", docOpts},
		partSpec{byName["word/endnotes.xml"], "endnotes", docOpts},
		partSpec{byName["word/comments.xml"], "comments", commentOpts},
		partSpec{byName["word/commentsExtended.xml"], "comments", commentOpts},
	)
	for _, f := range files {
		switch {
		case strings.HasPrefix(f.Name, "word/diagrams/data") && strings.HasSuffix(f.Name, ".xml"):
			specs = append(specs, partSpec{f, "diagram", docOpts})
		case strings.HasPrefix(f.Name, "word/charts/chart") && strings.HasSuffix(f.Name, ".xml"):
			specs = append(specs, partSpec{f, "chart", chartOpts})
		}
	}
	for _, s := range specs {
		dec, closeFn := r.partDecoder(s.file, s.part)
		if dec == nil {
			continue
		}
		err := r.officeText(dec, s.part, s.opt)
		closeFn()
		if err != nil {
			return err
		}
	}
	if f := byName["word/people.xml"]; f != nil {
		dec, closeFn := r.partDecoder(f, "people")
		if dec != nil {
			err := r.peopleXML(dec, "people")
			closeFn()
			if err != nil {
				return err
			}
		}
	}
	return r.customXML(files)
}

// peopleXML reads author names from comment people parts.
func (r *run) peopleXML(dec *xml.Decoder, part string) error {
	seen := map[string]bool{}
	for {
		tok, err := dec.Token()
		if err != nil {
			return r.xmlFault(err, part)
		}
		if se, ok := tok.(xml.StartElement); ok {
			for _, k := range []string{"author", "displayName", "name"} {
				if v := attrOf(se, k); v != "" && !seen[v] {
					seen[v] = true
					if err := r.meta(part, "comment_author", v); err != nil {
						return err
					}
				}
			}
		}
	}
}

// customXML emits the data bound to content controls.
func (r *run) customXML(files []*zip.File) error {
	for _, f := range files {
		if !strings.HasPrefix(f.Name, "customXml/item") || !strings.HasSuffix(f.Name, ".xml") || strings.Contains(f.Name, "Props") {
			continue
		}
		dec, closeFn := r.partDecoder(f, "custom_xml")
		if dec == nil {
			continue
		}
		err := r.genericXML(dec, "custom_xml")
		closeFn()
		if err != nil {
			return err
		}
	}
	return nil
}

// genericXML emits character data and attributes of a part by element path.
func (r *run) genericXML(dec *xml.Decoder, part string) error {
	var paths []string
	for {
		if err := r.ctxErr(); err != nil {
			return err
		}
		tok, err := dec.Token()
		if err != nil {
			return r.xmlFault(err, part)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			parent := ""
			if len(paths) > 0 {
				parent = paths[len(paths)-1]
			}
			p := joinPath(parent, t.Name.Local)
			if len(paths) < r.lim.MaxDepth*4 {
				paths = append(paths, p)
			} else {
				paths = append(paths, parent)
			}
			for _, a := range t.Attr {
				if a.Name.Space == "xmlns" || a.Name.Local == "xmlns" || strings.TrimSpace(a.Value) == "" {
					continue
				}
				if err := r.emit(Segment{Kind: KindField, Field: p + ".@" + normalizeKey(a.Name.Local), Text: a.Value, Loc: Location{Part: part}}); err != nil {
					return err
				}
			}
		case xml.EndElement:
			if len(paths) > 0 {
				paths = paths[:len(paths)-1]
			}
		case xml.CharData:
			if v := strings.TrimSpace(string(t)); v != "" && len(paths) > 0 {
				if err := r.emit(Segment{Kind: KindField, Field: paths[len(paths)-1], Text: v, Loc: Location{Part: part}}); err != nil {
					return err
				}
			}
		}
	}
}

func (r *run) pptxBody(files []*zip.File, byName map[string]*zip.File) error {
	for _, f := range sortedMatches(files, "ppt/slides/slide") {
		n := numberOf(f.Name)
		part := fmt.Sprintf("slide %d", n)
		dec, closeFn := r.partDecoder(f, part)
		if dec == nil {
			continue
		}
		err := r.officeText(dec, part, docOpts)
		closeFn()
		if err != nil {
			return err
		}
		if nf := byName[fmt.Sprintf("ppt/notesSlides/notesSlide%d.xml", n)]; nf != nil {
			npart := part + " notes"
			dec, closeFn := r.partDecoder(nf, npart)
			if dec != nil {
				err := r.officeText(dec, npart, docOpts)
				closeFn()
				if err != nil {
					return err
				}
			}
		}
	}
	// notes whose slide number differs are still read
	for _, f := range sortedMatches(files, "ppt/notesSlides/notesSlide") {
		if byName[fmt.Sprintf("ppt/slides/slide%d.xml", numberOf(f.Name))] != nil {
			continue
		}
		part := fmt.Sprintf("slide %d notes", numberOf(f.Name))
		dec, closeFn := r.partDecoder(f, part)
		if dec == nil {
			continue
		}
		err := r.officeText(dec, part, docOpts)
		closeFn()
		if err != nil {
			return err
		}
	}
	for _, f := range files {
		switch {
		case strings.HasPrefix(f.Name, "ppt/comments/") && strings.HasSuffix(f.Name, ".xml"):
			dec, closeFn := r.partDecoder(f, "comments")
			if dec != nil {
				err := r.officeText(dec, "comments", commentOpts)
				closeFn()
				if err != nil {
					return err
				}
			}
		case f.Name == "ppt/commentAuthors.xml" || strings.HasPrefix(f.Name, "ppt/authors"):
			dec, closeFn := r.partDecoder(f, "comments")
			if dec != nil {
				err := r.peopleXML(dec, "comments")
				closeFn()
				if err != nil {
					return err
				}
			}
		case strings.HasPrefix(f.Name, "ppt/diagrams/data") && strings.HasSuffix(f.Name, ".xml"):
			dec, closeFn := r.partDecoder(f, "diagram")
			if dec != nil {
				err := r.officeText(dec, "diagram", docOpts)
				closeFn()
				if err != nil {
					return err
				}
			}
		case strings.HasPrefix(f.Name, "ppt/charts/chart") && strings.HasSuffix(f.Name, ".xml"):
			dec, closeFn := r.partDecoder(f, "chart")
			if dec != nil {
				err := r.officeText(dec, "chart", chartOpts)
				closeFn()
				if err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// ooxmlExtras handles macros, embedded objects and media.
func (r *run) ooxmlExtras(files []*zip.File) error {
	skippedMedia := 0
	for _, f := range files {
		lower := strings.ToLower(f.Name)
		switch {
		case strings.HasSuffix(lower, "vbaproject.bin"):
			if err := r.extractMacros(f); err != nil {
				return err
			}
		case strings.Contains(lower, "/embeddings/") && !f.FileInfo().IsDir():
			label := safeName(f.Name)
			if err := r.entry(label); err != nil {
				return err
			}
			rc, g := r.openEntry(f, label)
			if rc == nil {
				continue
			}
			err := r.nested(label, g)
			rc.Close()
			if err != nil {
				return err
			}
		case strings.Contains(lower, "/media/") && !f.FileInfo().IsDir():
			label := safeName(f.Name)
			ext := path.Ext(lower)
			switch ext {
			case ".png", ".jpg", ".jpeg", ".gif", ".tif", ".tiff", ".bmp", ".webp":
				if r.opts.OCR != nil {
					if err := r.entry(label); err != nil {
						return err
					}
					rc, g := r.openEntry(f, label)
					if rc == nil {
						continue
					}
					err := r.nested(label, g)
					rc.Close()
					if err != nil {
						return err
					}
					continue
				}
				skippedMedia++
			case ".emf", ".wmf", ".svg", ".wdp", ".jxr":
				skippedMedia++
			case ".mp3", ".wav", ".m4a", ".mp4", ".mov", ".wmv", ".avi", ".mpg", ".mpeg":
				skippedMedia++
			}
		}
	}
	if skippedMedia > 0 {
		r.degrade("embedded_media_not_inspected", "", strconv.Itoa(skippedMedia)+" embedded image or media files were not recognised as text")
	}
	return nil
}

// extractMacros emits the source of VBA modules from vbaProject.bin as code.
func (r *run) extractMacros(f *zip.File) error {
	label := safeName(f.Name)
	if err := r.entry(label); err != nil {
		return err
	}
	rc, g := r.openEntry(f, label)
	if rc == nil {
		return nil
	}
	defer rc.Close()
	data := r.loadBytes(g, label)
	if r.status != "" || len(data) == 0 {
		return nil
	}
	return r.emitVBA(data, label)
}
