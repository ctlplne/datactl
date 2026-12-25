package parse

import (
	"archive/zip"
	"encoding/xml"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
)

func (r *run) parseODF(files []*zip.File, byName map[string]*zip.File) error {
	media := "application/vnd.oasis.opendocument.text"
	if mf := byName["mimetype"]; mf != nil {
		if rc, err := mf.Open(); err == nil {
			b, _ := io.ReadAll(io.LimitReader(rc, 128))
			rc.Close()
			if m := strings.TrimSpace(string(b)); strings.HasPrefix(m, "application/vnd.oasis.opendocument.") {
				media = m
			}
		}
	}
	r.setMedia(media)
	r.prop("format", strings.TrimPrefix(media, "application/vnd.oasis.opendocument."))
	if mf := byName["META-INF/manifest.xml"]; mf != nil {
		if dec, closeFn := r.partDecoder(mf, "manifest"); dec != nil {
			encrypted := false
			for {
				tok, err := dec.Token()
				if err != nil {
					break
				}
				if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "encryption-data" {
					encrypted = true
					break
				}
			}
			closeFn()
			if encrypted {
				r.fail(StatusEncrypted, "encrypted_document", "", "the document needs a password")
				return nil
			}
		}
	}
	// Properties first: they are metadata, never Result.Properties.
	if dec, closeFn := r.partDecoder(byName["meta.xml"], "properties"); dec != nil {
		err := r.odfMeta(dec)
		closeFn()
		if err != nil {
			return err
		}
	}
	for _, p := range []string{"content.xml", "styles.xml"} {
		dec, closeFn := r.partDecoder(byName[p], p)
		if dec == nil {
			continue
		}
		err := r.odfContent(dec, "body")
		closeFn()
		if err != nil {
			return err
		}
	}
	skippedMedia := 0
	for _, f := range files {
		n := f.Name
		switch {
		case strings.HasPrefix(n, "Object ") && strings.HasSuffix(n, "/content.xml"):
			part := "embedded " + strings.TrimSuffix(n, "/content.xml")
			dec, closeFn := r.partDecoder(f, part)
			if dec == nil {
				continue
			}
			err := r.odfContent(dec, part)
			closeFn()
			if err != nil {
				return err
			}
		case strings.HasPrefix(n, "Basic/") && strings.HasSuffix(n, ".xml") && !strings.HasPrefix(path.Base(n), "script-"):
			r.prop("has_macros", "true")
			dec, closeFn := r.partDecoder(f, "macro")
			if dec == nil {
				continue
			}
			err := r.odfMacro(dec, safeName(n))
			closeFn()
			if err != nil {
				return err
			}
		case strings.HasPrefix(n, "Scripts/") && !f.FileInfo().IsDir():
			r.prop("has_macros", "true")
		case strings.HasPrefix(n, "Pictures/") && !f.FileInfo().IsDir():
			if r.opts.OCR != nil {
				label := safeName(n)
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
			} else {
				skippedMedia++
			}
		}
	}
	if skippedMedia > 0 {
		r.degrade("embedded_media_not_inspected", "", strconv.Itoa(skippedMedia)+" embedded pictures were not recognised as text")
	}
	return nil
}

func (r *run) odfMacro(dec *xml.Decoder, part string) error {
	ch := r.newChunker(KindCode, "", Location{Part: "macro " + part})
	inModule := false
	for {
		tok, err := dec.Token()
		if err != nil {
			if ferr := r.xmlFault(err, part); ferr != nil {
				return ferr
			}
			return ch.flush()
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local == "module" {
				inModule = true
			}
		case xml.EndElement:
			if t.Name.Local == "module" {
				inModule = false
			}
		case xml.CharData:
			if inModule {
				if err := ch.add(string(t)); err != nil {
					return err
				}
			}
		}
	}
}

func (r *run) odfMeta(dec *xml.Decoder) error {
	var stack []string
	userDefined := ""
	for {
		tok, err := dec.Token()
		if err != nil {
			return r.xmlFault(err, "properties")
		}
		switch t := tok.(type) {
		case xml.StartElement:
			stack = append(stack, t.Name.Local)
			if t.Name.Local == "user-defined" {
				userDefined = attrOf(t, "name")
			}
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			userDefined = ""
		case xml.CharData:
			v := strings.TrimSpace(string(t))
			if v == "" || len(stack) < 2 {
				continue
			}
			field := normalizeKey(stack[len(stack)-1])
			if userDefined != "" {
				field = "custom." + normalizeKey(userDefined)
			}
			if err := r.emit(Segment{Kind: KindMetadata, Field: field, Text: v, Loc: Location{Part: "properties"}}); err != nil {
				return err
			}
		}
	}
}

// odfContent walks content.xml or styles.xml. Text documents and slides flow
// through chunkers; spreadsheet tables go through sheetWriter so that header
// mapping matches XLSX.
func (r *run) odfContent(dec *xml.Decoder, basePart string) error {
	part := basePart
	main := r.newChunker(KindText, "", Location{Part: part})
	comments := r.newChunker(KindText, "", Location{Part: "comments"})
	changes := r.newChunker(KindText, "", Location{Part: "tracked changes"})
	setPart := func(p string) error {
		if err := main.flush(); err != nil {
			return err
		}
		part = p
		main.seg.Loc.Part = p
		return nil
	}
	var (
		stack                          []string
		paraDepth, annotation, tracked int
		slide                          int
		inSheets                       bool
		sw                             *sheetWriter
		rowNum, rowRepeat, colIdx      int
		cells                          []sheetCell
		cellActive                     bool
		cellRepeat                     int
		cellBuf                        strings.Builder
		cellAttrs                      = map[string]string{}
		authors                        = map[string]bool{}
		hidden, notesDepth             int
		headerFooterDepth              int
		prevPart                       string
		warned, rowWarned              bool
		inAltText                      bool
	)
	finishSheet := func() error {
		if sw != nil {
			err := sw.finish()
			sw = nil
			return err
		}
		return nil
	}
	cellText := func() string {
		if t := strings.TrimSpace(cellBuf.String()); t != "" {
			return strings.TrimRight(cellBuf.String(), "\n")
		}
		for _, k := range []string{"string-value", "value", "date-value", "time-value", "boolean-value"} {
			if v := cellAttrs[k]; v != "" {
				return v
			}
		}
		return ""
	}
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
				r.degrade("max_depth", part, "nesting deeper than the limit; the rest was not read")
				return r.flushAll(main, comments, changes)
			}
			switch name {
			case "p", "h":
				paraDepth++
			case "annotation":
				annotation++
			case "tracked-changes":
				tracked++
			case "spreadsheet":
				inSheets = true
			case "page":
				if t.Name.Space != "" && !inSheets {
					slide++
					if err := setPart(fmt.Sprintf("slide %d", slide)); err != nil {
						return err
					}
				}
			case "notes":
				notesDepth++
				prevPart = part
				if err := setPart(fmt.Sprintf("slide %d notes", slide)); err != nil {
					return err
				}
			case "header", "footer", "header-left", "footer-left", "header-first", "footer-first":
				if headerFooterDepth == 0 {
					prevPart = part
					if err := setPart(strings.SplitN(name, "-", 2)[0]); err != nil {
						return err
					}
				}
				headerFooterDepth++
			case "s":
				if paraDepth > 0 {
					n, _ := strconv.Atoi(attrOf(t, "c"))
					n = min(max(n, 1), 1000)
					if err := r.odfAdd(strings.Repeat(" ", n), main, comments, changes, &cellBuf, annotation, tracked, cellActive); err != nil {
						return err
					}
				}
			case "tab":
				if err := r.odfAdd("\t", main, comments, changes, &cellBuf, annotation, tracked, cellActive); err != nil {
					return err
				}
			case "line-break":
				if err := r.odfAdd("\n", main, comments, changes, &cellBuf, annotation, tracked, cellActive); err != nil {
					return err
				}
			case "desc", "title":
				inAltText = paraDepth == 0 && annotation == 0 && t.Name.Space != ""
			case "table":
				if inSheets {
					if err := finishSheet(); err != nil {
						return err
					}
					sw = &sheetWriter{r: r, part: "sheet " + attrOf(t, "name")}
					rowNum = 0
					if attrOf(t, "display") == "false" {
						hidden++
					}
				}
			case "table-row":
				if inSheets {
					rowRepeat, _ = strconv.Atoi(attrOf(t, "number-rows-repeated"))
					rowRepeat = max(rowRepeat, 1)
					colIdx = 0
					cells = cells[:0]
				}
			case "table-cell", "covered-table-cell":
				if inSheets {
					cellRepeat, _ = strconv.Atoi(attrOf(t, "number-columns-repeated"))
					cellRepeat = max(cellRepeat, 1)
					if name == "table-cell" {
						cellActive = true
						cellBuf.Reset()
						clear(cellAttrs)
						for _, a := range t.Attr {
							cellAttrs[a.Name.Local] = a.Value
						}
					} else {
						colIdx += cellRepeat
					}
				}
			}
		case xml.EndElement:
			if len(stack) == 0 {
				continue
			}
			name := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			switch name {
			case "p", "h":
				if paraDepth > 0 {
					paraDepth--
				}
				if err := r.odfAdd("\n", main, comments, changes, &cellBuf, annotation, tracked, cellActive); err != nil {
					return err
				}
			case "annotation":
				if annotation > 0 {
					annotation--
				}
			case "tracked-changes":
				if tracked > 0 {
					tracked--
				}
			case "notes":
				if notesDepth > 0 {
					notesDepth--
					if err := setPart(prevPart); err != nil {
						return err
					}
				}
			case "header", "footer", "header-left", "footer-left", "header-first", "footer-first":
				if headerFooterDepth > 0 {
					headerFooterDepth--
					if headerFooterDepth == 0 {
						if err := setPart(prevPart); err != nil {
							return err
						}
					}
				}
			case "desc", "title":
				inAltText = false
			case "spreadsheet":
				if err := finishSheet(); err != nil {
					return err
				}
				inSheets = false
			case "table-cell":
				if inSheets && cellActive {
					cellActive = false
					if txt := cellText(); txt != "" {
						n := cellRepeat
						if n > 1000 {
							if !warned {
								r.degrade("max_repeat", part, "repeated cells beyond the limit were skipped")
								warned = true
							}
							n = 1000
						}
						for i := 0; i < n && colIdx+i < maxSheetColumns; i++ {
							cells = append(cells, sheetCell{colIdx + i, txt})
						}
					}
					colIdx += cellRepeat
				}
			case "table-row":
				if inSheets && sw != nil {
					n := rowRepeat
					if len(cells) > 0 {
						if n > 100 {
							if !rowWarned {
								r.degrade("max_repeat", part, "repeated rows beyond the limit were skipped")
								rowWarned = true
							}
							n = 100
						}
						for i := 0; i < n; i++ {
							if err := sw.addCells(rowNum+1+i, cells); err != nil {
								return err
							}
						}
					}
					rowNum += rowRepeat
				}
			}
		case xml.CharData:
			if len(stack) == 0 {
				continue
			}
			cur := stack[len(stack)-1]
			switch {
			case cur != "creator" && paraDepth > 0:
				if err := r.odfAdd(string(t), main, comments, changes, &cellBuf, annotation, tracked, cellActive); err != nil {
					return err
				}
			case cur == "creator" && (annotation > 0 || tracked > 0):
				a := strings.TrimSpace(string(t))
				if a != "" && !authors[a] {
					authors[a] = true
					f := "comment_author"
					if tracked > 0 {
						f = "tracked_change_author"
					}
					if err := r.meta(part, f, a); err != nil {
						return err
					}
				}
			case inAltText && strings.TrimSpace(string(t)) != "":
				if err := r.emit(Segment{Kind: KindText, Field: "alt_text", Text: string(t), Loc: Location{Part: part}}); err != nil {
					return err
				}
			}
		}
	}
	if err := finishSheet(); err != nil {
		return err
	}
	if hidden > 0 {
		r.prop("hidden_sheets", strconv.Itoa(hidden))
	}
	return r.flushAll(main, comments, changes)
}

func (r *run) odfAdd(s string, main, comments, changes *chunker, cell *strings.Builder, annotation, tracked int, cellActive bool) error {
	switch {
	case annotation > 0:
		return comments.add(s)
	case tracked > 0:
		return changes.add(s)
	case cellActive:
		cell.WriteString(s)
		if cell.Len() > r.lim.MaxSegmentBytes*4 {
			if err := r.emit(Segment{Kind: KindCell, Text: cell.String(), Loc: Location{Part: "cell overflow"}}); err != nil {
				return err
			}
			cell.Reset()
		}
		return nil
	}
	return main.add(s)
}
