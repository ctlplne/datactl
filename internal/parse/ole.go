package parse

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
)

// A small reader for OLE compound files (MS-CFB). It is bounded: every chain
// walk is limited by the number of sectors in the file and every stream read
// by the caller's budget.

type cfbEntry struct {
	name        string
	typ         byte
	left, right uint32
	child       uint32
	start       uint32
	size        uint64
	path        string
}

type cfb struct {
	data       []byte
	shift      uint
	miniShift  uint
	fat        []uint32
	miniFat    []uint32
	miniStream []byte
	miniCutoff uint32
	entries    []cfbEntry
	order      []int          // entry indexes in path order
	byPath     map[string]int // lower-cased path to entry index
}

const (
	cfbEndOfChain = 0xFFFFFFFE
	cfbFreeSect   = 0xFFFFFFFF
	cfbNoStream   = 0xFFFFFFFF
)

var errCFB = errors.New("cfb: damaged")

func openCFB(data []byte) (*cfb, error) {
	if len(data) < 512 || !bytes.HasPrefix(data, []byte("\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1")) {
		return nil, errCFB
	}
	le := binary.LittleEndian
	c := &cfb{data: data}
	c.shift = uint(le.Uint16(data[30:]))
	c.miniShift = uint(le.Uint16(data[32:]))
	if c.shift < 7 || c.shift > 16 || c.miniShift < 3 || c.miniShift > c.shift {
		return nil, errCFB
	}
	c.miniCutoff = le.Uint32(data[56:])
	sectors := len(data) >> c.shift
	secSize := 1 << c.shift
	sector := func(sid uint32) []byte {
		off := (int64(sid) + 1) << c.shift
		if off < 0 || off+int64(secSize) > int64(len(data)) {
			if off >= 0 && off < int64(len(data)) {
				return data[off:] // short final sector
			}
			return nil
		}
		return data[off : off+int64(secSize)]
	}
	// FAT sector list from the header DIFAT and its chain.
	var fatSecs []uint32
	for i := 0; i < 109; i++ {
		if sid := le.Uint32(data[76+4*i:]); sid < cfbEndOfChain {
			fatSecs = append(fatSecs, sid)
		}
	}
	next := le.Uint32(data[68:])
	for n := uint32(0); n < le.Uint32(data[72:]) && next < cfbEndOfChain && int(n) <= sectors; n++ {
		s := sector(next)
		if len(s) < secSize {
			break
		}
		for i := 0; i < secSize/4-1; i++ {
			if sid := le.Uint32(s[4*i:]); sid < cfbEndOfChain {
				fatSecs = append(fatSecs, sid)
			}
		}
		next = le.Uint32(s[secSize-4:])
	}
	if len(fatSecs) > sectors+1 {
		return nil, errCFB
	}
	for _, sid := range fatSecs {
		s := sector(sid)
		for i := 0; i+4 <= len(s); i += 4 {
			c.fat = append(c.fat, le.Uint32(s[i:]))
		}
	}
	if len(c.fat) == 0 {
		return nil, errCFB
	}
	dir := c.chainBytes(le.Uint32(data[48:]), int64(len(data)))
	if len(dir) < 128 {
		return nil, errCFB
	}
	for i := 0; i+128 <= len(dir) && len(c.entries) < 100_000; i += 128 {
		nlen := int(le.Uint16(dir[i+64:]))
		name := ""
		if nlen >= 2 && nlen <= 64 {
			u := make([]uint16, 0, nlen/2)
			for j := 0; j+1 < nlen; j += 2 {
				u = append(u, le.Uint16(dir[i+j:]))
			}
			if len(u) > 0 && u[len(u)-1] == 0 {
				u = u[:len(u)-1]
			}
			name = string(utf16.Decode(u))
		}
		c.entries = append(c.entries, cfbEntry{name: name, typ: dir[i+66], left: le.Uint32(dir[i+68:]), right: le.Uint32(dir[i+72:]),
			child: le.Uint32(dir[i+76:]), start: le.Uint32(dir[i+116:]), size: le.Uint64(dir[i+120:])})
	}
	if len(c.entries) == 0 || c.entries[0].typ != 5 {
		return nil, errCFB
	}
	if c.shift == 9 {
		for i := range c.entries {
			c.entries[i].size &= 0xFFFFFFFF
		}
	}
	// mini FAT and mini stream
	mf := c.chainBytes(le.Uint32(data[60:]), int64(len(data)))
	for i := 0; i+4 <= len(mf); i += 4 {
		c.miniFat = append(c.miniFat, le.Uint32(mf[i:]))
	}
	root := c.entries[0]
	c.miniStream = c.chainBytes(root.start, min(int64(root.size), int64(len(data))))
	c.buildPaths()
	return c, nil
}

// chainBytes follows a FAT chain, at most max bytes.
func (c *cfb) chainBytes(start uint32, max int64) []byte {
	secSize := int64(1) << c.shift
	var out []byte
	sid := start
	for n := 0; n <= len(c.fat) && sid < cfbEndOfChain && int64(len(out)) < max; n++ {
		off := (int64(sid) + 1) << c.shift
		if off >= int64(len(c.data)) {
			break
		}
		end := min(off+secSize, int64(len(c.data)))
		out = append(out, c.data[off:end]...)
		if int(sid) >= len(c.fat) {
			break
		}
		sid = c.fat[sid]
	}
	if int64(len(out)) > max {
		out = out[:max]
	}
	return out
}

func (c *cfb) miniBytes(start uint32, size int64) []byte {
	msz := int64(1) << c.miniShift
	var out []byte
	sid := start
	for n := 0; n <= len(c.miniFat) && sid < cfbEndOfChain && int64(len(out)) < size; n++ {
		off := int64(sid) * msz
		if off >= int64(len(c.miniStream)) {
			break
		}
		out = append(out, c.miniStream[off:min(off+msz, int64(len(c.miniStream)))]...)
		if int(sid) >= len(c.miniFat) {
			break
		}
		sid = c.miniFat[sid]
	}
	if int64(len(out)) > size {
		out = out[:size]
	}
	return out
}

// stream reads a stream entry, at most limit bytes.
func (c *cfb) stream(i int, limit int64) []byte {
	e := c.entries[i]
	if e.typ != 2 {
		return nil
	}
	size := min(int64(e.size), limit)
	if int64(e.size) < int64(c.miniCutoff) {
		return c.miniBytes(e.start, size)
	}
	return c.chainBytes(e.start, size)
}

func (c *cfb) buildPaths() {
	type item struct {
		idx    uint32
		prefix string
	}
	visited := make([]bool, len(c.entries))
	stack := []item{{c.entries[0].child, ""}}
	for len(stack) > 0 {
		it := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if it.idx == cfbNoStream || int(it.idx) >= len(c.entries) || visited[it.idx] {
			continue
		}
		visited[it.idx] = true
		e := &c.entries[it.idx]
		e.path = it.prefix + e.name
		c.order = append(c.order, int(it.idx))
		stack = append(stack, item{e.left, it.prefix}, item{e.right, it.prefix})
		if e.typ == 1 || e.typ == 5 {
			stack = append(stack, item{e.child, e.path + "/"})
		}
	}
	sort.Ints(c.order)
	c.byPath = make(map[string]int, len(c.order))
	for _, i := range c.order {
		k := strings.ToLower(c.entries[i].path)
		if _, dup := c.byPath[k]; !dup {
			c.byPath[k] = i
		}
	}
}

func (c *cfb) find(path string) int {
	if i, ok := c.byPath[strings.ToLower(path)]; ok {
		return i
	}
	return -1
}

// --- OLE documents -------------------------------------------------------------------

func (r *run) parseOLE(br *bufio.Reader, _ string) error {
	data := r.loadBytes(br, "")
	if r.status != "" || len(data) == 0 {
		return nil
	}
	c, err := openCFB(data)
	if err != nil {
		r.fail(StatusCorrupt, "corrupt_document", "", "the compound file could not be read")
		return nil //nolint:nilerr // content problems are reported in the Result, never as Go errors
	}
	has := func(p string) bool { return c.find(p) >= 0 }
	switch {
	case has("EncryptedPackage") || has("EncryptionInfo"):
		r.prop("encrypted", "true")
		r.setMedia("application/vnd.ms-office.encrypted")
		r.fail(StatusEncrypted, "encrypted_document", "", "the document needs a password")
		return nil
	case has("__properties_version1.0"):
		r.setMedia("application/vnd.ms-outlook")
		return r.parseMSG(c, "")
	}
	kind := ""
	switch {
	case has("WordDocument"):
		kind = "doc"
		r.setMedia("application/msword")
	case has("Workbook") || has("Book"):
		kind = "xls"
		r.setMedia("application/vnd.ms-excel")
	case has("PowerPoint Document"):
		kind = "ppt"
		r.setMedia("application/vnd.ms-powerpoint")
	}
	if err := r.oleSummary(c); err != nil {
		return err
	}
	for _, i := range c.order {
		p := c.entries[i].path
		if strings.HasSuffix(strings.ToLower(p), "vba/dir") {
			r.prop("has_macros", "true")
			if err := r.emitVBAFrom(c); err != nil {
				return err
			}
			break
		}
	}
	if kind != "" {
		r.prop("legacy_format", kind)
		r.fail(StatusUnsupported, "legacy_office", "", "legacy binary Office text extraction is not available")
		return nil
	}
	if r.res.Segments == 0 {
		r.fail(StatusUnsupported, "unrecognised_format", "", "compound file of an unsupported kind")
	}
	return nil
}

// oleSummary emits document properties as metadata segments.
func (r *run) oleSummary(c *cfb) error {
	for _, name := range []string{"\x05SummaryInformation", "\x05DocumentSummaryInformation"} {
		i := c.find(name)
		if i < 0 {
			continue
		}
		b := c.stream(i, 1<<20)
		props := parsePropertySet(b, name == "\x05SummaryInformation")
		keys := make([]int, 0, len(props))
		for k := range props {
			keys = append(keys, k)
		}
		sort.Ints(keys)
		for _, k := range keys {
			field := summaryField(k, name == "\x05SummaryInformation")
			if field == "" {
				continue
			}
			if err := r.meta("properties", field, props[k]); err != nil {
				return err
			}
		}
	}
	return nil
}

func summaryField(id int, summary bool) string {
	if summary {
		return map[int]string{2: "title", 3: "subject", 4: "author", 5: "keywords", 6: "comments", 7: "template",
			8: "last_modified_by", 9: "revision_number", 18: "application"}[id]
	}
	return map[int]string{2: "category", 14: "manager", 15: "company"}[id]
}

// parsePropertySet reads string properties of an OLE property set stream.
func parsePropertySet(b []byte, _ bool) map[int]string {
	out := map[int]string{}
	le := binary.LittleEndian
	if len(b) < 48 {
		return out
	}
	off := int(le.Uint32(b[44:]))
	if off < 0 || off+8 > len(b) {
		return out
	}
	set := b[off:]
	n := int(le.Uint32(set[4:]))
	if n > 256 {
		n = 256
	}
	codepage := 1252
	for i := 0; i < n && 8+8*i+8 <= len(set); i++ {
		id := int(le.Uint32(set[8+8*i:]))
		po := int(le.Uint32(set[8+8*i+4:]))
		if po < 0 || po+8 > len(set) {
			continue
		}
		typ := le.Uint16(set[po:])
		v := set[po+4:]
		switch typ {
		case 0x02:
			if id == 1 && len(v) >= 2 {
				codepage = int(le.Uint16(v))
			}
		case 0x1E:
			l := int(le.Uint32(v))
			if l > 0 && 4+l <= len(v) {
				raw := bytes.TrimRight(v[4:4+l], "\x00")
				if codepage == 65001 {
					out[id] = strings.ToValidUTF8(string(raw), "�")
				} else {
					out[id] = pdfTextString(raw)
				}
			}
		case 0x1F:
			l := int(le.Uint32(v))
			if l > 0 && 4+2*l <= len(v) {
				u := make([]uint16, 0, l)
				for j := 0; j < l; j++ {
					u = append(u, le.Uint16(v[4+2*j:]))
				}
				out[id] = strings.TrimRight(string(utf16.Decode(u)), "\x00")
			}
		}
	}
	return out
}

// --- VBA ---------------------------------------------------------------------------------

func vbaDecompress(b []byte, limit int) []byte {
	if len(b) == 0 || b[0] != 1 {
		return nil
	}
	var out []byte
	pos := 1
	for pos+2 <= len(b) && len(out) < limit {
		hdr := int(binary.LittleEndian.Uint16(b[pos:]))
		size := (hdr & 0x0FFF) + 3
		compressed := hdr&0x8000 != 0
		end := min(pos+size, len(b))
		chunk := b[pos+2 : end]
		pos = end
		if !compressed {
			out = append(out, chunk...)
			continue
		}
		start := len(out)
		for i := 0; i < len(chunk); {
			flags := chunk[i]
			i++
			for bit := 0; bit < 8 && i < len(chunk); bit++ {
				if flags&(1<<bit) == 0 {
					out = append(out, chunk[i])
					i++
					continue
				}
				if i+1 >= len(chunk) {
					return out
				}
				tok := int(binary.LittleEndian.Uint16(chunk[i:]))
				i += 2
				decoded := len(out) - start
				bitCount := 4
				for (1 << bitCount) < decoded {
					bitCount++
				}
				bitCount = min(bitCount, 12)
				lengthMask := 0xFFFF >> bitCount
				length := (tok & lengthMask) + 3
				offset := (tok >> (16 - bitCount)) + 1
				src := len(out) - offset
				if src < start {
					return out
				}
				for k := 0; k < length; k++ {
					out = append(out, out[src+k])
				}
			}
		}
	}
	return out
}

// emitVBAFrom emits VBA module sources from a compound file as code.
func (r *run) emitVBAFrom(c *cfb) error {
	var dirIdx = -1
	prefix := ""
	for _, i := range c.order {
		p := c.entries[i].path
		if strings.HasSuffix(strings.ToLower(p), "vba/dir") && c.entries[i].typ == 2 {
			dirIdx = i
			prefix = p[:len(p)-3]
			break
		}
	}
	if dirIdx < 0 {
		return nil
	}
	limit := int(min(r.lim.MaxExtractedBytes-r.used, 64<<20))
	dir := vbaDecompress(c.stream(dirIdx, int64(limit)), limit)
	type module struct {
		name, stream string
		offset       int
	}
	var mods []module
	var cur module
	codepage := 1252
	for pos := 0; pos+6 <= len(dir); {
		id := binary.LittleEndian.Uint16(dir[pos:])
		size := int(binary.LittleEndian.Uint32(dir[pos+2:]))
		pos += 6
		if id == 0x0009 { // PROJECTVERSION has an extra two bytes after its fixed size
			size += 2
		}
		if size < 0 || pos+size > len(dir) {
			break
		}
		val := dir[pos : pos+size]
		pos += size
		switch id {
		case 0x0003:
			if len(val) >= 2 {
				codepage = int(binary.LittleEndian.Uint16(val))
			}
		case 0x0019:
			cur = module{name: pdfTextString(val)}
		case 0x001A:
			cur.stream = pdfTextString(val)
		case 0x0031:
			if len(val) >= 4 {
				cur.offset = int(binary.LittleEndian.Uint32(val))
			}
		case 0x002B:
			if cur.name != "" {
				mods = append(mods, cur)
			}
			cur = module{}
		}
		if len(mods) >= 256 {
			break
		}
	}
	_ = codepage
	for _, m := range mods {
		if err := r.ctxErr(); err != nil {
			return err
		}
		i := c.find(prefix + m.stream)
		if i < 0 {
			continue
		}
		raw := c.stream(i, int64(limit))
		if m.offset < 0 || m.offset >= len(raw) {
			continue
		}
		src := vbaDecompress(raw[m.offset:], limit)
		if err := r.charge(int64(len(src))); err != nil {
			return err
		}
		text := pdfTextString(src)
		if err := r.emit(Segment{Kind: KindCode, Field: "macro", Text: text, Loc: Location{Part: "macro " + safeName(m.name)}}); err != nil {
			return err
		}
	}
	return nil
}

// emitVBA is used for vbaProject.bin inside OOXML packages.
func (r *run) emitVBA(data []byte, label string) error {
	c, err := openCFB(data)
	if err != nil {
		r.degrade("macro_unreadable", label, "the macro project could not be read")
		return nil //nolint:nilerr // content problems are reported in the Result, never as Go errors
	}
	return r.emitVBAFrom(c)
}

// --- Outlook messages ------------------------------------------------------------------

func filetime(b []byte) (time.Time, bool) {
	if len(b) < 8 {
		return time.Time{}, false
	}
	v := binary.LittleEndian.Uint64(b)
	if v == 0 {
		return time.Time{}, false
	}
	secs := int64(v/10_000_000) - 11644473600
	if secs < -62135596800 || secs > 253402300799 {
		return time.Time{}, false
	}
	return time.Unix(secs, 0).UTC(), true
}

func (r *run) parseMSG(c *cfb, prefix string) error {
	str := func(tag string) string {
		for _, t := range []string{"001F", "001E"} {
			if i := c.find(prefix + "__substg1.0_" + tag + t); i >= 0 {
				b := c.stream(i, 16<<20)
				if t == "001F" {
					u := make([]uint16, 0, len(b)/2)
					for j := 0; j+1 < len(b); j += 2 {
						u = append(u, binary.LittleEndian.Uint16(b[j:]))
					}
					return string(utf16.Decode(u))
				}
				return pdfTextString(b)
			}
		}
		return ""
	}
	for _, f := range []struct{ tag, field string }{{"0C1A", "from"}, {"5D01", "from_address"}, {"0C1F", "from_address"},
		{"0E04", "to"}, {"0E03", "cc"}, {"0E02", "bcc"}, {"0037", "subject"}, {"007D", "internet_headers"}} {
		if v := str(f.tag); v != "" {
			if err := r.meta("headers", f.field, v); err != nil {
				return err
			}
		}
	}
	if i := c.find(prefix + "__properties_version1.0"); i >= 0 {
		b := c.stream(i, 4<<20)
		hdr := 32
		if prefix != "" {
			hdr = 8
		}
		for off := hdr; off+16 <= len(b); off += 16 {
			tag := binary.LittleEndian.Uint32(b[off:])
			if tag == 0x00390040 || tag == 0x0E060040 {
				if t, ok := filetime(b[off+8:]); ok {
					field := "sent"
					if tag == 0x0E060040 {
						field = "received"
					}
					if err := r.meta("headers", field, t.Format(time.RFC3339)); err != nil {
						return err
					}
				}
			}
		}
	}
	// recipients
	for _, i := range c.order {
		p := c.entries[i].path
		if c.entries[i].typ == 1 && strings.HasPrefix(p, prefix+"__recip_version1.0_#") && !strings.Contains(p[len(prefix):], "/") {
			name := ""
			for _, t := range []string{"3001", "39FE", "3003"} {
				for _, ty := range []string{"001F", "001E"} {
					if j := c.find(p + "/__substg1.0_" + t + ty); j >= 0 {
						b := c.stream(j, 1<<16)
						var v string
						if ty == "001F" {
							u := make([]uint16, 0, len(b)/2)
							for k := 0; k+1 < len(b); k += 2 {
								u = append(u, binary.LittleEndian.Uint16(b[k:]))
							}
							v = string(utf16.Decode(u))
						} else {
							v = pdfTextString(b)
						}
						if v != "" && v != name {
							if err := r.meta("headers", "recipient", v); err != nil {
								return err
							}
							name = v
						}
					}
				}
			}
		}
	}
	if body := str("1000"); body != "" {
		if err := r.emit(Segment{Kind: KindText, Text: body, Loc: Location{Part: "body"}}); err != nil {
			return err
		}
	}
	if i := c.find(prefix + "__substg1.0_10130102"); i >= 0 {
		h := c.stream(i, 16<<20)
		if len(h) > 0 {
			if err := r.parseHTML(newTextReader(bytes.NewReader(h), detectCharset(h)), "html body"); err != nil {
				return err
			}
		}
	}
	// attachments
	for _, i := range c.order {
		p := c.entries[i].path
		if c.entries[i].typ != 1 || !strings.HasPrefix(p, prefix+"__attach_version1.0_#") || strings.Contains(p[len(prefix):], "/") {
			continue
		}
		name := "attachment"
		for _, t := range []string{"3707", "3704"} {
			for _, ty := range []string{"001F", "001E"} {
				if j := c.find(p + "/__substg1.0_" + t + ty); j >= 0 && name == "attachment" {
					b := c.stream(j, 4096)
					if ty == "001F" {
						u := make([]uint16, 0, len(b)/2)
						for k := 0; k+1 < len(b); k += 2 {
							u = append(u, binary.LittleEndian.Uint16(b[k:]))
						}
						name = string(utf16.Decode(u))
					} else {
						name = pdfTextString(b)
					}
				}
			}
		}
		if err := r.entry(name); err != nil {
			return err
		}
		if c.find(p+"/__substg1.0_3701000D") >= 0 {
			r.degrade("embedded_message_not_inspected", safeName(name), "an embedded message was not read")
			continue
		}
		j := c.find(p + "/__substg1.0_37010102")
		if j < 0 {
			continue
		}
		b := c.stream(j, r.lim.MaxInputBytes)
		if err := r.charge(int64(len(b))); err != nil {
			return err
		}
		if err := r.nested(name, bytes.NewReader(b)); err != nil {
			return err
		}
	}
	return nil
}
