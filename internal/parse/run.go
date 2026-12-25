package parse

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// errHalt unwinds a parser after a cumulative limit was reached or the sink
// asked to stop. The reason has already been recorded when it is returned.
var errHalt = errors.New("parse: halt")

// errLimit is returned by guarded readers after a per-entry limit (ratio,
// size) was reported. Callers abandon the entry and carry on.
var errLimit = errors.New("parse: entry limit reached")

// anyDepthProps are result properties that are meaningful at any nesting level.
var anyDepthProps = map[string]bool{"has_macros": true, "encrypted": true, "hidden_sheets": true}

// run is the state shared by every parser and every nesting level of one
// Parse call. All limits are cumulative: they are charged here, never per
// parser.
type run struct {
	ctx  context.Context
	lim  Limits
	opts Options
	sink Sink
	res  *Result

	container []string // immutable slices; replaced, never appended in place
	depth     int
	used      int64 // emitted text plus decompressed bytes, against MaxExtractedBytes
	record    int64
	status    Status // status of the current nesting frame, empty while healthy
	partial   bool
	sealed    int // encrypted parts found in the text of the current nesting frame
	halted    bool
	sinkErr   error
}

func newRun(ctx context.Context, lim Limits, opts Options, sink Sink, res *Result) *run {
	return &run{ctx: ctx, lim: lim, opts: opts, sink: sink, res: res}
}

// nextRecord returns a fresh record identifier.
func (r *run) nextRecord() int64 {
	r.record++
	return r.record
}

func (r *run) ctxErr() error {
	if r.halted {
		return errHalt
	}
	if err := r.ctx.Err(); err != nil {
		r.halted = true
		return err
	}
	return nil
}

// where describes a part inside the current container path, never content.
func (r *run) where(part string) string {
	var b strings.Builder
	for i, c := range r.container {
		if i > 0 {
			b.WriteString(" > ")
		}
		b.WriteString(c)
	}
	if part != "" {
		if b.Len() > 0 {
			b.WriteString(": ")
		}
		b.WriteString(part)
	}
	return b.String()
}

// degrade records that some content was not inspected.
func (r *run) degrade(code, part, detail string) {
	r.res.AddReason(code, r.where(part), detail)
	r.partial = true
}

// fail records a status stronger than partial for the current frame.
func (r *run) fail(s Status, code, part, detail string) {
	r.res.AddReason(code, r.where(part), detail)
	if rank(s) > rank(r.status) {
		r.status = s
	}
}

func rank(s Status) int {
	switch s {
	case StatusCorrupt:
		return 4
	case StatusEncrypted:
		return 3
	case StatusUnsupported:
		return 2
	case StatusEmpty:
		return 1
	}
	return 0
}

func (r *run) prop(k, v string) {
	if r.depth != 0 && !anyDepthProps[k] {
		return
	}
	if r.res.Properties == nil {
		r.res.Properties = map[string]string{}
	}
	if len(r.res.Properties) >= 32 {
		if _, ok := r.res.Properties[k]; !ok {
			return
		}
	}
	r.res.Properties[k] = v
}

func (r *run) setMedia(m string) {
	if r.depth == 0 {
		r.res.MediaType = m
	}
}

// charge accounts for n decompressed bytes. It halts the whole parse when the
// cumulative budget is exhausted.
func (r *run) charge(n int64) error {
	r.used += n
	if r.used > r.lim.MaxExtractedBytes {
		if !r.halted {
			r.degrade("max_extracted_bytes", "", "cumulative extraction budget reached")
		}
		r.halted = true
		return errHalt
	}
	return nil
}

// entry counts one archive entry, attachment, sheet or page.
func (r *run) entry(part string) error {
	if err := r.ctxErr(); err != nil {
		return err
	}
	r.res.Entries++
	if r.res.Entries > r.lim.MaxEntries {
		if !r.halted {
			r.degrade("max_entries", part, "entry limit reached")
		}
		r.halted = true
		return errHalt
	}
	return nil
}

// emit delivers one segment, enforcing every cumulative limit. Text longer
// than MaxSegmentBytes is split on a boundary.
func (r *run) emit(seg Segment) error {
	if err := r.ctxErr(); err != nil {
		return err
	}
	text := seg.Text
	if len(text) == 0 {
		return nil
	}
	if !utf8.ValidString(text) {
		text = strings.ToValidUTF8(text, "�")
		r.degrade("undecodable_bytes", seg.Loc.Part, "some bytes could not be decoded")
	}
	var c cutter
	if text = c.cut(text); c.found > 0 {
		r.sealed += c.found
	}
	if strings.TrimSpace(text) == "" {
		return nil
	}
	if seg.Loc.Container == nil {
		seg.Loc.Container = r.container
	}
	for len(text) > 0 {
		piece := text
		if len(piece) > r.lim.MaxSegmentBytes {
			piece = cutPiece(text, r.lim.MaxSegmentBytes)
		}
		exhausted := false
		if room := r.lim.MaxExtractedBytes - r.used; int64(len(piece)) > room {
			piece = cutPiece(piece, int(max(room, 0)))
			exhausted = true
		}
		text = text[len(piece):]
		if piece != "" {
			if r.res.Segments >= r.lim.MaxSegments {
				r.degrade("max_segments", seg.Loc.Part, "segment limit reached")
				r.halted = true
				return errHalt
			}
			seg.Text = piece
			r.used += int64(len(piece))
			r.res.ExtractedBytes += int64(len(piece))
			r.res.Segments++
			if err := r.sink(seg); err != nil {
				r.halted = true
				if errors.Is(err, ErrStop) {
					r.degrade("sink_stopped", seg.Loc.Part, "the caller stopped reading")
					return errHalt
				}
				r.sinkErr = err
				return errHalt
			}
		}
		if exhausted {
			r.degrade("max_extracted_bytes", seg.Loc.Part, "cumulative extraction budget reached")
			r.halted = true
			return errHalt
		}
	}
	return nil
}

// cutPiece returns a prefix of s no longer than max bytes, ending on a rune
// boundary and preferably after whitespace so that tokens stay whole.
func cutPiece(s string, max int) string {
	if len(s) <= max {
		return s
	}
	if max <= 0 {
		return ""
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	floor := max - max/8
	for i := cut; i > floor && i > 0; i-- {
		switch s[i-1] {
		case ' ', '\n', '\t', '\r':
			return s[:i]
		}
	}
	if cut == 0 { // max is smaller than the first rune; take the rune whole
		_, w := utf8.DecodeRuneInString(s)
		cut = w
	}
	return s[:cut]
}

// chunker batches many small pieces of one part into segments of reasonable
// size without losing order.
type chunker struct {
	r     *run
	seg   Segment
	buf   strings.Builder
	limit int
	err   error
}

func (r *run) newChunker(kind Kind, field string, loc Location) *chunker {
	return &chunker{r: r, seg: Segment{Kind: kind, Field: field, Loc: loc}, limit: min(r.lim.MaxSegmentBytes, 32<<10)}
}

func (c *chunker) add(s string) error {
	if c.err != nil {
		return c.err
	}
	c.buf.WriteString(s)
	if c.buf.Len() >= c.limit {
		return c.flush()
	}
	return nil
}

func (c *chunker) flush() error {
	if c.err != nil {
		return c.err
	}
	if c.buf.Len() == 0 {
		return nil
	}
	seg := c.seg
	seg.Text = c.buf.String()
	c.buf.Reset()
	c.err = c.r.emit(seg)
	return c.err
}

// meta emits a metadata segment, one per property so that field names are
// kept.
func (r *run) meta(part, field, value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	return r.emit(Segment{Kind: KindMetadata, Field: normalizeKey(field), Text: value, Loc: Location{Part: part}})
}

// boundedReader yields at most n bytes and reports whether more existed.
type boundedReader struct {
	rd        io.Reader
	n         int64
	read      int64
	truncated bool
}

func (b *boundedReader) Read(p []byte) (int, error) {
	if b.truncated {
		return 0, io.EOF
	}
	if int64(len(p)) > b.n-b.read+1 {
		p = p[:b.n-b.read+1]
	}
	n, err := b.rd.Read(p)
	b.read += int64(n)
	if b.read > b.n {
		over := b.read - b.n
		b.read = b.n
		b.truncated = true
		return n - int(over), io.EOF
	}
	return n, err
}

// guardedReader enforces the cumulative budget and the per-entry ratio on a
// decompressing reader.
type guardedReader struct {
	r    *run
	rd   io.Reader
	comp func() int64 // compressed bytes consumed so far or declared size
	out  int64
	part string
	err  error
}

const ratioGrace = 1 << 20

func (r *run) guard(rd io.Reader, part string, comp func() int64) *guardedReader {
	return &guardedReader{r: r, rd: rd, comp: comp, part: part}
}

func (g *guardedReader) Read(p []byte) (int, error) {
	if g.err != nil {
		return 0, g.err
	}
	if err := g.r.ctxErr(); err != nil {
		g.err = err
		return 0, err
	}
	n, err := g.rd.Read(p)
	if n > 0 {
		g.out += int64(n)
		if cerr := g.r.charge(int64(n)); cerr != nil {
			g.err = cerr
			return 0, cerr
		}
		if g.comp != nil && g.out > ratioGrace {
			c := max(g.comp(), 1)
			if g.out/c > g.r.lim.MaxRatio {
				g.r.degrade("max_ratio", g.part, "decompression ratio limit reached")
				g.err = errLimit
				return n, errLimit
			}
		}
	}
	return n, err
}

// newBufReader wraps rd for peeking.
func newBufReader(rd io.Reader) *bufio.Reader { return bufio.NewReaderSize(rd, 64<<10) }

// readAllBounded loads rd completely, at most max bytes. It reports false
// when more data existed.
func readAllBounded(rd io.Reader, max int64) ([]byte, bool, error) {
	data, err := io.ReadAll(io.LimitReader(rd, max+1))
	if err != nil {
		return data, false, err
	}
	if int64(len(data)) > max {
		return data[:max], true, nil
	}
	return data, false, nil
}

// loadBytes reads the whole stream for formats that need random access. The
// copy is bounded by MaxInputBytes.
func (r *run) loadBytes(rd io.Reader, part string) []byte {
	data, trunc, err := readAllBounded(rd, r.lim.MaxInputBytes)
	if err != nil {
		if errors.Is(err, errLimit) || errors.Is(err, errHalt) {
			return data
		}
		if r.ctx.Err() == nil {
			r.fail(StatusCorrupt, "read_error", part, "content could not be read")
		}
		return data
	}
	if trunc {
		r.degrade("max_input_bytes", part, "content exceeded the size limit")
		return data
	}
	return data
}

// errDependency reports that a third-party decoder failed in a way it did not
// handle itself, such as a panic on hostile input.
var errDependency = errors.New("parse: third-party decoder failed")

// catch runs f and turns a panic in it into errDependency. Third-party
// decoders are written for trusted files; a panic there costs one entry.
func catch(f func()) (err error) {
	defer func() {
		if recover() != nil {
			err = errDependency
		}
	}()
	f()
	return nil
}

// safeReader converts a panic inside a third-party Read into errDependency.
type safeReader struct{ rd io.Reader }

func (s safeReader) Read(p []byte) (n int, err error) {
	defer func() {
		if recover() != nil {
			n, err = 0, errDependency
		}
	}()
	return s.rd.Read(p)
}

// normalizeKey converts a header or key to lower snake case, splitting
// camelCase so that "customerEmail" and "customer_email" agree.
func normalizeKey(s string) string {
	var b strings.Builder
	var prev rune
	lastSep := true
	rs := []rune(s)
	for i, c := range rs {
		if i > 200 {
			break
		}
		switch {
		case unicode.IsLetter(c) || unicode.IsDigit(c):
			if unicode.IsUpper(c) && i > 0 {
				nextLower := i+1 < len(rs) && unicode.IsLower(rs[i+1])
				if !lastSep && (unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextLower)) {
					b.WriteByte('_')
				}
			}
			b.WriteRune(unicode.ToLower(c))
			lastSep = false
		default:
			if !lastSep {
				b.WriteByte('_')
				lastSep = true
			}
		}
		prev = c
	}
	return strings.Trim(b.String(), "_")
}

func joinPath(parent, key string) string {
	key, _ = fieldKey(key)
	k := normalizeKey(key)
	switch {
	case key == anyKey:
		k = anyKey
	case k == "":
		k = "item"
	}
	if parent == "" {
		return k
	}
	return parent + "." + k
}

// anyKey stands for keys that are values themselves.
const anyKey = "*"

// fieldKey returns the name a document key may have in a field path. Paths are
// kept with findings, so a key that is a value, such as an address that
// indexes a map, becomes "*" and its text is classified as content instead.
func fieldKey(key string) (name string, isData bool) {
	digits, runes := 0, 0
	for _, c := range key {
		if runes++; c >= '0' && c <= '9' {
			digits++
		}
	}
	if digits >= 6 || runes > 64 || strings.ContainsRune(key, '@') {
		return anyKey, true
	}
	return key, false
}

// uniqueKeys normalises headers and makes them distinct.
func uniqueKeys(headers []string, fallback string) []string {
	out := make([]string, len(headers))
	seen := make(map[string]int, len(headers))
	for i, h := range headers {
		k := normalizeKey(h)
		if _, isData := fieldKey(h); isData || k == "" {
			k = fmt.Sprintf("%s_%d", fallback, i+1)
		}
		seen[k]++
		if n := seen[k]; n > 1 {
			k = fmt.Sprintf("%s_%d", k, n)
		}
		out[i] = k
	}
	return out
}

// safeName makes an archive or attachment name safe to show: no control
// characters, no path traversal, bounded length.
func safeName(s string) string {
	s = strings.ToValidUTF8(s, "?")
	parts := strings.FieldsFunc(s, func(c rune) bool { return c == '/' || c == '\\' })
	keep := parts[:0]
	for _, p := range parts {
		p = strings.Map(func(c rune) rune {
			if unicode.IsControl(c) {
				return '?'
			}
			return c
		}, p)
		p = strings.TrimSpace(p)
		if p == "" || p == "." || p == ".." {
			continue
		}
		keep = append(keep, p)
	}
	out := strings.Join(keep, "/")
	if out == "" {
		out = "unnamed"
	}
	if len(out) > 200 {
		out = cutPiece(out, 200)
	}
	return out
}

// colName converts a zero-based column index to spreadsheet letters.
func colName(i int) string {
	s := ""
	for i++; i > 0; i = (i - 1) / 26 {
		s = string(rune('A'+(i-1)%26)) + s
	}
	return s
}
