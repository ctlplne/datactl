// Package verify checks captured bytes against expectations. It is the lab's
// independent judge: it searches what a destination actually received for
// values that must not be there, whatever form they were disguised in.
package verify

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// view is one way of reading the captured bytes.
type view struct {
	label string
	data  []byte
	index *grams // made when the view is searched
}

const (
	maxViewBytes  = 64 << 20
	maxTotalBytes = 512 << 20
)

type transform struct {
	name string
	fn   func([]byte) []byte
}

var transforms = []transform{
	{"url", func(b []byte) []byte { return urlDecode(b, true) }},
	{"urlplus", func(b []byte) []byte { return urlDecode(b, false) }},
	{"json", jsonUnescape},
	{"b64", base64Runs},
	{"hex", hexRuns},
	{"sse", sseText},
}

// views returns the captured bytes and what they decode to, up to depth
// transformations deep (for example base64 inside a JSON string).
func views(data []byte, depth int) []view {
	out := []view{{label: "raw", data: data}}
	seen := map[[32]byte]bool{sha256.Sum256(data): true}
	total := len(data)
	frontier := out
	for d := 0; d < depth; d++ {
		var next []view
		for _, v := range frontier {
			for _, t := range transforms {
				r := t.fn(v.data)
				if len(r) == 0 || len(r) > maxViewBytes || total+len(r) > maxTotalBytes {
					continue
				}
				h := sha256.Sum256(r)
				if seen[h] {
					continue
				}
				seen[h] = true
				total += len(r)
				label := t.name
				if v.label != "raw" {
					label = v.label + ">" + t.name
				}
				next = append(next, view{label: label, data: r})
			}
		}
		out = append(out, next...)
		frontier = next
	}
	return out
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c <= '9':
		return c - '0'
	case c >= 'a':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}

// urlDecode decodes %XX escapes; with plus, '+' becomes a space as in
// application/x-www-form-urlencoded. It returns nil when nothing changed.
func urlDecode(b []byte, plus bool) []byte {
	if !bytes.ContainsRune(b, '%') && (!plus || bytes.IndexByte(b, '+') < 0) {
		return nil
	}
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		switch {
		case b[i] == '%' && i+2 < len(b) && isHex(b[i+1]) && isHex(b[i+2]):
			out = append(out, unhex(b[i+1])<<4|unhex(b[i+2]))
			i += 2
		case b[i] == '+' && plus:
			out = append(out, ' ')
		default:
			out = append(out, b[i])
		}
	}
	return out
}

// jsonUnescape resolves JSON string escapes anywhere in the bytes, including
// surrogate pairs. Anything that is not a valid escape is left alone.
func jsonUnescape(b []byte) []byte {
	if bytes.IndexByte(b, '\\') < 0 {
		return nil
	}
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		if b[i] != '\\' || i+1 >= len(b) {
			out = append(out, b[i])
			continue
		}
		switch c := b[i+1]; c {
		case '"', '\\', '/':
			out = append(out, c)
			i++
		case 'n':
			out = append(out, '\n')
			i++
		case 't':
			out = append(out, '\t')
			i++
		case 'r':
			out = append(out, '\r')
			i++
		case 'b':
			out = append(out, '\b')
			i++
		case 'f':
			out = append(out, '\f')
			i++
		case 'u':
			r, ok := hex4(b, i+2)
			if !ok {
				out = append(out, b[i])
				continue
			}
			n := 6
			if utf16.IsSurrogate(r) && i+12 <= len(b) && b[i+6] == '\\' && b[i+7] == 'u' {
				if r2, ok2 := hex4(b, i+8); ok2 {
					if dec := utf16.DecodeRune(r, r2); dec != utf8.RuneError {
						r, n = dec, 12
					}
				}
			}
			out = utf8.AppendRune(out, r)
			i += n - 1
		default:
			out = append(out, b[i])
		}
	}
	return out
}

func hex4(b []byte, at int) (rune, bool) {
	if at+4 > len(b) {
		return 0, false
	}
	var r rune
	for _, c := range b[at : at+4] {
		if !isHex(c) {
			return 0, false
		}
		r = r<<4 | rune(unhex(c))
	}
	return r, true
}

func isB64(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '-' || c == '_'
}

// base64Runs decodes every run of base64 characters at all three alignments
// (and both alphabets) and joins the results with NUL bytes so that a search
// cannot match across two runs. Line breaks inside a run are skipped.
func base64Runs(b []byte) []byte {
	var out []byte
	i := 0
	for i < len(b) {
		if !isB64(b[i]) {
			i++
			continue
		}
		var run []byte
		j := i
		for j < len(b) {
			c := b[j]
			if isB64(c) {
				run = append(run, c)
				j++
			} else if (c == '\r' || c == '\n') && j+1 < len(b) && (isB64(b[j+1]) || b[j+1] == '\r' || b[j+1] == '\n') {
				j++
			} else {
				break
			}
		}
		i = j
		if len(run) < 12 {
			continue
		}
		std := strings.NewReplacer("-", "+", "_", "/").Replace(string(run))
		for k := range 4 {
			if k >= len(std) {
				break
			}
			s := std[k:]
			if len(s)%4 == 1 {
				s = s[:len(s)-1]
			}
			dec, err := base64.RawStdEncoding.DecodeString(s)
			if err != nil || len(dec) == 0 {
				// tolerate a bad tail: decode the longest whole-quad prefix
				s = s[:len(s)-len(s)%4]
				if dec, err = base64.RawStdEncoding.DecodeString(s); err != nil || len(dec) == 0 {
					continue
				}
			}
			out = append(out, dec...)
			out = append(out, 0)
		}
	}
	return out
}

// hexRuns decodes runs of at least 16 hex digits.
func hexRuns(b []byte) []byte {
	var out []byte
	for i := 0; i < len(b); {
		if !isHex(b[i]) {
			i++
			continue
		}
		j := i
		for j < len(b) && isHex(b[j]) {
			j++
		}
		if j-i >= 16 {
			run := b[i : j-(j-i)%2]
			dec := make([]byte, hex.DecodedLen(len(run)))
			n, _ := hex.Decode(dec, run)
			out = append(out, dec[:n]...)
			out = append(out, 0)
		}
		i = j
	}
	return out
}

// contentKeys are the JSON keys whose string values carry streamed text.
var contentKeys = map[string]bool{
	"content": true, "text": true, "delta": true, "partial_json": true, "arguments": true,
	"response": true, "thinking": true, "output_text": true,
}

// sseText concatenates the text carried by the frames of a streamed body (SSE
// "data:" lines or NDJSON lines) so that a value split over many deltas can be
// found. It returns nil when the body has no such frames.
func sseText(b []byte) []byte {
	var out []byte
	frames := 0
	for _, line := range bytes.Split(b, []byte("\n")) {
		line = bytes.TrimSpace(line)
		line = bytes.TrimPrefix(line, []byte("data:"))
		line = bytes.TrimSpace(line)
		if len(line) < 2 || line[0] != '{' {
			continue
		}
		var v any
		if err := json.Unmarshal(line, &v); err != nil {
			continue
		}
		frames++
		collect(v, &out)
	}
	if frames < 2 {
		return nil
	}
	return out
}

// collect appends the string values stored under content keys, in key order.
// Identifiers, model names and event types between the deltas are skipped.
func collect(v any, out *[]byte) {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sortStrings(keys)
		for _, k := range keys {
			if s, ok := x[k].(string); ok {
				if contentKeys[k] {
					*out = append(*out, s...)
				}
				continue
			}
			collect(x[k], out)
		}
	case []any:
		for _, it := range x {
			collect(it, out)
		}
	}
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// variants lists the byte forms a needle may take inside a view.
type variant struct {
	label string
	data  []byte
}

func asciiLower(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out
}

func utf16Bytes(s string, bigEndian bool) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, 0, len(u)*2)
	for _, c := range u {
		if bigEndian {
			out = append(out, byte(c>>8), byte(c))
		} else {
			out = append(out, byte(c), byte(c>>8))
		}
	}
	return out
}

// b64Variants returns the needle encoded at the three byte alignments, without
// the characters that depend on neighbouring bytes, in both alphabets.
func b64Variants(n []byte) []variant {
	var out []variant
	for pad := range 3 {
		buf := append(make([]byte, pad), n...)
		enc := base64.StdEncoding.EncodeToString(buf)
		enc = strings.TrimRight(enc, "=")
		lead := []int{0, 2, 3}[pad]
		trail := []int{0, 2, 1}[len(buf)%3]
		if len(enc) <= lead+trail {
			continue
		}
		core := enc[lead : len(enc)-trail]
		if len(core) < 8 {
			continue
		}
		out = append(out, variant{"b64@" + string(rune('0'+pad)), []byte(core)})
		url := strings.NewReplacer("+", "-", "/", "_").Replace(core)
		if url != core {
			out = append(out, variant{"b64url@" + string(rune('0'+pad)), []byte(url)})
		}
	}
	return out
}

func stripAlnum(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z':
			out = append(out, c)
		case c >= 'A' && c <= 'Z':
			out = append(out, c+'a'-'A')
		}
	}
	return out
}

// needle is a value that must not appear.
type needle struct {
	label  string
	value  []byte
	binary bool // a whole file: only exact forms are searched
}

// shortNumber is a value of at most eight digits, such as an amount. The same
// digits turn up by chance inside digests, identifiers and fractions.
func (n needle) shortNumber() bool {
	if n.binary || len(n.value) > 8 {
		return false
	}
	for _, c := range n.value {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// contains reports whether a view holds the value itself. A short number has
// to stand for itself: digits inside a longer number or inside a hexadecimal
// token of twelve characters or more are something else.
func (n needle) contains(data, value []byte) bool {
	if !n.shortNumber() {
		return bytes.Contains(data, value)
	}
	for at := 0; ; {
		i := bytes.Index(data[at:], value)
		if i < 0 {
			return false
		}
		from, to := at+i, at+i+len(value)
		at = from + 1
		if from > 0 && isDigit(data[from-1]) || to < len(data) && isDigit(data[to]) {
			continue
		}
		letters := false
		for from > 0 && isHex(data[from-1]) {
			from--
			letters = letters || !isDigit(data[from])
		}
		for to < len(data) && isHex(data[to]) {
			letters = letters || !isDigit(data[to])
			to++
		}
		if to-from >= 12 && letters {
			continue
		}
		return true
	}
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isAlnum(c byte) bool { return isDigit(c) || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

func digitsOnly(b []byte) bool {
	return !bytes.ContainsFunc(b, func(r rune) bool { return r < '0' || r > '9' })
}

// longNumber is how many digits no text holds by chance.
const longNumber = 12

// respelled reports whether a text holds a number with other separators than the
// value has, or with none. The number stands for itself: no letter or digit
// touches it, and it is no fraction of another number. What people put between
// the digits of a number is a space, a dash, a slash, a dot or an underscore, and
// a line may break there. In a date they put it wherever the value has a
// separator, or nowhere.
func (n needle) respelled(data, digits []byte) bool {
	gap := make([]bool, len(digits)+1) // a separator may stand before this digit
	for i, at := 0, 0; i < len(n.value); i++ {
		if isDigit(n.value[i]) {
			at++
		} else {
			gap[at] = true
		}
	}
	groups := 0
	for i := range gap {
		if gap[i] {
			groups++
		}
	}
	free := len(digits) > 8
	for from := 0; from < len(data); from++ {
		i := bytes.IndexByte(data[from:], digits[0])
		if i < 0 {
			return false
		}
		from += i
		if from > 0 && isAlnum(data[from-1]) || from > 1 && data[from-1] == '.' && isDigit(data[from-2]) {
			continue
		}
		at, d, parted := from+1, 1, 0
		for d < len(digits) {
			skip := at
			for skip < len(data) && skip-at < 3 && bytes.IndexByte([]byte(" -/._\r\n"), data[skip]) >= 0 {
				skip++
			}
			if skip > at && !gap[d] && !free || skip >= len(data) || data[skip] != digits[d] {
				break
			}
			if skip > at {
				parted++
			}
			at, d = skip+1, d+1
		}
		if d == len(digits) && (free || parted == 0 || parted == groups) && (at == len(data) || !isAlnum(data[at])) {
			return true
		}
	}
	return false
}

// haystack is what one item shows, with the forms that every needle asks for.
// They are made once: a search asks for thousands of values.
type haystack struct {
	views []view
	low   []view // letters in lower case
	bare  []view // letters and digits only
}

func (h *haystack) lowered() []view {
	if h.low == nil {
		for _, v := range h.views {
			h.low = append(h.low, view{label: v.label, data: asciiLower(v.data)})
		}
	}
	return h.low
}

// grams remembers which groups of six bytes occur in a text. A text that lacks
// one group of a value does not hold the value, which settles nearly every
// question without reading the text again. Shorter groups would all occur in a
// text with many numbers.
type grams struct {
	set   []uint64
	shift uint
}

const gram = 6

func gramsOf(b []byte) *grams {
	bits := uint(16)
	for bits < 26 && 1<<bits < 8*len(b) {
		bits++
	}
	g := &grams{set: make([]uint64, 1<<(bits-6)), shift: 64 - bits}
	for i := 0; i+gram <= len(b); i++ {
		at := g.at(b[i:])
		g.set[at>>6] |= 1 << (at & 63)
	}
	return g
}

func (g *grams) at(b []byte) uint64 {
	x := uint64(binary.LittleEndian.Uint32(b)) | uint64(binary.LittleEndian.Uint16(b[4:]))<<32
	return x * 0x9E3779B97F4A7C15 >> g.shift
}

func (g *grams) mayHold(value []byte) bool {
	for i := 0; i+gram <= len(value); i++ {
		if at := g.at(value[i:]); g.set[at>>6]&(1<<(at&63)) == 0 {
			return false
		}
	}
	return true
}

// mayHold is false when the view certainly does not hold the value.
func (v *view) mayHold(value []byte) bool {
	if v.index == nil {
		v.index = gramsOf(v.data)
	}
	return v.index.mayHold(value)
}

func (v *view) holds(value []byte) bool { return v.mayHold(value) && bytes.Contains(v.data, value) }

func (h *haystack) stripped() []view {
	if h.bare == nil {
		for _, v := range h.views {
			h.bare = append(h.bare, view{label: v.label, data: stripAlnum(v.data)})
		}
	}
	return h.bare
}

// find searches the views for the needle in every form. It returns how it was
// found, or "".
func (n needle) find(h *haystack) string {
	var variants []variant
	variants = append(variants, variant{"utf8", n.value})
	if !n.binary {
		s := string(n.value)
		variants = append(variants,
			variant{"utf16le", utf16Bytes(s, false)}, variant{"utf16be", utf16Bytes(s, true)})
	}
	variants = append(variants, b64Variants(n.value)...)
	for i := range h.views {
		v := &h.views[i]
		for _, p := range variants {
			if len(p.data) == 0 {
				continue
			}
			if p.label == "utf8" && v.mayHold(p.data) && n.contains(v.data, p.data) || p.label != "utf8" && v.holds(p.data) {
				return v.label + "/" + p.label
			}
		}
	}
	if n.binary {
		return ""
	}
	ln := asciiLower(n.value)
	u := utf16Bytes(string(ln), false)
	low := h.lowered()
	for i := range low {
		v := &low[i]
		if v.mayHold(ln) && n.contains(v.data, ln) {
			return v.label + "/case-insensitive"
		}
		if v.holds(u) {
			return v.label + "/utf16le-case-insensitive"
		}
	}
	// Formatting changes (spaces, dashes, line breaks inside a number or an
	// identifier) do not hide a value either.
	sn := stripAlnum(n.value)
	if len(sn) >= 8 {
		bare := h.stripped()
		for i := range bare {
			// Without its separators, a date is eight digits in a row. Texts with
			// many numbers hold any eight digits by chance once every separator is
			// gone, so a short number is looked for in the text as it stands.
			if bare[i].holds(sn) && (len(sn) >= longNumber || !digitsOnly(sn) || n.respelled(h.views[i].data, sn)) {
				return bare[i].label + "/formatting-stripped"
			}
		}
	}
	return ""
}
