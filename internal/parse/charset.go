package parse

import (
	"bytes"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/ianaindex"
	"golang.org/x/text/encoding/japanese"
	"golang.org/x/text/encoding/korean"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"
	xunicode "golang.org/x/text/encoding/unicode"
	"golang.org/x/text/transform"
)

// charsetInfo is the outcome of charset detection.
type charsetInfo struct {
	name     string            // canonical lower case name recorded in Properties
	enc      encoding.Encoding // nil for UTF-8
	skip     int               // BOM bytes to drop
	evidence string            // bom, declared, valid_utf8, statistical
	binary   bool              // not text in any supported encoding
}

var declaredCharset = regexp.MustCompile(`(?i)(?:charset|encoding)\s*=\s*["']?\s*([a-z0-9_:.\-]{2,40})`)

// detectCharset decides how to decode text from the first bytes of a stream.
// Evidence order: byte order mark, UTF-16 byte pattern, a charset declared in
// the content, valid UTF-8, then script statistics for legacy encodings.
func detectCharset(head []byte) charsetInfo {
	switch {
	case bytes.HasPrefix(head, []byte{0xEF, 0xBB, 0xBF}):
		return charsetInfo{name: "utf-8", skip: 3, evidence: "bom"}
	case bytes.HasPrefix(head, []byte{0xFF, 0xFE}) && !bytes.HasPrefix(head, []byte{0xFF, 0xFE, 0, 0}):
		return charsetInfo{name: "utf-16le", enc: xunicode.UTF16(xunicode.LittleEndian, xunicode.UseBOM), evidence: "bom"}
	case bytes.HasPrefix(head, []byte{0xFE, 0xFF}):
		return charsetInfo{name: "utf-16be", enc: xunicode.UTF16(xunicode.BigEndian, xunicode.UseBOM), evidence: "bom"}
	}
	if ci, ok := utf16Pattern(head); ok {
		return ci
	}
	if bytes.IndexByte(head, 0) >= 0 {
		return charsetInfo{binary: true}
	}
	scan := head
	if len(scan) > 4096 {
		scan = scan[:4096]
	}
	if m := declaredCharset.FindSubmatch(scan); m != nil {
		label := strings.ToLower(string(m[1]))
		if ci, ok := declaredInfo(label, head); ok {
			return ci
		}
	}
	trim := head
	for i := 0; i < 3 && len(trim) > 0 && !utf8.Valid(trim); i++ { // a truncated final rune is not an error
		trim = trim[:len(trim)-1]
	}
	if utf8.Valid(trim) {
		if looksBinary(trim) {
			return charsetInfo{binary: true}
		}
		return charsetInfo{name: "utf-8", evidence: "valid_utf8"}
	}
	if ci, ok := statisticalCharset(head); ok {
		return ci
	}
	if looksBinary(head) {
		return charsetInfo{binary: true}
	}
	return charsetInfo{name: "windows-1252", enc: charmap.Windows1252, evidence: "statistical"}
}

func utf16Pattern(head []byte) (charsetInfo, bool) {
	n := min(len(head), 4096) &^ 1
	if n < 4 {
		return charsetInfo{}, false
	}
	var even, odd int
	for i := 0; i < n; i += 2 {
		if head[i] == 0 {
			even++
		}
		if head[i+1] == 0 {
			odd++
		}
	}
	pairs := n / 2
	switch {
	case odd*10 > pairs*3 && even*20 < pairs:
		return charsetInfo{name: "utf-16le", enc: xunicode.UTF16(xunicode.LittleEndian, xunicode.IgnoreBOM), evidence: "byte_pattern"}, true
	case even*10 > pairs*3 && odd*20 < pairs:
		return charsetInfo{name: "utf-16be", enc: xunicode.UTF16(xunicode.BigEndian, xunicode.IgnoreBOM), evidence: "byte_pattern"}, true
	}
	return charsetInfo{}, false
}

func declaredInfo(label string, head []byte) (charsetInfo, bool) {
	switch label {
	case "utf-8", "utf8":
		if utf8.Valid(head[:len(head)-min(len(head), 3)]) {
			return charsetInfo{name: "utf-8", evidence: "declared"}, true
		}
		return charsetInfo{}, false
	case "us-ascii", "ascii":
		return charsetInfo{}, false // verified by the UTF-8 branch
	}
	enc, err := ianaindex.IANA.Encoding(label)
	if err != nil || enc == nil {
		return charsetInfo{}, false
	}
	name, err := ianaindex.MIME.Name(enc)
	if err != nil || name == "" {
		name = label
	}
	// A declaration that does not decode is not evidence.
	dec := enc.NewDecoder()
	out, _, err := transform.Bytes(dec, head[:len(head)-min(len(head), 3)])
	if err != nil || bytes.Contains(out, []byte("�")) {
		return charsetInfo{}, false
	}
	return charsetInfo{name: strings.ToLower(name), enc: enc, evidence: "declared"}, true
}

// looksBinary reports content with many control characters.
func looksBinary(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	ctrl := 0
	for _, c := range b {
		if c < 0x20 && c != '\n' && c != '\r' && c != '\t' && c != '\f' && c != 0x1b {
			ctrl++
		}
	}
	return ctrl*20 > len(b) // more than 5%
}

type candidate struct {
	name string
	enc  encoding.Encoding
}

var cjkCandidates = []candidate{
	{"shift_jis", japanese.ShiftJIS},
	{"euc-jp", japanese.EUCJP},
	{"euc-kr", korean.EUCKR},
	{"gb18030", simplifiedchinese.GB18030},
	{"big5", traditionalchinese.Big5},
}

const simplifiedCommon = "的一是不了人我在有他这中大来上个国们说时要就出会可也你对生能而子那得于着下自之年过发后作里"
const traditionalCommon = "的一是不了人我在有他這中大來上個國們說時要就出會可也你對生能而子那得於著下自之年過發後作裡"
const kanaCommon = "のはをにがとでてしいまするなこれもからですたあるりさせっんよおくきかうつ"
const hangulCommon = "이가는을를에의하다고그서도로으사자리한지시기대어나아인과오제정수전"

// statisticalCharset picks a legacy encoding for bytes that are not UTF-8.
func statisticalCharset(head []byte) (charsetInfo, bool) {
	var high, letters int
	for _, c := range head {
		if c >= 0x80 {
			high++
		}
		if c > 0x20 {
			letters++
		}
	}
	if high == 0 {
		return charsetInfo{}, false
	}
	body := head
	if len(body) > 16384 {
		body = body[:16384]
	}
	if utf8Damaged(body) {
		return charsetInfo{name: "utf-8", evidence: "valid_utf8_with_errors"}, true
	}
	// Multi-byte encodings: the text must decode without error and show the
	// scripts that the encoding exists for.
	best, bestScore := candidate{}, 0
	for _, c := range cjkCandidates {
		out, ok := decodeStrict(c.enc, body)
		if !ok {
			continue
		}
		score := scriptScore(c.name, out)
		if score > bestScore {
			best, bestScore = c, score
		}
	}
	if bestScore > 0 {
		return charsetInfo{name: best.name, enc: best.enc, evidence: "statistical"}, true
	}
	// Cyrillic text is mostly high bytes; Latin text with accents is not.
	if high*10 >= letters*4 {
		var up, low int // bands 0xC0-0xDF and 0xE0-0xFF
		for _, c := range body {
			switch {
			case c >= 0xE0:
				low++
			case c >= 0xC0:
				up++
			}
		}
		if low >= up {
			return charsetInfo{name: "windows-1251", enc: charmap.Windows1251, evidence: "statistical"}, true
		}
		return charsetInfo{name: "koi8-r", enc: charmap.KOI8R, evidence: "statistical"}, true
	}
	return charsetInfo{}, false
}

// utf8Damaged reports text that is UTF-8 with a few bad bytes: valid
// multi-byte sequences clearly outnumber the invalid bytes.
func utf8Damaged(b []byte) bool {
	multi, bad := 0, 0
	for i := 0; i < len(b); {
		if b[i] < 0x80 {
			i++
			continue
		}
		r, w := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && w <= 1 {
			bad++
			i++
			continue
		}
		multi++
		i += w
	}
	return multi >= 4 && multi >= bad*4
}

func decodeStrict(enc encoding.Encoding, b []byte) (string, bool) {
	// Drop up to 3 bytes so that a split final character is not an error.
	for trim := 0; trim <= 3 && trim < len(b); trim++ {
		out, _, err := transform.Bytes(enc.NewDecoder(), b[:len(b)-trim])
		if err == nil && !bytes.Contains(out, []byte("\uFFFD")) {
			return string(out), true
		}
	}
	return "", false
}

// scriptScore rates how plausible decoded text is for an encoding. Frequent
// words of the language weigh most, because wrong decodings of valid byte
// sequences still produce letters of the right script by chance.
func scriptScore(name, s string) int {
	var kana, hangul, han, simp, trad, kanaHits, hangulHits int
	for _, c := range s {
		switch {
		case c >= 0x3040 && c <= 0x30FF:
			kana++
			if strings.ContainsRune(kanaCommon, c) {
				kanaHits++
			}
		case c >= 0xAC00 && c <= 0xD7A3:
			hangul++
			if strings.ContainsRune(hangulCommon, c) {
				hangulHits++
			}
		case c >= 0x4E00 && c <= 0x9FFF:
			han++
			if strings.ContainsRune(simplifiedCommon, c) {
				simp++
			}
			if strings.ContainsRune(traditionalCommon, c) {
				trad++
			}
		}
	}
	switch name {
	case "shift_jis":
		return kanaHits*100 + kana*3 + han + 1
	case "euc-jp":
		return kanaHits*100 + kana*3 + han
	case "euc-kr":
		return hangulHits*100 + hangul
	case "gb18030":
		if kana > 0 || hangul > 0 {
			return 0
		}
		return simp*100 + han
	case "big5":
		if kana > 0 || hangul > 0 {
			return 0
		}
		return trad*100 + han - 1
	}
	return 0
}

// textReader decodes a byte stream to UTF-8 and notes undecodable bytes.
type textReader struct {
	rd    io.Reader
	bad   bool
	tail  [2]byte
	ntail int
}

func (t *textReader) Read(p []byte) (int, error) {
	n, err := t.rd.Read(p)
	if n > 0 && !t.bad {
		chunk := p[:n]
		if bytes.Contains(chunk, replacementRune) {
			t.bad = true
		} else if t.ntail > 0 {
			joined := append(t.tail[:t.ntail:t.ntail], chunk[:min(len(chunk), 2)]...)
			if bytes.Contains(joined, replacementRune) {
				t.bad = true
			}
		}
		t.ntail = copy(t.tail[:], chunk[max(0, n-2):])
	}
	return n, err
}

var replacementRune = []byte("�")

// newTextReader returns a UTF-8 reader for rd. The reader that is wrapped
// must start at the first byte of the content, BOM included.
func newTextReader(rd io.Reader, ci charsetInfo) *textReader {
	if ci.skip > 0 {
		_, _ = io.CopyN(io.Discard, rd, int64(ci.skip))
	}
	if ci.enc != nil {
		rd = transform.NewReader(rd, ci.enc.NewDecoder())
	}
	return &textReader{rd: rd}
}
