package parse

import (
	"bytes"
	"io"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/htmlindex"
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
	unsure   bool              // text, but letters outside ASCII may be wrong
}

// encodingFor finds the encoding for a label as mail, web pages and files use
// it. Labels that name no encoding this program can read return nil.
func encodingFor(label string) encoding.Encoding {
	label = strings.ToLower(strings.TrimSpace(label))
	switch label {
	case "iso-8859-1", "latin1", "us-ascii", "ascii", "ansi_x3.4-1968":
		return charmap.Windows1252 // what writers of these labels send
	}
	if e, err := ianaindex.IANA.Encoding(label); err == nil && e != nil {
		return e
	}
	if e, err := htmlindex.Get(label); err == nil && e != encoding.Replacement {
		return e
	}
	return nil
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
	for i := 0; i < 3 && len(head) >= 4096 && !utf8.Valid(trim); i++ { // the end of the head may cut a letter in two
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
	return charsetInfo{binary: true}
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
	// Small numbers of two bytes have the same zeros. As text they would hold
	// control characters.
	odds := 0
	for i := 0; i < n; i += 2 {
		if c := head[i] | head[i+1]; (head[i] == 0 || head[i+1] == 0) && (c < 0x20 && c != '\n' && c != '\r' && c != '\t' || c >= 0x7f && c < 0xa0) {
			odds++
		}
	}
	if odds*20 > pairs {
		return charsetInfo{}, false
	}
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
	enc := encodingFor(label)
	if enc == nil {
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

// statisticalCharset picks a legacy encoding for bytes that are not UTF-8. A
// candidate has to explain the bytes outside ASCII: as letters that its
// languages use, in places where words have them. When none does, the content
// is binary, or, if it is ASCII but for a few bytes, text whose other letters
// are not known. ok is false for binary content.
func statisticalCharset(head []byte) (charsetInfo, bool) {
	body := head[:min(len(head), 16384)]
	if utf8Damaged(body) {
		return charsetInfo{name: "utf-8", evidence: "valid_utf8_with_errors"}, true
	}
	high, ctrl := 0, 0
	for _, c := range body {
		switch {
		case c >= 0x80:
			high++
		case c < 0x20 && !bytes.ContainsRune([]byte("\t\n\v\f\r\x1a\x1b"), rune(c)) || c == 0x7f:
			ctrl++
		}
	}
	// No legacy encoding uses the other control characters. One in a hundred
	// is forgiven, for texts that went through old programs.
	if ctrl*100 > len(body) {
		return charsetInfo{}, false
	}
	latin, share := latinCharset(body)
	if share >= 75 {
		return charsetInfo{name: latin.name, enc: latin.enc, evidence: "statistical"}, true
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
	if c, share := alphabetCharset(body, high); share >= 45 {
		return charsetInfo{name: c.name, enc: c.enc, evidence: "statistical"}, true
	}
	if high*10 > len(body) && high > 2 {
		return charsetInfo{}, false
	}
	return charsetInfo{name: "windows-1252", enc: charmap.Windows1252, evidence: "statistical", unsure: true}, true
}

type alphabet struct {
	name    string
	enc     *charmap.Charmap
	letters string // the letters outside ASCII that its languages use
}

// latinAlphabets are tried in this order; a later one must explain more bytes
// than an earlier one. The first two agree on everything but six letters.
var latinAlphabets = []alphabet{
	{"windows-1252", charmap.Windows1252, "äöüÄÖÜßéèêëÉÈÊàâÀÂçÇîïôûùœŒñÑáíóúÁÍÓÚìòãõåÅæÆøØ"},
	{"windows-1254", charmap.Windows1254, "ğışĞİŞçÇöÖüÜâîû"},
	{"windows-1250", charmap.Windows1250, "ąćęłńóśźżĄĆĘŁŃÓŚŹŻáčďéěíňřšťúůýžÁČĎÉĚÍŇŘŠŤÚŮÝŽäöüßÄÖÜőűŐŰôľŕăâîşţ"},
	{"iso-8859-2", charmap.ISO8859_2, "ąćęłńóśźżĄĆĘŁŃÓŚŹŻáčďéěíňřšťúůýžÁČĎÉĚÍŇŘŠŤÚŮÝŽäöüßÄÖÜőűŐŰôľŕăâîşţ"},
	{"ibm850", charmap.CodePage850, "äöüÄÖÜßéèêëÉÈÊàâçÇîïôûùñÑáíóúåÅæÆøØ"},
	{"macintosh", charmap.Macintosh, "äöüÄÖÜßéèêëÉÈÊàâçÇîïôûùœŒñÑáíóúåÅæÆøØ"},
}

// alphabets are the encodings of other scripts with the letters that make up
// most of a text in them.
var alphabets = []alphabet{
	{"windows-1251", charmap.Windows1251, "оеаинтсрвлкмдпу"},
	{"koi8-r", charmap.KOI8R, "оеаинтсрвлкмдпу"},
	{"ibm866", charmap.CodePage866, "оеаинтсрвлкмдпу"},
	{"windows-1253", charmap.Windows1253, "αοιετσνηυρπκλς"},
	{"windows-1255", charmap.Windows1255, "יוהלאתבמרשנ"},
	{"windows-1256", charmap.Windows1256, "اليمنتروةبعد"},
}

// latinCharset returns the Latin encoding that explains most of the bytes
// outside ASCII, and how many of a hundred it explains. A byte is explained
// when it is a letter of the alphabet next to an ASCII letter, and not a
// capital in the middle of a word. Other scripts have words that are made of
// such bytes alone. Dashes, quotation marks and signs count neither way where
// they can stand, and against the encoding inside a word.
func latinCharset(b []byte) (best alphabet, share int) {
	plain := func(i int) bool {
		return i >= 0 && i < len(b) && (b[i] >= 'a' && b[i] <= 'z' || b[i] >= 'A' && b[i] <= 'Z')
	}
	small := func(i int) bool { return i >= 0 && b[i] >= 'a' && b[i] <= 'z' }
	for _, a := range latinAlphabets {
		letters, signs, wrong := 0, 0, 0
		for i, c := range b {
			if c < 0x80 {
				continue
			}
			r := a.enc.DecodeByte(c)
			switch {
			case strings.ContainsRune(a.letters, r) && (plain(i-1) || plain(i+1)) && (!unicode.IsUpper(r) || !small(i-1)):
				letters++
			case strings.ContainsRune("€‚„…‰‹›‘’“”•–—™«»°§£¥©®´·¿¡²³ºª¼½¾×µ±÷¢¬¦\u00a0", r) && signFits(r, plain(i-1), plain(i+1)):
				signs++
			default:
				wrong++
			}
		}
		if letters == 0 && (signs == 0 || signs > 2+len(b)/20) || signs > 2+letters+len(b)/20 {
			continue
		}
		if s := 100 - 100*wrong/(letters+signs+wrong); s > share {
			best, share = a, s
		}
	}
	return best, share
}

// signFits reports whether a sign can stand between what is before and after
// it: an apostrophe can be in a word, a quotation mark can open one, and most
// signs can only follow one.
func signFits(r rune, before, after bool) bool {
	switch {
	case !after:
		return true
	case before:
		return strings.ContainsRune("’‘´–—·\u00a0", r)
	}
	return strings.ContainsRune("“„«‹‘’´¿¡–—·µ©®\u00a0", r)
}

func alphabetCharset(b []byte, high int) (best alphabet, share int) {
	if high == 0 {
		return best, 0
	}
	for _, a := range alphabets {
		n := 0
		for _, c := range b {
			if c >= 0x80 && strings.ContainsRune(a.letters, a.enc.DecodeByte(c)) {
				n++
			}
		}
		if s := 100 * n / high; s > share {
			best, share = a, s
		}
	}
	return best, share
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
