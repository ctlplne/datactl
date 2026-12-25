package parse

import (
	"encoding/csv"
	"encoding/json"
	"path"
	"regexp"
	"strings"
)

// format identifies how a stream is parsed. Content decides; the name is
// only a hint for text formats whose content is ambiguous.
type format string

const (
	fmtUnknown  format = ""
	fmtText     format = "text"
	fmtMarkdown format = "markdown"
	fmtCSV      format = "csv"
	fmtJSON     format = "json"
	fmtNDJSON   format = "ndjson"
	fmtXML      format = "xml"
	fmtHTML     format = "html"
	fmtYAML     format = "yaml"
	fmtKV       format = "keyvalue" // ini, toml, env, properties
	fmtRTF      format = "rtf"
	fmtCode     format = "code"
	fmtEML      format = "eml"
	fmtMBOX     format = "mbox"
	fmtPDF      format = "pdf"
	fmtZip      format = "zip"
	fmtOLE      format = "ole"
	fmtGzip     format = "gzip"
	fmtBzip2    format = "bzip2"
	fmtXz       format = "xz"
	fmtZstd     format = "zstd"
	fmt7z       format = "7z"
	fmtTar      format = "tar"
	fmtParquet  format = "parquet"
	fmtAvro     format = "avro"
	fmtORC      format = "orc"
	fmtImage    format = "image"
	fmtAudio    format = "audio"
	fmtVideo    format = "video"
	fmtBinary   format = "binary"
	fmtSealed   format = "sealed"        // needs a key as a whole
	fmtEnvelope format = "envelope"      // signed or encrypted, RFC 5652
	fmtPEM      format = "envelope-text" // the same, written as text
)

// detected is the result of format detection.
type detected struct {
	f       format
	media   string
	delim   rune   // csv
	lang    string // code or kv flavour
	charset charsetInfo
}

// headSize is how much of a stream detection looks at.
const headSize = 64 << 10

var extLang = map[string]string{
	".go": "go", ".py": "python", ".js": "javascript", ".mjs": "javascript", ".ts": "typescript", ".tsx": "typescript",
	".jsx": "javascript", ".java": "java", ".kt": "kotlin", ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp",
	".hpp": "cpp", ".cs": "csharp", ".rb": "ruby", ".php": "php", ".rs": "rust", ".swift": "swift", ".sh": "shell",
	".bash": "shell", ".zsh": "shell", ".ps1": "powershell", ".sql": "sql", ".pl": "perl", ".lua": "lua",
	".scala": "scala", ".r": "r", ".m": "objective-c", ".dart": "dart", ".vb": "vb", ".bat": "batch",
	".css": "css", ".scss": "scss", ".tf": "terraform", ".gradle": "gradle", ".groovy": "groovy",
	".dockerfile": "dockerfile", ".vue": "vue", ".ex": "elixir", ".exs": "elixir", ".erl": "erlang", ".hs": "haskell",
}

var shebang = regexp.MustCompile(`^#!\s*(?:/usr/bin/env\s+)?(?:\S*/)?(python\d?|node|bash|sh|zsh|ruby|perl|php|lua)\b`)

// detect inspects the head of a stream. size is the stream length when known.
func detect(head []byte, name string) detected {
	ext := strings.ToLower(path.Ext(strings.ReplaceAll(name, "\\", "/")))
	base := strings.ToLower(path.Base(strings.ReplaceAll(name, "\\", "/")))
	if d, ok := detectBinary(head); ok {
		return d
	}
	if media, ok := sealedHead(head); ok {
		return detected{f: fmtSealed, media: media}
	}
	if envelopeHead(head) {
		return detected{f: fmtEnvelope, media: "application/pkcs7-mime"}
	}
	ci := detectCharset(head)
	if ci.binary {
		if len(head) == 0 {
			return detected{f: fmtText, media: "text/plain"}
		}
		return detected{f: fmtBinary, media: "application/octet-stream"}
	}
	d := detected{charset: ci, f: fmtText, media: "text/plain"}
	text := decodeHead(head, ci)
	trimmed := strings.TrimLeft(text, " \t\r\n\ufeff")
	lower := strings.ToLower(trimmed[:min(len(trimmed), 2048)])

	if envelopeText(trimmed) {
		d.f, d.media = fmtPEM, "application/pkcs7-mime"
		return d
	}
	if first, _, _ := strings.Cut(trimmed, "\n"); blockEnd(strings.TrimSpace(first)) != "" || strings.HasPrefix(first, vaultMark) {
		return d // the text reader takes the sealed part out
	}
	switch {
	case strings.HasPrefix(trimmed, `{\rtf`):
		d.f, d.media = fmtRTF, "text/rtf"
		return d
	case strings.HasPrefix(lower, "<!doctype html") || strings.HasPrefix(lower, "<html") || (strings.HasPrefix(lower, "<") && htmlHint(lower, ext)):
		d.f, d.media = fmtHTML, "text/html"
		return d
	case strings.HasPrefix(lower, "<?xml") || (strings.HasPrefix(trimmed, "<") && xmlHint(ext)):
		d.f, d.media = fmtXML, "application/xml"
		if strings.Contains(lower[:min(len(lower), 600)], "<html") {
			d.f, d.media = fmtHTML, "application/xhtml+xml"
		}
		return d
	case strings.HasPrefix(trimmed, "From ") && mboxStart.MatchString(text):
		d.f, d.media = fmtMBOX, "application/mbox"
		return d
	case looksEML(text, ext):
		d.f, d.media = fmtEML, "message/rfc822"
		return d
	}
	if f := sniffJSON(trimmed, ext); f != fmtUnknown {
		d.f = f
		d.media = map[format]string{fmtJSON: "application/json", fmtNDJSON: "application/x-ndjson"}[f]
		return d
	}
	if shb := shebang.FindStringSubmatch(trimmed); shb != nil {
		d.f, d.lang, d.media = fmtCode, shb[1], "text/x-script"
		return d
	}
	if lang, ok := extLang[ext]; ok {
		d.f, d.lang, d.media = fmtCode, lang, "text/x-"+lang
		return d
	}
	if base == "dockerfile" || base == "makefile" {
		d.f, d.lang, d.media = fmtCode, base, "text/x-"+base
		return d
	}
	switch ext {
	case ".md", ".markdown":
		d.f, d.media = fmtMarkdown, "text/markdown"
		return d
	case ".yaml", ".yml":
		d.f, d.media = fmtYAML, "application/yaml"
		return d
	case ".toml":
		d.f, d.lang, d.media = fmtKV, "toml", "application/toml"
		return d
	case ".ini", ".cfg", ".conf", ".cnf":
		d.f, d.lang, d.media = fmtKV, "ini", "text/x-ini"
		return d
	case ".properties":
		d.f, d.lang, d.media = fmtKV, "properties", "text/x-java-properties"
		return d
	case ".env":
		d.f, d.lang, d.media = fmtKV, "env", "text/x-env"
		return d
	}
	if strings.HasPrefix(base, ".env") || strings.HasSuffix(base, ".env") {
		d.f, d.lang, d.media = fmtKV, "env", "text/x-env"
		return d
	}
	if delim, ok := sniffDelimiter(text, ext); ok {
		d.f, d.delim = fmtCSV, delim
		d.media = "text/csv"
		if delim == '\t' {
			d.media = "text/tab-separated-values"
		}
		return d
	}
	if looksYAML(trimmed) {
		d.f, d.media = fmtYAML, "application/yaml"
		return d
	}
	if lang := looksKV(trimmed); lang != "" {
		d.f, d.lang = fmtKV, lang
		d.media = map[string]string{"ini": "text/x-ini", "env": "text/x-env", "properties": "text/x-java-properties"}[lang]
		return d
	}
	return d
}

// decodeHead decodes the head for sniffing. Errors do not matter here.
func decodeHead(head []byte, ci charsetInfo) string {
	b := head[min(ci.skip, len(head)):]
	if ci.enc != nil {
		out := make([]byte, 0, len(b)*2)
		dec := ci.enc.NewDecoder()
		for len(b) > 0 {
			n := min(len(b), 4096)
			part, _ := dec.Bytes(b[:n])
			out = append(out, part...)
			b = b[n:]
			if len(out) > 1<<20 {
				break
			}
		}
		return strings.ToValidUTF8(string(out), "�")
	}
	return strings.ToValidUTF8(string(b), "�")
}

func detectBinary(h []byte) (detected, bool) {
	has := func(off int, s string) bool {
		return len(h) >= off+len(s) && string(h[off:off+len(s)]) == s
	}
	mk := func(f format, media string) (detected, bool) { return detected{f: f, media: media}, true }
	switch {
	case has(0, "%PDF-"):
		return mk(fmtPDF, "application/pdf")
	case has(0, "PK\x03\x04") || has(0, "PK\x05\x06") || has(0, "PK\x07\x08"):
		return mk(fmtZip, "application/zip")
	case has(0, "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"):
		return mk(fmtOLE, "application/x-ole-storage")
	case has(0, "\x1f\x8b"):
		return mk(fmtGzip, "application/gzip")
	case has(0, "BZh") && len(h) > 4 && h[3] >= '1' && h[3] <= '9':
		return mk(fmtBzip2, "application/x-bzip2")
	case has(0, "\xFD7zXZ\x00"):
		return mk(fmtXz, "application/x-xz")
	case has(0, "\x28\xB5\x2F\xFD"):
		return mk(fmtZstd, "application/zstd")
	case has(0, "7z\xBC\xAF\x27\x1C"):
		return mk(fmt7z, "application/x-7z-compressed")
	case has(257, "ustar"):
		return mk(fmtTar, "application/x-tar")
	case has(0, "PAR1"):
		return mk(fmtParquet, "application/vnd.apache.parquet")
	case has(0, "Obj\x01"):
		return mk(fmtAvro, "application/avro")
	case has(0, "ORC") && len(h) > 3 && h[3] < 0x20:
		return mk(fmtORC, "application/x-orc")
	case has(0, "\x89PNG\r\n\x1a\n"):
		return mk(fmtImage, "image/png")
	case has(0, "\xFF\xD8\xFF"):
		return mk(fmtImage, "image/jpeg")
	case has(0, "GIF87a") || has(0, "GIF89a"):
		return mk(fmtImage, "image/gif")
	case has(0, "RIFF") && has(8, "WEBP"):
		return mk(fmtImage, "image/webp")
	case has(0, "RIFF") && has(8, "WAVE"):
		return mk(fmtAudio, "audio/wav")
	case has(0, "II*\x00") || has(0, "MM\x00*"):
		return mk(fmtImage, "image/tiff")
	case has(0, "BM") && len(h) > 14 && h[6] == 0 && h[7] == 0 && h[8] == 0 && h[9] == 0:
		return mk(fmtImage, "image/bmp")
	case has(0, "fLaC"):
		return mk(fmtAudio, "audio/flac")
	case has(0, "OggS"):
		return mk(fmtAudio, "audio/ogg")
	case has(0, "ID3") || (len(h) > 2 && h[0] == 0xFF && (h[1] == 0xFB || h[1] == 0xFA || h[1] == 0xF3 || h[1] == 0xF2 || h[1] == 0xE3 || h[1] == 0xE2)):
		return mk(fmtAudio, "audio/mpeg")
	case has(4, "ftyp"):
		brand := ""
		if len(h) >= 12 {
			brand = string(h[8:12])
		}
		switch brand {
		case "M4A ", "M4B ", "M4P ":
			return mk(fmtAudio, "audio/mp4")
		case "heic", "heix", "mif1", "avif":
			return mk(fmtImage, "image/"+strings.TrimSpace(brand))
		}
		return mk(fmtVideo, "video/mp4")
	case has(0, "\x1A\x45\xDF\xA3"):
		return mk(fmtVideo, "video/webm")
	case has(0, "\x00\x00\x01\xBA") || has(0, "\x00\x00\x01\xB3"):
		return mk(fmtVideo, "video/mpeg")
	}
	return detected{}, false
}

func htmlHint(lower, ext string) bool {
	if ext == ".html" || ext == ".htm" || ext == ".xhtml" {
		return true
	}
	for _, t := range []string{"<head", "<body", "<div", "<p>", "<p ", "<table", "<span", "<a href", "<script", "<style", "<h1", "<ul", "<br", "<form", "<meta", "<title"} {
		if strings.Contains(lower, t) {
			return true
		}
	}
	return false
}

func xmlHint(ext string) bool {
	switch ext {
	case ".xml", ".svg", ".xsd", ".xsl", ".xslt", ".rss", ".atom", ".plist", ".kml", ".gpx", ".config", ".csproj", ".wsdl", ".opf", ".ncx":
		return true
	}
	return false
}

var mboxStart = regexp.MustCompile(`^From \S+(?: +\S+){3,}`)

var mailHeader = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{1,40}:[ \t]`)

func looksEML(text, ext string) bool {
	lines := strings.SplitN(text, "\n", 40)
	n, hasKey := 0, 0
	for i, ln := range lines {
		ln = strings.TrimRight(ln, "\r")
		if ln == "" {
			break
		}
		if ln[0] == ' ' || ln[0] == '\t' {
			continue
		}
		if i == len(lines)-1 && len(lines) == 40 {
			break
		}
		if !mailHeader.MatchString(ln) {
			return false
		}
		n++
		switch strings.ToLower(ln[:strings.IndexByte(ln, ':')]) {
		case "from", "received", "mime-version", "message-id", "return-path", "to", "subject", "date", "content-type":
			hasKey++
		}
	}
	if n >= 2 && hasKey >= 2 {
		return true
	}
	return ext == ".eml" && n >= 1 && hasKey >= 1
}

func sniffJSON(trimmed, ext string) format {
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return fmtUnknown
	}
	next := byte(0)
	for i := 1; i < len(trimmed); i++ {
		if c := trimmed[i]; c != ' ' && c != '\n' && c != '\r' && c != '\t' {
			next = c
			break
		}
	}
	if trimmed[0] == '{' && next != '"' && next != '}' {
		return fmtUnknown
	}
	if trimmed[0] == '[' && !strings.ContainsRune(`{["]-0123456789tfn`, rune(next)) {
		return fmtUnknown
	}
	if trimmed[0] == '[' && !jsonScalarStart(trimmed[1:]) {
		return fmtUnknown // a log line such as "[2025-10-01 12:00:09] INFO ..." or "[node1] up"
	}
	// NDJSON: several complete lines that are each a JSON value.
	if trimmed[0] == '{' {
		lines := strings.Split(trimmed, "\n")
		ok := 0
		for i, ln := range lines {
			ln = strings.TrimSpace(ln)
			if ln == "" {
				continue
			}
			if i == len(lines)-1 && !json.Valid([]byte(ln)) {
				break // head may end mid-line
			}
			if ln[0] != '{' || !json.Valid([]byte(ln)) {
				if ok >= 1 && !strings.ContainsRune(`{}[]",:`, rune(ln[0])) {
					// A log: complete JSON events between lines of plain text.
					// The line reader keeps the plain lines as text.
					return fmtNDJSON
				}
				ok = 0
				break
			}
			ok++
		}
		if ok >= 2 {
			return fmtNDJSON
		}
		if ext == ".ndjson" || ext == ".jsonl" {
			return fmtNDJSON
		}
	}
	return fmtJSON
}

// sniffDelimiter looks for a consistent delimiter across the first records.
func sniffDelimiter(text, ext string) (rune, bool) {
	hint := ext == ".csv" || ext == ".tsv" || ext == ".psv"
	if len(text) < 3 || !strings.ContainsAny(text, ",\t;|") {
		return 0, false
	}
	sample := text
	if len(sample) > 16<<10 {
		sample = sample[:16<<10]
		if i := strings.LastIndexByte(sample, '\n'); i > 0 {
			sample = sample[:i]
		}
	}
	best, bestScore := rune(0), 0
	order := []rune{',', '\t', ';', '|'}
	if ext == ".tsv" {
		order = []rune{'\t', ',', ';', '|'}
	}
	for _, d := range order {
		if !strings.ContainsRune(sample, d) {
			continue
		}
		cr := csv.NewReader(strings.NewReader(sample))
		cr.Comma = d
		cr.FieldsPerRecord = -1
		cr.LazyQuotes = true
		counts := map[int]int{}
		rows := 0
		for rows < 30 {
			rec, err := cr.Read()
			if err != nil {
				break
			}
			rows++
			counts[len(rec)]++
		}
		if rows == 0 {
			continue
		}
		modal, modalN := 0, 0
		for k, v := range counts {
			if v > modalN || (v == modalN && k > modal) {
				modal, modalN = k, v
			}
		}
		if modal < 2 {
			continue
		}
		consistent := modalN*100/rows >= 80 || (hint && modalN*2 >= rows)
		if !consistent || (!hint && (rows < 2 || modalN < 2)) {
			continue
		}
		if !hint && modalN*100/rows < 90 && rows < 4 {
			continue
		}
		score := modal * modalN
		if score > bestScore {
			best, bestScore = d, score
		}
	}
	if bestScore == 0 {
		return 0, false
	}
	if !hint && best == ',' && prosey(sample) {
		return 0, false
	}
	return best, true
}

// prosey rejects free text whose commas are punctuation: fields would be
// long sentences instead of short values.
func prosey(sample string) bool {
	lines := strings.Split(sample, "\n")
	long := 0
	for _, ln := range lines {
		if len(ln) > 160 {
			long++
		}
	}
	return len(lines) > 0 && long*2 > len(lines)
}

var yamlLine = regexp.MustCompile(`^\s*(?:- )?[\w.\-"']+\s*:(?:\s|$)`)

func looksYAML(trimmed string) bool {
	if strings.HasPrefix(trimmed, "---") {
		return true
	}
	lines := strings.Split(trimmed[:min(len(trimmed), 4096)], "\n")
	match, total := 0, 0
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if t == "" || t[0] == '#' {
			continue
		}
		total++
		if yamlLine.MatchString(ln) {
			match++
		}
	}
	return total >= 3 && match*10 >= total*8
}

var (
	iniSection = regexp.MustCompile(`^\s*\[[^\]\[]{1,80}\]\s*$`)
	kvLine     = regexp.MustCompile(`^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_.\-]*\s*[=:]\s*\S?`)
	envLine    = regexp.MustCompile(`^\s*(?:export\s+)?[A-Z_][A-Z0-9_]*=`)
)

func looksKV(trimmed string) string {
	lines := strings.Split(trimmed[:min(len(trimmed), 4096)], "\n")
	var sections, kv, env, total int
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if t == "" || t[0] == '#' || t[0] == ';' {
			continue
		}
		total++
		switch {
		case iniSection.MatchString(ln):
			sections++
		case strings.Contains(ln, "=") && kvLine.MatchString(ln):
			kv++
			if envLine.MatchString(ln) {
				env++
			}
		}
	}
	if total < 2 || (sections+kv)*10 < total*8 {
		return ""
	}
	if sections > 0 && kv > 0 {
		return "ini"
	}
	if env >= 2 && env == kv {
		return "env"
	}
	if kv >= 3 && sections == 0 {
		return "properties"
	}
	return ""
}

// jsonScalarStart reports whether the text after an opening bracket can begin a
// JSON array: for a number or a literal it must be followed by a comma or the
// closing bracket, which a log timestamp or a "[test]" tag never is.
func jsonScalarStart(rest string) bool {
	rest = strings.TrimLeft(rest, " \t\r\n")
	if rest == "" {
		return true
	}
	i := 0
	switch c := rest[0]; {
	case c == '-' || c >= '0' && c <= '9':
		for i < len(rest) && strings.IndexByte("-+.eE0123456789", rest[i]) >= 0 {
			i++
		}
	case c == 't' || c == 'f' || c == 'n':
		for i < len(rest) && rest[i] >= 'a' && rest[i] <= 'z' {
			i++
		}
		if w := rest[:i]; w != "true" && w != "false" && w != "null" {
			return false
		}
	default:
		return true
	}
	if i >= len(rest) {
		return true // the head ends inside the value
	}
	for ; i < len(rest) && (rest[i] == ' ' || rest[i] == '\t' || rest[i] == '\r' || rest[i] == '\n'); i++ {
	}
	return i >= len(rest) || rest[i] == ',' || rest[i] == ']'
}
