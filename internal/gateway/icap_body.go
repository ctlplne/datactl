package gateway

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/url"
	"path"
	"strings"
)

// bodyParts is what a web body held, cut into the parts that the classifier
// and the document parsers read.
type bodyParts struct {
	// take reserves memory for unpacked bytes; busy says that there was none.
	take  func(int64) bool
	busy  bool
	parts []*part
	form  bool // a form that carries fields
	file  bool // carries a file
	state string
	note  string
}

func (b *bodyParts) degrade(state, why string) {
	rank := map[string]int{"": 0, "partial": 1, "uninspectable": 2}
	if rank[state] > rank[b.state] {
		b.state = state
	}
	if b.note == "" {
		b.note = why
	}
}

func (in *inspection) degradeFrom(b *bodyParts) {
	if b.state != "" {
		in.degrade(b.state, b.note)
	}
}

// counted reserves memory for every byte that unpacking produces, so that a
// small compressed body cannot use more than the budget allows.
type counted struct {
	r   io.Reader
	out *bodyParts
}

func (c *counted) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 && c.out.take != nil && !c.out.take(int64(n)) {
		c.out.busy = true
		return 0, errTooLarge
	}
	return n, err
}

// mediaExtensions name the content for the parsers. A fixed table: the tables
// of the operating system differ from one machine to the next.
var mediaExtensions = map[string]string{
	"text/plain": ".txt", "text/csv": ".csv", "text/tab-separated-values": ".tsv", "text/html": ".html", "text/xml": ".xml", "text/markdown": ".md",
	"application/json": ".json", "application/xml": ".xml", "application/yaml": ".yaml", "application/sql": ".sql", "application/x-ndjson": ".ndjson",
	"application/pdf": ".pdf", "application/rtf": ".rtf", "application/zip": ".zip", "application/gzip": ".gz", "application/x-tar": ".tar",
	"application/x-7z-compressed": ".7z", "application/x-bzip2": ".bz2", "application/x-xz": ".xz",
	"application/msword": ".doc", "application/vnd.ms-excel": ".xls", "application/vnd.ms-powerpoint": ".ppt",
	"application/vnd.openxmlformats-officedocument.wordprocessingml.document":   ".docx",
	"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":         ".xlsx",
	"application/vnd.openxmlformats-officedocument.presentationml.presentation": ".pptx",
	"application/vnd.oasis.opendocument.text":                                   ".odt", "application/vnd.oasis.opendocument.spreadsheet": ".ods",
	"message/rfc822": ".eml", "image/png": ".png", "image/jpeg": ".jpg", "image/gif": ".gif", "image/tiff": ".tif",
}

var errTooLarge = errors.New("larger than the limit")

// readLimited reads at most limit bytes and says when there was more.
func readLimited(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return b, err
	}
	if int64(len(b)) > limit {
		return b[:limit], errTooLarge
	}
	return b, nil
}

// decodeEncodings undoes Content-Encoding, last applied first. A coding that
// is not understood leaves the bytes as they are and marks the body
// uninspectable for what it hides.
func decodeEncodings(b []byte, enc string, limit int64, out *bodyParts) []byte {
	if enc == "" {
		return b
	}
	list := strings.Split(enc, ",")
	for i := len(list) - 1; i >= 0; i-- {
		var r io.Reader
		var err error
		switch strings.TrimSpace(list[i]) {
		case "", "identity":
			continue
		case "gzip", "x-gzip":
			r, err = gzip.NewReader(bytes.NewReader(b))
		case "deflate":
			// Servers send both the zlib form and the raw one.
			if zr, zerr := zlib.NewReader(bytes.NewReader(b)); zerr == nil {
				r = zr
			} else {
				r = flate.NewReader(bytes.NewReader(b))
			}
		default:
			out.degrade("uninspectable", "the body uses a content encoding that the gateway cannot undo")
			return b
		}
		if err != nil {
			out.degrade("uninspectable", "the compressed body could not be read")
			return b
		}
		plain, err := readLimited(&counted{r: r, out: out}, limit)
		if out.busy {
			return nil
		}
		switch {
		case errors.Is(err, errTooLarge):
			out.degrade("uninspectable", "the decompressed body is larger than the limit")
			return plain
		case err != nil:
			out.degrade("partial", "the compressed body is damaged; only the readable start was inspected")
		}
		b = plain
	}
	return b
}

// extractBody cuts a web body into parts according to its media type.
func extractBody(raw []byte, media, enc string, take func(int64) bool, limit int64) *bodyParts {
	out := &bodyParts{take: take}
	body := decodeEncodings(raw, enc, limit, out)
	if out.busy {
		return out
	}
	out.cut(body, media, 0, limit)
	return out
}

func (out *bodyParts) cut(body []byte, media string, depth int, limit int64) {
	mt, params, err := mime.ParseMediaType(media)
	if err != nil {
		mt = strings.ToLower(strings.TrimSpace(strings.SplitN(media, ";", 2)[0]))
	}
	switch {
	case strings.HasPrefix(mt, "multipart/") && depth < 4:
		out.multipart(body, params["boundary"], depth, limit)
	case mt == "application/x-www-form-urlencoded":
		q, err := url.ParseQuery(string(body))
		if err != nil {
			out.degrade("partial", "the form could not be read completely")
		}
		out.form = true
		for k, vs := range q {
			out.parts = append(out.parts, &part{where: "form", node: str(k)})
			for _, v := range vs {
				out.parts = append(out.parts, &part{where: "form." + clip(k, 40), node: str(v)})
			}
		}
		if err != nil { // still look at the raw text
			out.parts = append(out.parts, &part{where: "form", file: &attachment{name: "form.txt", media: mt, data: body}})
		}
	default:
		name := "body" + mediaExtensions[mt]
		out.parts = append(out.parts, &part{where: "body", file: &attachment{name: name, media: mt, data: body}})
	}
}

func (out *bodyParts) multipart(body []byte, boundary string, depth int, limit int64) {
	if boundary == "" {
		out.degrade("partial", "the multipart body names no boundary")
		out.parts = append(out.parts, &part{where: "body", file: &attachment{name: "body", data: body}})
		return
	}
	mr := multipart.NewReader(bytes.NewReader(body), boundary)
	n := 0
	var used int64
	for {
		p, err := mr.NextRawPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || n >= 1000 {
			// What could not be cut is still looked at, as raw bytes.
			out.degrade("partial", "the multipart body could not be read completely")
			out.parts = append(out.parts, &part{where: "body", file: &attachment{name: "body", data: body}})
			return
		}
		n++
		data, err := readLimited(p, max(limit-used, 0))
		used += int64(len(data))
		if err != nil && !errors.Is(err, errTooLarge) {
			out.degrade("partial", "the multipart body could not be read completely")
			out.parts = append(out.parts, &part{where: "body", file: &attachment{name: "body", data: body}})
			return
		}
		if errors.Is(err, errTooLarge) {
			out.degrade("uninspectable", "a part is larger than the limit")
		}
		switch strings.ToLower(strings.TrimSpace(p.Header.Get("Content-Transfer-Encoding"))) {
		case "base64":
			dec, derr := base64.StdEncoding.DecodeString(strings.Map(func(r rune) rune {
				if r == '\r' || r == '\n' || r == ' ' {
					return -1
				}
				return r
			}, string(data)))
			if derr != nil {
				out.degrade("partial", "a part is not valid base64; its raw bytes were inspected")
			} else {
				data = dec
			}
		case "quoted-printable":
			if dec, derr := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(data))); derr == nil {
				data = dec
			}
		}
		data = decodeEncodings(data, strings.ToLower(p.Header.Get("Content-Encoding")), limit, out)
		ct := p.Header.Get("Content-Type")
		_, disp, _ := mime.ParseMediaType(p.Header.Get("Content-Disposition"))
		name := disp["name"]
		if fn := disp["filename"]; fn != "" {
			out.file = true
			out.parts = append(out.parts, &part{where: "form." + clip(name, 40), file: &attachment{name: clip(path.Base(strings.ReplaceAll(fn, "\\", "/")), 200), media: ct, data: data}})
			continue
		}
		if strings.HasPrefix(strings.ToLower(ct), "multipart/") {
			out.cut(data, ct, depth+1, limit)
			continue
		}
		out.form = true
		if ct != "" && !strings.HasPrefix(strings.ToLower(ct), "text/") && !strings.Contains(strings.ToLower(ct), "json") {
			out.parts = append(out.parts, &part{where: "form." + clip(name, 40), file: &attachment{name: "field", media: ct, data: data}})
			continue
		}
		out.parts = append(out.parts, &part{where: "form." + clip(name, 40), file: &attachment{name: "field.txt", media: ct, data: data}})
	}
}
