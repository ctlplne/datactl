package documents

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"strings"
	"time"

	"github.com/ctlplne/datactl/lab/dataset/docfmt"
)

// Mail is one message. The names and addresses are already expanded.
type Mail struct {
	FromName, From string
	ToName, To     string
	Subject        string
	Days           int // days before the lab clock
	Body           string
	AttachName     string
	AttachType     string
	AttachData     []byte
}

func hdrName(name, addr string) string {
	if name == "" {
		return addr
	}
	enc := mime.QEncoding.Encode("utf-8", name)
	if enc == name && strings.ContainsAny(name, ",;\"") {
		enc = `"` + name + `"`
	}
	return enc + " <" + addr + ">"
}

func b64Lines(b []byte) string {
	s := base64.StdEncoding.EncodeToString(b)
	var sb strings.Builder
	for len(s) > 76 {
		sb.WriteString(s[:76] + "\r\n")
		s = s[76:]
	}
	sb.WriteString(s + "\r\n")
	return sb.String()
}

func bodyPart(body, cte string) string {
	switch cte {
	case "quoted-printable":
		var b bytes.Buffer
		w := quotedprintable.NewWriter(&b)
		_, _ = w.Write([]byte(strings.ReplaceAll(body, "\n", "\r\n")))
		_ = w.Close()
		return b.String()
	case "base64":
		return b64Lines([]byte(body))
	}
	return strings.ReplaceAll(body, "\n", "\r\n")
}

// renderEML writes an RFC 5322 message with CRLF line ends.
func renderEML(g *G, m Mail) []byte {
	when := docfmt.Clock.Add(-time.Duration(m.Days) * 24 * time.Hour).Add(time.Duration(g.R.Intn(40000)) * time.Second)
	cte := synth8(g)
	var b strings.Builder
	h := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	h("From", hdrName(m.FromName, m.From))
	h("To", hdrName(m.ToName, m.To))
	h("Subject", mime.QEncoding.Encode("utf-8", m.Subject))
	h("Date", when.Format(time.RFC1123Z))
	h("Message-ID", "<"+g.R.Chars(16, "0123456789abcdef")+"@"+g.Domain+">")
	h("MIME-Version", "1.0")
	if m.AttachName == "" {
		h("Content-Type", "text/plain; charset=utf-8")
		h("Content-Transfer-Encoding", cte)
		b.WriteString("\r\n" + bodyPart(m.Body, cte))
		return []byte(b.String())
	}
	bd := "=_" + g.R.Chars(18, "0123456789abcdefghijklmnopqrstuvwxyz")
	h("Content-Type", `multipart/mixed; boundary="`+bd+`"`)
	b.WriteString("\r\n--" + bd + "\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: " + cte + "\r\n\r\n" + bodyPart(m.Body, cte))
	b.WriteString("\r\n--" + bd + "\r\nContent-Type: " + m.AttachType + "; name=\"" + m.AttachName + "\"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"" + m.AttachName + "\"\r\n\r\n" + b64Lines(m.AttachData))
	b.WriteString("--" + bd + "--\r\n")
	return []byte(b.String())
}

func synth8(g *G) string {
	switch g.R.Intn(6) {
	case 0, 1:
		return "quoted-printable"
	case 2:
		return "base64"
	}
	return "8bit"
}

// renderMbox joins messages in the mboxrd layout.
func renderMbox(msgs [][]byte, froms []string) []byte {
	var b bytes.Buffer
	for i, m := range msgs {
		fmt.Fprintf(&b, "From %s %s\n", froms[i], docfmt.Clock.Add(-time.Duration(i)*26*time.Hour).Format("Mon Jan _2 15:04:05 2006"))
		for _, l := range strings.Split(strings.ReplaceAll(string(m), "\r\n", "\n"), "\n") {
			if strings.HasPrefix(strings.TrimLeft(l, ">"), "From ") {
				l = ">" + l
			}
			b.WriteString(l + "\n")
		}
		b.WriteString("\n")
	}
	return b.Bytes()
}
