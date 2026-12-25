package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// mailJob is everything needed to send one message by mail.
type mailJob struct {
	set      Settings
	password string
	to       []string // the recipients still to try
	id       string   // message ID, stable across attempts
	created  time.Time
	subject  string
	text     string
	link     string // absolute address of the message in the console, or empty
	severity string
	event    string
}

// headerText makes a value safe for a header: no line breaks or control
// characters can survive.
func headerText(s string) string { return clean(s, false) }

// buildMail renders the message. The same job always renders the same bytes,
// so a message that is sent again is identical and a receiver can drop it.
func buildMail(j mailJob) ([]byte, error) {
	from := mail.Address{Name: headerText(j.set.FromName), Address: j.set.From}
	domain := j.set.From[strings.LastIndexByte(j.set.From, '@')+1:]
	subject := headerText(j.subject)
	switch j.event {
	case "resolve":
		subject = "Resolved: " + subject
	case "acknowledge":
		subject = "Acknowledged: " + subject
	}
	subject = "[" + strings.ToUpper(j.severity) + "] " + subject
	var h bytes.Buffer
	line := func(k, v string) { h.WriteString(k + ": " + v + "\r\n") }
	line("From", from.String())
	line("To", strings.Join(j.to, ", "))
	line("Subject", mime.QEncoding.Encode("utf-8", subject))
	line("Date", j.created.UTC().Format(time.RFC1123Z))
	line("Message-ID", "<"+j.id+"@"+domain+">")
	line("MIME-Version", "1.0")
	line("Auto-Submitted", "auto-generated")
	line("X-Auto-Response-Suppress", "All")
	line("Precedence", "bulk")
	line("X-Datactl-Message-Id", j.id)
	boundary := "datactl-" + strings.NewReplacer("_", "", "-", "").Replace(j.id)
	line("Content-Type", `multipart/alternative; boundary="`+boundary+`"`)

	text := j.text
	if j.link != "" {
		text += "\n\nOpen in datactl: " + j.link
	}
	text += "\n\n-- \nThis message was sent by datactl. Replies are not read."
	var htmlBody bytes.Buffer
	htmlBody.WriteString("<!DOCTYPE html><html><body><p><strong>" + html.EscapeString(headerText(j.subject)) + "</strong></p>")
	for _, para := range strings.Split(j.text, "\n\n") {
		if strings.TrimSpace(para) == "" {
			continue
		}
		htmlBody.WriteString("<p>" + strings.ReplaceAll(html.EscapeString(para), "\n", "<br>") + "</p>")
	}
	if j.link != "" {
		htmlBody.WriteString(`<p><a href="` + html.EscapeString(j.link) + `">Open in datactl</a></p>`)
	}
	htmlBody.WriteString("<p><small>This message was sent by datactl. Replies are not read.</small></p></body></html>")

	var b bytes.Buffer
	b.Write(h.Bytes())
	b.WriteString("\r\n")
	for _, part := range []struct{ typ, body string }{{"text/plain", text}, {"text/html", htmlBody.String()}} {
		b.WriteString("--" + boundary + "\r\nContent-Type: " + part.typ + "; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
		w := quotedprintable.NewWriter(&b)
		if _, err := io.WriteString(w, part.body); err != nil {
			return nil, err
		}
		if err := w.Close(); err != nil {
			return nil, err
		}
		b.WriteString("\r\n")
	}
	b.WriteString("--" + boundary + "--\r\n")
	return b.Bytes(), nil
}

// sasl implements AUTH PLAIN and AUTH LOGIN. net/smtp's own PLAIN refuses
// clear text except to localhost; datactl refuses it everywhere, and checks
// before it calls this.
type sasl struct {
	mech       string
	user, pass string
}

func (a *sasl) Start(*smtp.ServerInfo) (string, []byte, error) {
	if a.mech == "PLAIN" {
		return "PLAIN", []byte("\x00" + a.user + "\x00" + a.pass), nil
	}
	return "LOGIN", nil, nil
}

func (a *sasl) Next(from []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	switch strings.ToLower(strings.TrimRight(string(from), ": ")) {
	case "username":
		return []byte(a.user), nil
	case "password":
		return []byte(a.pass), nil
	}
	return nil, errors.New("unexpected challenge from the mail server")
}

var enhanced = regexp.MustCompile(`^([245]\.\d{1,3}\.\d{1,3})`)

// replyCode describes a server reply with its numbers only. The text of the
// reply is not kept: servers echo addresses and sometimes more.
func replyCode(err error) (code int, detail string, ok bool) {
	var te *textproto.Error
	if !errors.As(err, &te) {
		return 0, "", false
	}
	if m := enhanced.FindString(te.Msg); m != "" {
		return te.Code, fmt.Sprintf("%d %s", te.Code, m), true
	}
	return te.Code, strconv.Itoa(te.Code), true
}

// sendMail runs one SMTP conversation.
func (s *Service) sendMail(ctx context.Context, d destination, j mailJob) outcome {
	msg, err := buildMail(j)
	if err != nil {
		return outcome{code: "message_not_built", text: "the message could not be built"}
	}
	raw, err := s.dial(ctx, d, "tcp", net.JoinHostPort(d.host, strconv.Itoa(d.port)))
	if err != nil {
		return classifyConn(err)
	}
	defer func() { _ = raw.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	cfg, err := d.tlsConfig()
	if err != nil {
		return outcome{code: "bad_certificate_authority", text: "the channel's certificate authority holds no certificate"}
	}
	conn := raw
	if j.set.Security == "tls" {
		tc := tls.Client(raw, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			return classifyConn(err)
		}
		conn = tc
	}
	c, err := smtp.NewClient(conn, d.host)
	if err != nil {
		return smtpFailure(err, "the mail server did not greet us")
	}
	defer func() { _ = c.Close() }()
	hello := j.set.Hello
	if hello == "" {
		hello = "datactl.local"
	}
	if err := c.Hello(hello); err != nil {
		return smtpFailure(err, "the mail server refused our greeting")
	}
	if j.set.Security == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return outcome{code: "starttls_unavailable", text: "the mail server does not offer STARTTLS; datactl does not fall back to clear text"}
		}
		if err := c.StartTLS(cfg); err != nil {
			if _, _, ok := replyCode(err); ok {
				return smtpFailure(err, "the mail server refused STARTTLS")
			}
			return classifyConn(err)
		}
	}
	_, encrypted := c.TLSConnectionState()
	if j.set.Username != "" {
		if !encrypted {
			return outcome{code: "password_needs_tls", text: "a password is never sent over an unencrypted connection"}
		}
		_, mechs := c.Extension("AUTH")
		a := &sasl{user: j.set.Username, pass: j.password}
		switch {
		case strings.Contains(" "+strings.ToUpper(mechs)+" ", " PLAIN "):
			a.mech = "PLAIN"
		case strings.Contains(" "+strings.ToUpper(mechs)+" ", " LOGIN "):
			a.mech = "LOGIN"
		default:
			return outcome{code: "auth_unsupported", text: "the mail server offers neither AUTH PLAIN nor AUTH LOGIN"}
		}
		if err := c.Auth(a); err != nil {
			if code, detail, ok := replyCode(err); ok {
				o := outcome{retry: code/100 == 4, code: "smtp_auth_refused", text: "the mail server refused the account (" + detail + ")"}
				return o
			}
			return classifyConn(err)
		}
	}
	if err := c.Mail(j.set.From); err != nil {
		return smtpFailure(err, "the mail server refused the sender")
	}
	var taken, tempWait []string
	refused := 0
	var lastTemp, lastPerm string
	for _, rcpt := range j.to {
		err := c.Rcpt(rcpt)
		if err == nil {
			taken = append(taken, rcpt)
			continue
		}
		code, detail, ok := replyCode(err)
		switch {
		case !ok:
			o := classifyConn(err)
			o.pending, o.taken = j.to, 0
			return o
		case code/100 == 4:
			tempWait = append(tempWait, rcpt)
			lastTemp = detail
		default:
			refused++
			lastPerm = detail
		}
	}
	if len(taken) == 0 {
		_ = c.Quit()
		switch {
		case len(tempWait) > 0:
			return outcome{retry: true, code: "smtp_recipient_deferred", text: "the mail server asked to try the recipient later (" + lastTemp + ")", pending: tempWait, refused: refused}
		default:
			return outcome{code: "smtp_recipient_refused", text: "the mail server refused every recipient for good (" + lastPerm + ")", refused: refused}
		}
	}
	w, err := c.Data()
	if err != nil {
		return smtpFailure(err, "the mail server refused the message")
	}
	if _, err := w.Write(msg); err != nil {
		return classifyConn(err)
	}
	if err := w.Close(); err != nil {
		// Without a reply we cannot know whether the server kept the message.
		// Trying again sends the same Message-ID.
		if code, detail, ok := replyCode(err); ok {
			return outcome{retry: code/100 == 4, code: map[bool]string{true: "smtp_data_deferred", false: "smtp_data_refused"}[code/100 == 4],
				text: "the mail server did not keep the message (" + detail + ")", pending: append(append([]string(nil), taken...), tempWait...), refused: refused}
		}
		o := classifyConn(err)
		o.code, o.text, o.retry, o.pending = "smtp_answer_lost", "the connection ended before the mail server answered; the message may have arrived and will be sent again with the same Message-ID", true, append(append([]string(nil), taken...), tempWait...)
		return o
	}
	_ = c.Quit()
	o := outcome{accepted: true, taken: len(taken), refused: refused}
	if len(tempWait) > 0 {
		o.accepted, o.retry, o.pending = false, true, tempWait
		o.code, o.text = "smtp_recipient_deferred", "the mail server took the message for some recipients and asked to try the others later ("+lastTemp+")"
	}
	return o
}

func smtpFailure(err error, what string) outcome {
	if code, detail, ok := replyCode(err); ok {
		return outcome{retry: code/100 == 4, code: map[bool]string{true: "smtp_deferred", false: "smtp_refused"}[code/100 == 4], text: what + " (" + detail + ")"}
	}
	return classifyConn(err)
}
