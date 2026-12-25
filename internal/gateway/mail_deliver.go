package gateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
)

// smtpReply is one reply of the next hop. Its text is never stored or shown:
// it can quote addresses and content.
type smtpReply struct {
	code     int
	enhanced string
	text     string
}

func (r smtpReply) String() string {
	if r.enhanced != "" {
		return strconv.Itoa(r.code) + " " + r.enhanced
	}
	return strconv.Itoa(r.code)
}

type hopResult struct {
	state string // delivered, queued (try later), failed or unknown
	reply string
}

// hopConn is a client connection to the next hop.
type hopConn struct {
	c   net.Conn
	br  *bufio.Reader
	bw  *bufio.Writer
	ext map[string]string
	to  time.Duration
}

func (h *hopConn) read() (smtpReply, error) {
	var last smtpReply
	for i := 0; i < 100; i++ {
		_ = h.c.SetReadDeadline(time.Now().Add(h.to))
		line, err := readLine(h.br, 4096)
		if err != nil {
			if errors.Is(err, errICAPSyntax) {
				return last, errors.New("reply line too long")
			}
			return last, err
		}
		if len(line) < 3 {
			return last, errors.New("malformed reply")
		}
		code, err := strconv.Atoi(line[:3])
		if err != nil {
			return last, errors.New("malformed reply")
		}
		text := ""
		if len(line) > 4 {
			text = line[4:]
		}
		last = smtpReply{code: code, text: text}
		if f, _, ok := strings.Cut(text, " "); ok && len(f) >= 5 && f[1] == '.' && f[3] == '.' {
			last.enhanced = f
		}
		if h.ext != nil {
			k, v, _ := strings.Cut(text, " ")
			h.ext[strings.ToUpper(k)] = v
		}
		if len(line) == 3 || line[3] == ' ' {
			return last, nil
		}
		if line[3] != '-' {
			return last, errors.New("malformed reply")
		}
	}
	return last, errors.New("reply too long")
}

func (h *hopConn) cmd(format string, a ...any) (smtpReply, error) {
	_ = h.c.SetWriteDeadline(time.Now().Add(h.to))
	if _, err := fmt.Fprintf(h.bw, format+"\r\n", a...); err != nil {
		return smtpReply{}, err
	}
	if err := h.bw.Flush(); err != nil {
		return smtpReply{}, err
	}
	return h.read()
}

// errBeforeData marks a failure that happened before the message was sent, so
// that nothing can have reached the next hop.
type hopError struct {
	err error
}

func (e *hopError) Error() string { return e.err.Error() }
func (e *hopError) Unwrap() error { return e.err }

// send hands one message to the next hop for some recipients. It reports a
// result for each; the error is for the connection as a whole.
func (q *mailQueue) send(ctx context.Context, host string, port int, secure bool, m *mailMessage, rcpts []string, data []byte) (map[string]hopResult, error) {
	g := q.g
	dctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	conn, err := g.net.DialContext(dctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	cancel()
	if err != nil {
		return nil, &hopError{err: errors.New("the next hop is not reachable")}
	}
	defer func() { _ = conn.Close() }()
	cfg := q.opt.ClientTLS
	if cfg == nil {
		cfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	cfg = cfg.Clone()
	if cfg.ServerName == "" {
		cfg.ServerName = host
	}
	if secure {
		tc := tls.Client(conn, cfg)
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
		if err := tc.Handshake(); err != nil {
			return nil, &hopError{err: errors.New("the next hop's certificate or TLS setup was refused")}
		}
		conn = tc
	}
	h := &hopConn{c: conn, br: bufio.NewReaderSize(conn, 8<<10), bw: bufio.NewWriterSize(conn, 64<<10), to: 2 * time.Minute}
	fail := func(msg string) (map[string]hopResult, error) { return nil, &hopError{err: errors.New(msg)} }
	greet, err := h.read()
	if err != nil || greet.code != 220 {
		return fail("the next hop did not greet")
	}
	h.ext = map[string]string{}
	ehlo := func() error {
		h.ext = map[string]string{}
		r, err := h.cmd("EHLO %s", q.opt.Hostname)
		if err != nil || r.code != 250 {
			return errors.New("EHLO refused")
		}
		return nil
	}
	if err := ehlo(); err != nil {
		return fail("the next hop refused EHLO")
	}
	if !secure {
		if _, ok := h.ext["STARTTLS"]; ok {
			r, err := h.cmd("STARTTLS")
			if err != nil || r.code != 220 {
				return fail("the next hop refused STARTTLS")
			}
			tc := tls.Client(conn, cfg)
			_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
			if err := tc.Handshake(); err != nil {
				return fail("the next hop's certificate or TLS setup was refused")
			}
			_ = conn.SetDeadline(time.Time{})
			h.c, h.br, h.bw = tc, bufio.NewReaderSize(tc, 8<<10), bufio.NewWriterSize(tc, 64<<10)
			if err := ehlo(); err != nil {
				return fail("the next hop refused EHLO after STARTTLS")
			}
		} else if !q.opt.PlainNextHop {
			// Mail is never handed to a next hop that cannot be verified.
			return fail("the next hop does not offer STARTTLS")
		}
	}
	from := "<" + m.Sender + ">"
	if v := h.ext["SIZE"]; v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 && int64(len(data)) > n {
			out := map[string]hopResult{}
			for _, r := range rcpts {
				out[r] = hopResult{state: rFailed, reply: "552 5.3.4"}
			}
			return out, nil
		}
	}
	params := fmt.Sprintf(" SIZE=%d", len(data))
	if _, ok := h.ext["8BITMIME"]; ok && m.EightBit {
		params += " BODY=8BITMIME"
	}
	if m.UTF8 {
		if _, ok := h.ext["SMTPUTF8"]; !ok {
			out := map[string]hopResult{}
			for _, r := range rcpts {
				out[r] = hopResult{state: rFailed, reply: "553 5.6.7"}
			}
			return out, nil
		}
		params += " SMTPUTF8"
	}
	r, err := h.cmd("MAIL FROM:%s%s", from, params)
	if err != nil {
		return fail("the next hop closed the connection")
	}
	if r.code >= 400 {
		st := rQueued
		if r.code >= 500 {
			st = rFailed
		}
		out := map[string]hopResult{}
		for _, a := range rcpts {
			out[a] = hopResult{state: st, reply: r.String()}
		}
		return out, nil
	}
	out := map[string]hopResult{}
	var accepted []string
	for _, a := range rcpts {
		r, err := h.cmd("RCPT TO:<%s>", a)
		if err != nil {
			for _, x := range rcpts {
				if _, done := out[x]; !done {
					out[x] = hopResult{state: rQueued, reply: "421"}
				}
			}
			return out, nil
		}
		switch {
		case r.code == 250 || r.code == 251:
			accepted = append(accepted, a)
		case r.code >= 500:
			out[a] = hopResult{state: rFailed, reply: r.String()}
		default:
			out[a] = hopResult{state: rQueued, reply: r.String()}
		}
	}
	if len(accepted) == 0 {
		_, _ = h.cmd("QUIT")
		return out, nil
	}
	r, err = h.cmd("DATA")
	if err != nil || r.code != 354 {
		code := "421"
		st := rQueued
		if err == nil {
			code = r.String()
			if r.code >= 500 {
				st = rFailed
			}
		}
		for _, a := range accepted {
			out[a] = hopResult{state: st, reply: code}
		}
		return out, nil
	}
	// From here on the next hop may hold the message.
	_ = h.c.SetWriteDeadline(time.Now().Add(10 * time.Minute))
	if err := writeStuffed(h.bw, data); err != nil {
		for _, a := range accepted {
			out[a] = hopResult{state: rUnknown, reply: "none"}
		}
		return out, nil
	}
	if err := h.bw.Flush(); err != nil {
		for _, a := range accepted {
			out[a] = hopResult{state: rUnknown, reply: "none"}
		}
		return out, nil
	}
	h.to = 10 * time.Minute
	r, err = h.read()
	switch {
	case err != nil:
		for _, a := range accepted {
			out[a] = hopResult{state: rUnknown, reply: "none"}
		}
	case r.code == 250:
		for _, a := range accepted {
			out[a] = hopResult{state: rDelivered, reply: r.String()}
		}
	case r.code >= 500:
		for _, a := range accepted {
			out[a] = hopResult{state: rFailed, reply: r.String()}
		}
	default:
		for _, a := range accepted {
			out[a] = hopResult{state: rQueued, reply: r.String()}
		}
	}
	h.to = 5 * time.Second
	_, _ = h.cmd("QUIT")
	return out, nil
}

// writeStuffed writes the message the way DATA wants it: dot-stuffed lines,
// and a final line with a single dot. The bytes of the message are not
// changed otherwise.
func writeStuffed(w io.Writer, data []byte) error {
	for len(data) > 0 {
		i := bytes.IndexByte(data, '\n')
		var line []byte
		if i < 0 {
			line, data = data, nil
		} else {
			line, data = data[:i+1], data[i+1:]
		}
		if len(line) > 0 && line[0] == '.' {
			if _, err := w.Write([]byte{'.'}); err != nil {
				return err
			}
		}
		if _, err := w.Write(line); err != nil {
			return err
		}
		if i < 0 {
			if _, err := io.WriteString(w, "\r\n"); err != nil {
				return err
			}
		}
	}
	_, err := io.WriteString(w, ".\r\n")
	return err
}

// deliver sends the due recipients of one message and records the result.
func (q *mailQueue) deliver(ctx context.Context, m *mailMessage) {
	g := q.g
	s := g.state.Load()
	rt := q.relay.route(s)
	now := g.now()
	var addrs []string
	q.mu.Lock()
	if _, live := q.msgs[m.ID]; !live {
		q.mu.Unlock()
		return
	}
	for i := range m.Recipients {
		if r := &m.Recipients[i]; r.State == rQueued && !now.Before(r.Next) {
			addrs = append(addrs, r.Address)
		}
	}
	if len(addrs) == 0 {
		q.mu.Unlock()
		return
	}
	host, port, secure := "", 0, false
	if rt != nil && rt.permitted() {
		host, port = hostPort(rt.upstream)
		secure = rt.upstream.Scheme == "smtps"
	}
	if host == "" {
		// Without a registered next hop nothing leaves; try again when the
		// bundle changes.
		for i := range m.Recipients {
			if m.Recipients[i].State == rQueued {
				m.Recipients[i].Next = now.Add(q.opt.RetryBase)
			}
		}
		q.mu.Unlock()
		return
	}
	// The intention is stored before the connection is opened.
	for i := range m.Recipients {
		if slices.Contains(addrs, m.Recipients[i].Address) {
			m.Recipients[i].State = rSending
		}
	}
	if err := q.save(m); err != nil {
		for i := range m.Recipients {
			if m.Recipients[i].State == rSending {
				m.Recipients[i].State, m.Recipients[i].Next = rQueued, now.Add(q.opt.RetryBase)
			}
		}
		q.mu.Unlock()
		g.log.Error("mail state not stored", "message", m.ID)
		return
	}
	q.mu.Unlock()

	data, err := q.readData(m.ID)
	var results map[string]hopResult
	var herr error
	if err != nil {
		results = map[string]hopResult{}
		for _, a := range addrs {
			results[a] = hopResult{state: rFailed, reply: "none"}
		}
		g.log.Error("a queued message cannot be read", "message", m.ID)
	} else {
		results, herr = q.send(ctx, host, port, secure, m, addrs, data)
	}

	q.mu.Lock()
	defer q.mu.Unlock()
	if ctx.Err() != nil && herr == nil && len(results) == 0 {
		// Shutting down before anything happened; the state says sending, and
		// the next start treats it as unknown. Nothing was sent.
		for i := range m.Recipients {
			if m.Recipients[i].State == rSending {
				m.Recipients[i].State = rQueued
			}
		}
		_ = q.save(m)
		return
	}
	var failed []mailRecipient
	unsure := false
	for i := range m.Recipients {
		r := &m.Recipients[i]
		if r.State != rSending {
			continue
		}
		res, ok := results[r.Address]
		if !ok {
			res = hopResult{state: rQueued, reply: "none"}
			if herr == nil {
				res = hopResult{state: rUnknown, reply: "none"}
			}
		}
		r.Reply = res.reply
		switch res.state {
		case rDelivered:
			r.State = rDelivered
			if !m.Notice {
				g.recordRecipient(r, "forwarded", m.Digest, m.Bytes, "the next hop accepted the message")
			}
		case rFailed:
			r.State, r.Code = rFailed, "next_hop_refused"
			r.Message = "The next mail system refused the message (" + res.reply + ")."
			if !m.Notice {
				g.recordRecipient(r, "failed", m.Digest, m.Bytes, "the next hop refused the message")
			}
			failed = append(failed, *r)
		case rUnknown:
			r.State, r.Code = rUnknown, "delivery_unknown"
			r.Message = "The gateway did not see the next hop's answer, so it does not know whether the message arrived."
			if !unsure {
				unsure = true
				g.askAgain(m)
			}
			g.recordRecipient(r, "unknown", m.Digest, m.Bytes, "the next hop's answer was not seen")
		default:
			r.Attempts++
			if g.now().Sub(m.Received) > q.opt.RetryFor {
				r.State, r.Code = rFailed, "retry_expired"
				r.Message = "The next mail system could not be reached in time."
				if !m.Notice {
					g.recordRecipient(r, "failed", m.Digest, m.Bytes, "the message could not be delivered in time")
				}
				failed = append(failed, *r)
				continue
			}
			backoff := min(q.opt.RetryBase<<min(r.Attempts-1, 10), time.Hour)
			r.State, r.Next = rQueued, g.now().Add(backoff)
		}
	}
	if len(failed) > 0 {
		q.notifyLocked(m, rFailed, failed)
	}
	_ = q.save(m)
	q.finishLocked(m)
}
