package receivers

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/mail"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SMTPOptions configure the mail server.
type SMTPOptions struct {
	// Host is the address to listen on; 127.0.0.1 when empty. It is one
	// address, never all of them.
	Host string
	// Mode is plain, starttls or tls (implicit).
	Mode string
	TLS  *tls.Config
	// User and Pass switch authentication on. The server offers AUTH only
	// after TLS, as a careful server does, unless OfferAuthInClear is set.
	User, Pass       string
	OfferAuthInClear bool
}

// SMTPSwitches make the server misbehave. They apply to the next sessions.
type SMTPSwitches struct {
	RcptCode   map[string]int // reply code for each recipient address; 250 when absent
	DataCode   int            // reply code after the message; 250 when zero
	Delay      time.Duration  // wait before every reply
	DropAt     string         // connect, rcpt or data: close the connection there without a reply
	LoseAnswer int            // for this many messages: keep the message, then close without the final reply
	GreetCode  int            // reply to the greeting instead of 220, for example 421
}

// Mail is one message that the server kept.
type Mail struct {
	At        time.Time
	From      string
	To        []string
	TLS       bool
	AuthUser  string
	Raw       []byte
	MessageID string
	Subject   string // as sent, still encoded
	Answered  bool   // false when the final reply was withheld
}

// SMTP is a mail server that records every message.
type SMTP struct {
	opt SMTPOptions
	ln  net.Listener
	wg  sync.WaitGroup

	mu       sync.Mutex
	sw       SMTPSwitches
	mails    []Mail
	commands []string
	auths    []bool // for each AUTH: was the connection encrypted
}

// NewSMTP starts a server on a free loopback port.
func NewSMTP(opt SMTPOptions) (*SMTP, error) {
	if opt.Mode == "" {
		opt.Mode = "plain"
	}
	if opt.Host == "" {
		opt.Host = "127.0.0.1"
	}
	if ip := net.ParseIP(opt.Host); ip == nil || ip.IsUnspecified() {
		return nil, fmt.Errorf("listen on one address, not %q", opt.Host)
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(opt.Host, "0"))
	if err != nil {
		return nil, err
	}
	if opt.Mode == "tls" {
		ln = tls.NewListener(ln, opt.TLS)
	}
	s := &SMTP{opt: opt, ln: ln}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go func() { defer s.wg.Done(); s.serve(c) }()
		}
	}()
	return s, nil
}

// Port is the port that the server listens on.
func (s *SMTP) Port() int { return s.ln.Addr().(*net.TCPAddr).Port }

// Close stops the server.
func (s *SMTP) Close() { _ = s.ln.Close(); s.wg.Wait() }

// Set changes the switches.
func (s *SMTP) Set(f func(*SMTPSwitches)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(&s.sw)
}

// Mails returns what was kept.
func (s *SMTP) Mails() []Mail {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Mail(nil), s.mails...)
}

// Commands returns what clients sent before the message text, without the
// arguments of AUTH.
func (s *SMTP) Commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.commands...)
}

// Logins tells for each AUTH attempt whether the connection was encrypted.
func (s *SMTP) Logins() []bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]bool(nil), s.auths...)
}

// Duplicates returns the Message-IDs that arrived more than once with the
// number of copies. A receiver can drop these.
func (s *SMTP) Duplicates() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := map[string]int{}
	for _, m := range s.mails {
		count[m.MessageID]++
	}
	for k, n := range count {
		if n < 2 {
			delete(count, k)
		}
	}
	return count
}

func (s *SMTP) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(time.Minute))
	var (
		r      = bufio.NewReader(c)
		secure = s.opt.Mode == "tls"
		from   string
		to     []string
		user   string
	)
	conn := c
	s.mu.Lock()
	sw := s.sw
	s.mu.Unlock()
	say := func(f string, a ...any) {
		time.Sleep(sw.Delay)
		fmt.Fprintf(conn, f+"\r\n", a...)
	}
	if sw.DropAt == "connect" {
		return
	}
	if sw.GreetCode != 0 {
		say("%d service not available", sw.GreetCode)
		return
	}
	say("220 lab-smtp ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		verb, arg, _ := strings.Cut(line, " ")
		verb = strings.ToUpper(verb)
		s.mu.Lock()
		if verb == "AUTH" {
			s.commands = append(s.commands, "AUTH "+strings.Fields(arg + " x")[0]+" …")
			s.auths = append(s.auths, secure)
		} else {
			s.commands = append(s.commands, line)
		}
		s.mu.Unlock()
		switch verb {
		case "EHLO", "HELO":
			fmt.Fprintf(conn, "250-lab-smtp\r\n")
			if s.opt.Mode == "starttls" && !secure {
				fmt.Fprintf(conn, "250-STARTTLS\r\n")
			}
			if s.opt.User != "" && (secure || s.opt.OfferAuthInClear) {
				fmt.Fprintf(conn, "250-AUTH PLAIN LOGIN\r\n")
			}
			say("250 8BITMIME")
		case "STARTTLS":
			if s.opt.Mode != "starttls" || secure {
				say("503 not now")
				continue
			}
			say("220 go ahead")
			tc := tls.Server(conn, s.opt.TLS)
			if err := tc.Handshake(); err != nil {
				return
			}
			conn, r, secure = tc, bufio.NewReader(tc), true
			from, to = "", nil
		case "AUTH":
			if s.opt.User == "" || !secure && !s.opt.OfferAuthInClear {
				say("504 no")
				continue
			}
			mech, rest, _ := strings.Cut(arg, " ")
			var gotUser, gotPass string
			if strings.EqualFold(mech, "PLAIN") {
				if rest == "" {
					say("334 ")
					rest, _ = r.ReadString('\n')
				}
				raw, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(rest))
				if p := strings.Split(string(raw), "\x00"); len(p) == 3 {
					gotUser, gotPass = p[1], p[2]
				}
			} else {
				say("334 VXNlcm5hbWU6")
				u, _ := r.ReadString('\n')
				say("334 UGFzc3dvcmQ6")
				p, _ := r.ReadString('\n')
				ub, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(u))
				pb, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(p))
				gotUser, gotPass = string(ub), string(pb)
			}
			if gotUser == s.opt.User && gotPass == s.opt.Pass {
				user = gotUser
				say("235 authenticated")
			} else {
				say("535 bad credentials")
			}
		case "MAIL":
			from, to = angle(arg), nil
			say("250 ok")
		case "RCPT":
			if sw.DropAt == "rcpt" {
				return
			}
			addr := angle(arg)
			s.mu.Lock()
			code := sw.RcptCode[addr]
			s.mu.Unlock()
			if code == 0 || code == 250 {
				to = append(to, addr)
				say("250 ok")
			} else {
				say("%d %d.1.1 recipient not accepted", code, code/100)
			}
		case "DATA":
			if len(to) == 0 {
				say("554 no valid recipients")
				continue
			}
			if sw.DropAt == "data" {
				return
			}
			say("354 end with <CRLF>.<CRLF>")
			var b bytes.Buffer
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(strings.TrimPrefix(l, "."))
			}
			code := sw.DataCode
			if code == 0 {
				code = 250
			}
			lose := false
			s.mu.Lock()
			if code/100 == 2 {
				m := Mail{At: time.Now(), From: from, To: append([]string(nil), to...), TLS: secure, AuthUser: user, Raw: b.Bytes(), Answered: true}
				if msg, err := mail.ReadMessage(bytes.NewReader(b.Bytes())); err == nil {
					m.MessageID, m.Subject = strings.Trim(msg.Header.Get("Message-Id"), "<>"), msg.Header.Get("Subject")
				}
				if s.sw.LoseAnswer > 0 {
					s.sw.LoseAnswer--
					lose, m.Answered = true, false
				}
				s.mails = append(s.mails, m)
			}
			s.mu.Unlock()
			if lose {
				return
			}
			say("%d done", code)
			from, to = "", nil
		case "RSET", "NOOP":
			say("250 ok")
		case "QUIT":
			say("221 bye")
			return
		default:
			say("502 command not implemented")
		}
	}
}

func angle(arg string) string {
	i := strings.Index(arg, "<")
	j := strings.Index(arg, ">")
	if i < 0 || j < i {
		return strings.TrimSpace(arg[strings.Index(arg, ":")+1:])
	}
	return arg[i+1 : j]
}

// Address returns host:port for configuration.
func (s *SMTP) Address() string { return net.JoinHostPort(s.opt.Host, strconv.Itoa(s.Port())) }
