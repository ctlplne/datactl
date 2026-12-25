package gateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/mail"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ctlplne/datactl/internal/bundle"
	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/gatewayctl"
)

// MailOptions configure the mail relay of a gateway: where it listens is the
// caller's business, what it does comes from the bundle's mail route.
type MailOptions struct {
	// Route is the mail route that this listener serves; the only route of
	// kind mail when empty.
	Route    string
	Hostname string // greeting and EHLO name; "datactl-gateway" when empty
	// ServerTLS offers STARTTLS to the mail system. When it asks for client
	// certificates (ClientCAs), a verified certificate whose name is listed in
	// the route's client_names authorises the connection like a trusted network.
	ServerTLS *tls.Config
	// ClientTLS verifies the next hop. Peers are always verified; only a
	// loopback test setup sets PlainNextHop to talk without TLS.
	ClientTLS    *tls.Config
	PlainNextHop bool
	// AllowPlainInbound lets mail systems submit without STARTTLS. The default
	// is to require it whenever ServerTLS is set.
	AllowPlainInbound bool

	MaxConnections   int           // 100 when zero
	CommandTimeout   time.Duration // between commands; 5 minutes when zero
	ReadTimeout      time.Duration // progress inside DATA; 60 seconds when zero
	QueueBytes       int64         // disk for queued and held mail; 1 GiB when zero
	RetryBase        time.Duration // first retry after a temporary failure; 1 minute when zero
	RetryFor         time.Duration // give up after this long; 4 days when zero
	NoticeFrom       string        // sender address of notices; "postmaster@<hostname>" when empty
	MaxBytesInFlight int64
}

const (
	hardMessageCap = 64 << 20 // messages are held in memory while they are decided; this bounds that
	defaultMessage = 25 << 20
	maxLineBytes   = 1 << 20
)

// mailRelay is the state of the mail channel.
type mailRelay struct {
	g    *Gateway
	opt  MailOptions
	q    *mailQueue
	mu   sync.Mutex
	rate map[string]*bucket
	wake chan struct{}
}

type bucket struct {
	start time.Time
	n     int
}

// CheckMailQueue says whether the mail relay could serve the queue that is on
// disk, without changing it. A gateway command checks this before it reports
// that it is up.
func (g *Gateway) CheckMailQueue() error {
	q := &mailQueue{dir: filepath.Join(g.cfg.StateDir, "mail"), key: g.sealKey().Derive("mail-queue")}
	return q.readable()
}

// ServeMail accepts mail on ln until ctx ends and delivers it to the next hop
// of the mail route.
func (g *Gateway) ServeMail(ctx context.Context, ln net.Listener, opt MailOptions) error {
	if opt.Hostname == "" {
		opt.Hostname = "datactl-gateway"
	}
	if opt.MaxConnections <= 0 {
		opt.MaxConnections = 100
	}
	if opt.CommandTimeout <= 0 {
		opt.CommandTimeout = 5 * time.Minute
	}
	if opt.ReadTimeout <= 0 {
		opt.ReadTimeout = 60 * time.Second
	}
	if opt.RetryBase <= 0 {
		opt.RetryBase = time.Minute
	}
	if opt.RetryFor <= 0 {
		opt.RetryFor = 4 * 24 * time.Hour
	}
	if opt.QueueBytes <= 0 {
		opt.QueueBytes = 1 << 30
	}
	if opt.NoticeFrom == "" {
		opt.NoticeFrom = "postmaster@" + opt.Hostname
	}
	if opt.MaxBytesInFlight <= 0 {
		opt.MaxBytesInFlight = defaultInFlight
	}
	q, err := openMailQueue(g, opt)
	if err != nil {
		return err
	}
	m := &mailRelay{g: g, opt: opt, q: q, rate: map[string]*bucket{}, wake: make(chan struct{}, 1)}
	q.relay = m
	g.mail = m
	g.mailUp.Store(true)
	defer g.mailUp.Store(false)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); q.run(ctx) }()
	go func() { defer wg.Done(); g.mailSync(ctx) }()
	defer context.AfterFunc(ctx, func() { _ = ln.Close() })()
	sem := make(chan struct{}, opt.MaxConnections)
	for {
		conn, err := ln.Accept()
		if err != nil {
			cancel()
			wg.Wait()
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case sem <- struct{}{}:
		default:
			_, _ = io.WriteString(conn, "421 4.3.2 Too many connections, try again later\r\n")
			_ = conn.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() {
				if v := recover(); v != nil {
					g.log.Error("mail connection panicked", "panic", fmt.Sprintf("%T", v))
				}
				_ = conn.Close()
			}()
			defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
			m.session(ctx, conn)
		}()
	}
}

// route returns the mail route and its state, or nil.
func (m *mailRelay) route(s *state) *route {
	if s == nil {
		return nil
	}
	if m.opt.Route != "" {
		if r := s.routes[m.opt.Route]; r != nil && r.Kind == "mail" {
			return r
		}
		return nil
	}
	var found *route
	for _, r := range s.routes {
		if r.Kind == "mail" {
			if found != nil {
				return nil // several, and none was chosen
			}
			found = r
		}
	}
	return found
}

func (m *mailRelay) limited(ip string, perMinute int) bool {
	if perMinute <= 0 {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.g.now()
	b := m.rate[ip]
	if b == nil || now.Sub(b.start) >= time.Minute {
		if len(m.rate) > 10_000 {
			m.rate = map[string]*bucket{}
		}
		b = &bucket{start: now}
		m.rate[ip] = b
	}
	b.n++
	return b.n > perMinute
}

type mailTx struct {
	from     string
	hasFrom  bool
	rcpts    []string
	utf8     bool
	eightbit bool
	declared int64
}

type smtpSession struct {
	m      *mailRelay
	g      *Gateway
	conn   net.Conn
	pc     *progressConn
	br     *bufio.Reader
	bw     *bufio.Writer
	tls    bool
	peer   string // identity names from a verified client certificate
	tx     mailTx
	helo   bool
	remote string
	errs   int
}

func (m *mailRelay) session(ctx context.Context, conn net.Conn) {
	host, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	ss := &smtpSession{m: m, g: m.g, conn: conn, remote: host}
	ss.pc = &progressConn{Conn: conn, d: m.opt.CommandTimeout}
	ss.br = bufio.NewReaderSize(ss.pc, 64<<10)
	ss.bw = bufio.NewWriterSize(conn, 16<<10)
	s := m.g.state.Load()
	rt := m.route(s)
	if rt == nil {
		ss.reply(421, "4.3.2", "This mail route is not available; try again later")
		return
	}
	if m.g.mailProblem(rt) != "" {
		// A route that anybody could use, or whose proof cannot be checked,
		// takes no mail. The sending system keeps it and tries again.
		ss.reply(421, "4.3.2", "This mail relay is closed")
		return
	}
	ss.reply(220, "", m.opt.Hostname+" ESMTP datactl gateway")
	for {
		line, err := ss.readCommand()
		if err != nil {
			return
		}
		if !ss.handle(ctx, line) {
			return
		}
	}
}

func (ss *smtpSession) reply(code int, enhanced, text string) {
	text = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 {
			return ' '
		}
		return r
	}, text)
	if enhanced != "" {
		text = enhanced + " " + text
	}
	fmt.Fprintf(ss.bw, "%d %s\r\n", code, clip(text, 480))
	_ = ss.bw.Flush()
}

func (ss *smtpSession) readCommand() (string, error) {
	ss.pc.d, ss.pc.hard = ss.m.opt.CommandTimeout, time.Time{}
	line, err := readLine(ss.br, 4096)
	if errors.Is(err, errICAPSyntax) { // longer than any command
		ss.reply(500, "5.5.2", "Line too long")
		return "", err
	}
	return line, err
}

func (ss *smtpSession) reset() { ss.tx = mailTx{} }

// authorised says whether this connection may hand mail to the relay. Anyone
// else gets no relay: the relay never accepts mail from the open network.
func (ss *smtpSession) authorised(cs *bundle.ChannelSettings) bool {
	if admittedByNetwork(cs, ss.conn.RemoteAddr()) {
		return true
	}
	if ss.peer != "" {
		for _, n := range cs.ClientNames {
			if strings.EqualFold(n, ss.peer) {
				return true
			}
		}
	}
	return false
}

func (ss *smtpSession) handle(ctx context.Context, line string) bool {
	cmd, arg, _ := strings.Cut(line, " ")
	cmd = strings.ToUpper(cmd)
	s := ss.g.state.Load()
	rt := ss.m.route(s)
	if rt == nil {
		ss.reply(421, "4.3.2", "This mail route is not available; try again later")
		return false
	}
	cs := rt.channel()
	needTLS := ss.m.opt.ServerTLS != nil && !ss.m.opt.AllowPlainInbound && !ss.tls
	switch cmd {
	case "EHLO", "HELO":
		ss.helo = true
		ss.reset()
		if cmd == "HELO" {
			ss.reply(250, "", ss.m.opt.Hostname)
			return true
		}
		max := cs.MaxMessageBytes
		if max <= 0 {
			max = defaultMessage
		}
		lines := []string{"250-" + ss.m.opt.Hostname, "250-PIPELINING", fmt.Sprintf("250-SIZE %d", min(max, hardMessageCap)), "250-8BITMIME", "250-SMTPUTF8", "250-ENHANCEDSTATUSCODES"}
		if ss.m.opt.ServerTLS != nil && !ss.tls {
			lines = append(lines, "250-STARTTLS")
		}
		lines[len(lines)-1] = "250 " + strings.TrimPrefix(lines[len(lines)-1], "250-")
		for _, l := range lines {
			fmt.Fprintf(ss.bw, "%s\r\n", l)
		}
		_ = ss.bw.Flush()
	case "STARTTLS":
		if ss.m.opt.ServerTLS == nil || ss.tls {
			ss.reply(502, "5.5.1", "STARTTLS is not available")
			return true
		}
		if arg != "" {
			ss.reply(501, "5.5.4", "STARTTLS takes no arguments")
			return true
		}
		ss.reply(220, "2.0.0", "Ready to start TLS")
		if ss.br.Buffered() > 0 {
			// Commands that came before the handshake could be an injection.
			return false
		}
		tc := tls.Server(ss.conn, ss.m.opt.ServerTLS)
		_ = ss.conn.SetDeadline(time.Now().Add(30 * time.Second))
		if err := tc.Handshake(); err != nil {
			return false
		}
		_ = ss.conn.SetDeadline(time.Time{})
		ss.conn = tc
		ss.pc = &progressConn{Conn: tc, d: ss.m.opt.CommandTimeout}
		ss.br = bufio.NewReaderSize(ss.pc, 64<<10)
		ss.bw = bufio.NewWriterSize(tc, 16<<10)
		ss.tls, ss.helo = true, false
		ss.reset()
		if st := tc.ConnectionState(); len(st.PeerCertificates) > 0 && len(st.VerifiedChains) > 0 {
			leaf := st.PeerCertificates[0]
			ss.peer = leaf.Subject.CommonName
			if ss.peer == "" && len(leaf.DNSNames) > 0 {
				ss.peer = leaf.DNSNames[0]
			}
			for _, n := range leaf.DNSNames {
				if slices.ContainsFunc(cs.ClientNames, func(c string) bool { return strings.EqualFold(c, n) }) {
					ss.peer = n
				}
			}
		}
	case "MAIL":
		switch {
		case !ss.helo:
			ss.reply(503, "5.5.1", "Say EHLO first")
		case needTLS:
			ss.reply(530, "5.7.0", "Must issue a STARTTLS command first")
		case !ss.authorised(cs):
			ss.reply(554, "5.7.1", "Relay access denied: this client is not allowed to hand mail to the gateway")
		case ss.tx.hasFrom:
			ss.reply(503, "5.5.1", "A transaction is already open")
		case ss.m.limited(ss.remote, cs.RatePerMinute):
			ss.reply(421, "4.7.0", "Too many messages from this client; try again later")
			return false
		default:
			ss.mailFrom(arg, cs)
		}
	case "RCPT":
		switch {
		case !ss.tx.hasFrom:
			ss.reply(503, "5.5.1", "Need MAIL before RCPT")
		default:
			ss.rcptTo(arg, cs)
		}
	case "DATA":
		switch {
		case !ss.tx.hasFrom || len(ss.tx.rcpts) == 0:
			ss.reply(503, "5.5.1", "Need MAIL and RCPT before DATA")
		default:
			return ss.data(ctx, cs)
		}
	case "RSET":
		ss.reset()
		ss.reply(250, "2.0.0", "Ok")
	case "NOOP":
		ss.reply(250, "2.0.0", "Ok")
	case "VRFY", "EXPN":
		ss.reply(252, "2.5.2", "Not offered")
	case "QUIT":
		ss.reply(221, "2.0.0", "Bye")
		return false
	case "":
		ss.reply(500, "5.5.2", "Empty command")
	default:
		ss.errs++
		ss.reply(502, "5.5.1", "Command not implemented")
		if ss.errs > 10 {
			return false
		}
	}
	return true
}

// parsePath reads "FROM:<a@b> SIZE=1 ..." after the keyword.
func parsePath(arg, keyword string) (addr string, params map[string]string, ok bool) {
	rest, found := cutPrefixFold(strings.TrimSpace(arg), keyword+":")
	if !found {
		return "", nil, false
	}
	rest = strings.TrimLeft(rest, " ")
	if !strings.HasPrefix(rest, "<") {
		return "", nil, false
	}
	end := strings.LastIndexByte(rest, '>')
	// A quoted local part may hold a ">"; the parameters follow the last one
	// that is followed by a space or the end.
	for end >= 0 {
		if end == len(rest)-1 || rest[end+1] == ' ' {
			break
		}
		end = strings.LastIndexByte(rest[:end], '>')
	}
	if end < 1 && !strings.HasPrefix(rest, "<>") {
		return "", nil, false
	}
	if end < 0 {
		return "", nil, false
	}
	addr = rest[1:end]
	params = map[string]string{}
	for _, p := range strings.Fields(rest[end+1:]) {
		k, v, _ := strings.Cut(p, "=")
		params[strings.ToUpper(k)] = v
	}
	if i := strings.LastIndexByte(addr, ':'); i >= 0 && strings.HasPrefix(addr, "@") { // source route
		addr = addr[i+1:]
	}
	return addr, params, true
}

func cutPrefixFold(s, prefix string) (string, bool) {
	if len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix) {
		return s[len(prefix):], true
	}
	return s, false
}

// validAddress checks a mailbox. Control characters and line breaks never get
// through, so that no address can inject a header or a command later.
func validAddress(a string) (string, bool) {
	if a == "" || len(a) > 254 || !utf8.ValidString(a) {
		return "", false
	}
	for _, r := range a {
		if unicode.IsControl(r) || r == ' ' || r == ' ' {
			return "", false
		}
	}
	p, err := mail.ParseAddress("<" + a + ">")
	if err != nil || p.Address != a {
		return "", false
	}
	at := strings.LastIndexByte(a, '@')
	if at < 1 || at == len(a)-1 || at > 64 {
		return "", false
	}
	return a[:at] + "@" + strings.ToLower(a[at+1:]), true
}

func (ss *smtpSession) mailFrom(arg string, cs *bundle.ChannelSettings) {
	addr, params, ok := parsePath(arg, "FROM")
	if !ok {
		ss.reply(501, "5.5.4", "Syntax: MAIL FROM:<address>")
		return
	}
	if addr != "" {
		if addr, ok = validAddress(addr); !ok {
			ss.reply(501, "5.1.7", "The sender address is not valid")
			return
		}
	}
	max := cs.MaxMessageBytes
	if max <= 0 {
		max = defaultMessage
	}
	max = min(max, hardMessageCap)
	for k, v := range params {
		switch k {
		case "SIZE":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 {
				ss.reply(501, "5.5.4", "SIZE is not a number")
				return
			}
			if n > max {
				ss.reply(552, "5.3.4", "The message is larger than this gateway accepts")
				return
			}
			ss.tx.declared = n
		case "BODY":
			if !strings.EqualFold(v, "8BITMIME") && !strings.EqualFold(v, "7BIT") {
				ss.reply(501, "5.5.4", "BODY is 7BIT or 8BITMIME")
				return
			}
			ss.tx.eightbit = strings.EqualFold(v, "8BITMIME")
		case "SMTPUTF8":
			ss.tx.utf8 = true
		default:
			ss.reply(555, "5.5.4", "Parameter not supported")
			return
		}
	}
	if cs.OwnSendersOnly() && addr != "" && !ownDomain(cs, addr) {
		ss.g.count("mail_unproven")
		ss.reply(550, "5.7.1", unwelcome)
		return
	}
	ss.tx.from, ss.tx.hasFrom = addr, true
	ss.reply(250, "2.1.0", "Ok")
}

func (ss *smtpSession) rcptTo(arg string, cs *bundle.ChannelSettings) {
	addr, params, ok := parsePath(arg, "TO")
	if ok && len(params) > 0 {
		ss.reply(555, "5.5.4", "Parameter not supported")
		return
	}
	if !ok {
		ss.reply(501, "5.5.4", "Syntax: RCPT TO:<address>")
		return
	}
	var valid bool
	if addr, valid = validAddress(addr); !valid {
		ss.reply(501, "5.1.3", "The recipient address is not valid")
		return
	}
	max := cs.MaxRecipients
	if max <= 0 {
		max = 100
	}
	if len(ss.tx.rcpts) >= max {
		ss.reply(452, "4.5.3", "Too many recipients in one message; send the rest separately")
		return
	}
	// A bounce has no sender: it may go to your own people, nowhere else.
	if cs.OwnSendersOnly() && ss.tx.from == "" && !ownDomain(cs, addr) {
		ss.g.count("mail_unproven")
		ss.reply(550, "5.7.1", unwelcome)
		return
	}
	if !slices.Contains(ss.tx.rcpts, addr) {
		ss.tx.rcpts = append(ss.tx.rcpts, addr)
	}
	ss.reply(250, "2.1.5", "Ok")
}

// readData reads the message up to the line that holds only a dot. Only CRLF
// ends a line: a bare line feed or carriage return could end the message for
// another system and not for this one, which is how mail is smuggled.
func (ss *smtpSession) readData(limit int64, take func(int64) bool) (data []byte, bare, tooBig, busy bool, err error) {
	ss.pc.d, ss.pc.hard = ss.m.opt.ReadTimeout, time.Now().Add(15*time.Minute)
	var buf bytes.Buffer
	var line []byte
	var reserved int64
	for {
		chunk, rerr := ss.br.ReadSlice('\n')
		line = append(line, chunk...)
		if errors.Is(rerr, bufio.ErrBufferFull) {
			if len(line) > maxLineBytes {
				bare = true // a line this long is no mail
				line = line[:0]
			}
			continue
		}
		if rerr != nil {
			return nil, false, false, false, rerr
		}
		l := line
		line = line[:0:0]
		if bytes.Equal(l, []byte(".\r\n")) {
			return buf.Bytes(), bare, tooBig, busy, nil
		}
		body := bytes.TrimSuffix(l, []byte("\r\n"))
		if !bytes.HasSuffix(l, []byte("\r\n")) || bytes.IndexByte(body, '\r') >= 0 || bytes.IndexByte(body, '\n') >= 0 {
			bare = true
		}
		if bytes.HasPrefix(l, []byte("..")) {
			l = l[1:]
		}
		if tooBig || busy {
			continue // keep reading to stay in step, but keep nothing
		}
		if int64(buf.Len()+len(l)) > limit {
			tooBig = true
			buf = bytes.Buffer{}
			continue
		}
		for int64(buf.Len()+len(l)) > reserved {
			if !take(16 << 10) {
				busy = true
				buf = bytes.Buffer{}
				break
			}
			reserved += 16 << 10
		}
		if !busy {
			buf.Write(l)
		}
	}
}

func (ss *smtpSession) data(ctx context.Context, cs *bundle.ChannelSettings) bool {
	max := cs.MaxMessageBytes
	if max <= 0 {
		max = defaultMessage
	}
	max = min(max, hardMessageCap)
	tx := ss.tx
	ss.reply(354, "", "End data with <CR><LF>.<CR><LF>")
	var held int64
	give := func() { ss.g.mailBytes.Add(-held); held = 0 }
	defer give()
	take := func(n int64) bool {
		if ss.g.mailBytes.Add(n) > ss.m.opt.MaxBytesInFlight {
			ss.g.mailBytes.Add(-n)
			return false
		}
		held += n
		return true
	}
	data, bare, tooBig, busy, err := ss.readData(max, take)
	if err != nil {
		return false // the client left in the middle of the message: nothing was accepted
	}
	ss.reset()
	switch {
	case busy:
		ss.g.count("mail_busy")
		ss.reply(452, "4.3.1", "The gateway is taking in as much mail as it can right now; try again later")
		return true
	case tooBig:
		ss.reply(552, "5.3.4", "The message is larger than this gateway accepts")
		return true
	case bare:
		ss.reply(550, "5.6.0", "The message has bare line feeds or carriage returns; send lines that end in CR LF")
		return true
	case len(data) == 0:
		ss.reply(554, "5.6.0", "The message is empty")
		return true
	}
	// The policy that stands when the last byte has arrived decides, not the
	// one from before the message was sent.
	s := ss.g.state.Load()
	rt := ss.m.route(s)
	if rt == nil {
		ss.reply(451, "4.3.2", "This mail route is not available; try again later")
		return true
	}
	cs = rt.channel()
	if ss.g.mailProblem(rt) != "" {
		ss.reply(451, "4.3.5", "This mail relay is closed")
		return true
	}
	// The proof comes first, and the header leaves the message with it: what
	// is inspected, recorded, held and delivered never holds the secret.
	if cs.SenderHeader != "" {
		var values []string
		data, values = stripHeader(data, cs.SenderHeader)
		secrets, err := ss.g.senderSecrets(cs)
		if err != nil {
			ss.reply(451, "4.3.5", "This mail relay is closed")
			return true
		}
		if !provesSender(values, secrets) {
			ss.g.count("mail_unproven")
			ss.reply(550, "5.7.1", unwelcome)
			return true
		}
	}
	// The route may have changed while the message arrived.
	foreign := tx.from != "" && !ownDomain(cs, tx.from) || tx.from == "" && slices.ContainsFunc(tx.rcpts, func(r string) bool { return !ownDomain(cs, r) })
	if cs.OwnSendersOnly() && foreign {
		ss.g.count("mail_unproven")
		ss.reply(550, "5.7.1", unwelcome)
		return true
	}
	code, enhanced, text := ss.m.accept(ctx, s, rt, cs, tx, data)
	give() // before the answer: whoever reads it may send the next message at once
	ss.reply(code, enhanced, text)
	return true
}

// accept decides for each recipient, stores what is to be delivered or held,
// and answers. Nothing is accepted before it is on disk.
func (m *mailRelay) accept(ctx context.Context, s *state, rt *route, cs *bundle.ChannelSettings, tx mailTx, data []byte) (int, string, string) {
	g := m.g
	id := mailID(tx.from, tx.rcpts, data)
	switch accepted, busy := m.q.seen(id); {
	case accepted:
		return 250, "2.0.0", "Ok: queued as " + id // the same message again: accepted once
	case busy:
		return 451, "4.3.0", "The same message is being taken in right now; try again later"
	}
	started := time.Now()
	// The message once, the recipients one by one.
	cl := newClaims(nil)
	cl.file("message", nil, &attachment{name: "message.eml", media: "message/rfc822", data: data})
	lim := g.cfg.Limits
	lim.MaxInputBytes = max(lim.MaxInputBytes, int64(len(data))+1)
	view := viewMail(data)
	ins := inspect(ctx, s.eng, nil, g.cfg.Parse, lim, cl.parts)
	if len(view.text) > 0 {
		// The text of all parts joined, so that a value cut in two by the
		// structure of the message is still one value. The two readings are
		// merged by the larger count, so that a value is not counted twice.
		ins.merge(inspect(ctx, s.eng, nil, g.cfg.Parse, lim, []*part{{where: "message.text", node: str(string(view.text))}}))
	}
	if view.opaque != "" {
		ins.degrade("uninspectable", view.opaque)
	}
	if view.partial != "" {
		ins.degrade("partial", view.partial)
	}
	ins.summary.Digest = digest(data)
	ins.summary.MediaType = "message/rfc822"
	ins.summary.Bytes = int64(len(data))
	autoSub := suppressNotice(data, tx.from)

	// Records and logs never hold an address: the sender is a keyed hash of
	// the mailbox, stable on this gateway, and the groups say what policies need.
	subj := decision.Subject{Kind: "human", Provider: "mail", Assurance: "relay_asserted", Groups: groupsOf(cs.Groups, tx.from)}
	if tx.from != "" {
		subj.ID = "mailbox:" + hex.EncodeToString(g.sealKey().Derive("mailbox").Lookup("sender", strings.ToLower(tx.from)))[:16]
	}
	msg := &mailMessage{ID: id, Route: rt.Name, Sender: tx.from, Received: g.now(), Digest: ins.summary.Digest, Bytes: int64(len(data)), Auto: autoSub, Notice: false}
	for _, c := range ins.summary.Classes {
		msg.Classes = append(msg.Classes, c.Class)
	}
	msg.MaxTier = maxTierOf(ins.summary.Classes)
	hold := time.Duration(cs.HoldHours) * time.Hour
	if hold <= 0 {
		hold = 72 * time.Hour
	}
	// Every recipient is decided before anything is recorded: a record says
	// "queued" or "held" only of a message that is on disk.
	var results []recipientRecord
	for _, addr := range tx.rcpts {
		dest := m.recipientDestination(s, cs, addr)
		req := g.channelRequest(s, decision.ActionMailSend, decision.ChannelEmail, subj, destination(dest), id)
		req.Content = &ins.summary
		req.Operation = id
		o := g.decide(s, req)
		o.added = time.Since(started)
		rcpt := mailRecipient{Address: addr, Decision: o.dec.ID, Dest: dest.ID, Req: *o.req, Dec: o.dec}
		permit := o.dec.Outcome.Permits()
		if permit {
			if what := unfulfillable(o.dec.Obligations); what != "" {
				o.refuse(decision.CodeRuleDenied, "The policy requires "+what+", which this gateway cannot do to mail.")
				permit = false
			} else if tr := ins.apply(o.dec.Obligations, dest.Locality == "local", noGuard{}); tr.refused != "" {
				o.refuse(decision.CodeRuleDenied, "The policy requires "+tr.refused+", which this gateway cannot do for mail.")
				permit = false
			}
		}
		rcpt.Code, rcpt.Message = explain(&o.dec)
		if len(o.dec.Reasons) > 0 {
			rcpt.Rule = o.dec.Reasons[0].RuleID
		}
		rcpt.Alternative = o.dec.Alternative
		rel := gatewayctl.Release{Status: "withheld", Digest: ins.summary.Digest, Bytes: int64(len(data))}
		switch {
		case permit:
			rcpt.State = "queued"
			rel.Status, rel.Note = "queued", "accepted by the relay; delivery to the next hop follows"
		case o.dec.Outcome == decision.Hold || o.dec.Outcome == decision.Quarantine:
			rcpt.State = "held"
			rcpt.NeedsOther = rcpt.Code == decision.CodeApprovalRequired
			rel.Status, rel.Note = "held", "kept on the gateway until a person decides or the hold ends"
		default:
			rcpt.State = "refused"
		}
		o.req.Operation = id
		results = append(results, recipientRecord{o, rel})
		msg.Recipients = append(msg.Recipients, rcpt)
	}
	live := 0
	for _, r := range msg.Recipients {
		if r.State != "refused" {
			live++
		}
	}
	// notStored records what became of a message that was decided and then not
	// accepted.
	notStored := func() {
		for _, x := range results {
			if x.rel.Status != "withheld" {
				x.rel.Status, x.rel.Note = "failed", "the message was not accepted: the gateway could not keep it"
			}
			if err := g.recordFinal(x.o, x.rel); err != nil {
				g.log.Error("decision record not stored", "message", id)
			}
		}
	}
	record := func() bool {
		ok := true
		for _, x := range results {
			if err := g.recordFinal(x.o, x.rel); err != nil && x.o.dec.Mode != decision.ModeObserve {
				ok = false
			}
		}
		return ok
	}
	if live == 0 {
		if !record() {
			return 452, "4.3.1", "The gateway cannot record its decision right now; try again later"
		}
		// Everyone refused: a plain 550 for the whole message. The sending
		// system tells its user, and no notice is needed.
		r := msg.Recipients[0]
		text := fmt.Sprintf("Refused by data policy (%s): %s Decision %s.", r.Code, r.Message, r.Decision)
		if r.Alternative != "" {
			text += " " + r.Alternative
		}
		m.g.stats.mu.Lock()
		m.g.stats.outcomes["mail_refused"]++
		m.g.stats.mu.Unlock()
		return 550, "5.7.1", text
	}
	if hold > 0 {
		for _, r := range msg.Recipients {
			if r.State == "held" {
				msg.Hold = &mailHold{Round: 1, At: g.now(), Expires: g.now().Add(hold)}
				break
			}
		}
	}
	switch err := m.q.stage(msg, data); {
	case errors.Is(err, errMailBusy):
		return 451, "4.3.0", "The same message is being taken in right now; try again later"
	case errors.Is(err, errMailFull):
		notStored()
		return 452, "4.3.1", "The gateway has no room for more mail right now; try again later"
	case err != nil:
		g.log.Error("mail not stored", "message", id)
		notStored()
		return 451, "4.3.0", "The gateway could not store the message; try again later"
	}
	if !record() {
		// Without evidence the relay does not take responsibility for the
		// message; the sending system keeps it and tries again.
		m.q.drop(msg)
		return 452, "4.3.1", "The gateway cannot record its decision right now; try again later"
	}
	if err := m.q.activate(msg); err != nil {
		g.log.Error("mail not stored", "message", id)
		m.q.drop(msg)
		notStored()
		return 451, "4.3.0", "The gateway could not store the message; try again later"
	}
	return 250, "2.0.0", "Ok: queued as " + id
}

type recipientRecord struct {
	o   *outcome
	rel gatewayctl.Release
}

// recipientDestination finds where one recipient is: a mapping of the route,
// then a registered destination that lists the domain, then an unregistered
// external recipient.
func (m *mailRelay) recipientDestination(s *state, cs *bundle.ChannelSettings, addr string) *bundle.Destination {
	a := strings.ToLower(addr)
	_, dom, _ := strings.Cut(a, "@")
	for _, k := range []string{a, "@" + dom} {
		if id := cs.Recipients[k]; id != "" {
			if d := s.dests[id]; d != nil {
				return d
			}
		}
	}
	if d, _ := s.matchHost(dom); d != nil {
		return d
	}
	return &bundle.Destination{Kind: "person", Trust: "unapproved", Locality: "external", Provider: dom}
}

func maxTierOf(cs []decision.ClassSummary) string {
	best, rank := "", -1
	order := map[string]int{"public": 0, "internal": 1, "confidential": 2, "restricted": 3}
	for _, c := range cs {
		if r, ok := order[c.Tier]; ok && r > rank {
			best, rank = c.Tier, r
		}
	}
	return best
}

// merge adds what another reading of the same content found. The classes keep
// the larger count; the inspection is as weak as the weaker reading.
func (in *inspection) merge(o *inspection) {
	by := map[string]int{}
	for i, c := range in.summary.Classes {
		by[c.Class] = i
	}
	for _, c := range o.summary.Classes {
		i, ok := by[c.Class]
		if !ok {
			in.summary.Classes = append(in.summary.Classes, c)
			continue
		}
		x := &in.summary.Classes[i]
		x.Count, x.MaxConfidence = max(x.Count, c.Count), max(x.MaxConfidence, c.MaxConfidence)
		if x.State != c.State {
			x.State = "unknown"
		}
	}
	slices.SortFunc(in.summary.Classes, func(a, b decision.ClassSummary) int { return strings.Compare(a.Class, b.Class) })
	if o.summary.Inspection != "complete" {
		in.degrade(o.summary.Inspection, o.summary.InspectionNote)
	}
}
