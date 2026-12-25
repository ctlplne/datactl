package gateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/gatewayctl"
)

// ICAPOptions configure the ICAP listener of a gateway. Which routes exist and
// what the policy says come from the signed bundle; this is only the local
// shape of the server.
type ICAPOptions struct {
	MaxConnections   int           // 256 when zero
	IdleTimeout      time.Duration // between requests on one connection; 60 s when zero
	ReadTimeout      time.Duration // for one read inside a request; 30 s when zero
	MaxRequests      int           // per connection before the gateway closes it; 1000 when zero
	MaxBytesInFlight int64
	InspectTimeout   time.Duration
	TLS              *tls.Config
}

// ServeICAP serves ICAP (RFC 3507) on ln until ctx ends. The service name of a
// request, the last segment of the ICAP URI, is the name of a route of kind
// icap.
func (g *Gateway) ServeICAP(ctx context.Context, ln net.Listener, opt ICAPOptions) error {
	if opt.MaxConnections <= 0 {
		opt.MaxConnections = 256
	}
	if opt.IdleTimeout <= 0 {
		opt.IdleTimeout = time.Minute
	}
	if opt.ReadTimeout <= 0 {
		opt.ReadTimeout = 30 * time.Second
	}
	if opt.MaxRequests <= 0 {
		opt.MaxRequests = 1000
	}
	if opt.MaxBytesInFlight <= 0 {
		opt.MaxBytesInFlight = defaultInFlight
	}
	if opt.InspectTimeout <= 0 {
		opt.InspectTimeout = 15 * time.Second
	}
	if opt.TLS != nil {
		ln = tls.NewListener(ln, opt.TLS)
	}
	g.icapUp.Store(true)
	defer g.icapUp.Store(false)
	sem := make(chan struct{}, opt.MaxConnections)
	var wg sync.WaitGroup
	defer context.AfterFunc(ctx, func() { _ = ln.Close() })()
	for {
		conn, err := ln.Accept()
		if err != nil {
			wg.Wait()
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case sem <- struct{}{}:
		default:
			// Honest about being full: the proxy decides whether to fail open
			// or closed, as it is configured to.
			_, _ = io.WriteString(conn, "ICAP/1.0 503 Service Unavailable\r\nConnection: close\r\nEncapsulated: null-body=0\r\n\r\n")
			_ = conn.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() {
				if v := recover(); v != nil {
					g.log.Error("icap connection panicked", "panic", fmt.Sprintf("%T", v))
				}
				_ = conn.Close()
			}()
			// The callback is removed with the connection, so that short
			// connections leave nothing behind.
			defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
			g.icapConn(conn, opt)
		}()
	}
}

func (g *Gateway) icapTag(s *state) string {
	// The tag changes with the policy, the bundle (which carries revocations,
	// destinations and routes) and the version of the classification rules,
	// so that a proxy drops what it cached under the old ones.
	sum := crypto.Digest([]byte(fmt.Sprintf("%s|%d|%d|%s", s.b.Tenant, s.b.Sequence, s.b.PolicyRevision, s.b.PolicyDigest)))
	return `"dctl-` + strings.TrimPrefix(sum, "sha256:")[:20] + `"`
}

type icapWriter struct {
	w   *bufio.Writer
	tag string
}

func (g *Gateway) icapConn(conn net.Conn, opt ICAPOptions) {
	pc := &progressConn{Conn: conn, d: opt.IdleTimeout}
	br := bufio.NewReaderSize(pc, 32<<10)
	bw := bufio.NewWriterSize(conn, 32<<10)
	for served := 0; served < opt.MaxRequests; served++ {
		pc.d, pc.hard = opt.IdleTimeout, time.Time{}
		if _, err := br.Peek(1); err != nil {
			return
		}
		pc.d, pc.hard = opt.ReadTimeout, time.Now().Add(4*opt.ReadTimeout)
		s := g.state.Load()
		if !g.icapExchange(pc, br, bw, s, opt) {
			return
		}
	}
}

var errICAPNoService = errors.New("icap: no such service")

// icapExchange reads and answers one request and reports whether the
// connection stays.
func (g *Gateway) icapExchange(conn *progressConn, br *bufio.Reader, bw *bufio.Writer, s *state, opt ICAPOptions) bool {
	var rt *route
	var held int64
	give := func() { g.icapBytes.Add(-held); held = 0 }
	defer give()
	take := func(n int64) bool {
		if g.icapBytes.Add(n) > opt.MaxBytesInFlight {
			g.icapBytes.Add(-n)
			return false
		}
		held += n
		return true
	}
	cont := func() error {
		_ = conn.SetWriteDeadline(time.Now().Add(opt.ReadTimeout))
		_, err := io.WriteString(conn, "ICAP/1.0 100 Continue\r\n\r\n")
		return err
	}
	// Who may use the service and how much it takes is decided after the
	// headers: a stranger's body is never read.
	admit := func(req *icapRequest) (int64, error) {
		if s != nil {
			if r := s.routes[req.Service]; r != nil && r.Kind == "icap" {
				rt = r
			}
		}
		if rt == nil {
			return 0, errICAPNoService
		}
		if !inNetworks(conn.RemoteAddr(), rt.channel().TrustedProxies) {
			return 0, errICAPUntrusted
		}
		return icapBodyLimit(rt), nil
	}
	req, err := readICAP(br, admission{admit: admit, take: take}, cont)
	_ = conn.SetWriteDeadline(time.Now().Add(opt.ReadTimeout))
	tag := `"dctl-none"`
	if s != nil {
		tag = g.icapTag(s)
	}
	w := &icapWriter{w: bw, tag: tag}
	if err != nil {
		status := "400 Bad request"
		switch {
		case errors.Is(err, errICAPNoService):
			status = "404 ICAP Service not found"
		case errors.Is(err, errICAPUntrusted):
			status = "403 Forbidden"
			g.count("icap_untrusted_client")
		case errors.Is(err, errICAPBusy):
			status = "503 Service Unavailable"
			g.count("icap_busy")
		case errors.Is(err, errICAPVersion):
			status = "505 ICAP version not supported"
		case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), isTimeout(err):
			return false // the peer went away or was too slow; there is nobody to answer
		}
		_, _ = io.WriteString(conn, "ICAP/1.0 "+status+"\r\nISTag: "+tag+"\r\nConnection: close\r\nEncapsulated: null-body=0\r\n\r\n")
		give() // the body is not kept while the rest drains
		linger(conn, br)
		return false
	}
	keep := g.icapServe(w, s, rt, req, opt, take)
	give() // before the end of the answer: whoever reads it may send the next body at once
	if err := bw.Flush(); err != nil {
		return false
	}
	if req.TooBig {
		linger(conn, br)
		return false
	}
	return keep && !strings.EqualFold(req.Header.Get("Connection"), "close")
}

// linger lets the rest of a body that is still on its way arrive, up to a
// bound, so that the proxy reads the answer instead of a reset.
func linger(conn *progressConn, br *bufio.Reader) {
	conn.d, conn.hard = 2*time.Second, time.Now().Add(2*time.Second)
	_, _ = io.CopyN(io.Discard, br, 64<<20)
}

// icapBodyLimit is the largest body a route's service reads.
func icapBodyLimit(rt *route) int64 {
	if n := rt.Settings.MaxRequestBytes; n > 0 {
		return n
	}
	return defaultICAPBody
}

const (
	defaultICAPBody = 32 << 20
	defaultInFlight = 256 << 20
)

var errICAPUntrusted = errors.New("icap: the client is not a trusted proxy")

// progressConn pushes the read deadline forward on every read, so a slow
// client that keeps sending is served and one that stalls is dropped.
type progressConn struct {
	net.Conn
	d    time.Duration
	hard time.Time // end of the request, however steadily it trickles in
}

func (p *progressConn) Read(b []byte) (int, error) {
	t := time.Now().Add(p.d)
	if !p.hard.IsZero() && t.After(p.hard) {
		t = p.hard
	}
	_ = p.SetReadDeadline(t)
	return p.Conn.Read(b)
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (w *icapWriter) str(s string) { _, _ = w.w.WriteString(s) }

func (w *icapWriter) head(code, text string, extra ...string) {
	fmt.Fprintf(w.w, "ICAP/1.0 %s %s\r\nServer: datactl-gateway\r\nISTag: %s\r\nDate: %s\r\n", code, text, w.tag, time.Now().UTC().Format(http.TimeFormat))
	for _, e := range extra {
		w.str(e + "\r\n")
	}
}

// icapServe answers one request. It reports whether the connection stays.
func (g *Gateway) icapServe(w *icapWriter, s *state, rt *route, req *icapRequest, opt ICAPOptions, take func(int64) bool) bool {
	switch req.Method {
	case http.MethodOptions:
		if s == nil || rt == nil {
			w.head("404", "ICAP Service not found", "Encapsulated: null-body=0")
			w.str("\r\n")
			return true
		}
		w.head("200", "OK", "Methods: REQMOD, RESPMOD", "Service: datactl gateway", "Allow: 204", "Preview: 1024", "Transfer-Preview: *", "Options-TTL: 300",
			fmt.Sprintf("Max-Connections: %d", opt.MaxConnections), "Encapsulated: null-body=0")
		w.str("\r\n")
		return true
	case "REQMOD", "RESPMOD":
	default:
		w.head("501", "Method not implemented", "Encapsulated: null-body=0")
		w.str("\r\n")
		return true
	}
	if s == nil || rt == nil {
		w.head("404", "ICAP Service not found", "Encapsulated: null-body=0")
		w.str("\r\n")
		return true
	}
	if req.Method == "REQMOD" && len(req.ReqHdr) == 0 || req.Method == "RESPMOD" && len(req.ResHdr) == 0 {
		w.head("400", "Bad request", "Encapsulated: null-body=0")
		w.str("\r\n")
		return false
	}
	// The HTTP message that was handed over.
	reqHTTP, err := parseHTTPHeaders(req.ReqHdr, true)
	if err != nil && len(req.ReqHdr) > 0 {
		w.head("400", "Bad request", "Encapsulated: null-body=0")
		w.str("\r\n")
		return false
	}
	var resHTTP *httpHead
	if req.Method == "RESPMOD" {
		if resHTTP, err = parseHTTPHeaders(req.ResHdr, false); err != nil {
			w.head("400", "Bad request", "Encapsulated: null-body=0")
			w.str("\r\n")
			return false
		}
	}
	// A request is judged with its address even when it has no body: data
	// leaves in paths and queries. A response without a body holds nothing.
	if req.Method == "RESPMOD" && (!req.HasBody || len(req.Body) == 0 && !req.TooBig) {
		g.icapAllow(w, req, nil)
		return true
	}
	out := g.icapDecide(s, rt, req, reqHTTP, resHTTP, opt, take)
	if out.busy {
		g.count("icap_busy")
		w.head("503", "Service Unavailable", "Connection: close", "Encapsulated: null-body=0")
		w.str("\r\n")
		return false
	}
	if out.allow {
		g.icapAllow(w, req, out)
		return true
	}
	g.icapBlock(w, out)
	return !req.TooBig
}

// icapAllow answers "no change". When the client did not say that it accepts
// 204, the message is returned as it came.
func (g *Gateway) icapAllow(w *icapWriter, req *icapRequest, _ *icapResult) {
	if req.Header.Get("Allow") != "" && strings.Contains(req.Header.Get("Allow"), "204") || req.Previewed || req.Preview >= 0 && !req.HasBody {
		w.head("204", "No Content", "Encapsulated: null-body=0")
		w.str("\r\n")
		return
	}
	var enc []string
	off := 0
	var head [][]byte
	if len(req.ReqHdr) > 0 {
		enc = append(enc, fmt.Sprintf("req-hdr=%d", off))
		off += len(req.ReqHdr)
		head = append(head, req.ReqHdr)
	}
	if len(req.ResHdr) > 0 {
		enc = append(enc, fmt.Sprintf("res-hdr=%d", off))
		off += len(req.ResHdr)
		head = append(head, req.ResHdr)
	}
	switch {
	case !req.HasBody:
		enc = append(enc, fmt.Sprintf("null-body=%d", off))
	case req.Method == "REQMOD":
		enc = append(enc, fmt.Sprintf("req-body=%d", off))
	default:
		enc = append(enc, fmt.Sprintf("res-body=%d", off))
	}
	w.head("200", "OK", "Encapsulated: "+strings.Join(enc, ", "))
	w.str("\r\n")
	for _, h := range head {
		_, _ = w.w.Write(h)
	}
	if req.HasBody {
		_ = writeChunked(w.w, req.Body)
	}
}

// icapBlock replaces the message with a block page. It explains the reason
// and the permitted way, and never repeats what was sent.
func (g *Gateway) icapBlock(w *icapWriter, out *icapResult) {
	status, text := http.StatusForbidden, "Forbidden"
	if out.code == decision.CodeEvidenceUnavailable || out.code == decision.CodePolicyStale || out.code == decision.CodePolicyMissing {
		status, text = http.StatusServiceUnavailable, "Service Unavailable"
	}
	page := blockPage(out)
	hdr := fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nCache-Control: no-store\r\nX-Datactl-Decision: %s\r\nX-Datactl-Reason: %s\r\nConnection: close\r\n\r\n",
		status, text, len(page), out.decisionID, out.code)
	w.head("200", "OK", fmt.Sprintf("Encapsulated: res-hdr=0, res-body=%d", len(hdr)))
	w.str("\r\n")
	w.str(hdr)
	_ = writeChunked(w.w, page)
}

func blockPage(out *icapResult) []byte {
	var b bytes.Buffer
	b.WriteString("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Blocked by data policy</title></head><body>")
	b.WriteString("<h1>This transfer was blocked by your organisation's data policy</h1>")
	b.WriteString("<p>" + html.EscapeString(out.message) + "</p>")
	if out.alternative != "" {
		b.WriteString("<p><strong>What you can do instead:</strong> " + html.EscapeString(out.alternative) + "</p>")
	} else {
		b.WriteString("<p><strong>What you can do instead:</strong> use a destination that your organisation has approved, or ask the security team to review this transfer.</p>")
	}
	b.WriteString("<p>Nothing you sent is shown here or stored with this page.</p>")
	b.WriteString("<p><small>Reason: " + html.EscapeString(out.code) + " &middot; Decision: " + html.EscapeString(out.decisionID) + "</small></p>")
	b.WriteString("</body></html>")
	return b.Bytes()
}

type icapResult struct {
	allow       bool
	busy        bool // no room to unpack the body now
	code        string
	message     string
	alternative string
	decisionID  string
}

// httpHead is the part of an HTTP message that decides where data goes.
type httpHead struct {
	method string
	target string
	status int
	header textproto.MIMEHeader
}

func parseHTTPHeaders(raw []byte, request bool) (*httpHead, error) {
	if len(raw) == 0 {
		return nil, errICAPSyntax
	}
	tp := textproto.NewReader(bufio.NewReader(bytes.NewReader(raw)))
	line, err := tp.ReadLine()
	if err != nil {
		return nil, errICAPSyntax
	}
	h := &httpHead{}
	f := strings.Fields(line)
	if request {
		if len(f) < 2 {
			return nil, errICAPSyntax
		}
		h.method, h.target = strings.ToUpper(f[0]), f[1]
	} else {
		if len(f) < 2 || !strings.HasPrefix(f[0], "HTTP/") {
			return nil, errICAPSyntax
		}
		h.status, _ = strconv.Atoi(f[1])
	}
	if h.header, err = tp.ReadMIMEHeader(); err != nil {
		return nil, errICAPSyntax
	}
	return h, nil
}

// host is the host the request goes to.
func (h *httpHead) host() string {
	if u, err := url.Parse(h.target); err == nil && u.Host != "" {
		return u.Host
	}
	if h.method == "CONNECT" {
		return h.target
	}
	return h.header.Get("Host")
}

// icapDecide classifies the address and the body and decides. It always
// records the decision.
func (g *Gateway) icapDecide(s *state, rt *route, req *icapRequest, rq, rs *httpHead, opt ICAPOptions, take func(int64) bool) *icapResult {
	cs := rt.channel()
	subj := decision.Subject{Kind: "human", Provider: "proxy"}
	userHdr, addrHdr := cs.UserHeader, cs.AddressHeader
	if userHdr == "" {
		userHdr = "X-Authenticated-User"
	}
	if addrHdr == "" {
		addrHdr = "X-Client-IP"
	}
	user, addr := cleanIdentity(req.Header.Get(userHdr)), cleanIdentity(req.Header.Get(addrHdr))
	switch {
	case user != "":
		subj.ID, subj.Assurance = user, "proxy"
		subj.Groups = groupsOf(cs.Groups, user, addr)
	case addr != "":
		subj.Kind, subj.ID, subj.Assurance = "workload", "ip:"+addr, "address"
		subj.Groups = groupsOf(cs.Groups, addr)
	}
	host, dest := "", destination(rt.dest) // the route's destination stands for every web host that is not registered
	if rq != nil {
		host = rq.host()
	}
	if d, ambiguous := s.matchHost(host); d != nil {
		dest = destination(d)
	} else if ambiguous {
		dest.ID = "" // two destinations claim the host: it is none of them
	}
	action := decision.ActionFileUpload
	media, enc := "", ""
	carrier := rq
	if req.Method == "RESPMOD" {
		action, carrier = decision.ActionFileDownload, rs
	}
	if carrier != nil {
		media, enc = carrier.header.Get("Content-Type"), strings.ToLower(carrier.header.Get("Content-Encoding"))
	}
	body := &bodyParts{take: take}
	if req.HasBody && len(req.Body) > 0 && !req.TooBig { // a body over the limit is not read at all: it is not allowed unseen
		body = extractBody(req.Body, media, enc, take, icapBodyLimit(rt))
	}
	if body.busy {
		return &icapResult{busy: true}
	}
	if action == decision.ActionFileUpload && (body.form || len(req.Body) == 0 && !req.TooBig) {
		action = decision.ActionFormSubmit
	}
	if body.file { // multipart forms with files are uploads
		action = decision.ActionFileUpload
	}
	r := g.channelRequest(s, action, decision.ChannelGatewayICAP, subj, dest, hostOnly(host))
	parts := body.parts
	var address string
	if req.Method == "REQMOD" && rq != nil {
		if address = addressText(rq.target); address != "" {
			parts = append(parts, &part{where: "url", node: str(address)})
		}
	}
	if req.TooBig {
		body.degrade("uninspectable", "the body is larger than the limit")
	}
	ctx, cancel := context.WithTimeout(context.Background(), opt.InspectTimeout)
	defer cancel()
	limits := g.cfg.Limits
	limits.MaxInputBytes = max(limits.MaxInputBytes, icapBodyLimit(rt)+1)
	ins := inspect(ctx, s.eng, nil, g.cfg.Parse, limits, parts)
	ins.degradeFrom(body)
	ins.summary.MediaType = clip(media, 100)
	ins.summary.Bytes = int64(len(req.Body) + len(address))
	if len(req.Body) > 0 {
		ins.summary.Digest = digest(req.Body)
	}
	r.Content = &ins.summary
	o := g.decide(s, r)
	res := &icapResult{allow: o.dec.Outcome.Permits(), decisionID: o.dec.ID}
	if res.allow {
		if what := unfulfillable(o.dec.Obligations); what != "" {
			o.refuse(decision.CodeRuleDenied, "The policy requires "+what+", which this gateway cannot do to web traffic.")
			res.allow = false
		} else if tr := ins.apply(o.dec.Obligations, rt.dest.Locality == "local" && dest.Locality == "local", noGuard{}); tr.refused != "" {
			o.refuse(decision.CodeRuleDenied, "The policy requires "+tr.refused+", which this gateway cannot do for this traffic.")
			res.allow = false
		}
	}
	rel := gatewayctl.Release{Status: "advised", Digest: ins.summary.Digest, Bytes: ins.summary.Bytes, Note: "the proxy performs the transfer itself"}
	if !res.allow {
		rel.Status = "withheld"
	}
	o.added = time.Since(o.started)
	if err := g.recordFinal(o, rel); err != nil && o.dec.Mode != decision.ModeObserve {
		o.refuse(decision.CodeEvidenceUnavailable, "The gateway cannot record this operation, so it does not allow it.")
		res.allow = false
	}
	res.code, res.message = explain(&o.dec)
	res.alternative = o.dec.Alternative
	return res
}

// addressText is what the address of a request says, decoded: its path and
// each query parameter as "name: value", so that a value keeps its context.
func addressText(target string) string {
	u, err := url.Parse(target)
	if err != nil {
		// What cannot be taken apart is looked at as it is, decoded if possible.
		if plain, uerr := url.QueryUnescape(target); uerr == nil {
			return plain
		}
		return target
	}
	var lines []string
	if p := u.Path; p != "" && p != "/" {
		lines = append(lines, p)
	}
	for _, pair := range strings.Split(u.RawQuery, "&") {
		if pair == "" {
			continue
		}
		k, v, has := strings.Cut(pair, "=")
		if x, err := url.QueryUnescape(k); err == nil {
			k = x
		}
		if x, err := url.QueryUnescape(v); err == nil {
			v = x
		}
		if has {
			lines = append(lines, k+": "+v)
		} else {
			lines = append(lines, k)
		}
	}
	return strings.Join(lines, "\n")
}

func hostOnly(h string) string {
	if h == "" {
		return ""
	}
	return normalizeHost(h)
}

// noGuard is the guard of a channel that has no task: nothing was withheld
// earlier, and nothing is remembered.
type noGuard struct{}

func (noGuard) withhold(string, string) {}
func (noGuard) find(string) []hit       { return nil }
