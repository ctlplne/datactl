package notify

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/netx"
)

// destination is the one host and port that a channel may connect to.
type destination struct {
	host         string
	port         int
	allowPrivate bool
	guest        bool // of an organisation that does not run the server
	purpose      string
	caPEM        string
}

var (
	errPrivate   = errors.New("the destination resolves to a loopback, private or link-local address")
	errElsewhere = errors.New("the connection would leave the configured destination")
)

// privateAddr reports addresses that a channel may reach only when the
// operator allowed it for that channel.
func privateAddr(a netip.Addr) bool {
	a = a.Unmap()
	if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsUnspecified() || a.IsInterfaceLocalMulticast() {
		return true
	}
	for _, p := range specialPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

var specialPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "64:ff9b::/96", "2001:db8::/32"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

func (s *Service) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return []netip.Addr{ip}, nil
	}
	if s.Resolve != nil {
		return s.Resolve(ctx, host)
	}
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// dial connects to the destination and to nothing else. It resolves the name
// itself, checks every address it got at the moment of connecting, so that a
// name that changes its answer cannot lead somewhere else, and then connects to
// the checked address through netx.
func (s *Service) dial(ctx context.Context, d destination, network, address string) (net.Conn, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("address: %w", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || !strings.EqualFold(strings.TrimSuffix(host, "."), strings.TrimSuffix(d.host, ".")) || port != d.port {
		return nil, errElsewhere
	}
	addrs, err := s.resolve(ctx, d.host)
	if err != nil {
		return nil, fmt.Errorf("resolve: %w", err)
	}
	last := errors.New("the name has no address")
	tried := false
	for _, a := range addrs {
		if !d.allowPrivate && privateAddr(a) || d.guest && netx.OfTheHost(a) {
			continue
		}
		tried = true
		pol := netx.NewPolicy(netx.Rule{Host: a.Unmap().String(), Port: d.port, Purpose: d.purpose})
		if s.Observe != nil {
			pol.Observe(s.Observe)
		}
		c, err := pol.DialContext(ctx, network, net.JoinHostPort(a.Unmap().String(), strconv.Itoa(d.port)))
		if err == nil {
			return c, nil
		}
		last = err
	}
	if !tried && len(addrs) > 0 {
		return nil, errPrivate
	}
	return nil, last
}

func (d destination) tlsConfig() (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: d.host}
	if d.caPEM != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(d.caPEM)) {
			return nil, errors.New("the channel's certificate authority holds no certificate")
		}
		cfg.RootCAs = pool
	}
	return cfg, nil
}

// maxResponse bounds what is read from a receiver.
const maxResponse = 64 << 10

type httpResult struct {
	status int
	header http.Header
	body   []byte
}

// post sends one request. Redirects are never followed: a receiver that
// answers with one has not taken the message.
func (s *Service) post(ctx context.Context, d destination, rawURL string, header http.Header, body []byte) (*httpResult, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	cfg, err := d.tlsConfig()
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		Proxy:                  nil,
		DialContext:            func(ctx context.Context, n, a string) (net.Conn, error) { return s.dial(ctx, d, n, a) },
		TLSClientConfig:        cfg,
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  20 * time.Second,
		DisableKeepAlives:      true,
		ForceAttemptHTTP2:      true,
		MaxResponseHeaderBytes: 32 << 10,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	for k, v := range header {
		req.Header[k] = v
	}
	req.Header.Set("User-Agent", "datactl-notify")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return nil, err
	}
	return &httpResult{status: resp.StatusCode, header: resp.Header, body: b}, nil
}

// outcome is what one attempt achieved. The text is safe to store: it holds
// codes and counts, never message content, addresses or credentials.
type outcome struct {
	accepted  bool
	confirmed string // response, when the receiver proved it in its answer
	retry     bool   // a later attempt can succeed
	after     time.Duration
	code      string
	text      string
	pending   []string // mail recipients that still wait
	taken     int
	refused   int
}

// classifyConn turns a connection error into an outcome.
func classifyConn(err error) outcome {
	var (
		unknown  x509.UnknownAuthorityError
		invalid  x509.CertificateInvalidError
		hostName x509.HostnameError
		verify   *tls.CertificateVerificationError
	)
	switch {
	case errors.As(err, &unknown), errors.As(err, &invalid), errors.As(err, &hostName), errors.As(err, &verify):
		return outcome{code: "tls_verification_failed", text: "the certificate of the receiver could not be verified for this host name"}
	case errors.Is(err, errPrivate), errors.Is(err, errElsewhere), errors.Is(err, netx.ErrNotAllowed):
		return outcome{code: "destination_not_allowed", text: "the destination is not allowed: it is private, loopback or link-local, or it is not the configured one"}
	case errors.Is(err, context.DeadlineExceeded):
		return outcome{retry: true, code: "timeout", text: "the receiver did not answer in time"}
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return outcome{retry: true, code: "name_not_found", text: "the host name could not be looked up"}
	}
	return outcome{retry: true, code: "connection_failed", text: "the connection to the receiver failed or was cut"}
}

// retryAfter reads a Retry-After header: seconds or an HTTP date.
func retryAfter(h http.Header, now time.Time) time.Duration {
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return 0
	}
	if n, err := strconv.Atoi(v); err == nil {
		return min(time.Duration(max(n, 0))*time.Second, maxRetryAfter)
	}
	if t, err := http.ParseTime(v); err == nil {
		return min(max(t.Sub(now), 0), maxRetryAfter)
	}
	return 0
}

const maxRetryAfter = 6 * time.Hour

// classifyHTTP decides what an HTTP status means for every kind of receiver.
func classifyHTTP(r *httpResult, now time.Time) outcome {
	switch {
	case r.status >= 200 && r.status < 300:
		return outcome{accepted: true}
	case r.status >= 300 && r.status < 400:
		return outcome{code: "redirect_refused", text: fmt.Sprintf("the receiver answered with a redirect (%d); redirects are never followed", r.status)}
	case r.status == http.StatusTooManyRequests:
		return outcome{retry: true, after: retryAfter(r.header, now), code: "rate_limited", text: "the receiver asked to slow down (429)"}
	case r.status == http.StatusRequestTimeout || r.status == http.StatusTooEarly:
		return outcome{retry: true, after: retryAfter(r.header, now), code: "receiver_busy", text: fmt.Sprintf("the receiver could not take it now (%d)", r.status)}
	case r.status >= 500:
		return outcome{retry: true, after: retryAfter(r.header, now), code: "receiver_error", text: fmt.Sprintf("the receiver had an error (%d)", r.status)}
	case r.status == http.StatusUnauthorized || r.status == http.StatusForbidden:
		return outcome{code: "receiver_refused_credentials", text: fmt.Sprintf("the receiver refused the credentials or the address (%d)", r.status)}
	case r.status == http.StatusNotFound || r.status == http.StatusGone:
		return outcome{code: "receiver_not_found", text: fmt.Sprintf("the receiver does not know this address (%d); it may have been removed", r.status)}
	}
	return outcome{code: "receiver_rejected", text: fmt.Sprintf("the receiver rejected the message (%d)", r.status)}
}
