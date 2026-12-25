package receivers

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Kind is the provider that a receiver plays.
type Kind string

// The providers.
const (
	Webhook   Kind = "webhook"
	Slack     Kind = "slack"
	Teams     Kind = "teams"
	PagerDuty Kind = "pagerduty"
)

// HTTPOptions configure a receiver.
type HTTPOptions struct {
	Kind Kind
	// Secrets are the signing secrets of a webhook that the receiver accepts.
	// The first one signs receipts.
	Secrets []string
	// TLS makes the receiver speak HTTPS with this configuration.
	TLS *tls.Config
}

// HTTPSwitches make a receiver misbehave. The sequences are consumed one
// request at a time.
type HTTPSwitches struct {
	Status     []int         // forced answers for the next requests; 0 means a normal answer
	RetryAfter string        // sent with every forced answer
	Delay      time.Duration // wait before answering
	DropAfter  int           // for this many requests: record the message, then close the connection without an answer
	DropBefore int           // for this many requests: close the connection without reading anything
	RedirectTo string        // answer with a redirect to this address
	Receipt    string        // webhook: "response" (default none), "wrong" for a receipt with a bad signature
}

// Request is one request that arrived.
type Request struct {
	At         time.Time
	Path       string
	Header     http.Header
	Body       []byte
	MessageID  string   // from the message, when the provider's format has one
	SignedOK   bool     // webhook: a signature verified with one of the secrets
	SignedPrev bool     // webhook: the previous-secret signature verified too
	Problems   []string // violations of the provider's documented format
	Answered   bool
}

// HTTP is a receiver for one provider.
type HTTP struct {
	opt HTTPOptions
	srv *httptest.Server

	mu        sync.Mutex
	sw        HTTPSwitches
	reqs      []Request
	incidents map[string]string // pagerduty: dedup key to state
}

// NewHTTP starts a receiver on a free loopback port.
func NewHTTP(opt HTTPOptions) *HTTP {
	h := &HTTP{opt: opt, incidents: map[string]string{}}
	h.srv = httptest.NewUnstartedServer(http.HandlerFunc(h.handle))
	if opt.TLS != nil {
		h.srv.TLS = opt.TLS
		h.srv.StartTLS()
	} else {
		h.srv.Start()
	}
	return h
}

// URL is the base address.
func (h *HTTP) URL() string { return h.srv.URL }

// Host returns the host and port.
func (h *HTTP) Host() (string, int) {
	host, p, _ := net.SplitHostPort(strings.TrimPrefix(strings.TrimPrefix(h.srv.URL, "http://"), "https://"))
	n, _ := strconv.Atoi(p)
	return host, n
}

// Close stops the receiver.
func (h *HTTP) Close() { h.srv.Close() }

// Set changes the switches.
func (h *HTTP) Set(f func(*HTTPSwitches)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	f(&h.sw)
}

// Requests returns everything that arrived.
func (h *HTTP) Requests() []Request {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]Request(nil), h.reqs...)
}

// Incidents returns the state of each PagerDuty incident: triggered,
// acknowledged or resolved.
func (h *HTTP) Incidents() map[string]string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[string]string{}
	for k, v := range h.incidents {
		out[k] = v
	}
	return out
}

// Duplicates returns the message IDs that arrived more than once.
func (h *HTTP) Duplicates() map[string]int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := map[string]int{}
	for _, r := range h.reqs {
		if r.MessageID != "" {
			n[r.MessageID]++
		}
	}
	for k, v := range n {
		if v < 2 {
			delete(n, k)
		}
	}
	return n
}

func sign(secret string, at time.Time, body []byte) string {
	t := strconv.FormatInt(at.Unix(), 10)
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(t + "."))
	m.Write(body)
	return "t=" + t + ",v1=" + hex.EncodeToString(m.Sum(nil))
}

func verifySig(secret, header string, body []byte) bool {
	var ts int64
	var got string
	for _, part := range strings.Split(header, ",") {
		k, v, _ := strings.Cut(part, "=")
		switch k {
		case "t":
			ts, _ = strconv.ParseInt(v, 10, 64)
		case "v1":
			got = v
		}
	}
	if ts == 0 || got == "" || time.Since(time.Unix(ts, 0)).Abs() > 5*time.Minute {
		return false
	}
	want := sign(secret, time.Unix(ts, 0), body)
	return hmac.Equal([]byte(want), []byte("t="+strconv.FormatInt(ts, 10)+",v1="+got))
}

func (h *HTTP) handle(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	sw := &h.sw
	if sw.DropBefore > 0 {
		sw.DropBefore--
		h.mu.Unlock()
		hijackClose(w)
		return
	}
	h.mu.Unlock()
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	req := Request{At: time.Now(), Path: r.URL.Path, Header: r.Header.Clone(), Body: body}
	var probs []string
	switch h.opt.Kind {
	case Webhook:
		req.MessageID, probs = checkWebhook(body)
		for _, s := range h.opt.Secrets {
			if verifySig(s, r.Header.Get("Datactl-Signature"), body) {
				req.SignedOK = true
			}
			if r.Header.Get("Datactl-Signature-Previous") != "" && verifySig(s, r.Header.Get("Datactl-Signature-Previous"), body) {
				req.SignedPrev = true
			}
		}
		if !req.SignedOK && !req.SignedPrev {
			probs = append(probs, "no valid signature")
		}
		if id := r.Header.Get("Datactl-Message-Id"); id != req.MessageID {
			probs = append(probs, "the message id header and the body differ")
		}
	case Slack:
		probs = checkSlack(body)
	case Teams:
		probs = checkTeams(body)
	case PagerDuty:
		req.MessageID, probs = h.checkPagerDuty(body)
	}
	if r.Method != http.MethodPost || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		probs = append(probs, "a message is a POST with a JSON body")
	}
	req.Problems = probs

	h.mu.Lock()
	drop := sw.DropAfter > 0
	if drop {
		sw.DropAfter--
	}
	var forced int
	if len(sw.Status) > 0 {
		forced, sw.Status = sw.Status[0], sw.Status[1:]
	}
	delay, retry, redirect, receipt := sw.Delay, sw.RetryAfter, sw.RedirectTo, sw.Receipt
	if !drop && redirect == "" {
		req.Answered = true
	}
	// A request that the receiver turned away is not a message it has kept.
	kept := forced == 0 || forced/100 == 2
	if forced != 0 && !kept {
		req.MessageID = ""
	}
	h.reqs = append(h.reqs, req)
	h.mu.Unlock()

	time.Sleep(delay)
	if drop {
		hijackClose(w)
		return
	}
	if redirect != "" {
		http.Redirect(w, r, redirect, http.StatusTemporaryRedirect)
		return
	}
	if forced != 0 {
		if retry != "" {
			w.Header().Set("Retry-After", retry)
		}
		w.WriteHeader(forced)
		return
	}
	if h.opt.Kind == Webhook && len(h.opt.Secrets) > 0 && req.MessageID != "" {
		switch receipt {
		case "response":
			w.Header().Set("Datactl-Receipt", sign(h.opt.Secrets[0], time.Now(), []byte("receipt:"+req.MessageID)))
		case "wrong":
			w.Header().Set("Datactl-Receipt", sign("not-the-secret-at-all", time.Now(), []byte("receipt:"+req.MessageID)))
		}
	}
	switch h.opt.Kind {
	case Slack:
		_, _ = io.WriteString(w, "ok")
	case Teams:
		w.WriteHeader(http.StatusAccepted)
	case PagerDuty:
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, `{"status":"success","message":"Event processed"}`)
	default:
		w.WriteHeader(http.StatusOK)
	}
}

func hijackClose(w http.ResponseWriter) {
	if hj, ok := w.(http.Hijacker); ok {
		if c, _, err := hj.Hijack(); err == nil {
			_ = c.Close()
			return
		}
	}
	panic(http.ErrAbortHandler)
}

func checkWebhook(body []byte) (string, []string) {
	var p map[string]any
	if err := json.Unmarshal(body, &p); err != nil {
		return "", []string{"body is not JSON"}
	}
	var probs []string
	for _, k := range []string{"id", "time", "type", "subject", "text", "ref", "severity"} {
		if _, ok := p[k]; !ok {
			probs = append(probs, "missing "+k)
		}
	}
	if t, _ := p["time"].(string); t != "" {
		if _, err := time.Parse(time.RFC3339, t); err != nil {
			probs = append(probs, "time is not RFC 3339")
		}
	}
	id, _ := p["id"].(string)
	return id, probs
}

func checkSlack(body []byte) []string {
	var p struct {
		Text   string `json:"text"`
		Blocks []struct {
			Type string `json:"type"`
		} `json:"blocks"`
	}
	if err := json.Unmarshal(body, &p); err != nil {
		return []string{"body is not JSON"}
	}
	var probs []string
	if p.Text == "" {
		probs = append(probs, "no_text")
	}
	if strings.ContainsAny(p.Text, "<>") && !strings.Contains(p.Text, "&lt;") {
		probs = append(probs, "unescaped control characters in text")
	}
	if len(p.Blocks) > 50 {
		probs = append(probs, "more than 50 blocks")
	}
	return probs
}

func checkTeams(body []byte) []string {
	var p struct {
		Type        string `json:"type"`
		Attachments []struct {
			ContentType string `json:"contentType"`
			Content     struct {
				Type    string           `json:"type"`
				Version string           `json:"version"`
				Body    []map[string]any `json:"body"`
			} `json:"content"`
		} `json:"attachments"`
	}
	if err := json.Unmarshal(body, &p); err != nil {
		return []string{"body is not JSON"}
	}
	var probs []string
	if p.Type != "message" || len(p.Attachments) != 1 {
		return []string{"expected one message with one attachment"}
	}
	a := p.Attachments[0]
	if a.ContentType != "application/vnd.microsoft.card.adaptive" || a.Content.Type != "AdaptiveCard" || a.Content.Version == "" || len(a.Content.Body) == 0 {
		probs = append(probs, "not an adaptive card")
	}
	if len(body) > 28<<10 {
		probs = append(probs, "larger than 28 KB")
	}
	return probs
}

func (h *HTTP) checkPagerDuty(body []byte) (string, []string) {
	var p struct {
		RoutingKey  string `json:"routing_key"`
		EventAction string `json:"event_action"`
		DedupKey    string `json:"dedup_key"`
		Payload     *struct {
			Summary       string         `json:"summary"`
			Source        string         `json:"source"`
			Severity      string         `json:"severity"`
			CustomDetails map[string]any `json:"custom_details"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(body, &p); err != nil {
		return "", []string{"body is not JSON"}
	}
	var probs []string
	if p.RoutingKey == "" {
		probs = append(probs, "no routing_key")
	}
	if len(p.DedupKey) > 255 {
		probs = append(probs, "dedup_key longer than 255")
	}
	id := ""
	switch p.EventAction {
	case "trigger":
		if p.Payload == nil || p.Payload.Summary == "" || p.Payload.Source == "" || len(p.Payload.Summary) > 1024 {
			probs = append(probs, "a trigger needs payload.summary and payload.source")
			break
		}
		switch p.Payload.Severity {
		case "critical", "error", "warning", "info":
		default:
			probs = append(probs, "severity must be critical, error, warning or info")
		}
		id, _ = p.Payload.CustomDetails["message_id"].(string)
		h.mu.Lock()
		h.incidents[p.DedupKey] = "triggered"
		h.mu.Unlock()
	case "acknowledge", "resolve":
		if p.DedupKey == "" {
			probs = append(probs, p.EventAction+" needs a dedup_key")
		}
		h.mu.Lock()
		if _, ok := h.incidents[p.DedupKey]; !ok {
			probs = append(probs, "no such incident")
		} else {
			h.incidents[p.DedupKey] = map[string]string{"acknowledge": "acknowledged", "resolve": "resolved"}[p.EventAction]
		}
		h.mu.Unlock()
	default:
		probs = append(probs, fmt.Sprintf("unknown event_action %q", p.EventAction))
	}
	return id, probs
}
