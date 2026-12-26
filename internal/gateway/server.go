package gateway

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ctlplne/datactl/internal/bundle"
	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/gatewayctl"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/netx"
	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/internal/secretref"
)

// Config configures a gateway.
type Config struct {
	ServerURL   string // control plane, for example https://datactl.internal:8443
	Token       string // dctl_svc_… of a gateway identity
	StateDir    string
	PublicURL   string   // address that agents use, for the operator view
	TrustedKeys []string // bundle keys installed out of band; empty pins the keys seen on first contact
	SpoolBytes  int64
	// InspectDiskBytes bounds the disk that asynchronous inspections use for
	// uploaded parts (1 GiB when zero); InspectQueue bounds the inspections
	// that may be open at once (32 when zero).
	InspectDiskBytes int64
	InspectQueue     int
	Detectors        []classify.Detector
	BundleRule       classify.BundleFunc
	Limits           parse.Limits
	// Parse reads attachments. Nil parses in this process; the product gives
	// the sandboxed parser, because attachments are not trusted.
	Parse   func(ctx context.Context, name string, r io.Reader, lim parse.Limits, sink parse.Sink) (parse.Result, error)
	Control *http.Client // client for the control plane; nil uses TLS with system roots
	// ControlCA is one more certificate authority, in PEM, that the gateway trusts for the
	// control plane next to the roots of the system and the built-in public roots.
	ControlCA []byte
	Secrets   secretref.Place // where the credentials that routes name are kept on this host
	Log       *slog.Logger
	Now       func() time.Time
}

// Gateway is one enforcement point.
type Gateway struct {
	cfg       Config
	log       *slog.Logger
	net       *netx.Policy
	upstream  http.RoundTripper
	control   *http.Client
	state     atomic.Pointer[state]
	confirmed atomic.Int64
	lastError atomic.Value
	saved     saved
	spool     *spool
	ledger    *ledger
	beat      chan struct{}
	mcp       *mcpServers
	stats     stats
	vkey      crypto.SigningKey // signs verdicts
	store     *kv               // idempotent answers, issued decisions, receipts
	flights   inflight
	jobs      *jobs
	mail      *mailRelay
	icapUp    atomic.Bool
	icapBytes atomic.Int64 // body bytes held for all ICAP connections
	mailBytes atomic.Int64 // message bytes held for all mail connections
	mailUp    atomic.Bool
}

type stats struct {
	mu       sync.Mutex
	outcomes map[string]int64
	latency  [8]int64 // decision time buckets
	started  time.Time
	tools    map[string]map[string]string // route to observed tool digests
	// definitions are the same tools by the digest that approvals use.
	definitions map[string]map[string]string
}

var latencyBounds = []time.Duration{time.Millisecond, 2 * time.Millisecond, 5 * time.Millisecond, 10 * time.Millisecond, 25 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond}

// New opens the local state. The gateway starts even without the control
// plane when it has a saved bundle.
func New(cfg Config) (*Gateway, error) {
	if cfg.Token == "" || cfg.ServerURL == "" || cfg.StateDir == "" {
		return nil, errors.New("gateway: server address, token and state directory are required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Parse == nil {
		cfg.Parse = parse.Parse
	}
	if cfg.Limits.MaxInputBytes == 0 {
		cfg.Limits = parse.DefaultLimits()
		cfg.Limits.MaxInputBytes = 32 << 20
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	g := &Gateway{cfg: cfg, log: cfg.Log, net: netx.NewPolicy(), ledger: newLedger(), beat: make(chan struct{}, 1), stats: stats{outcomes: map[string]int64{}, started: cfg.Now(), tools: map[string]map[string]string{}, definitions: map[string]map[string]string{}}}
	g.lastError.Store("")
	g.net.Observe(func(a netx.Attempt) {
		if !a.Allowed {
			g.log.Warn("outbound connection refused", "address", a.Address)
		}
	})
	g.upstream = g.net.Transport()
	g.control = cfg.Control
	if g.control == nil {
		tr := g.net.Transport()
		if len(cfg.ControlCA) > 0 {
			pool, err := netx.RootsWith(cfg.ControlCA)
			if err != nil {
				return nil, fmt.Errorf("control plane authority: %w", err)
			}
			tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		}
		g.control = &http.Client{Transport: tr, Timeout: 60 * time.Second}
	}
	g.net.Set([]netx.Rule{g.controlRule()})
	if err := g.load(); err != nil {
		return nil, err
	}
	if s := g.state.Load(); s != nil {
		g.net.Set(append(s.egress(), g.controlRule()))
	}
	sp, err := openSpool(cfg.StateDir, cfg.SpoolBytes)
	if err != nil {
		return nil, err
	}
	g.spool = sp
	if g.vkey, err = g.verdictKey(); err != nil {
		return nil, err
	}
	if g.store, err = openKV(filepath.Join(cfg.StateDir, "api"), g.sealKey().Derive("api-store"), maxIdemEntries+maxIssued, cfg.Now); err != nil {
		return nil, err
	}
	if g.jobs, err = openJobs(g); err != nil {
		return nil, err
	}
	g.mcp = newMCPServers(g)
	return g, nil
}

func (g *Gateway) now() time.Time { return g.cfg.Now().UTC() }

func (g *Gateway) controlRule() netx.Rule {
	u := strings.TrimPrefix(strings.TrimPrefix(g.cfg.ServerURL, "https://"), "http://")
	host, port := u, 443
	if strings.HasPrefix(g.cfg.ServerURL, "http://") {
		port = 80
	}
	if i := strings.LastIndex(u, ":"); i > 0 {
		host = strings.Trim(u[:i], "[]")
		_, _ = fmt.Sscanf(u[i+1:], "%d", &port)
	}
	return netx.Rule{Host: strings.TrimRight(host, "/"), Port: port, Purpose: "control plane"}
}

// Run follows the control plane and uploads records until ctx ends.
func (g *Gateway) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, f := range []func(context.Context){g.follow, g.upload, g.heartbeat, g.jobs.run} {
		wg.Add(1)
		go func() { defer wg.Done(); f(ctx) }()
	}
	wg.Wait()
	g.mcp.close()
	// Give the last records a chance to leave, and say goodbye. A copy that
	// falls silent without it is shown as lost.
	last, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	for more := true; more && last.Err() == nil; {
		var err error
		if more, err = g.sendRecords(last, 500); err != nil {
			g.log.Warn("decision records stay on disk until the next start", "records", g.spool.depth(), "error", err)
			break
		}
	}
	if err := g.report(last, true); err != nil {
		g.log.Debug("the last report was not delivered", "error", err)
	}
	if err := g.spool.close(); err != nil {
		g.log.Error("cannot confirm the final decision records on disk", "error", err)
	}
}

// Ready reports whether the gateway can decide.
func (g *Gateway) Ready() error {
	s := g.state.Load()
	if s == nil {
		return errors.New("no policy bundle yet")
	}
	if s.pol == nil {
		return errors.New("no policy is deployed to this gateway group; every request is refused")
	}
	// A gateway that runs a mail relay it keeps closed is not ready.
	if g.mailUp.Load() {
		if rt := g.mail.route(s); rt != nil {
			if p := g.mailProblem(rt); p != "" {
				return fmt.Errorf("the mail route %s is closed: %s", rt.Name, p)
			}
		}
	}
	return nil
}

// Report describes health and coverage for operators.
type Report struct {
	StartedAt time.Time        `json:"started_at"`
	Sequence  int64            `json:"sequence"`
	Mode      string           `json:"mode"`
	Confirmed time.Time        `json:"confirmed_at"`
	LastError string           `json:"last_error,omitempty"`
	Outcomes  map[string]int64 `json:"outcomes"`
	Latency   map[string]int64 `json:"decision_latency"`
	Spool     int64            `json:"spool_depth"`
	// MailQueue counts the messages that the mail relay still keeps, nil when
	// this gateway runs none.
	MailQueue *int                         `json:"mail_queue,omitempty"`
	Routes    []RouteReport                `json:"routes"`
	Tools     map[string]map[string]string `json:"tools"`
}

// RouteReport says what one route enforces and what it cannot see.
type RouteReport struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Protocol string `json:"protocol"`
	Usable   bool   `json:"usable"`
	// Direction is the way the data travels through this route: outbound,
	// inbound or both. Listening says whether the gateway has a listener that
	// serves the route; a route without one enforces nothing.
	Direction string `json:"direction"`
	// Problem says why the gateway keeps the route closed.
	Problem   string   `json:"problem,omitempty"`
	Listening bool     `json:"listening"`
	Coverage  []string `json:"coverage"`
	Limits    []string `json:"limits"`
}

// Report builds the current report.
func (g *Gateway) Report() Report {
	r := Report{StartedAt: g.stats.started, Confirmed: time.Unix(0, g.confirmed.Load()).UTC(), LastError: g.lastError.Load().(string), Spool: g.spool.depth(), Routes: []RouteReport{}, Outcomes: map[string]int64{}, Latency: map[string]int64{}}
	if s := g.state.Load(); s != nil {
		r.Sequence, r.Mode = s.b.Sequence, string(s.b.Mode)
		for _, x := range s.b.Routes {
			rt := s.routes[x.Name]
			problem := ""
			if x.Kind == "mail" && g.mailUp.Load() {
				problem = g.mailProblem(rt)
			}
			r.Routes = append(r.Routes, RouteReport{Problem: problem, Name: x.Name, Kind: x.Kind, Protocol: x.Protocol, Usable: rt.permitted(), Direction: directions[x.Kind], Listening: g.listening(x.Kind) && problem == "", Coverage: coverage[x.Kind], Limits: limits[x.Kind]})
		}
	}
	if g.mailUp.Load() {
		n := g.mail.q.size()
		r.MailQueue = &n
	}
	g.stats.mu.Lock()
	defer g.stats.mu.Unlock()
	for k, v := range g.stats.outcomes {
		r.Outcomes[k] = v
	}
	for i, n := range g.stats.latency {
		if i < len(latencyBounds) {
			r.Latency["le_"+latencyBounds[i].String()] = n
		} else {
			r.Latency["more"] = n
		}
	}
	r.Tools = map[string]map[string]string{}
	for k, v := range g.stats.tools {
		c := map[string]string{}
		for t, d := range v {
			c[t] = d
		}
		r.Tools[k] = c
	}
	return r
}

var directions = map[string]string{"model": "outbound and back", "mcp": "both", "file": "outbound", "app": "outbound", "icap": "outbound, and inbound when the proxy sends responses", "mail": "outbound"}

// listening says whether the listener of a route kind runs. The other kinds
// are served on the main address.
func (g *Gateway) listening(kind string) bool {
	switch kind {
	case "icap":
		return g.icapUp.Load()
	case "mail":
		return g.mailUp.Load()
	}
	return true
}

var coverage = map[string][]string{
	"model": {"messages, system text and tool results sent to the model", "attachments in supported formats", "model answers, including streams", "tool calls proposed by the model"},
	"mcp":   {"tool calls and arguments before they run", "tool results before release", "resources and prompts", "changed tool definitions"},
	"file":  {"exact file bytes before upload", "destination and task"},
	"app":   {"content that the application sends to the decision API: text, records and files, inline or streamed", "destination, purpose, task grant and person", "a verdict that binds the decision to the exact bytes"},
	"icap":  {"request bodies of uploads and form posts that the proxy hands over (multipart, raw, JSON, compressed)", "response bodies when the proxy sends them for modification", "host, client address and authenticated user as the trusted proxy states them"},
	"mail":  {"headers, body and every attachment of each message handed to the relay", "each recipient by address and domain", "the message exactly as it passes to the next hop"},
}

var limits = map[string][]string{
	"model": {"calls that do not go through this gateway", "content a provider fetches from remote addresses (refused)", "model behaviour after release"},
	"mcp":   {"tools that agents reach without this gateway", "what a tool does internally after an approved call"},
	"file":  {"copies that the recipient makes"},
	"app":   {"transfers that the application makes without asking", "whether the application sends the bytes it was told it may send (a receipt says what it did; the gateway cannot see it)", "content larger than the inspection limits"},
	"icap":  {"HTTPS traffic that the proxy does not decrypt: the gateway sees no body, only what the proxy hands over", "traffic that does not pass the proxy", "protocols other than HTTP and uploads that the proxy does not send for modification"},
	"mail":  {"mail that does not pass the relay, including mail sent from webmail through other paths", "messages encrypted end to end (S/MIME, PGP) and attachments that cannot be opened: these are held or refused as the policy says, never allowed unseen", "delivery after the next hop accepted the message"},
}

// caller is an authenticated agent with its task.
type caller struct {
	agentID    string
	agentName  string
	kind       string
	purpose    string
	owner      string
	routes     []string
	delegation *decision.Delegation
	claims     *gatewayctl.GrantClaims
	session    string
}

// task identifies the ledger and evidence scope of the caller.
func (c *caller) task() string {
	if c.claims != nil {
		return c.agentID + "/" + c.claims.ID
	}
	return c.agentID + "/" + c.session
}

func (c *caller) until() time.Time {
	if c.claims != nil {
		return time.Unix(c.claims.ExpiresAt, 0)
	}
	return time.Time{}
}

// identify authenticates the agent token and verifies the task grant. A
// problem with the grant is not an authentication failure: it becomes a fact
// that policy evaluates and the record shows.
func (g *Gateway) identify(s *state, h http.Header) (*caller, bool) {
	scheme, token, _ := strings.Cut(h.Get("Authorization"), " ")
	if !strings.EqualFold(scheme, "Bearer") {
		token = h.Get("X-Api-Key") // Anthropic clients send the key here
	}
	token = strings.TrimSpace(token)
	if !crypto.ValidToken("svc", token) {
		return nil, false
	}
	return g.callerFor(s, hexHash(token), strings.TrimSpace(h.Get("Datactl-Grant")), h.Get("Datactl-Session"))
}

// callerFor builds the caller of an agent, given by the hash of its token and
// the raw task grant it presented. Asynchronous work uses it again later, so
// that a grant that was revoked in between counts as revoked.
func (g *Gateway) callerFor(s *state, tokenHash, raw, session string) (*caller, bool) {
	a := s.agents[tokenHash]
	if a == nil {
		return nil, false
	}
	c := &caller{agentID: a.ID, agentName: a.Name, kind: a.Kind, purpose: a.Purpose, owner: a.Owner, routes: a.Routes, session: session}
	if raw == "" {
		c.delegation = &decision.Delegation{Status: "missing"}
		return c, true
	}
	var cl gatewayctl.GrantClaims
	if err := crypto.VerifyToken(raw, gatewayctl.GrantTokenType, s.keys, &cl); err != nil {
		c.delegation = &decision.Delegation{Status: "unverified"}
		return c, true
	}
	d := &decision.Delegation{GrantID: cl.ID, OnBehalfOf: cl.OnBehalfOf, Purpose: cl.Purpose, Audience: cl.Audience, Actions: cl.Actions, Destinations: cl.Destinations, ExpiresAt: time.Unix(cl.ExpiresAt, 0).UTC(), Issuer: cl.Issuer}
	switch {
	case cl.Subject != a.ID || cl.Issuer != s.b.Tenant || cl.Audience != gatewayctl.GatewayAudience:
		d.Status = "mismatch"
	case s.revoked[cl.ID]:
		d.Status = "revoked"
	case !g.now().Before(d.ExpiresAt):
		d.Status = "expired"
	default:
		d.Status = "valid"
	}
	c.delegation, c.claims = d, &cl
	return c, true
}

func hexHash(token string) string { return fmt.Sprintf("%x", crypto.HashToken(token)) }

// subject describes the caller for the policy.
func (c *caller) subject() decision.Subject {
	kind := "agent"
	if c.kind == "application" {
		kind = "workload"
	}
	return decision.Subject{Kind: kind, ID: c.agentID, Provider: "datactl", Groups: []string{c.purpose}, Assurance: "token"}
}

// request starts a decision request for an action on a route.
func (g *Gateway) request(s *state, c *caller, r *route, action decision.Action, channel decision.Channel) *decision.Request {
	purpose := c.purpose
	if c.claims != nil && c.delegation.Status == "valid" {
		purpose = c.claims.Purpose
	}
	d := *c.delegation
	return &decision.Request{Schema: decision.Schema, ID: ids.Format("req", ids.New()), Tenant: s.b.Tenant, Action: action, Channel: channel, Subject: c.subject(), Delegation: &d, Purpose: purpose,
		Destination: destination(r.dest), Context: decision.Context{Time: g.now(), SessionID: c.session}}
}

func destination(d *bundle.Destination) decision.Destination {
	return decision.Destination{ID: d.ID, Kind: d.Kind, Trust: d.Trust, Provider: d.Provider, Account: d.Account, AccountType: d.AccountType, Region: d.Region, Locality: d.Locality}
}

// outcome keeps everything one operation needs to finish.
type outcome struct {
	req     *decision.Request
	dec     decision.Decision
	started time.Time
	added   time.Duration
}

// decide evaluates a request and stamps identifiers.
func (g *Gateway) decide(s *state, req *decision.Request) *outcome {
	start := time.Now()
	d := s.decide(req, time.Unix(0, g.confirmed.Load()))
	d.ID = ids.Format("dcn", ids.New())
	d.Policy.Set, d.Policy.Revision, d.Policy.Digest, d.Policy.Sequence = s.b.PolicySet, s.b.PolicyRevision, s.b.PolicyDigest, s.b.Sequence
	if b, err := json.Marshal(req); err == nil {
		d.RequestDigest = digest(b)
	}
	o := &outcome{req: req, dec: d, started: start, added: time.Since(start)}
	g.stats.mu.Lock()
	g.stats.outcomes[string(d.Outcome)]++
	i := slices.IndexFunc(latencyBounds, func(b time.Duration) bool { return o.added <= b })
	if i < 0 {
		i = len(latencyBounds)
	}
	g.stats.latency[i]++
	g.stats.mu.Unlock()
	return o
}

// finish stores the record. The caller already released or withheld content.
func (g *Gateway) finish(o *outcome, rel gatewayctl.Release) {
	rel.LatencyMS = o.added.Milliseconds()
	if err := g.spool.record(gatewayctl.Record{At: o.req.Context.Time, Request: *o.req, Decision: o.dec, Release: rel}); err != nil {
		g.log.Error("decision record not stored", "request", o.req.ID, "error", err)
	}
}

// refuse overrides a decision with a refusal the gateway itself must make.
func (o *outcome) refuse(code, message string) {
	o.dec.Outcome = decision.Deny
	o.dec.Obligations = nil
	o.dec.Reasons = append([]decision.Reason{{Code: code, Message: message}}, o.dec.Reasons...)
}

// intend stores the intent before content leaves. Without durable evidence an
// enforced operation does not proceed.
func (g *Gateway) intend(o *outcome, digest string, n int64) bool {
	err := g.spool.intend(intent{RequestID: o.req.ID, At: o.req.Context.Time, Request: *o.req, Decision: o.dec, Digest: digest, Bytes: n})
	if err == nil {
		return true
	}
	g.log.Error("evidence store unavailable", "error", err)
	if o.dec.Mode == decision.ModeObserve {
		return true
	}
	o.refuse(decision.CodeEvidenceUnavailable, "The gateway cannot record this operation, so it does not perform it.")
	return false
}

// ServeHTTP routes requests: /model/{route}/…, /mcp/{route}, /file/{route}/…,
// /decide, health endpoints.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if v := recover(); v != nil {
			if err, ok := v.(error); ok && errors.Is(err, http.ErrAbortHandler) {
				panic(v)
			}
			g.log.Error("request panicked", "path", r.URL.Path, "panic", fmt.Sprintf("%T", v))
			writeError(w, "openai", http.StatusInternalServerError, "internal", "The gateway failed and released nothing.", nil)
		}
	}()
	switch r.URL.Path {
	case "/healthz":
		w.WriteHeader(http.StatusNoContent)
		return
	case "/readyz":
		if err := g.Ready(); err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	s := g.state.Load()
	if s == nil {
		writeError(w, "openai", http.StatusServiceUnavailable, "policy_missing", "The gateway has no policy yet.", nil)
		return
	}
	kind, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if kind == "v1" {
		g.serveV1(w, r, s)
		return
	}
	if kind == "decide" {
		g.serveDecide(w, r, s)
		return
	}
	name, tail, _ := strings.Cut(rest, "/")
	rt := s.routes[name]
	if rt == nil || rt.Kind != kind {
		writeError(w, "openai", http.StatusNotFound, "route_unknown", "This gateway has no such route.", nil)
		return
	}
	c, ok := g.identify(s, r.Header)
	if !ok {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeError(w, rt.Protocol, http.StatusUnauthorized, "agent_unknown", "The agent token is missing, wrong or no longer active.", nil)
		return
	}
	if !slices.Contains(c.routes, name) {
		writeError(w, rt.Protocol, http.StatusForbidden, "route_not_allowed", "This agent is not approved for the route "+name+".", nil)
		return
	}
	if !rt.permitted() {
		writeError(w, rt.Protocol, http.StatusBadGateway, "route_unusable", "The route's upstream is not a registered address of its destination.", nil)
		return
	}
	switch kind {
	case "model":
		g.serveModel(w, r, s, rt, c, tail)
	case "mcp":
		g.mcp.serve(w, r, rt)
	case "file":
		g.serveFile(w, r, s, rt, c, tail)
	}
}

// writeError answers in the shape the client of the protocol expects and adds
// the decision under "datactl", so that an application can show the reason
// and the safe alternative.
func writeError(w http.ResponseWriter, protocol string, status int, code, message string, d *decision.Decision) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(errorBody(protocol, code, message, d))
}

func errorBody(protocol, code, message string, d *decision.Decision) map[string]any {
	out := map[string]any{}
	switch protocol {
	case "anthropic":
		out["type"] = "error"
		out["error"] = map[string]any{"type": "permission_error", "message": message}
	case "ollama":
		out["error"] = message
	default:
		out["error"] = map[string]any{"message": message, "type": "policy_refusal", "code": code, "param": nil}
	}
	if d != nil {
		out["datactl"] = map[string]any{"decision_id": d.ID, "request_id": d.RequestID, "outcome": d.Outcome, "code": code, "message": message, "alternative": d.Alternative, "policy_revision": d.Policy.Revision}
	} else {
		out["datactl"] = map[string]any{"code": code, "message": message}
	}
	return out
}

// explain returns the first reason of a decision.
func explain(d *decision.Decision) (code, message string) {
	if len(d.Reasons) == 0 {
		return decision.CodeNoMatchingRule, "The policy does not allow this."
	}
	return d.Reasons[0].Code, d.Reasons[0].Message
}

// count adds one to a named outcome counter of the health report.
func (g *Gateway) count(name string) {
	g.stats.mu.Lock()
	g.stats.outcomes[name]++
	g.stats.mu.Unlock()
}
