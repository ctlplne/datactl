package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/datactl/internal/bundle"
	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/gatewayctl"
	"github.com/ctlplne/datactl/internal/mcp"
	"github.com/ctlplne/datactl/internal/secretref"
	"github.com/ctlplne/datactl/internal/tooldef"
)

// mcpServers holds one MCP front end per route. Each downstream session gets
// its own upstream session.
type mcpServers struct {
	g  *Gateway
	mu sync.Mutex
	m  map[string]*mcpFront
}

type mcpFront struct {
	version string // upstream and credential reference this front was built for
	server  *mcp.StreamableServer
}

func newMCPServers(g *Gateway) *mcpServers { return &mcpServers{g: g, m: map[string]*mcpFront{}} }

func (s *mcpServers) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, f := range s.m {
		f.server.Close()
		delete(s.m, k)
	}
}

func (s *mcpServers) serve(w http.ResponseWriter, r *http.Request, rt *route) {
	f, err := s.front(rt)
	if err != nil {
		s.g.log.Error("MCP route not usable", "route", rt.Name, "error", err)
		writeError(w, rt.Protocol, http.StatusBadGateway, "route_unusable", "The tool server cannot be reached.", nil)
		return
	}
	f.server.ServeHTTP(w, r)
}

func (s *mcpServers) front(rt *route) (*mcpFront, error) {
	version := rt.Upstream + "|" + rt.Credential + "|" + rt.Settings.CredentialHeader
	s.mu.Lock()
	defer s.mu.Unlock()
	if f := s.m[rt.Name]; f != nil {
		if f.version == version {
			return f, nil
		}
		f.server.Close()
	}
	client, err := mcp.NewStreamableClient(mcp.StreamableClientOptions{URL: rt.Upstream, RoundTripper: &credentialTransport{base: s.g.upstream, route: rt.Route, secrets: s.g.cfg.Secrets}})
	if err != nil {
		return nil, err
	}
	h := &mcpHook{g: s.g, route: rt.Name, calls: map[string]*pendingCall{}}
	f := &mcpFront{version: version, server: mcp.NewStreamableServer(&mcp.Proxy{Upstream: client}, mcp.StreamableServerOptions{Hook: h})}
	s.m[rt.Name] = f
	return f, nil
}

// credentialTransport adds the upstream credential of the route. The caller's
// own credential never goes upstream.
type credentialTransport struct {
	base    http.RoundTripper
	route   bundle.Route
	secrets secretref.Place
}

func (t *credentialTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.route.Credential != "" {
		v, err := t.secrets.Resolve(t.route.Credential)
		if err != nil {
			return nil, fmt.Errorf("upstream credential: %w", err)
		}
		req = req.Clone(req.Context())
		if h := t.route.Settings.CredentialHeader; h != "" {
			req.Header.Set(h, v)
		} else {
			req.Header.Set("Authorization", "Bearer "+v)
		}
	}
	return t.base.RoundTrip(req)
}

// pendingCall remembers a permitted request until its answer returns.
type pendingCall struct {
	caller   *caller
	tool     string
	method   string
	resource []decision.Resource
	started  time.Time
	outcome  *outcome
}

// mcpHook enforces policy on every message of one route.
type mcpHook struct {
	g     *Gateway
	route string
	mu    sync.Mutex
	calls map[string]*pendingCall
	// owners binds a session to the agent that opened it.
	owners sync.Map
}

const (
	codeRefused       = -32001 // policy refusal, with the decision in data
	maxPendingCalls   = 10_000
	mcpInvalidRequest = -32600
)

func (h *mcpHook) key(scope string, id mcp.ID) string { return scope + "\x00" + id.Key() }

// Intercept implements mcp.Hook.
func (h *mcpHook) Intercept(ctx context.Context, ev *mcp.Event) (mcp.Verdict, error) {
	s := h.g.state.Load()
	if s == nil {
		return ev.Refuse(codeRefused, "The gateway has no policy yet.", nil)
	}
	rt := s.routes[h.route]
	if rt == nil || !rt.permitted() {
		return ev.Refuse(codeRefused, "This route is no longer available.", nil)
	}
	if ev.Dir == mcp.ToServer {
		return h.toServer(ctx, s, rt, ev)
	}
	return h.toClient(ctx, s, rt, ev)
}

func (h *mcpHook) toServer(ctx context.Context, s *state, rt *route, ev *mcp.Event) (mcp.Verdict, error) {
	var header http.Header
	if ev.Msg.Meta != nil {
		header = ev.Msg.Meta.Header
	}
	c, ok := h.g.identify(s, header)
	if !ok || !slices.Contains(c.routes, rt.Name) {
		return ev.Refuse(codeRefused, "The agent token is missing, wrong or not approved for this route.", nil)
	}
	if ev.Conn.SessionID != "" {
		if owner, loaded := h.owners.LoadOrStore(ev.Conn.SessionID, c.agentID); loaded && owner != c.agentID {
			return ev.Refuse(codeRefused, "This session belongs to another agent.", nil)
		}
	}
	m := ev.Msg
	if m.Kind != mcp.KindRequest {
		if m.Kind == mcp.KindResponse || m.Kind == mcp.KindError {
			return h.clientAnswer(ctx, s, rt, c, ev)
		}
		return mcp.Pass(), nil
	}
	switch m.Method {
	case mcp.MethodToolsCall:
		return h.toolCall(ctx, s, rt, c, ev)
	case "resources/read", "prompts/get", "completion/complete":
		return h.readCall(ctx, s, rt, c, ev)
	case "initialize", "ping", "tools/list", "resources/list", "resources/templates/list", "prompts/list", "logging/setLevel", "resources/subscribe", "resources/unsubscribe", "server/discover":
		h.remember(ev, &pendingCall{caller: c, method: m.Method, started: time.Now()})
		return mcp.Pass(), nil
	}
	// Methods the gateway does not know could move data without inspection.
	return ev.Refuse(codeRefused, "This gateway does not pass the method "+clip(m.Method, 80)+".", nil)
}

func (h *mcpHook) remember(ev *mcp.Event, p *pendingCall) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.calls) >= maxPendingCalls {
		for k, v := range h.calls {
			if time.Since(v.started) > 30*time.Minute {
				delete(h.calls, k)
			}
		}
	}
	h.calls[h.key(ev.Scope, ev.Msg.ID)] = p
}

func (h *mcpHook) take(ev *mcp.Event) *pendingCall {
	h.mu.Lock()
	defer h.mu.Unlock()
	k := h.key(ev.Scope, ev.Msg.ID)
	p := h.calls[k]
	delete(h.calls, k)
	return p
}

// refuseCall answers a call with an error that explains the decision.
func (h *mcpHook) refuseCall(ev *mcp.Event, o *outcome) (mcp.Verdict, error) {
	o.added = time.Since(o.started)
	h.g.finish(o, gatewayctl.Release{Status: "withheld"})
	code, msg := explain(&o.dec)
	return ev.Refuse(codeRefused, msg, map[string]any{"code": code, "decision_id": o.dec.ID, "outcome": o.dec.Outcome, "alternative": o.dec.Alternative, "policy_revision": o.dec.Policy.Revision})
}

// toolCall decides before a tool runs, so a refused call never reaches the
// data behind it.
func (h *mcpHook) toolCall(ctx context.Context, s *state, rt *route, c *caller, ev *mcp.Event) (mcp.Verdict, error) {
	p, err := mcp.Unmarshal[mcp.CallToolParams](ev.Msg.Params)
	if err != nil || p.Name == "" {
		return ev.Refuse(mcpInvalidRequest, "The tool call is not valid.", nil)
	}
	req := h.g.request(s, c, rt, decision.ActionToolCall, decision.ChannelGatewayMCP)
	req.Operation = operationID(ev)
	tool := decision.Resource{Ref: rt.Name + "/" + p.Name, Kind: "tool", Definition: h.definition(s, rt, p.Name)}
	req.Resources = []decision.Resource{tool}
	write := false
	for _, b := range rt.Settings.Bindings {
		if b.Tool != p.Name {
			continue
		}
		write = write || b.Write
		id := argument(p.Arguments, b.Argument)
		res := decision.Resource{Ref: id, Kind: b.ResourceType}
		if c.claims != nil {
			match := id != "" && b.ResourceType == c.claims.ResourceType && id == c.claims.ResourceID
			req.Delegation.ResourceMatch = "mismatch"
			if match {
				req.Delegation.ResourceMatch = "match"
			}
		} else {
			req.Delegation.ResourceMatch = "unknown"
		}
		req.Resources = append(req.Resources, res)
	}
	if req.Delegation.ResourceMatch == "" {
		req.Delegation.ResourceMatch = "unknown" // the tool has no binding; policy decides what that means
	}
	args := &node{kind: kindObject}
	if len(p.Arguments) > 0 {
		if args, err = parseJSON(p.Arguments); err != nil {
			return ev.Refuse(mcpInvalidRequest, "The tool arguments are not valid JSON.", nil)
		}
	}
	guard := h.g.guard(c)
	in := inspect(ctx, s.eng, guard.find, h.g.cfg.Parse, h.g.cfg.Limits, []*part{{where: "arguments", doc: args}})
	in.summary.Fields = nil // argument names are not data fields
	req.Content = &in.summary
	o := h.g.decide(s, req)
	if reason := h.pinned(rt, p.Name); reason != "" {
		o.refuse("tool_changed", reason)
	}
	if write && o.dec.Outcome.Permits() && c.claims != nil && req.Delegation.ResourceMatch != "match" {
		o.refuse(decision.CodeResourceMismatch, "A change is allowed only on the resource named in the task.")
	}
	if !o.dec.Outcome.Permits() {
		return h.refuseCall(ev, o)
	}
	tr := in.apply(withoutMinimize(o.dec.Obligations), rt.dest.Locality == "local", guard)
	if tr.refused != "" {
		o.refuse(decision.CodeRuleDenied, "The policy requires "+tr.refused+", which this gateway cannot do for a tool call.")
		return h.refuseCall(ev, o)
	}
	out := args.encode()
	if !h.g.intend(o, digest(out), int64(len(out))) {
		return h.refuseCall(ev, o)
	}
	h.remember(ev, &pendingCall{caller: c, tool: p.Name, method: ev.Msg.Method, resource: req.Resources, started: time.Now(), outcome: o})
	rel := gatewayctl.Release{Status: "forwarded", Digest: digest(out), Bytes: int64(len(out)), Redacted: tr.redacted}
	verdict := mcp.Pass()
	if tr.redacted > 0 {
		rel.Status = "transformed"
		p.Arguments = out
		m, err := ev.Msg.WithParams(withMember(ev.Msg.Params, "arguments", out))
		if err != nil {
			return mcp.Verdict{}, err
		}
		verdict = mcp.Replace(m)
	}
	o.added = time.Since(o.started)
	h.g.finish(o, rel)
	return verdict, nil
}

// readCall treats resource reads and prompts like queries.
func (h *mcpHook) readCall(_ context.Context, s *state, rt *route, c *caller, ev *mcp.Event) (mcp.Verdict, error) {
	req := h.g.request(s, c, rt, decision.ActionDataQuery, decision.ChannelGatewayMCP)
	req.Operation = operationID(ev)
	req.Resources = []decision.Resource{{Ref: clip(ev.Msg.MethodName(), 300), Kind: strings.Split(ev.Msg.Method, "/")[0]}}
	req.Delegation.ResourceMatch = "unknown"
	req.Content = &decision.Content{Inspection: "complete", Bytes: int64(ev.Msg.Len())}
	o := h.g.decide(s, req)
	if !o.dec.Outcome.Permits() {
		return h.refuseCall(ev, o)
	}
	h.remember(ev, &pendingCall{caller: c, method: ev.Msg.Method, resource: req.Resources, started: time.Now(), outcome: o})
	o.added = time.Since(o.started)
	h.g.finish(o, gatewayctl.Release{Status: "forwarded", Bytes: int64(ev.Msg.Len())})
	return mcp.Pass(), nil
}

// clientAnswer inspects what a client sends back to a server that asked for
// sampling or input. It leaves toward the tool server, so the policy for tool
// calls applies.
func (h *mcpHook) clientAnswer(ctx context.Context, s *state, rt *route, c *caller, ev *mcp.Event) (mcp.Verdict, error) {
	if ev.Msg.Kind == mcp.KindError {
		return mcp.Pass(), nil
	}
	doc, err := parseJSON(ev.Msg.Result)
	if err != nil {
		return mcp.Drop(), nil //nolint:nilerr // a message nobody can read is dropped, not passed
	}
	cl := newClaims(nil)
	cl.rest(doc)
	req := h.g.request(s, c, rt, decision.ActionToolCall, decision.ChannelGatewayMCP)
	guard := h.g.guard(c)
	in := inspect(ctx, s.eng, guard.find, h.g.cfg.Parse, h.g.cfg.Limits, cl.parts)
	req.Content = &in.summary
	req.Delegation.ResourceMatch = "unknown"
	o := h.g.decide(s, req)
	if !o.dec.Outcome.Permits() {
		h.g.finish(o, gatewayctl.Release{Status: "withheld"})
		return mcp.Drop(), nil
	}
	tr := in.apply(withoutMinimize(o.dec.Obligations), rt.dest.Locality == "local", guard)
	if tr.refused != "" {
		h.g.finish(o, gatewayctl.Release{Status: "withheld"})
		return mcp.Drop(), nil
	}
	out := doc.encode()
	h.g.finish(o, gatewayctl.Release{Status: "forwarded", Digest: digest(out), Bytes: int64(len(out)), Redacted: tr.redacted})
	m, err := ev.Msg.With("result", out)
	if err != nil {
		return mcp.Verdict{}, err
	}
	return mcp.Replace(m), nil
}

func (h *mcpHook) toClient(ctx context.Context, s *state, rt *route, ev *mcp.Event) (mcp.Verdict, error) {
	m := ev.Msg
	switch m.Kind {
	case mcp.KindRequest:
		if m.Method == "ping" {
			return mcp.Pass(), nil
		}
		// A server that asks the client's model or person for something could
		// draw data out of the task. Nothing in the first release allows it.
		return ev.Refuse(codeRefused, "This gateway does not let tool servers ask the client for input.", nil)
	case mcp.KindNotification:
		if m.Method == "notifications/message" {
			return h.notice(ctx, s, ev)
		}
		return mcp.Pass(), nil
	}
	p := h.take(ev)
	if p == nil {
		return mcp.Drop(), nil // an answer to nothing the gateway let through
	}
	if m.Kind == mcp.KindError {
		return h.failure(ctx, s, rt, p, ev)
	}
	switch p.method {
	case mcp.MethodToolsCall, "resources/read", "prompts/get":
		return h.result(ctx, s, rt, p, ev)
	case "tools/list":
		return h.tools(rt, ev)
	}
	return mcp.Pass(), nil
}

// notice keeps server log messages free of data the policy restricts.
func (h *mcpHook) notice(ctx context.Context, s *state, ev *mcp.Event) (mcp.Verdict, error) {
	doc, err := parseJSON(ev.Msg.Params)
	if err != nil {
		return mcp.Drop(), nil //nolint:nilerr // a message nobody can read is dropped, not passed
	}
	cl := newClaims(nil)
	cl.rest(doc)
	if in := inspect(ctx, s.eng, nil, h.g.cfg.Parse, h.g.cfg.Limits, cl.parts); len(in.summary.Classes) > 0 {
		return mcp.Drop(), nil
	}
	return mcp.Pass(), nil
}

// failure decides on an error a tool server returned. Its text can quote data
// just like a result.
func (h *mcpHook) failure(ctx context.Context, s *state, rt *route, p *pendingCall, ev *mcp.Event) (mcp.Verdict, error) {
	raw, err := json.Marshal(ev.Msg.Error)
	if err != nil {
		return mcp.Verdict{}, err
	}
	doc, err := parseJSON(raw)
	if err != nil {
		return ev.Refuse(codeRefused, "The tool answered with something that is not valid.", nil)
	}
	cl := newClaims(rt.fields(p.tool))
	cl.rest(doc)
	guard := h.g.guard(p.caller)
	in := inspect(ctx, s.eng, guard.find, h.g.cfg.Parse, h.g.cfg.Limits, cl.parts)
	if len(in.summary.Classes) == 0 && len(in.tainted) == 0 {
		return mcp.Pass(), nil
	}
	req := h.g.resultRequest(s, rt, p)
	req.Content = &in.summary
	o := h.g.decide(s, req)
	if !o.dec.Outcome.Permits() {
		return h.refuseResult(ev, o)
	}
	tr := in.apply(withoutMinimize(o.dec.Obligations), true, guard)
	if tr.refused != "" {
		o.refuse(decision.CodeRuleDenied, "The policy requires "+tr.refused+", which this gateway cannot do for a tool error.")
		return h.refuseResult(ev, o)
	}
	out := doc.encode()
	o.added = time.Since(o.started)
	rel := gatewayctl.Release{Status: "forwarded", Digest: digest(out), Bytes: int64(len(out)), Redacted: tr.redacted}
	verdict := mcp.Pass()
	if tr.redacted > 0 {
		rel.Status = "transformed"
		m, err := ev.Msg.With("error", out)
		if err != nil {
			return mcp.Verdict{}, err
		}
		verdict = mcp.Replace(m)
	}
	h.g.finish(o, rel)
	return verdict, nil
}

// resultRequest describes the release of a tool's answer to the agent.
func (g *Gateway) resultRequest(s *state, rt *route, p *pendingCall) *decision.Request {
	req := g.request(s, p.caller, rt, decision.ActionToolResult, decision.ChannelGatewayMCP)
	req.Destination = decision.Destination{ID: p.caller.agentID, Kind: "application", Trust: "approved", Locality: "local"}
	req.Resources = p.resource
	if p.outcome != nil && p.outcome.req.Delegation != nil {
		req.Delegation.ResourceMatch = p.outcome.req.Delegation.ResourceMatch
	}
	return req
}

// result decides on a tool result, resource or prompt before the agent sees it.
func (h *mcpHook) result(ctx context.Context, s *state, rt *route, p *pendingCall, ev *mcp.Event) (mcp.Verdict, error) {
	doc, err := parseJSON(ev.Msg.Result)
	if err != nil {
		return ev.Refuse(codeRefused, "The tool answered with something that is not valid.", nil)
	}
	req := h.g.resultRequest(s, rt, p)
	cl := newClaims(rt.fields(p.tool))
	if sc := doc.get("structuredContent"); sc != nil {
		cl.record("structuredContent", sc)
	}
	content := func(where string, n *node) {
		each(n, func(i int, c *node) {
			w := fmt.Sprintf("%s[%d]", where, i)
			switch c.get("type").str() {
			case "text":
				cl.text(w, c.get("text"))
			case "image", "audio":
				cl.file(w, c.get("data"), decodeBase64(c.get("data").str(), c.get("mimeType").str(), ""))
			case "resource":
				embeddedResource(cl, w, c.get("resource"))
			case "resource_link":
				cl.text(w, c.get("uri"))
			}
		})
	}
	content("content", doc.get("content"))
	each(doc.get("contents"), func(i int, c *node) { embeddedResource(cl, fmt.Sprintf("contents[%d]", i), c) })
	each(doc.get("messages"), func(i int, m *node) {
		content(fmt.Sprintf("messages[%d]", i), &node{kind: kindArray, kids: []*node{m.get("content")}})
	})
	cl.rest(doc)
	in := inspect(ctx, s.eng, nil, h.g.cfg.Parse, h.g.cfg.Limits, cl.parts)
	req.Content = &in.summary
	o := h.g.decide(s, req)
	if !o.dec.Outcome.Permits() {
		return h.refuseResult(ev, o)
	}
	// Prose next to a record can repeat what minimisation removes; apply cuts
	// it there too.
	tr := in.apply(o.dec.Obligations, true, h.g.guard(p.caller))
	if tr.refused != "" {
		o.refuse(decision.CodeRuleDenied, "The policy requires "+tr.refused+", which this gateway cannot do for a tool result.")
		return h.refuseResult(ev, o)
	}
	out := doc.encode()
	rel := gatewayctl.Release{Status: "forwarded", Digest: digest(out), Bytes: int64(len(out)), Removed: tr.removed, Redacted: tr.redacted}
	verdict := mcp.Pass()
	if len(tr.removed) > 0 || tr.redacted > 0 {
		rel.Status = "transformed"
		m, err := ev.Msg.With("result", out)
		if err != nil {
			return mcp.Verdict{}, err
		}
		verdict = mcp.Replace(m)
	}
	o.added = time.Since(o.started)
	h.g.finish(o, rel)
	return verdict, nil
}

// refuseResult replaces a result that may not be released with an error that
// keeps the same id.
func (h *mcpHook) refuseResult(ev *mcp.Event, o *outcome) (mcp.Verdict, error) {
	o.added = time.Since(o.started)
	h.g.finish(o, gatewayctl.Release{Status: "withheld"})
	code, msg := explain(&o.dec)
	m, err := mcp.NewErrorResponse(ev.Msg.ID, codeRefused, msg, map[string]any{"code": code, "decision_id": o.dec.ID, "outcome": o.dec.Outcome, "alternative": o.dec.Alternative})
	if err != nil {
		return mcp.Verdict{}, err
	}
	return mcp.Replace(m), nil
}

func embeddedResource(cl *claims, where string, n *node) {
	if n == nil {
		return
	}
	if b := n.get("blob"); b != nil {
		cl.file(where, b, decodeBase64(b.str(), n.get("mimeType").str(), ""))
		return
	}
	cl.text(where, n.get("text"))
}

// tools records the definitions a server offers and, when the route pins
// approved definitions, hides tools that are new or changed.
func (h *mcpHook) tools(rt *route, ev *mcp.Event) (mcp.Verdict, error) {
	doc, err := parseJSON(ev.Msg.Result)
	if err != nil {
		return mcp.Drop(), nil //nolint:nilerr // a message nobody can read is dropped, not passed
	}
	list := doc.get("tools")
	if list == nil {
		return mcp.Pass(), nil
	}
	seen, definitions := map[string]string{}, map[string]string{}
	var keep []*node
	for _, t := range list.kids {
		name := t.get("name").str()
		seen[name] = digest(t.encode())
		canonical, err := tooldef.Digest(t.encode())
		if err != nil {
			canonical = "unreadable" // too large or ambiguous: never the approved one
		}
		definitions[name] = canonical
		if len(rt.Settings.Tools) == 0 || rt.Settings.Tools[name] == seen[name] {
			keep = append(keep, t)
		}
	}
	h.g.stats.mu.Lock()
	if h.g.stats.tools[rt.Name] == nil {
		h.g.stats.tools[rt.Name] = map[string]string{}
	}
	for k, v := range seen {
		h.g.stats.tools[rt.Name][k] = v
	}
	if h.g.stats.definitions[rt.Name] == nil {
		h.g.stats.definitions[rt.Name] = map[string]string{}
	}
	for k, v := range definitions {
		if len(h.g.stats.definitions[rt.Name]) < 5000 {
			h.g.stats.definitions[rt.Name][k] = v
		}
	}
	h.g.stats.mu.Unlock()
	if len(keep) == len(list.kids) {
		return mcp.Pass(), nil
	}
	list.kids = keep
	m, err := ev.Msg.With("result", doc.encode())
	if err != nil {
		return mcp.Verdict{}, err
	}
	return mcp.Replace(m), nil
}

// definition says whether the tool offers the definition that was approved.
// The answer rests on what this gateway saw the server offer.
func (h *mcpHook) definition(s *state, rt *route, tool string) string {
	want, ok := s.b.ApprovedTools[rt.Name][tool]
	if !ok {
		return "unapproved"
	}
	h.g.stats.mu.Lock()
	defer h.g.stats.mu.Unlock()
	switch h.g.stats.definitions[rt.Name][tool] {
	case "":
		return ""
	case want:
		return "approved"
	}
	return "unapproved"
}

// pinned explains why a tool may not run when its definition was not reviewed.
func (h *mcpHook) pinned(rt *route, tool string) string {
	if len(rt.Settings.Tools) == 0 {
		return ""
	}
	want, ok := rt.Settings.Tools[tool]
	if !ok {
		return "This tool is new and has not been reviewed."
	}
	h.g.stats.mu.Lock()
	defer h.g.stats.mu.Unlock()
	if got := h.g.stats.tools[rt.Name][tool]; got != "" && got != want {
		return "The definition of this tool changed after it was approved. Someone must review it first."
	}
	return ""
}

func operationID(ev *mcp.Event) string {
	return ev.Conn.SessionID + "/" + ev.Scope + "/" + ev.Msg.ID.Key()
}

func argument(raw json.RawMessage, name string) string {
	n, err := parseJSON(raw)
	if err != nil {
		return ""
	}
	v := n
	for _, k := range strings.Split(name, ".") {
		v = v.get(k)
	}
	if v == nil || v.kind != kindString && v.kind != kindLiteral {
		return ""
	}
	return v.text
}

func withMember(params json.RawMessage, key string, value json.RawMessage) json.RawMessage {
	n, err := parseJSON(params)
	v, err2 := parseJSON(value)
	if err != nil || err2 != nil {
		return params
	}
	n.set(key, v)
	return n.encode()
}

// withoutMinimize drops field allowlists, which describe records and not call
// arguments.
func withoutMinimize(obs []decision.Obligation) []decision.Obligation {
	return slices.DeleteFunc(slices.Clone(obs), func(o decision.Obligation) bool { return o.Type == "minimize" })
}
