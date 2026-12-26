package gateway

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/gatewayctl"
	"github.com/ctlplne/datactl/internal/policy"
	"github.com/ctlplne/datactl/internal/taxonomy"
)

// endpoint describes one model API operation.
type endpoint struct {
	method string
	path   string
	// request returns the parts of a request body; response the parts of an
	// answer. Any string they do not claim is inspected as plain text, so a
	// value cannot hide in a member the gateway does not know.
	request  func(b *node, c *claims)
	response func(b *node, c *claims)
	stream   func(event string, n *node) *delta
}

// claims collects parts and remembers which nodes they cover.
type claims struct {
	parts   []*part
	claimed map[*node]bool
	names   names
}

func newClaims(n names) *claims { return &claims{claimed: map[*node]bool{}, names: n} }

// text claims a string that may hold structured records between prose.
func (c *claims) text(where string, n *node) {
	if n == nil || n.kind != kindString || c.claimed[n] {
		return
	}
	c.claimed[n] = true
	ps := records(n.text)
	if len(ps) == 1 {
		c.parts = append(c.parts, &part{where: where, node: n, doc: ps[0].doc, names: c.names})
		return
	}
	m := &message{node: n}
	for _, p := range ps {
		x := str(p.text)
		m.pieces = append(m.pieces, x)
		c.parts = append(c.parts, &part{where: where, node: x, doc: p.doc, names: c.names, whole: m})
	}
}

// record claims a structure that is part of the message itself.
func (c *claims) record(where string, n *node) {
	c.claimed[n] = true
	walk(n, "", func(_ string, l *node) { c.claimed[l] = true })
	c.parts = append(c.parts, &part{where: where, doc: n, names: c.names})
}

// file claims an attachment.
func (c *claims) file(where string, n *node, a *attachment) {
	if n != nil {
		c.claimed[n] = true
	}
	c.parts = append(c.parts, &part{where: where, file: a})
}

// rest claims every remaining string as plain text. Short control values such
// as role names cost little to inspect.
func (c *claims) rest(root *node) {
	var visit func(n *node, where string)
	visit = func(n *node, where string) {
		switch n.kind {
		case kindString:
			if !c.claimed[n] && len(n.text) >= 4 {
				c.claimed[n] = true
				c.parts = append(c.parts, &part{where: where, node: n})
			}
		case kindArray:
			for i, k := range n.kids {
				visit(k, fmt.Sprintf("%s[%d]", where, i))
			}
		case kindObject:
			for i, k := range n.kids {
				visit(k, join(where, classify.NormalizeField(n.keys[i])))
			}
		}
	}
	visit(root, "")
}

func each(n *node, fn func(i int, k *node)) {
	if n != nil && n.kind == kindArray {
		for i, k := range n.kids {
			fn(i, k)
		}
	}
}

// openAIContent handles a string or an array of typed content parts.
func openAIContent(c *claims, where string, n *node) {
	c.text(where, n)
	each(n, func(i int, p *node) {
		w := fmt.Sprintf("%s.content[%d]", where, i)
		switch t := p.get("type").str(); t {
		case "text", "input_text", "output_text", "refusal":
			c.text(w, p.get("text"))
		case "image_url", "input_image":
			u := p.get("image_url")
			if u != nil && u.kind == kindObject {
				u = u.get("url")
			}
			if u.str() == "" {
				c.file(w, nil, &attachment{name: "image", err: "refers to a stored file the gateway cannot see"})
				return
			}
			c.file(w, u, decodeDataURL(u.str()))
		case "input_audio":
			a := p.get("input_audio")
			c.file(w, a.get("data"), decodeBase64(a.get("data").str(), "audio/"+a.get("format").str(), "audio."+a.get("format").str()))
		case "file", "input_file":
			f := p
			if x := p.get("file"); x != nil {
				f = x
			}
			d := f.get("file_data")
			if d.str() == "" {
				c.file(w, nil, &attachment{name: "file", err: "refers to a stored or remote file the gateway cannot see"})
				return
			}
			a := decodeDataURL(d.str())
			if !strings.HasPrefix(d.str(), "data:") {
				a = decodeBase64(d.str(), "", f.get("filename").str())
			}
			if name := f.get("filename").str(); name != "" {
				a.name = name
			}
			c.file(w, d, a)
		case "":
		default:
			c.file(w, nil, &attachment{name: "part", err: "has the type " + clip(t, 40) + ", which this gateway does not inspect"})
		}
	})
}

func openAIChatRequest(b *node, c *claims) {
	each(b.get("messages"), func(i int, m *node) {
		w := fmt.Sprintf("messages[%d]", i)
		openAIContent(c, w, m.get("content"))
		each(m.get("tool_calls"), func(j int, t *node) {
			c.text(fmt.Sprintf("%s.tool_calls[%d]", w, j), t.get("function").get("arguments"))
		})
	})
}

func openAIChatResponse(b *node, c *claims) {
	each(b.get("choices"), func(i int, ch *node) {
		m := ch.get("message")
		w := fmt.Sprintf("choices[%d]", i)
		openAIContent(c, w, m.get("content"))
		each(m.get("tool_calls"), func(j int, t *node) {
			c.text(fmt.Sprintf("%s.tool_calls[%d]", w, j), t.get("function").get("arguments"))
		})
	})
}

func openAIResponsesItems(c *claims, where string, n *node) {
	c.text(where, n)
	each(n, func(i int, it *node) {
		w := fmt.Sprintf("%s[%d]", where, i)
		openAIContent(c, w, it.get("content"))
		c.text(w+".output", it.get("output"))
		c.text(w+".arguments", it.get("arguments"))
	})
}

func anthropicContent(c *claims, where string, n *node) {
	c.text(where, n)
	each(n, func(i int, p *node) {
		w := fmt.Sprintf("%s.content[%d]", where, i)
		switch t := p.get("type").str(); t {
		case "text":
			c.text(w, p.get("text"))
		case "thinking":
			c.text(w, p.get("thinking"))
		case "image", "document":
			src := p.get("source")
			switch src.get("type").str() {
			case "base64":
				c.file(w, src.get("data"), decodeBase64(src.get("data").str(), src.get("media_type").str(), p.get("title").str()))
			case "text":
				c.text(w, src.get("data"))
			default:
				c.file(w, nil, &attachment{name: "file", err: "refers to content the gateway cannot see"})
			}
		case "tool_result":
			anthropicContent(c, w, p.get("content"))
		case "tool_use":
			if in := p.get("input"); in != nil {
				c.record(w+".input", in)
			}
		case "", "redacted_thinking":
		default:
			c.file(w, nil, &attachment{name: "part", err: "has the type " + clip(t, 40) + ", which this gateway does not inspect"})
		}
	})
}

func anthropicRequest(b *node, c *claims) {
	anthropicContent(c, "system", b.get("system"))
	each(b.get("messages"), func(i int, m *node) { anthropicContent(c, fmt.Sprintf("messages[%d]", i), m.get("content")) })
}

func ollamaRequest(b *node, c *claims) {
	msgs := b.get("messages")
	each(msgs, func(i int, m *node) {
		w := fmt.Sprintf("messages[%d]", i)
		c.text(w, m.get("content"))
		each(m.get("images"), func(j int, img *node) {
			c.file(fmt.Sprintf("%s.images[%d]", w, j), img, decodeBase64(img.str(), "image/png", "image.png"))
		})
	})
	c.text("prompt", b.get("prompt"))
	c.text("system", b.get("system"))
	each(b.get("images"), func(j int, img *node) {
		c.file(fmt.Sprintf("images[%d]", j), img, decodeBase64(img.str(), "image/png", "image.png"))
	})
}

func ollamaResponse(b *node, c *claims) {
	c.text("message", b.get("message").get("content"))
	c.text("response", b.get("response"))
}

var endpoints = map[string][]endpoint{
	"openai": {
		{method: http.MethodPost, path: "v1/chat/completions", request: openAIChatRequest, response: openAIChatResponse, stream: openAIChatDelta},
		{method: http.MethodPost, path: "v1/responses", request: func(b *node, c *claims) {
			c.text("instructions", b.get("instructions"))
			openAIResponsesItems(c, "input", b.get("input"))
		}, response: func(b *node, c *claims) { openAIResponsesItems(c, "output", b.get("output")) }},
		{method: http.MethodPost, path: "v1/embeddings", request: func(b *node, c *claims) {
			c.text("input", b.get("input"))
			each(b.get("input"), func(i int, n *node) { c.text(fmt.Sprintf("input[%d]", i), n) })
		}, response: func(*node, *claims) {}},
		{method: http.MethodPost, path: "v1/completions", request: func(b *node, c *claims) { c.text("prompt", b.get("prompt")) },
			response: func(b *node, c *claims) {
				each(b.get("choices"), func(i int, ch *node) { c.text(fmt.Sprintf("choices[%d]", i), ch.get("text")) })
			}},
		{method: http.MethodGet, path: "v1/models"},
	},
	"anthropic": {
		{method: http.MethodPost, path: "v1/messages", request: anthropicRequest, response: func(b *node, c *claims) { anthropicContent(c, "answer", b.get("content")) }, stream: anthropicDelta},
		{method: http.MethodPost, path: "v1/messages/count_tokens", request: anthropicRequest, response: func(*node, *claims) {}},
		{method: http.MethodGet, path: "v1/models"},
	},
	"ollama": {
		{method: http.MethodPost, path: "api/chat", request: ollamaRequest, response: ollamaResponse, stream: ollamaDelta},
		{method: http.MethodPost, path: "api/generate", request: ollamaRequest, response: ollamaResponse, stream: ollamaDelta},
		{method: http.MethodPost, path: "api/embed", request: func(b *node, c *claims) {
			c.text("input", b.get("input"))
			each(b.get("input"), func(i int, n *node) { c.text(fmt.Sprintf("input[%d]", i), n) })
		}, response: func(*node, *claims) {}},
		{method: http.MethodGet, path: "api/tags"},
	},
}

const (
	defaultBody     = 16 << 20
	defaultResponse = 64 << 20
)

func (g *Gateway) serveModel(w http.ResponseWriter, r *http.Request, s *state, rt *route, c *caller, tail string) {
	i := slices.IndexFunc(endpoints[rt.Protocol], func(e endpoint) bool { return e.path == strings.TrimSuffix(tail, "/") && e.method == r.Method })
	if i < 0 {
		// Unknown operations could carry content past the inspection.
		writeError(w, rt.Protocol, http.StatusNotFound, "operation_unknown", "This gateway does not pass "+r.Method+" /"+clip(tail, 80)+".", nil)
		return
	}
	ep := endpoints[rt.Protocol][i]
	if ep.method == http.MethodGet {
		g.forwardList(w, r, rt, ep)
		return
	}
	limit := rt.Settings.MaxRequestBytes
	if limit <= 0 {
		limit = defaultBody
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return // the client went away
	}
	req := g.request(s, c, rt, decision.ActionModelSubmit, decision.ChannelGatewayModel)
	// Both halves of an exchange have distinct decisions. Use a gateway
	// identifier for the join, even when the caller has no session.
	req.Operation = req.ID
	if int64(len(raw)) > limit {
		req.Content = &decision.Content{Bytes: int64(len(raw)), Inspection: "not_inspected", InspectionNote: "larger than the route allows"}
		o := g.decide(s, req)
		o.refuse(decision.CodeOversized, fmt.Sprintf("The request is larger than this route's limit of %d bytes.", limit))
		g.finish(o, gatewayctl.Release{Status: "withheld"})
		writeError(w, rt.Protocol, http.StatusRequestEntityTooLarge, decision.CodeOversized, o.dec.Reasons[0].Message, &o.dec)
		return
	}
	body, err := parseJSON(raw)
	if err != nil || body.kind != kindObject {
		writeError(w, rt.Protocol, http.StatusBadRequest, "invalid_request", "The body must be one JSON object without repeated member names.", nil)
		return
	}
	model := body.get("model").str()
	if len(rt.Settings.Models) > 0 && !slices.Contains(rt.Settings.Models, model) {
		writeError(w, rt.Protocol, http.StatusForbidden, "model_not_allowed", "This route does not offer the model "+clip(model, 80)+".", nil)
		return
	}
	stream := body.get("stream") != nil && body.get("stream").text == "true"
	req.Resources = []decision.Resource{{Ref: clip(model, 200), Kind: "model"}}
	req.Context.Streaming = stream
	cl := newClaims(s.names[c.agentID])
	ep.request(body, cl)
	cl.rest(body)
	guard := g.guard(c)
	in := inspect(r.Context(), s.eng, guard.find, g.cfg.Parse, g.cfg.Limits, cl.parts)
	in.summary.Digest = digest(raw)
	req.Content = &in.summary
	o := g.decide(s, req)
	if !g.permit(w, rt.Protocol, o) {
		return
	}
	tr := in.apply(o.dec.Obligations, rt.dest.Locality == "local", guard)
	if tr.refused != "" {
		o.refuse(decision.CodeRuleDenied, "The policy requires "+tr.refused+", which this gateway cannot do for this request.")
		g.withhold(w, rt.Protocol, o)
		return
	}
	out := body.encode()
	// Encoding and policy transformations can both change the bytes.
	// Keep the inspected request immutable after deciding.
	released := digest(out)
	if !g.intend(o, released, int64(len(out))) {
		g.withhold(w, rt.Protocol, o)
		return
	}
	rel := gatewayctl.Release{Digest: released, Bytes: int64(len(out)), Removed: tr.removed, Redacted: tr.redacted, Status: "forwarded"}
	if len(tr.removed) > 0 || tr.redacted > 0 {
		rel.Status = "transformed"
	}
	o.added = time.Since(o.started) // decision and transformation, before the network
	resp, err := g.send(r.Context(), rt, ep, out, r.Header)
	if err != nil {
		rel.Status, rel.Note = "unknown", "the upstream connection failed; the model may have received the request"
		if errors.Is(err, errNotSent) {
			rel.Status, rel.Note = "withheld", "the upstream could not be reached, so nothing was sent"
		}
		g.finish(o, rel)
		writeError(w, rt.Protocol, http.StatusBadGateway, "upstream_unavailable", "The model did not answer. Nothing else was tried in its place.", &o.dec)
		return
	}
	defer resp.Body.Close()
	rel.Upstream = resp.StatusCode
	g.finish(o, rel)
	g.answer(w, r, s, rt, c, ep, resp, stream, req.Operation)
}

// permit answers the client when the decision does not allow the operation.
func (g *Gateway) permit(w http.ResponseWriter, protocol string, o *outcome) bool {
	if o.dec.Outcome.Permits() {
		return true
	}
	g.withhold(w, protocol, o)
	return false
}

// withhold records a refusal and explains it.
func (g *Gateway) withhold(w http.ResponseWriter, protocol string, o *outcome) {
	o.added = time.Since(o.started)
	g.finish(o, gatewayctl.Release{Status: "withheld"})
	code, msg := explain(&o.dec)
	status := http.StatusForbidden
	if code == decision.CodeEvidenceUnavailable || code == decision.CodePolicyStale {
		status = http.StatusServiceUnavailable
	}
	writeError(w, protocol, status, code, msg, &o.dec)
}

// taskGuard is the ledger as one task sees it.
type taskGuard struct {
	ledger *ledger
	task   string
	until  time.Time
	now    func() time.Time
}

func (t *taskGuard) find(text string) []hit { return t.ledger.find(t.task, text, t.now()) }
func (t *taskGuard) withhold(field, value string) {
	t.ledger.add(t.task, field, value, t.until, t.now())
}

func (g *Gateway) guard(c *caller) *taskGuard {
	return &taskGuard{ledger: g.ledger, task: c.task(), until: c.until(), now: g.now}
}

var errNotSent = errors.New("gateway: not sent")

// passHeaders are request headers that shape a model answer and hold no
// credential.
var passHeaders = []string{"Anthropic-Version", "Anthropic-Beta", "Openai-Beta", "Accept"}

func (g *Gateway) upstreamRequest(ctx context.Context, rt *route, method, path string, body []byte, from http.Header) (*http.Request, error) {
	u := *rt.upstream
	u.Path = strings.TrimRight(u.Path, "/") + "/" + path
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rd)
	if err != nil {
		return nil, errors.Join(errNotSent, err)
	}
	for _, h := range passHeaders {
		if v := from.Values(h); len(v) > 0 {
			req.Header[h] = slices.Clone(v)
		}
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "datactl-gateway")
	req.Header.Set("Accept-Encoding", "identity")
	if rt.Credential != "" {
		v, err := g.cfg.Secrets.Resolve(rt.Credential)
		if err != nil {
			return nil, errors.Join(errNotSent, fmt.Errorf("upstream credential: %w", err))
		}
		switch h := rt.Settings.CredentialHeader; {
		case h != "":
			req.Header.Set(h, v)
		case rt.Protocol == "anthropic":
			req.Header.Set("X-Api-Key", v)
		default:
			req.Header.Set("Authorization", "Bearer "+v)
		}
	}
	return req, nil
}

func (g *Gateway) send(ctx context.Context, rt *route, ep endpoint, body []byte, from http.Header) (*http.Response, error) {
	req, err := g.upstreamRequest(ctx, rt, ep.method, ep.path, body, from)
	if err != nil {
		g.log.Error("upstream request not built", "route", rt.Name, "error", err)
		return nil, err
	}
	// The transport never follows redirects, so content cannot be moved to an
	// address the policy did not see.
	resp, err := g.upstream.RoundTrip(req)
	if err != nil {
		g.log.Warn("upstream failed", "route", rt.Name, "error", err)
	}
	return resp, err
}

func (g *Gateway) forwardList(w http.ResponseWriter, r *http.Request, rt *route, ep endpoint) {
	resp, err := g.send(r.Context(), rt, ep, nil, r.Header)
	if err != nil {
		writeError(w, rt.Protocol, http.StatusBadGateway, "upstream_unavailable", "The model service did not answer.", nil)
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 4<<20))
}

// answer inspects the model's answer before the application receives it.
func (g *Gateway) answer(w http.ResponseWriter, r *http.Request, s *state, rt *route, c *caller, ep endpoint, resp *http.Response, stream bool, operation string) {
	req := g.request(s, c, rt, decision.ActionModelResponse, decision.ChannelGatewayModel)
	req.Operation = operation
	req.Destination = decision.Destination{ID: c.agentID, Kind: "application", Trust: "approved", Locality: "local"}
	req.Resources = []decision.Resource{{Ref: rt.DestinationID, Kind: "model"}}
	req.Context.Streaming = stream
	ct := resp.Header.Get("Content-Type")
	if stream && resp.StatusCode < 300 && (strings.HasPrefix(ct, "text/event-stream") || strings.Contains(ct, "ndjson")) {
		g.answerStream(w, r, s, rt, c, ep, resp, req)
		return
	}
	limit := rt.Settings.MaxResponseBytes
	if limit <= 0 {
		limit = defaultResponse
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(raw)) > limit {
		req.Content = &decision.Content{Bytes: int64(len(raw)), Inspection: "partial", InspectionNote: "the answer was cut off or too large"}
		o := g.decide(s, req)
		o.refuse(decision.CodeOversized, "The model's answer was incomplete or larger than this route allows, so it was not released.")
		g.withhold(w, rt.Protocol, o)
		return
	}
	body, err := parseJSON(raw)
	var parts []*part
	cl := newClaims(s.names[c.agentID])
	if err != nil {
		n := str(string(raw))
		parts = []*part{{where: "body", node: n}}
		body = n
	} else {
		ep.response(body, cl)
		cl.rest(body)
		parts = cl.parts
	}
	in := inspect(r.Context(), s.eng, nil, g.cfg.Parse, g.cfg.Limits, parts)
	in.summary.Digest = digest(raw)
	req.Content = &in.summary
	o := g.decide(s, req)
	if !g.permit(w, rt.Protocol, o) {
		return
	}
	tr := in.apply(o.dec.Obligations, true, g.guard(c))
	if tr.refused != "" {
		o.refuse(decision.CodeRuleDenied, "The policy requires "+tr.refused+", which this gateway cannot do for this answer.")
		g.withhold(w, rt.Protocol, o)
		return
	}
	out := raw
	rel := gatewayctl.Release{Status: "forwarded", Digest: in.summary.Digest, Removed: tr.removed, Redacted: tr.redacted, Upstream: resp.StatusCode}
	if len(tr.removed) > 0 || tr.redacted > 0 {
		if err != nil {
			out = []byte(body.text)
		} else {
			out = body.encode()
		}
		rel.Status, rel.Digest = "transformed", digest(out)
	}
	rel.Bytes = int64(len(out))
	// The submission intent covers the model, not the application. Reserve
	// and durably record the proposed reply before even its headers leave.
	if !g.intend(o, rel.Digest, rel.Bytes) {
		g.withhold(w, rt.Protocol, o)
		return
	}
	o.added = time.Since(o.started)
	if r.Context().Err() != nil {
		g.finish(o, gatewayctl.Release{Status: "interrupted", Upstream: resp.StatusCode, Note: "the application canceled before release"})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Datactl-Decision", o.dec.ID)
	w.WriteHeader(resp.StatusCode)
	if n, err := w.Write(out); err != nil || n != len(out) {
		// Report only the prefix accepted by the writer. Even a complete
		// successful flush cannot prove receipt by the remote application.
		n = max(0, min(n, len(out)))
		rel.Bytes, rel.Digest = int64(n), digest(out[:n])
		rel.Status, rel.Note = "interrupted", "the application response write was incomplete"
	} else if err := http.NewResponseController(w).Flush(); errors.Is(err, http.ErrNotSupported) {
		rel.Status, rel.Note = "unknown", "the application response flush could not be observed"
	} else if err != nil || r.Context().Err() != nil {
		rel.Status, rel.Note = "interrupted", "the application connection ended during release"
	}
	g.finish(o, rel)
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "…"
}

// classPatterns lists the class patterns that can change a decision on an
// action or its obligations. A rule on tiers concerns every class.
func classPatterns(p *policy.Policy, action decision.Action) []string {
	if p == nil {
		return []string{"*"}
	}
	doc := p.Document()
	var out []string
	var visit func(c *policy.Cond)
	add := func(v any) {
		var items []string
		switch t := v.(type) {
		case string:
			items = []string{t}
		case []any:
			for _, x := range t {
				if s, ok := x.(string); ok {
					items = append(items, s)
				}
			}
		}
		for _, s := range items {
			if name, ok := strings.CutPrefix(s, "$"); ok {
				out = append(out, doc.Sets.Classes[name]...)
			} else {
				out = append(out, s)
			}
		}
	}
	visit = func(c *policy.Cond) {
		if c == nil {
			return
		}
		switch c.Fact {
		case "content.classes", "resource.classes":
			add(c.Value)
		case "content.max_tier", "content.max_confidence", "content.min_confidence", "content.states":
			out = append(out, "*")
		}
		for _, k := range c.All {
			visit(k)
		}
		for _, k := range c.Any {
			visit(k)
		}
		visit(c.Not)
	}
	for i := range doc.Rules {
		if !doc.Rules[i].CanApply(string(action)) {
			continue
		}
		visit(doc.Rules[i].Match)
		for _, o := range doc.Rules[i].Obligations {
			out = append(out, o.Classes...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// streamPlan decides how a stream can be released safely.
type streamPlan struct {
	hold     bool // release only after full inspection
	holdback int  // bytes kept back otherwise
	why      string
}

const maxWindowSpan = 256

// planStream computes the plan for the active policy. Classes that need the
// whole document can only be judged at the end, so a policy that depends on
// them holds the stream unless the operator chose the window explicitly.
func planStream(s *state, detectors []classify.Detector, setting string) streamPlan {
	patterns := classPatterns(s.pol, decision.ActionModelResponse)
	relevant := func(classes []string) bool {
		return slices.ContainsFunc(classes, func(c string) bool {
			return slices.ContainsFunc(patterns, func(p string) bool { return taxonomy.Within(c, p) })
		})
	}
	p := streamPlan{holdback: 64}
	document := false
	for _, d := range detectors {
		i := d.Info()
		if !relevant(i.Classes) {
			continue
		}
		if i.MaxSpan > 0 && i.MaxSpan <= maxWindowSpan {
			p.holdback = max(p.holdback, i.MaxSpan)
		}
		if i.MaxSpan == 0 && i.Kind == "context" {
			document = true
		}
	}
	for _, r := range s.b.Rules.Rules {
		if r.Kind == "term" && relevant([]string{r.Class}) {
			p.holdback = max(p.holdback, maxWindowSpan)
		}
	}
	switch {
	case setting == "hold":
		p.hold, p.why = true, "the route holds streams until they are inspected"
	case setting == "window":
		p.why = "released in windows; classes that need the whole text are checked as it grows"
	case document:
		p.hold, p.why = true, "the policy depends on classes that need the whole text"
	default:
		p.why = "released in windows after inspection"
	}
	return p
}
