package gateway

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/datactl/internal/bundle"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/gatewayctl"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/parse"
)

// APISchema identifies the JSON contract of the decision API. Fields are only
// ever added; a change that removes or re-types a field gets /v2/.
const APISchema = "datactl.decision-api/v1"

const (
	defaultInline    = 1 << 20  // inline content per decision when the route sets no limit
	maxInline        = 16 << 20 // the most any route may allow inline
	maxStreamDefault = 32 << 20 // streamed content; larger files use an inspection
	idempotencyTTL   = 24 * time.Hour
	issuedTTL        = 7 * 24 * time.Hour
	maxIdemKey       = 200
	maxIdemEntries   = 20_000
	maxIssued        = 100_000
)

// DestinationRef names where the content goes: a registered destination by ID,
// or a host that is matched to one.
type DestinationRef struct {
	ID   string `json:"id,omitempty" doc:"A registered destination, dst_…"`
	Host string `json:"host,omitempty" doc:"A host or host:port that is matched to a registered destination; unmatched hosts are unregistered destinations"`
}

// Resource names what is sent.
type Resource struct {
	Type string `json:"type" maxLength:"60"`
	ID   string `json:"id" maxLength:"300"`
}

// ContentIn is the content of a request. Exactly one of text, record and file.
type ContentIn struct {
	Text   string          `json:"text,omitempty" doc:"Free text; may hold records"`
	Record json.RawMessage `json:"record,omitempty" doc:"A JSON document that the policy may minimise"`
	File   *DecideFile     `json:"file,omitempty" doc:"A file, as base64"`
	// Records and UniqueSubjects are the caller's own count of what it is
	// about to send, for extracts that the gateway sees only in part. They
	// raise what the gateway counts and never lower it.
	Records        *int64 `json:"records,omitempty"`
	UniqueSubjects *int64 `json:"unique_subjects,omitempty"`
}

// AppRequest is the body of POST /v1/decisions.
type AppRequest struct {
	Action        decision.Action `json:"action" doc:"One of the actions of the decision contract, for example file.transfer, export.create, file.upload"`
	Destination   DestinationRef  `json:"destination"`
	Purpose       string          `json:"purpose,omitempty" doc:"The purpose of this transfer; the agent's approved purpose when empty"`
	Resource      *Resource       `json:"resource,omitempty"`
	ActingFor     string          `json:"acting_for,omitempty" doc:"The person on whose behalf the application acts; only a valid task grant makes this a fact that policies trust"`
	Justification string          `json:"justification,omitempty"`
	Region        string          `json:"region,omitempty"`
	Content       ContentIn       `json:"content"`
}

// Reason is the answer's short explanation, always safe to show.
type AppReason struct {
	Code    string `json:"code"`
	Rule    string `json:"rule,omitempty"`
	Message string `json:"message"`
}

// AppClass counts one class without values.
type AppClass struct {
	Class         string  `json:"class"`
	Tier          string  `json:"tier"`
	Count         int64   `json:"count"`
	MaxConfidence float64 `json:"max_confidence"`
}

// AppDecision is the answer to a decision request.
type AppDecision struct {
	Schema string `json:"schema"`
	// Enforced is false when the deployment only observes: the application
	// proceeds, whatever the outcome, and nothing is recorded as prevented.
	Enforced    bool                  `json:"enforced"`
	DecisionID  string                `json:"decision_id"`
	RequestID   string                `json:"request_id"`
	Outcome     decision.Outcome      `json:"outcome"`
	Mode        decision.Mode         `json:"mode"`
	Reason      AppReason             `json:"reason"`
	Reasons     []decision.Reason     `json:"reasons"`
	Alternative string                `json:"alternative,omitempty"`
	Observed    []decision.Observed   `json:"observed,omitempty"`
	Policy      decision.PolicyRef    `json:"policy"`
	Inspection  string                `json:"inspection"`
	Note        string                `json:"inspection_note,omitempty"`
	Classes     []AppClass            `json:"classes"`
	Obligations []decision.Obligation `json:"obligations,omitempty"`
	// Content is present when the policy changed the content: send exactly
	// these bytes. Digest always covers the bytes that may be sent.
	Content *struct {
		Text string `json:"text"`
	} `json:"content,omitempty"`
	Removed   []string  `json:"removed,omitempty"`
	Digest    string    `json:"digest" doc:"sha256 of the exact bytes that may be sent"`
	Verdict   string    `json:"verdict,omitempty" doc:"Present when the outcome permits. Bound to digest, destination, action, subject, purpose, policy revision and expiry."`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
	Replay    bool      `json:"idempotent_replay,omitempty"`
}

// apiError is a problem in the shape of the rest of the API.
type apiError struct {
	Status int
	Code   string
	Msg    string
}

func (e *apiError) Error() string { return e.Code }

func writeProblem(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"type": "about:blank", "title": msg, "status": status, "code": code, "detail": msg})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// serveV1 routes /v1/…
func (g *Gateway) serveV1(w http.ResponseWriter, r *http.Request, s *state) {
	path := strings.TrimPrefix(r.URL.Path, "/v1/")
	// The public half of the verdict key is public: a receiver of a callback
	// has no token and needs it to check the signature.
	if path == "keys" && r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"schema": APISchema, "verdict_key": g.vkey.Public().Text(), "key_id": g.vkey.Public().ID()})
		return
	}
	c, ok := g.identify(s, r.Header)
	if !ok {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeProblem(w, http.StatusUnauthorized, "agent_unknown", "The application token is missing, wrong or no longer active.")
		return
	}
	switch {
	case path == "decisions" && r.Method == http.MethodPost:
		g.v1Decide(w, r, s, c, false)
	case path == "decisions/stream" && r.Method == http.MethodPost:
		g.v1Decide(w, r, s, c, true)
	case path == "verdicts/check" && r.Method == http.MethodPost:
		g.v1CheckVerdict(w, r, s, c)
	case path == "receipts" && r.Method == http.MethodPost:
		g.v1Receipt(w, r, c)
	case path == "inspections" || strings.HasPrefix(path, "inspections/"):
		g.v1Inspections(w, r, s, c, strings.TrimPrefix(strings.TrimPrefix(path, "inspections"), "/"))
	default:
		writeProblem(w, http.StatusNotFound, "not_found", "There is no such operation in version 1 of the decision API.")
	}
}

// resolve finds the destination of a request. An unregistered destination is a
// legitimate question; the policy normally refuses it.
func (s *state) resolve(ref DestinationRef) (d *bundle.Destination, key string, err *apiError) {
	switch {
	case ref.ID != "":
		d = s.dests[ref.ID]
		if d == nil {
			return nil, "", &apiError{http.StatusBadRequest, "destination_unknown", "The destination is not registered. Name a registered destination, or a host."}
		}
		return d, d.ID, nil
	case ref.Host != "":
		host := normalizeHost(ref.Host)
		if host == "" || len(ref.Host) > 300 {
			return nil, "", &apiError{http.StatusBadRequest, "invalid_request", "The host is not valid."}
		}
		d, ambiguous := s.matchHost(ref.Host)
		if ambiguous {
			return nil, "", &apiError{http.StatusConflict, "destination_ambiguous", "Several registered destinations list this host. Name the destination by ID."}
		}
		if d != nil {
			return d, d.ID, nil
		}
		return &bundle.Destination{Kind: "application", Trust: "unapproved", Locality: "external", Provider: host}, "host:" + host, nil
	}
	return nil, "", &apiError{http.StatusBadRequest, "invalid_request", "Name the destination by id or host."}
}

// approvedFor reports whether the agent may use the gateway for a destination:
// one of its approved routes of kind app or file leads there.
func (s *state) approvedFor(c *caller, dest *bundle.Destination) bool {
	if dest.ID == "" {
		return true // unregistered: nothing is approved, the policy answers
	}
	return slices.ContainsFunc(c.routes, func(name string) bool {
		r := s.routes[name]
		return r != nil && r.dest.ID == dest.ID && (r.Kind == "app" || r.Kind == "file")
	})
}

func (s *state) inlineLimit(dest *bundle.Destination) int64 {
	limit := int64(defaultInline)
	for _, r := range s.routes {
		if r.Kind == "app" && r.dest.ID == dest.ID && r.Settings.Channel != nil && r.Settings.Channel.MaxInlineBytes > 0 {
			limit = max(limit, r.Settings.Channel.MaxInlineBytes)
		}
	}
	return min(limit, maxInline)
}

// idempotency of the decision API. A key names one effect: the same key and
// the same request give the same answer; the same key with another request is
// refused.
type idemEntry struct {
	Fingerprint string          `json:"fp"`
	Status      int             `json:"status"`
	Body        json.RawMessage `json:"body"` // the answer without content
	// Content says that the answer carried content, which is not kept: a
	// replay makes it again from the request and checks it by digest.
	Content bool `json:"content,omitempty"`
}

type inflight struct {
	mu   sync.Mutex
	keys map[string]bool
}

func (f *inflight) begin(k string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.keys == nil {
		f.keys = map[string]bool{}
	}
	if f.keys[k] {
		return false
	}
	f.keys[k] = true
	return true
}

func (f *inflight) end(k string) {
	f.mu.Lock()
	delete(f.keys, k)
	f.mu.Unlock()
}

func fingerprint(parts ...string) string {
	h := crypto.NewDigest()
	for _, p := range parts {
		_, _ = fmt.Fprintf(h, "%d:", len(p))
		_, _ = io.WriteString(h, p)
	}
	return crypto.FormatDigest(h.Sum(nil))
}

// issued is what the gateway remembers of a decision so that a receipt can
// refer to it later.
type issued struct {
	Agent       string            `json:"agent"`
	Request     decision.Request  `json:"request"`
	Decision    decision.Decision `json:"decision"`
	Digest      string            `json:"digest"`
	Destination string            `json:"destination"`
	Permitted   bool              `json:"permitted"`
}

func (g *Gateway) v1Decide(w http.ResponseWriter, r *http.Request, s *state, c *caller, stream bool) {
	var in AppRequest
	var payload []byte // raw bytes of a streamed body
	limit := int64(maxInline)
	if stream {
		hdr, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(r.Header.Get("Datactl-Request"), "="))
		if err != nil || len(hdr) > 64<<10 || json.Unmarshal(hdr, &in) != nil {
			writeProblem(w, http.StatusBadRequest, "invalid_request", "Send the request as base64url JSON in the Datactl-Request header, and the content as the body.")
			return
		}
		limit = g.cfg.Limits.MaxInputBytes
		if limit <= 0 || limit > maxStreamDefault {
			limit = maxStreamDefault
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
		if err != nil {
			return // an interrupted stream decides nothing
		}
		if int64(len(body)) > limit {
			writeProblem(w, http.StatusRequestEntityTooLarge, "content_oversized", "This content is too large for a streamed decision. Use an inspection.")
			return
		}
		payload = body
	} else {
		body, err := io.ReadAll(io.LimitReader(r.Body, limit+maxInline/16))
		if err != nil {
			return
		}
		if int64(len(body)) > limit+maxInline/16 || json.Unmarshal(body, &in) != nil {
			writeProblem(w, http.StatusBadRequest, "invalid_request", "Send a JSON decision request.")
			return
		}
		payload = body
	}
	if in.Action == "" || !slices.Contains(decision.Actions(), in.Action) {
		writeProblem(w, http.StatusBadRequest, "invalid_request", "Name one of the defined actions.")
		return
	}
	dest, dkey, perr := s.resolve(in.Destination)
	if perr != nil {
		writeProblem(w, perr.Status, perr.Code, perr.Msg)
		return
	}
	if !s.approvedFor(c, dest) {
		writeProblem(w, http.StatusForbidden, "route_not_allowed", "This application is not approved to send to this destination through the gateway.")
		return
	}
	// The idempotency key is scoped to the caller. The fingerprint covers
	// everything that the decision depends on.
	idemKey := r.Header.Get("Idempotency-Key")
	if len(idemKey) > maxIdemKey {
		writeProblem(w, http.StatusBadRequest, "invalid_request", "The idempotency key is longer than 200 characters.")
		return
	}
	var fp string
	if stream {
		hdr, _ := json.Marshal(in)
		fp = fingerprint(string(hdr), digest(payload))
	} else {
		var canonical bytes.Buffer
		if json.Compact(&canonical, payload) != nil {
			canonical.Write(payload)
		}
		fp = fingerprint(canonical.String())
	}
	if idemKey != "" {
		scope := c.agentID + "|" + idemKey
		var e idemEntry
		if g.store.get("idem", scope, &e) {
			if subtle.ConstantTimeCompare([]byte(e.Fingerprint), []byte(fp)) != 1 {
				writeProblem(w, http.StatusUnprocessableEntity, "idempotency_conflict", "This idempotency key was used for a different request.")
				return
			}
			var out AppDecision
			if json.Unmarshal(e.Body, &out) == nil {
				if e.Content && !g.restoreContent(r.Context(), s, c, &in, dest, &out) {
					writeProblem(w, http.StatusUnprocessableEntity, "idempotency_conflict", "The content that was decided under this key cannot be made again from this request. Ask with a new key.")
					return
				}
				out.Replay = true
				w.Header().Set("Idempotent-Replay", "true")
				writeJSON(w, e.Status, out)
				return
			}
		}
		if !g.flights.begin(scope) {
			writeProblem(w, http.StatusConflict, "request_in_progress", "A request with this idempotency key is still being decided.")
			return
		}
		defer g.flights.end(scope)
	}
	out, status, perr := g.decideApp(r, s, c, &in, payload, stream, dest, dkey, idemKey)
	if perr != nil {
		writeProblem(w, perr.Status, perr.Code, perr.Msg)
		return
	}
	if idemKey != "" && status < 500 {
		kept := *out
		kept.Content = nil
		if b, err := json.Marshal(kept); err == nil {
			_ = g.store.put("idem", c.agentID+"|"+idemKey, idemEntry{Fingerprint: fp, Status: status, Body: b, Content: out.Content != nil}, g.now().Add(idempotencyTTL))
		}
	}
	writeJSON(w, status, out)
}

func (g *Gateway) decideApp(r *http.Request, s *state, c *caller, in *AppRequest, payload []byte, stream bool, dest *bundle.Destination, dkey, idemKey string) (*AppDecision, int, *apiError) {
	rt := &route{Route: bundle.Route{Name: "decision-api", Kind: "app"}, dest: dest}
	req := g.request(s, c, rt, in.Action, decision.ChannelAPI)
	req.Operation, req.Context.Justification, req.Context.Region = idemKey, in.Justification, in.Region
	if in.Purpose != "" {
		req.Purpose = clip(in.Purpose, 100)
	}
	if in.ActingFor != "" && c.claims == nil {
		req.Delegation.OnBehalfOf = clip(in.ActingFor, 200)
	}
	if in.Resource != nil {
		req.Resources = []decision.Resource{{Ref: clip(in.Resource.ID, 300), Kind: clip(in.Resource.Type, 60)}}
		req.Delegation.ResourceMatch = "unknown"
		if c.claims != nil {
			req.Delegation.ResourceMatch = "mismatch"
			if c.claims.ResourceType == in.Resource.Type && c.claims.ResourceID == in.Resource.ID {
				req.Delegation.ResourceMatch = "match"
			}
		}
	}
	// Exactly one kind of content.
	kinds := 0
	for _, has := range []bool{in.Content.Text != "", len(in.Content.Record) > 0, in.Content.File != nil, stream} {
		if has {
			kinds++
		}
	}
	if kinds != 1 {
		return nil, 0, &apiError{http.StatusBadRequest, "invalid_request", "Send exactly one of text, record and file, or stream the content."}
	}
	limit := s.inlineLimit(dest)
	cl := newClaims(s.names[c.agentID])
	var text *node
	var rec *node
	var data []byte
	switch {
	case stream:
		// Percent-encoded, because a header cannot carry every name.
		name := r.Header.Get("Datactl-Filename")
		if plain, err := url.PathUnescape(name); err == nil {
			name = plain
		}
		if in.Content.File != nil {
			name = in.Content.File.Name
		}
		if name == "" {
			name = "content"
		}
		data = payload
		cl.file("file", nil, &attachment{name: clip(name, 200), media: r.Header.Get("Content-Type"), data: data})
	case in.Content.Text != "":
		if int64(len(in.Content.Text)) > limit {
			return nil, 0, &apiError{http.StatusRequestEntityTooLarge, "content_oversized", "This content is larger than the inline limit. Stream it or use an inspection."}
		}
		text = str(in.Content.Text)
		cl.text("text", text)
	case len(in.Content.Record) > 0:
		if int64(len(in.Content.Record)) > limit {
			return nil, 0, &apiError{http.StatusRequestEntityTooLarge, "content_oversized", "This content is larger than the inline limit. Stream it or use an inspection."}
		}
		var err error
		if rec, err = parseJSON(in.Content.Record); err != nil {
			return nil, 0, &apiError{http.StatusBadRequest, "invalid_request", "The record is not valid JSON."}
		}
		cl.record("record", rec)
	default:
		f := in.Content.File
		if int64(len(f.Data)) > limit*4/3+8 {
			return nil, 0, &apiError{http.StatusRequestEntityTooLarge, "content_oversized", "This content is larger than the inline limit. Stream it or use an inspection."}
		}
		a := decodeBase64(f.Data, "", clip(f.Name, 200))
		if a.err != "" {
			return nil, 0, &apiError{http.StatusBadRequest, "invalid_request", "The file is not valid base64."}
		}
		data = a.data
		cl.file("file", nil, a)
	}
	return g.completeApp(r.Context(), s, c, req, in, cl.parts, dest, dkey, text, rec, data, "")
}

// restoreContent makes the minimised content of a decided request again, and
// says whether it is exactly what was decided.
func (g *Gateway) restoreContent(ctx context.Context, s *state, c *caller, in *AppRequest, dest *bundle.Destination, out *AppDecision) bool {
	fresh := &taskGuard{ledger: newLedger(), task: c.task(), now: g.now}
	for _, guard := range []guard{g.guard(c), fresh} {
		cl := newClaims(s.names[c.agentID])
		var text, rec *node
		switch {
		case in.Content.Text != "":
			text = str(in.Content.Text)
			cl.text("text", text)
		case len(in.Content.Record) > 0:
			var err error
			if rec, err = parseJSON(in.Content.Record); err != nil {
				return false
			}
			cl.record("record", rec)
		default:
			return false
		}
		ins := inspect(ctx, s.eng, guard.find, g.cfg.Parse, g.cfg.Limits, cl.parts)
		if tr := ins.apply(out.Obligations, dest.Locality == "local", guard); tr.refused != "" {
			return false
		}
		var made string
		if text != nil {
			made = text.text
		} else {
			made = string(rec.encode())
		}
		if digest([]byte(made)) == out.Digest {
			out.Content = &struct {
				Text string `json:"text"`
			}{made}
			return true
		}
	}
	return false
}

// completeApp inspects, decides, transforms, records and signs. data is the
// file as a whole, or nil when the content is text, a record or a file on disk
// whose digest the caller computed.
func (g *Gateway) completeApp(ctx context.Context, s *state, c *caller, req *decision.Request, in *AppRequest, parts []*part, dest *bundle.Destination, dkey string, text, rec *node, data []byte, fileDigest string) (*AppDecision, int, *apiError) {
	return g.completeAppLimits(ctx, s, c, req, in, parts, dest, dkey, text, rec, data, fileDigest, g.cfg.Limits)
}

func (g *Gateway) completeAppLimits(ctx context.Context, s *state, c *caller, req *decision.Request, in *AppRequest, parts []*part, dest *bundle.Destination, dkey string, text, rec *node, data []byte, fileDigest string, limits parse.Limits) (*AppDecision, int, *apiError) {
	guard := g.guard(c)
	ins := inspect(ctx, s.eng, guard.find, g.cfg.Parse, limits, parts)
	if data != nil {
		ins.summary.Digest = digest(data)
	} else if fileDigest != "" {
		ins.summary.Digest = fileDigest
	}
	if rec != nil && rec.kind == kindArray {
		ins.summary.Records = int64(len(rec.kids))
	}
	declare := func(have, said *int64, label string) {
		if said != nil && (have == nil || *said > *have) {
			*have = *said
			ins.summary.Labels = append(ins.summary.Labels, "declared:"+label)
		}
	}
	declare(&ins.summary.Records, in.Content.Records, "records")
	if in.Content.UniqueSubjects != nil {
		var u int64
		declare(&u, in.Content.UniqueSubjects, "unique_subjects")
		ins.summary.UniqueSubjects = &u
	}
	req.Content = &ins.summary
	o := g.decide(s, req)
	out := &AppDecision{Schema: APISchema}
	status := "advised"
	var removed []string
	outBytes := data
	if o.dec.Outcome.Permits() {
		tr := ins.apply(o.dec.Obligations, dest.Locality == "local", guard)
		if tr.refused != "" {
			o.refuse(decision.CodeRuleDenied, "The policy requires "+tr.refused+", which this gateway cannot do for this content.")
			status = "withheld"
		} else {
			removed = tr.removed
			switch {
			case text != nil:
				outBytes = []byte(text.text)
				out.Content = &struct {
					Text string `json:"text"`
				}{text.text}
			case rec != nil:
				outBytes = rec.encode()
				out.Content = &struct {
					Text string `json:"text"`
				}{string(outBytes)}
			}
		}
	} else {
		status = "withheld"
	}
	permitted := o.dec.Outcome.Permits()
	out.Digest = digest(outBytes)
	if fileDigest != "" && outBytes == nil {
		out.Digest = fileDigest
	}
	if !permitted {
		out.Digest = ins.summary.Digest // what was asked about, not what may be sent
		if out.Digest == "" {
			out.Digest = digestOfAsked(in, data)
		}
		out.Content = nil
	}
	o.added = time.Since(o.started)
	rel := gatewayctl.Release{Status: status, Digest: out.Digest, Bytes: ins.summary.Bytes, Removed: removed, Note: "the application performs the operation itself"}
	if err := g.recordFinal(o, rel); err != nil && o.dec.Mode != decision.ModeObserve {
		g.log.Error("evidence store unavailable", "request", o.req.ID)
		return nil, 0, &apiError{http.StatusServiceUnavailable, decision.CodeEvidenceUnavailable, "The gateway cannot record this decision, so it gives none."}
	}
	g.fill(out, o, ins)
	out.Removed = removed
	if permitted {
		tok, exp, err := g.issueVerdict(s, c, o, dest, dkey, out.Digest)
		if err != nil {
			return nil, 0, &apiError{http.StatusInternalServerError, "internal", "The verdict could not be signed."}
		}
		out.Verdict, out.ExpiresAt = tok, exp
	}
	_ = g.store.put("issued", o.dec.ID, issued{Agent: c.agentID, Request: *o.req, Decision: o.dec, Digest: out.Digest, Destination: dkey, Permitted: permitted}, g.now().Add(issuedTTL))
	return out, http.StatusOK, nil
}

func digestOfAsked(in *AppRequest, data []byte) string {
	switch {
	case data != nil:
		return digest(data)
	case in.Content.Text != "":
		return digest([]byte(in.Content.Text))
	}
	return digest(in.Content.Record)
}

// fill copies the decision into the answer.
func (g *Gateway) fill(out *AppDecision, o *outcome, ins *inspection) {
	d := o.dec
	code, msg := explain(&d)
	rule := ""
	if len(d.Reasons) > 0 {
		rule = d.Reasons[0].RuleID
	}
	out.DecisionID, out.RequestID, out.Outcome, out.Mode = d.ID, d.RequestID, d.Outcome, d.Mode
	out.Enforced = d.Mode != decision.ModeObserve
	if out.RequestID == "" {
		out.RequestID = o.req.ID
	}
	out.Reason = AppReason{Code: code, Rule: rule, Message: msg}
	out.Reasons, out.Alternative, out.Observed, out.Policy, out.Obligations = d.Reasons, d.Alternative, d.Observed, d.Policy, d.Obligations
	out.Inspection, out.Note = ins.summary.Inspection, ins.summary.InspectionNote
	out.Classes = []AppClass{}
	for _, c := range ins.summary.Classes {
		out.Classes = append(out.Classes, AppClass{Class: c.Class, Tier: c.Tier, Count: c.Count, MaxConfidence: c.MaxConfidence})
	}
}

// recordFinal stores the final record and says whether that worked.
func (g *Gateway) recordFinal(o *outcome, rel gatewayctl.Release) error {
	rel.LatencyMS = o.added.Milliseconds()
	return g.spool.recordBeforeRelease(gatewayctl.Record{At: o.req.Context.Time, Request: *o.req, Decision: o.dec, Release: rel})
}

func (g *Gateway) v1CheckVerdict(w http.ResponseWriter, r *http.Request, s *state, c *caller) {
	var q VerdictQuestion
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&q); err != nil || q.Verdict == "" {
		writeProblem(w, http.StatusBadRequest, "invalid_request", "Send the verdict with the digest, destination and action about to be used.")
		return
	}
	a := g.checkVerdict(s, c, q)
	writeJSON(w, http.StatusOK, a)
}

// Receipt reports what happened to a transfer that a decision allowed.
type Receipt struct {
	DecisionID     string `json:"decision_id"`
	Status         string `json:"status" enum:"sent,refused_by_receiver,failed" doc:"sent: the receiver accepted the bytes; refused_by_receiver: it answered and did not accept; failed: nothing was delivered or the outcome is unknown"`
	Digest         string `json:"digest,omitempty" doc:"sha256 of the bytes that were sent"`
	ReceiverStatus int    `json:"receiver_status,omitempty" doc:"The status code the receiver answered with, when it is a protocol that has one"`
}

// ReceiptAnswer acknowledges a receipt.
type ReceiptAnswer struct {
	ReceiptID  string `json:"receipt_id"`
	DecisionID string `json:"decision_id"`
	Recorded   string `json:"recorded_as" doc:"How the gateway recorded it: the reported status, or sent_other_content or sent_without_permission when the report contradicts the decision"`
}

func (g *Gateway) v1Receipt(w http.ResponseWriter, r *http.Request, c *caller) {
	var in Receipt
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&in); err != nil || !slices.Contains([]string{"sent", "refused_by_receiver", "failed"}, in.Status) {
		writeProblem(w, http.StatusBadRequest, "invalid_request", "Send the decision, and the status sent, refused_by_receiver or failed.")
		return
	}
	var is issued
	if !g.store.get("issued", in.DecisionID, &is) || is.Agent != c.agentID {
		writeProblem(w, http.StatusNotFound, "decision_unknown", "This gateway has no such decision for this application, or it is too old.")
		return
	}
	recorded := in.Status
	switch {
	case in.Status == "sent" && !is.Permitted:
		recorded = "sent_without_permission"
	case in.Status == "sent" && in.Digest != is.Digest:
		recorded = "sent_other_content"
	}
	// The same report twice is one receipt.
	rid := ids.Format("rcp", ids.New())
	marker := in.DecisionID + "|" + in.Status + "|" + in.Digest
	var prev ReceiptAnswer
	if g.store.get("receipt", marker, &prev) {
		writeJSON(w, http.StatusOK, prev)
		return
	}
	req := is.Request
	req.ID = ids.Format("req", ids.New())
	req.Operation = in.DecisionID
	req.Context.Time = g.now()
	o := &outcome{req: &req, dec: is.Decision, started: time.Now()}
	rel := gatewayctl.Release{Status: recorded, Digest: in.Digest, Bytes: 0, Upstream: in.ReceiverStatus, Note: "receipt reported by the application for " + in.DecisionID}
	if err := g.recordFinal(o, rel); err != nil {
		writeProblem(w, http.StatusServiceUnavailable, decision.CodeEvidenceUnavailable, "The gateway cannot record this receipt. Send it again.")
		return
	}
	out := ReceiptAnswer{ReceiptID: rid, DecisionID: in.DecisionID, Recorded: recorded}
	_ = g.store.put("receipt", marker, out, g.now().Add(issuedTTL))
	writeJSON(w, http.StatusOK, out)
}
