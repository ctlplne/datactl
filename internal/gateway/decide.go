package gateway

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/ctlplne/datactl/internal/bundle"
	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/gatewayctl"
)

// DecideRequest is the body of POST /decide. An application sends the content
// or a description of it and receives a decision for exactly that content.
type DecideRequest struct {
	Action        decision.Action `json:"action"`
	DestinationID string          `json:"destination_id"`
	Resource      *DecideResource `json:"resource,omitempty"`
	Text          string          `json:"text,omitempty"`   // free text to inspect
	Record        json.RawMessage `json:"record,omitempty"` // structured record to inspect and minimise
	File          *DecideFile     `json:"file,omitempty"`   // file to inspect
	Justification string          `json:"justification,omitempty"`
	Region        string          `json:"region,omitempty"`
	Operation     string          `json:"operation,omitempty"`
}

// DecideResource names what the operation reads or sends.
type DecideResource struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// DecideFile carries file bytes in base64.
type DecideFile struct {
	Name string `json:"name"`
	Data string `json:"data"`
}

// DecideResponse returns the decision and, when obligations change content,
// the only version that may be used.
type DecideResponse struct {
	Decision decision.Decision `json:"decision"`
	Text     string            `json:"text,omitempty"`
	Record   json.RawMessage   `json:"record,omitempty"`
	Removed  []string          `json:"removed,omitempty"`
	Digest   string            `json:"digest" doc:"Digest of the exact content the decision covers"`
}

// serveDecide is the synchronous decision service for applications that move
// data themselves. The gateway cannot see whether the application obeys, so
// the record says "advised" and never "forwarded".
func (g *Gateway) serveDecide(w http.ResponseWriter, r *http.Request, s *state) {
	c, ok := g.identify(s, r.Header)
	if !ok {
		writeError(w, "openai", http.StatusUnauthorized, "agent_unknown", "The application token is missing, wrong or no longer active.", nil)
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, "openai", http.StatusMethodNotAllowed, "method_not_allowed", "Use POST.", nil)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, defaultBody+1))
	if err != nil {
		return
	}
	var in DecideRequest
	if int64(len(raw)) > defaultBody || json.Unmarshal(raw, &in) != nil || in.Action == "" {
		writeError(w, "openai", http.StatusBadRequest, "invalid_request", "Send a decision request of at most 16 MiB with an action.", nil)
		return
	}
	dest := s.dests[in.DestinationID]
	rt := &route{Route: bundle.Route{Name: "decide", Kind: "api"}, dest: dest}
	if dest == nil {
		rt.dest = &bundle.Destination{ID: in.DestinationID, Kind: "application", Trust: "unapproved", Locality: "external"}
	}
	req := g.request(s, c, rt, in.Action, decision.ChannelAPI)
	req.Operation, req.Context.Justification, req.Context.Region = in.Operation, in.Justification, in.Region
	if in.Resource != nil {
		req.Resources = []decision.Resource{{Ref: clip(in.Resource.ID, 300), Kind: in.Resource.Type}}
		req.Delegation.ResourceMatch = "unknown"
		if c.claims != nil {
			req.Delegation.ResourceMatch = "mismatch"
			if c.claims.ResourceType == in.Resource.Type && c.claims.ResourceID == in.Resource.ID {
				req.Delegation.ResourceMatch = "match"
			}
		}
	}
	var parts []*part
	text := str(in.Text)
	if in.Text != "" {
		parts = append(parts, &part{where: "text", node: text})
	}
	var rec *node
	if len(in.Record) > 0 {
		if rec, err = parseJSON(in.Record); err != nil {
			writeError(w, "openai", http.StatusBadRequest, "invalid_request", "The record is not valid JSON.", nil)
			return
		}
		parts = append(parts, &part{where: "record", doc: rec})
	}
	if in.File != nil {
		a := decodeBase64(in.File.Data, "", in.File.Name)
		parts = append(parts, &part{where: "file", file: a})
	}
	ins := inspect(r.Context(), s.eng, g.tainter(c), g.cfg.Limits, parts)
	req.Content = &ins.summary
	o := g.decide(s, req)
	out := DecideResponse{Decision: o.dec}
	status := "advised"
	if o.dec.Outcome.Permits() {
		tr := ins.apply(o.dec.Obligations, rt.dest.Locality == "local", g.withholder(c))
		if tr.refused != "" {
			o.refuse(decision.CodeRuleDenied, "The policy requires "+tr.refused+", which this gateway cannot do for this content.")
			out.Decision, status = o.dec, "withheld"
		} else {
			if in.Text != "" {
				out.Text = text.text
			}
			if rec != nil {
				out.Record = rec.encode()
			}
			out.Removed = tr.removed
		}
	} else {
		status = "withheld"
	}
	h := newHashWriter()
	h.add(out.Text)
	h.add(string(out.Record))
	if in.File != nil {
		if b, err := base64.StdEncoding.DecodeString(in.File.Data); err == nil {
			h.add(string(b))
		}
	}
	out.Digest = h.digest()
	o.added = time.Since(o.started)
	g.finish(o, gatewayctl.Release{Status: status, Digest: out.Digest, Bytes: ins.summary.Bytes, Removed: out.Removed, Note: "the application performs the operation itself"})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(out)
}
