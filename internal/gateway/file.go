package gateway

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/gatewayctl"
)

// serveFile inspects an upload and forwards exactly the bytes it inspected.
// PUT and POST with a raw body are supported; the file name is the rest of the
// path.
func (g *Gateway) serveFile(w http.ResponseWriter, r *http.Request, s *state, rt *route, c *caller, tail string) {
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		writeError(w, rt.Protocol, http.StatusMethodNotAllowed, "method_not_allowed", "Send the file with PUT or POST.", nil)
		return
	}
	name := path.Clean("/" + tail)[1:]
	if name == "" || strings.Contains(name, "..") {
		writeError(w, rt.Protocol, http.StatusBadRequest, "invalid_request", "Name the file in the path.", nil)
		return
	}
	limit := rt.Settings.MaxRequestBytes
	if limit <= 0 {
		limit = defaultResponse
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return // an interrupted upload forwards nothing
	}
	req := g.request(s, c, rt, decision.ActionFileUpload, decision.ChannelGatewayFile)
	req.Operation = r.Header.Get("Idempotency-Key")
	req.Resources = []decision.Resource{{Ref: clip(name, 300), Kind: "file"}}
	if c.claims != nil {
		req.Delegation.ResourceMatch = "mismatch"
		if c.claims.ResourceType == "file" && c.claims.ResourceID == name {
			req.Delegation.ResourceMatch = "match"
		}
	}
	oversize := int64(len(data)) > limit
	file := &attachment{name: path.Base(name), media: r.Header.Get("Content-Type"), data: data}
	if oversize {
		file.err = "larger than the route allows"
	}
	guard := g.guard(c)
	in := inspect(r.Context(), s.eng, guard.find, g.cfg.Parse, g.cfg.Limits, []*part{{where: "file", file: file}})
	in.summary.MediaType = r.Header.Get("Content-Type")
	in.summary.Digest = digest(data)
	req.Content = &in.summary
	o := g.decide(s, req)
	if oversize {
		o.refuse(decision.CodeOversized, "The file is larger than this route allows.")
	}
	if !g.permit(w, rt.Protocol, o) {
		return
	}
	if tr := in.apply(o.dec.Obligations, rt.dest.Locality == "local", guard); tr.refused != "" {
		o.refuse(decision.CodeRuleDenied, "The policy requires a change to the file that this gateway cannot make, so the file was not sent.")
		g.withhold(w, rt.Protocol, o)
		return
	}
	if !g.intend(o, in.summary.Digest, int64(len(data))) {
		g.withhold(w, rt.Protocol, o)
		return
	}
	o.added = time.Since(o.started)
	up, err := g.upstreamRequest(r.Context(), rt, r.Method, name, data, r.Header)
	if err == nil {
		up.Header.Set("Content-Type", r.Header.Get("Content-Type"))
		if k := req.Operation; k != "" {
			up.Header.Set("Idempotency-Key", k) // lets the receiver recognise a retry
		}
		up.Header.Set("Datactl-Decision", o.dec.ID)
	}
	rel := gatewayctl.Release{Status: "forwarded", Digest: in.summary.Digest, Bytes: int64(len(data))}
	if err != nil {
		rel.Status, rel.Note = "withheld", "the upstream request could not be built"
		g.finish(o, rel)
		writeError(w, rt.Protocol, http.StatusBadGateway, "upstream_unavailable", "The destination is not reachable; nothing was sent.", &o.dec)
		return
	}
	resp, err := g.upstream.RoundTrip(up)
	if err != nil {
		rel.Status, rel.Note = "unknown", "the connection failed; the receiver may hold part of the file"
		g.finish(o, rel)
		status := http.StatusBadGateway
		if errors.Is(err, r.Context().Err()) {
			status = http.StatusGatewayTimeout
		}
		writeError(w, rt.Protocol, status, "delivery_unknown", "The connection to the destination failed. Check with the receiver before sending again.", &o.dec)
		return
	}
	defer resp.Body.Close()
	rel.Upstream = resp.StatusCode
	if resp.StatusCode >= 300 {
		rel.Status, rel.Note = "refused_by_receiver", "the receiver did not accept the file"
	}
	g.finish(o, rel)
	w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
	w.Header().Set("Datactl-Decision", o.dec.ID)
	w.WriteHeader(resp.StatusCode)
	var b bytes.Buffer
	_, _ = io.Copy(&b, io.LimitReader(resp.Body, 1<<20))
	_, _ = w.Write(b.Bytes())
}
