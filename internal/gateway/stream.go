package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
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
)

// delta is the text one stream event adds to one output channel.
type delta struct {
	channel string // for example "choice 0" or "block 1"
	text    string
	args    bool                    // tool-call arguments, which are released only when complete
	set     func(text string) *node // returns an event of the same shape with other text
	final   bool                    // the event ends the channel or the stream
	event   string                  // name of the event that carried it
}

// frame is one event of an event stream or one line of newline-delimited JSON.
type frame struct {
	event string
	data  string
	raw   []byte
}

// frameReader splits a response into frames without interpreting them.
type frameReader struct {
	r      *bufio.Reader
	ndjson bool
	max    int
}

var errFrame = errors.New("gateway: a stream event is larger than allowed")

func (f *frameReader) next() (*frame, error) {
	var raw bytes.Buffer
	out := &frame{}
	var data []string
	for {
		line, err := f.r.ReadBytes('\n')
		raw.Write(line)
		if raw.Len() > f.max {
			return nil, errFrame
		}
		if err != nil {
			if len(bytes.TrimSpace(raw.Bytes())) == 0 {
				return nil, err
			}
			if !errors.Is(err, io.EOF) {
				return nil, err // a broken event is never released
			}
		}
		t := strings.TrimRight(string(line), "\r\n")
		if f.ndjson {
			if strings.TrimSpace(t) == "" {
				if err != nil {
					return nil, err
				}
				raw.Reset()
				continue
			}
			out.data, out.raw = t, raw.Bytes()
			return out, nil
		}
		if t == "" {
			if len(data) == 0 && out.event == "" {
				if err != nil {
					return nil, err
				}
				raw.Reset() // comment or blank keep-alive
				continue
			}
			out.data, out.raw = strings.Join(data, "\n"), raw.Bytes()
			return out, nil
		}
		if err != nil {
			return nil, io.ErrUnexpectedEOF // no terminating blank line
		}
		field, value, _ := strings.Cut(t, ":")
		value = strings.TrimPrefix(value, " ")
		switch field {
		case "event":
			out.event = value
		case "data":
			data = append(data, value)
		}
	}
}

func openAIChatDelta(_ string, n *node) *delta {
	ch := n.get("choices")
	if ch == nil || len(ch.kids) != 1 {
		return nil
	}
	c := ch.kids[0]
	idx := "0"
	if i := c.get("index"); i != nil {
		idx = i.text
	}
	d := c.get("delta")
	fin := c.get("finish_reason")
	out := &delta{channel: "choice " + idx, final: fin != nil && fin.text != "null"}
	if t := d.get("content"); t != nil && t.kind == kindString {
		out.text = t.text
	} else if t := d.get("refusal"); t != nil && t.kind == kindString {
		out.text = t.text
	}
	if tc := d.get("tool_calls"); tc != nil && len(tc.kids) == 1 {
		f := tc.kids[0]
		j := "0"
		if i := f.get("index"); i != nil {
			j = i.text
		}
		out.channel += " tool " + j
		out.args = true
		out.text = f.get("function").get("arguments").str()
	}
	out.set = func(text string) *node {
		e := copyNode(n)
		c := e.get("choices").kids[0]
		c.set("finish_reason", &node{kind: kindLiteral, text: "null"})
		d := c.get("delta")
		if out.args {
			d.get("tool_calls").kids[0].get("function").set("arguments", str(text))
		} else {
			nd := &node{kind: kindObject}
			nd.set("content", str(text))
			c.set("delta", nd)
		}
		return e
	}
	return out
}

func anthropicDelta(event string, n *node) *delta {
	kind := n.get("type").str()
	if kind == "" {
		kind = event
	}
	idx := "0"
	if i := n.get("index"); i != nil {
		idx = i.text
	}
	switch kind {
	case "content_block_delta":
		d := n.get("delta")
		out := &delta{channel: "block " + idx}
		member := "text"
		switch d.get("type").str() {
		case "text_delta":
		case "input_json_delta":
			member, out.args = "partial_json", true
		case "thinking_delta":
			member = "thinking"
		default:
			return nil
		}
		out.text = d.get(member).str()
		out.set = func(text string) *node {
			e := copyNode(n)
			e.get("delta").set(member, str(text))
			return e
		}
		return out
	case "content_block_stop":
		return &delta{channel: "block " + idx, final: true}
	}
	return nil
}

func ollamaDelta(_ string, n *node) *delta {
	out := &delta{channel: "message"}
	done := n.get("done")
	out.final = done != nil && done.text == "true"
	target := n
	member := "response"
	if m := n.get("message"); m != nil {
		target, member = m, "content"
	}
	out.text = target.get(member).str()
	out.set = func(text string) *node {
		e := copyNode(n)
		t := e
		if m := e.get("message"); m != nil {
			t = m
		}
		t.set(member, str(text))
		e.set("done", &node{kind: kindLiteral, text: "false"})
		return e
	}
	return out
}

func copyNode(n *node) *node {
	c := &node{kind: n.kind, text: n.text, keys: slices.Clone(n.keys)}
	for _, k := range n.kids {
		c.kids = append(c.kids, copyNode(k))
	}
	return c
}

// channel collects the text of one output channel and knows how much of it
// left the gateway.
type channel struct {
	text     strings.Builder
	released int
	nextFull int // text length at which the whole text is searched again
	args     bool
	shape    *delta // last event, used to phrase released text
}

const (
	lookback  = 2 << 10
	fullEvery = 4 << 10
)

// streamer applies the policy to a stream.
type streamer struct {
	g        *Gateway
	s        *state
	c        *caller
	req      *decision.Request
	plan     streamPlan
	out      func(event string, n *node) error
	chans    map[string]*channel
	order    []string
	classes  map[string]*decision.ClassSummary
	last     *outcome
	redacted int
	removed  []string
	bytes    int64
	sum      *hashWriter
	untied   untiedTally // across the parts of the answer
}

const maxStreamText = 4 << 20

// answerStream relays a model stream under the policy. Text leaves only after
// inspection, with enough held back that a sensitive value split across events
// cannot leave in pieces.
func (g *Gateway) answerStream(w http.ResponseWriter, r *http.Request, s *state, rt *route, c *caller, ep endpoint, resp *http.Response, req *decision.Request) {
	ndjson := strings.Contains(resp.Header.Get("Content-Type"), "ndjson")
	fr := &frameReader{r: bufio.NewReaderSize(resp.Body, 64<<10), ndjson: ndjson, max: 1 << 20}
	plan := planStream(s, g.cfg.Detectors, rt.Settings.Stream)
	if ep.stream == nil {
		plan.hold, plan.why = true, "this operation's stream is inspected as a whole"
	}
	rc := http.NewResponseController(w)
	started := false
	begin := func() {
		if started {
			return
		}
		started = true
		w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Datactl-Stream", map[bool]string{true: "held", false: "windowed"}[plan.hold])
		w.WriteHeader(resp.StatusCode)
	}
	emit := func(event string, n *node) error {
		begin()
		var b bytes.Buffer
		if ndjson {
			n.write(&b)
			b.WriteByte('\n')
		} else {
			if event != "" {
				b.WriteString("event: " + event + "\n")
			}
			b.WriteString("data: ")
			n.write(&b)
			b.WriteString("\n\n")
		}
		if _, err := w.Write(b.Bytes()); err != nil {
			return err
		}
		return rc.Flush()
	}
	st := &streamer{g: g, s: s, c: c, req: req, plan: plan, out: emit, chans: map[string]*channel{}, classes: map[string]*decision.ClassSummary{}, sum: newHashWriter()}
	// A client that waits long for the first byte may give up. Comments keep
	// an event stream open without releasing anything.
	stop := make(chan struct{})
	defer close(stop)
	var held []frame
	var err error
	for {
		var f *frame
		f, err = fr.next()
		if err != nil {
			break
		}
		if f.data == "[DONE]" {
			if serr := st.flushAll(r.Context()); serr != nil {
				err = serr
				break
			}
			begin()
			_, _ = w.Write(f.raw)
			_ = rc.Flush()
			continue
		}
		n, perr := parseJSON([]byte(f.data))
		if perr != nil {
			err = fmt.Errorf("the model sent a stream event that is not valid JSON")
			break
		}
		if plan.hold && ep.stream == nil {
			held = append(held, *f)
			if len(held) > 200_000 {
				err = errFrame
				break
			}
			st.collectWhole(n)
			continue
		}
		if err = st.event(r.Context(), f.event, n, ep.stream(f.event, n)); err != nil {
			break
		}
	}
	if errors.Is(err, io.EOF) {
		err = st.flushAll(r.Context())
		if err == nil && len(held) > 0 {
			err = st.releaseWhole(w, rc, begin, held)
		}
	}
	st.finish(w, rt, started, err)
	_ = rc.Flush()
}

var errRefused = errors.New("gateway: refused")

// event handles one parsed event.
func (st *streamer) event(ctx context.Context, name string, n *node, d *delta) error {
	if d == nil {
		// Events without text, such as starts, usage and pings. Their strings
		// are inspected like everything else, because a start event may carry
		// a first piece of text.
		cl := newClaims(nil)
		cl.rest(n)
		return st.passthrough(ctx, name, n, cl.parts)
	}
	ch := st.chans[d.channel]
	if ch == nil {
		ch = &channel{args: d.args}
		st.chans[d.channel] = ch
		st.order = append(st.order, d.channel)
	}
	if d.text != "" {
		if ch.text.Len()+len(d.text) > maxStreamText {
			return st.refuse(decision.CodeOversized, "The answer is longer than the gateway inspects.")
		}
		ch.text.WriteString(d.text)
	}
	if d.set != nil {
		d.event = name
		ch.shape = d
	}
	if d.final {
		if err := st.flush(ctx, ch, true); err != nil {
			return err
		}
		// Release the closing event itself without text that was already sent.
		return st.closing(name, n, d)
	}
	if st.plan.hold || ch.args {
		return nil
	}
	return st.flush(ctx, ch, false)
}

// closing forwards an end-of-channel event with its text removed, because its
// text went through flush.
func (st *streamer) closing(name string, n *node, d *delta) error {
	if d.set != nil && d.text != "" {
		blankText(n)
	}
	return st.out(name, n)
}

// blankText empties known text members of an event.
func blankText(n *node) {
	if n.kind == kindObject {
		for i, k := range n.keys {
			if (k == "content" || k == "text" || k == "response" || k == "arguments" || k == "partial_json" || k == "thinking" || k == "refusal") && n.kids[i].kind == kindString {
				n.kids[i] = str("")
				continue
			}
			blankText(n.kids[i])
		}
	}
	if n.kind == kindArray {
		for _, k := range n.kids {
			blankText(k)
		}
	}
}

// openers start values whose end is not yet known. Text from an opener on
// stays back until the value ends or turns out to be harmless.
var openers = []string{"-----BEGIN", "eyJ", "://", "P<", "\"private_key\"", "PuTTY-User-Key-File"}

const maxOpener = 16 << 10

// boundary returns how much of text may leave now.
func boundary(text string, holdback int) int {
	cut := len(text) - holdback
	if cut <= 0 {
		return 0
	}
	tail := max(0, len(text)-maxOpener)
	for _, o := range openers {
		i := strings.LastIndex(text[tail:], o)
		if i < 0 {
			continue
		}
		start := tail + i
		switch o {
		case "-----BEGIN", "PuTTY-User-Key-File", "\"private_key\"":
			if strings.Contains(text[start:], "-----END") && strings.Contains(text[start+strings.Index(text[start:], "-----END"):], "-----\n") {
				continue
			}
		default:
			for start > 0 && !isSpace(text[start-1]) {
				start--
			}
			if strings.ContainsAny(text[tail+i:], " \t\r\n") {
				continue // the token ended
			}
		}
		cut = min(cut, start)
	}
	for cut > 0 && cut < len(text) && text[cut]&0xC0 == 0x80 {
		cut-- // never split a character
	}
	return cut
}

func isSpace(b byte) bool { return b == ' ' || b == '\n' || b == '\t' || b == '\r' }

// flush inspects a channel and releases what is safe. At the end everything
// remaining is inspected and released.
func (st *streamer) flush(ctx context.Context, ch *channel, end bool) error {
	text := ch.text.String()
	limit := len(text)
	if !end {
		limit = boundary(text, st.plan.holdback)
	}
	if limit <= ch.released && !end {
		return nil
	}
	if ch.args && end {
		return st.releaseArguments(ctx, ch, text)
	}
	// The search starts before the last release point, so a value that began
	// earlier is still seen as one value. The whole text is searched at the
	// end and each time it has grown by a few kilobytes, for classes that need
	// all of it.
	from := 0
	if !end && limit < ch.nextFull {
		from = max(0, ch.released-lookback)
		for from > 0 && text[from]&0xC0 == 0x80 {
			from--
		}
	} else {
		ch.nextFull = limit + fullEvery
	}
	in := inspect(ctx, st.s.eng, nil, st.g.cfg.Parse, st.g.cfg.Limits, []*part{{where: "answer", node: str(text[from:])}}, &st.untied)
	st.merge(in.summary.Classes)
	matches := in.parts[0].texts[0].matches
	for i := range matches {
		matches[i].Start += from
		matches[i].End += from
	}
	for _, m := range matches {
		if m.Start < limit && m.End > limit {
			limit = max(ch.released, m.Start)
		}
	}
	if limit <= ch.released {
		return nil
	}
	o := st.decide(int64(limit))
	if !o.dec.Outcome.Permits() {
		return errRefused
	}
	shifted := inspectedText{node: str(text[ch.released:limit])}
	for _, m := range matches {
		if m.Start < ch.released || m.End > limit {
			continue
		}
		m.Start -= ch.released
		m.End -= ch.released
		shifted.matches = append(shifted.matches, m)
	}
	redact := map[string]string{}
	for _, ob := range o.dec.Obligations {
		switch ob.Type {
		case "redact":
			for _, c := range ob.Classes {
				redact[c] = ob.Strategy
			}
		case "coach", "notify", "log_reason", "local_only", "minimize":
		default:
			return st.refuse(decision.CodeRuleDenied, "The policy requires "+ob.Type+", which this gateway cannot do for a stream.")
		}
	}
	st.redacted += shifted.rewrite(redact)
	ch.released = limit
	if shifted.node.text == "" || ch.shape == nil || ch.shape.set == nil {
		return nil
	}
	st.bytes += int64(len(shifted.node.text))
	st.sum.add(shifted.node.text)
	return st.out(ch.shape.event, ch.shape.set(shifted.node.text))
}

// releaseArguments releases a complete tool call proposed by the model.
func (st *streamer) releaseArguments(ctx context.Context, ch *channel, text string) error {
	if ch.released > 0 || text == "" {
		return nil
	}
	n := str(text)
	cl := newClaims(st.s.names[st.c.agentID])
	cl.text("tool_call", n)
	in := inspect(ctx, st.s.eng, nil, st.g.cfg.Parse, st.g.cfg.Limits, cl.parts, &st.untied)
	st.merge(in.summary.Classes)
	o := st.decide(int64(len(text)))
	if !o.dec.Outcome.Permits() {
		return errRefused
	}
	tr := in.apply(o.dec.Obligations, true, st.g.guard(st.c))
	if tr.refused != "" {
		return st.refuse(decision.CodeRuleDenied, "The policy requires "+tr.refused+", which this gateway cannot do for a tool call.")
	}
	st.redacted += tr.redacted
	st.removed = append(st.removed, tr.removed...)
	ch.released = len(text)
	st.bytes += int64(len(n.text))
	st.sum.add(n.text)
	if ch.shape == nil || ch.shape.set == nil {
		return nil
	}
	return st.out(ch.shape.event, ch.shape.set(n.text))
}

func (st *streamer) merge(classes []decision.ClassSummary) {
	for _, c := range classes {
		x := st.classes[c.Class]
		state := c.State
		if x != nil && x.State != c.State {
			state = string(classify.StateUnknown) // one part saw what another did not
		}
		if x == nil || c.Count > x.Count {
			cp := c
			x = &cp
			st.classes[c.Class] = x
		}
		x.State = state
	}
}

// decide evaluates the text released so far together with the next release.
// The decision covers exactly these bytes.
func (st *streamer) decide(upTo int64) *outcome {
	req := *st.req
	c := &decision.Content{Bytes: upTo, Inspection: "complete", InspectionNote: "stream: " + st.plan.why}
	for _, x := range st.classes {
		c.Classes = append(c.Classes, *x)
	}
	slices.SortFunc(c.Classes, func(a, b decision.ClassSummary) int { return strings.Compare(a.Class, b.Class) })
	req.Content = c
	started := time.Now()
	if st.last != nil {
		started = st.last.started
	}
	o := st.g.decide(st.s, &req)
	o.started = started
	st.last = o
	return o
}

func (st *streamer) refuse(code, message string) error {
	if st.last == nil {
		st.decide(0)
	}
	st.last.refuse(code, message)
	return errRefused
}

func (st *streamer) flushAll(ctx context.Context) error {
	for _, k := range st.order {
		if err := st.flush(ctx, st.chans[k], true); err != nil {
			return err
		}
	}
	return nil
}

// passthrough releases an event that adds no channel text.
func (st *streamer) passthrough(ctx context.Context, name string, n *node, parts []*part) error {
	in := inspect(ctx, st.s.eng, nil, st.g.cfg.Parse, st.g.cfg.Limits, parts, &st.untied)
	if len(in.summary.Classes) > 0 {
		st.merge(in.summary.Classes)
		o := st.decide(st.bytes)
		if !o.dec.Outcome.Permits() {
			return errRefused
		}
		tr := in.apply(o.dec.Obligations, true, st.g.guard(st.c))
		if tr.refused != "" {
			return st.refuse(decision.CodeRuleDenied, "The policy requires "+tr.refused+", which this gateway cannot do for a stream.")
		}
		st.redacted += tr.redacted
	}
	return st.out(name, n)
}

// collectWhole gathers all text of an operation whose event shapes the gateway
// does not know, so that it can be judged as a whole.
func (st *streamer) collectWhole(n *node) {
	ch := st.chans["whole"]
	if ch == nil {
		ch = &channel{}
		st.chans["whole"] = ch
	}
	cl := newClaims(nil)
	cl.rest(n)
	for _, p := range cl.parts {
		ch.text.WriteString(p.node.text)
		if strings.Contains(p.where, "delta") {
			continue // consecutive deltas form one text
		}
		ch.text.WriteString("\n")
	}
}

func (st *streamer) releaseWhole(w http.ResponseWriter, rc *http.ResponseController, begin func(), held []frame) error {
	text := st.chans["whole"].text.String()
	in := inspect(context.Background(), st.s.eng, nil, st.g.cfg.Parse, st.g.cfg.Limits, []*part{{where: "answer", node: str(text)}}, &st.untied)
	st.merge(in.summary.Classes)
	o := st.decide(int64(len(text)))
	if !o.dec.Outcome.Permits() {
		return errRefused
	}
	for _, ob := range o.dec.Obligations {
		if ob.Type == "redact" && in.classMatches(patternsOf(ob)) {
			return st.refuse(decision.CodeRuleDenied, "The answer needs a redaction that this operation's stream format does not allow.")
		}
	}
	begin()
	for _, f := range held {
		if _, err := w.Write(f.raw); err != nil {
			return err
		}
		st.bytes += int64(len(f.raw))
	}
	return rc.Flush()
}

func patternsOf(o decision.Obligation) map[string]string {
	m := map[string]string{}
	for _, c := range o.Classes {
		m[c] = o.Strategy
	}
	return m
}

// finish records the stream and tells the client when it was stopped.
func (st *streamer) finish(w http.ResponseWriter, rt *route, started bool, err error) {
	if st.last == nil {
		st.decide(0)
		if !st.last.dec.Outcome.Permits() && err == nil {
			err = errRefused
		}
	}
	o := st.last
	rel := gatewayctl.Release{Status: "forwarded", Bytes: st.bytes, Digest: st.sum.digest(), Redacted: st.redacted, Removed: st.removed, Note: "stream: " + st.plan.why}
	if st.redacted > 0 || len(st.removed) > 0 {
		rel.Status = "transformed"
	}
	o.added = time.Since(o.started)
	switch {
	case err == nil:
	case errors.Is(err, errRefused):
		rel.Status = "withheld"
		if st.bytes > 0 {
			rel.Status = "interrupted"
		}
		code, msg := explain(&o.dec)
		if !started {
			writeError(w, rt.Protocol, http.StatusForbidden, code, msg, &o.dec)
			break
		}
		// The status line already left. End the stream with an error event;
		// everything released before it was inspected.
		b, _ := json.Marshal(errorBody(rt.Protocol, code, msg, &o.dec))
		if rt.Protocol == "anthropic" {
			_, _ = w.Write([]byte("event: error\n"))
		}
		if rt.Protocol == "ollama" {
			_, _ = w.Write(append(b, '\n'))
		} else {
			_, _ = w.Write([]byte("data: " + string(b) + "\n\n"))
		}
	default:
		rel.Status = "interrupted"
		rel.Note = "the model stream ended early; the unreleased rest was discarded"
		if !started {
			writeError(w, rt.Protocol, http.StatusBadGateway, "upstream_interrupted", "The model's answer ended early and was not released.", &o.dec)
		}
	}
	st.g.finish(o, rel)
}
