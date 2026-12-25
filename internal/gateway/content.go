package gateway

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"io"
	"mime"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/internal/taxonomy"
)

// part is one piece of content inside a protocol message. Text parts point at
// the JSON node that holds them, so a transformation writes back in place.
type part struct {
	where string   // safe location such as "messages[2]"
	node  *node    // string node, nil for attachments
	doc   *node    // parsed structure when the text is JSON
	names names    // policy names of the structure's fields
	whole *message // the message this part was cut from, when prose and records mix
	file  *attachment
}

// message is a text that was split into prose and records.
type message struct {
	node   *node
	pieces []*node
}

// names maps the paths a tool uses to the field names policies use. A path
// that several tools name differently must satisfy the policy under each name.
type names map[string][]string

func newNames(maps ...map[string]string) names {
	n := names{}
	for _, m := range maps {
		for from, to := range m {
			k := classify.NormalizeField(from)
			if !slices.Contains(n[k], to) {
				n[k] = append(n[k], to)
			}
		}
	}
	return n
}

// of returns the policy names of a path. The longest mapped parent decides.
func (n names) of(path string) []string {
	for at := len(path); at > 0; at = strings.LastIndexByte(path[:at], '.') {
		if to, ok := n[path[:at]]; ok {
			out := make([]string, len(to))
			for i, t := range to {
				out[i] = t + path[at:]
			}
			return out
		}
	}
	return []string{path}
}

func (n names) allowed(allow []string, path string) bool {
	return !slices.ContainsFunc(n.of(path), func(f string) bool { return !fieldAllowed(allow, f) })
}

// parser reads one attachment.
type parser func(ctx context.Context, name string, r io.Reader, lim parse.Limits, sink parse.Sink) (parse.Result, error)

// guard remembers and finds the values withheld during one task.
type guard interface {
	withhold(field, value string)
	find(text string) []hit
}

type attachment struct {
	name  string
	media string
	data  []byte
	err   string // why the bytes could not be read
	// open, when set, reads a large attachment from disk instead of memory;
	// size is then its length.
	open func() (io.ReadCloser, error)
	size int64
}

// inspection summarises content and remembers matches for transformation. The
// matches stay in memory.
type inspection struct {
	eng      *classify.Engine
	summary  decision.Content
	parts    []*inspected
	tainted  []string // names of withheld fields that reappeared
	oversize bool
}

type inspected struct {
	*part
	texts []inspectedText
}

type inspectedText struct {
	node    *node
	field   string
	matches []classify.Match
	taints  []hit
}

const (
	maxInspectText = 4 << 20
	inspectTime    = 20 * time.Second
)

// inspect classifies every part. Attachments pass through the document
// parsers; content that cannot be read marks the whole message partial or
// uninspectable, never clean.
// seen, when given, carries the untied values of earlier inspections of the
// same object, such as the chunks of a streamed answer.
func inspect(ctx context.Context, eng *classify.Engine, taint func(string) []hit, read parser, limits parse.Limits, parts []*part, seen ...*untiedTally) *inspection {
	ctx, cancel := context.WithTimeout(ctx, inspectTime)
	defer cancel()
	in := &inspection{eng: eng}
	in.summary.Inspection = "complete"
	classes := map[string]*decision.ClassSummary{}
	note := func(class string, conf float64, state classify.State) {
		c := classes[class]
		if c == nil {
			c = &decision.ClassSummary{Class: class, Tier: string(eng.TierOf(class)), State: string(state)}
			classes[class] = c
		}
		c.Count++
		c.MaxConfidence = max(c.MaxConfidence, conf)
		if c.State != string(state) {
			c.State = string(classify.StateUnknown)
		}
	}
	tally := &untiedTally{}
	if len(seen) > 0 {
		tally = seen[0]
	}
	fields := map[string]bool{}
	bundle := map[string]float64{}
	scanText := func(p *inspected, n *node, field string) {
		text := n.text
		if len(text) > maxInspectText {
			in.oversize = true
			in.degrade("partial", "text longer than the inspection limit")
			text = text[:maxInspectText]
		}
		it := inspectedText{node: n, field: field}
		for _, m := range eng.Scan(&classify.Input{Text: text, Field: field, Kind: "text"}) {
			if m.Confidence < classify.DefaultFloor {
				continue
			}
			it.matches = append(it.matches, m)
			note(m.Class, m.Confidence, m.State)
			if m.State == classify.StateUnattributed {
				if classify.Untied(m) {
					tally.add(m.Class, text[m.Start:m.End])
				}
				continue // a value tied to nobody makes no identifying combination
			}
			bundle[m.Class] = max(bundle[m.Class], m.Confidence)
		}
		if taint != nil {
			it.taints = taint(text)
			for _, h := range it.taints {
				if !slices.Contains(in.tainted, h.field) {
					in.tainted = append(in.tainted, h.field)
				}
			}
		}
		in.summary.Bytes += int64(len(n.text))
		p.texts = append(p.texts, it)
	}
	for _, p := range parts {
		ip := &inspected{part: p}
		in.parts = append(in.parts, ip)
		switch {
		case p.file != nil:
			in.summary.Bytes += int64(len(p.file.data)) + p.file.size
			if p.file.err != "" {
				in.degrade("uninspectable", p.where+": "+p.file.err)
				continue
			}
			insp := eng.Inspect(p.file.name, nil)
			var src io.Reader = bytes.NewReader(p.file.data)
			if p.file.open != nil {
				rc, err := p.file.open()
				if err != nil {
					in.degrade("uninspectable", p.where+": the stored content could not be read")
					continue
				}
				defer rc.Close()
				src = rc
			}
			res, err := read(ctx, p.file.name, src, limits, func(s parse.Segment) error { insp.Segment(s); return nil })
			for _, f := range insp.Report().Findings {
				note(f.Class, f.Confidence, f.State)
				tally.addCounted(f.Class, f.Untied)
				if f.State != classify.StateUnattributed {
					bundle[f.Class] = max(bundle[f.Class], f.Confidence)
				}
				c := classes[f.Class]
				c.Count += f.Occurrences - 1
			}
			switch {
			case err != nil || res.Status == parse.StatusUnsupported || res.Status == parse.StatusEncrypted || res.Status == parse.StatusCorrupt:
				in.degrade("uninspectable", p.where+": "+string(res.Status))
			case res.Status == parse.StatusPartial:
				in.degrade("partial", p.where+": part of the file could not be read")
			}
		case p.doc != nil:
			walk(p.doc, "", func(field string, n *node) {
				for _, f := range p.names.of(field) {
					fields[f] = true
				}
				if n.kind == kindString || n.kind == kindLiteral && n.text != "null" {
					scanText(ip, n, field)
				}
			})
		default:
			scanText(ip, p.node, "")
		}
	}
	if len(bundle) > 1 && eng.Bundle() != nil {
		if conf, _ := eng.Bundle()(bundle); conf >= classify.DefaultFloor {
			note("personal.identity_bundle", conf, classify.StateUnknown)
		}
	}
	for _, c := range classes {
		// Each part may hold only a few, and the whole object a list.
		if c.State == string(classify.StateUnattributed) && tally.bulk(c.Class) {
			c.State = string(classify.StateUnknown)
		}
		in.summary.Classes = append(in.summary.Classes, *c)
	}
	slices.SortFunc(in.summary.Classes, func(a, b decision.ClassSummary) int { return cmp.Compare(a.Class, b.Class) })
	for f := range fields {
		in.summary.Fields = append(in.summary.Fields, f)
	}
	slices.Sort(in.summary.Fields)
	slices.Sort(in.tainted)
	for _, f := range in.tainted {
		in.summary.Labels = append(in.summary.Labels, "withheld:"+f)
	}
	// What was not finished in time was not inspected: it is never clean, and
	// never only a part that could be taken for the whole.
	if ctx.Err() != nil {
		in.degrade("uninspectable", "inspection ran out of time")
	}
	return in
}

func (in *inspection) degrade(state, why string) {
	rank := map[string]int{"complete": 0, "partial": 1, "uninspectable": 2}
	if rank[state] > rank[in.summary.Inspection] {
		in.summary.Inspection = state
	}
	if in.summary.InspectionNote == "" {
		in.summary.InspectionNote = why
	}
}

// walk visits every leaf with its normalised dotted path. Array positions are
// not part of the path, so a policy names fields and not rows.
func walk(n *node, prefix string, visit func(field string, n *node)) {
	switch n.kind {
	case kindObject:
		for i, k := range n.keys {
			walk(n.kids[i], join(prefix, classify.NormalizeField(k)), visit)
		}
	case kindArray:
		for _, k := range n.kids {
			walk(k, prefix, visit)
		}
	default:
		visit(prefix, n)
	}
}

func join(prefix, name string) string {
	if prefix == "" {
		return name
	}
	if name == "" {
		return prefix
	}
	return prefix + "." + name
}

// fieldAllowed reports whether a path is on the allowlist, either exactly or
// below an allowed parent.
func fieldAllowed(allow []string, field string) bool {
	return slices.ContainsFunc(allow, func(a string) bool { return field == a || strings.HasPrefix(field, a+".") })
}

// transformation is what obligations did.
type transformation struct {
	removed  []string
	redacted int
	refused  string // obligation this gateway cannot fulfil
}

// apply performs the obligations on the inspected parts in place. A value that
// minimisation removes from a record is remembered and also cut from the prose
// of the same message.
func (in *inspection) apply(obs []decision.Obligation, local bool, g guard) transformation {
	var t transformation
	redact := map[string]string{} // class pattern to strategy
	var allow []string
	minimize := false
	for _, o := range obs {
		switch o.Type {
		case "minimize":
			minimize, allow = true, o.AllowFields
		case "redact":
			for _, c := range o.Classes {
				redact[c] = o.Strategy
			}
		case "local_only":
			if !local {
				t.refused = "local_only"
			}
		case "coach", "notify", "log_reason":
		default:
			t.refused = o.Type
		}
	}
	if t.refused != "" {
		return t
	}
	for _, p := range in.parts {
		if p.file != nil {
			if len(redact) > 0 && in.classMatches(redact) {
				// Rewriting documents is not supported; refuse instead of
				// sending a file that still contains the value.
				t.refused = "redact_attachment"
				return t
			}
			continue
		}
		var changed int
		if minimize && p.doc != nil {
			gone := prune(p.doc, "", p.names, allow, g.withhold)
			t.removed = append(t.removed, gone...)
			changed = len(gone)
		}
		for _, x := range p.texts {
			n := x.rewrite(redact)
			t.redacted += n
			changed += n
		}
		if p.doc != nil && p.node != nil && changed > 0 {
			p.node.text = string(p.doc.encode())
		}
	}
	if len(t.removed) > 0 {
		for _, p := range in.parts {
			if p.doc == nil && p.node != nil {
				x := inspectedText{node: p.node, taints: g.find(p.node.text)}
				t.redacted += x.rewrite(nil)
			}
		}
	}
	for _, p := range in.parts {
		if p.whole != nil {
			var b strings.Builder
			for _, x := range p.whole.pieces {
				b.WriteString(x.text)
			}
			p.whole.node.text = b.String()
		}
	}
	slices.Sort(t.removed)
	t.removed = slices.Compact(t.removed)
	return t
}

func (in *inspection) classMatches(patterns map[string]string) bool {
	return slices.ContainsFunc(in.summary.Classes, func(c decision.ClassSummary) bool {
		_, ok := strategyFor(patterns, c.Class)
		return ok
	})
}

func strategyFor(patterns map[string]string, class string) (string, bool) {
	for p, s := range patterns {
		if taxonomy.Within(class, p) {
			return s, true
		}
	}
	return "", false
}

// prune removes every leaf that the allowlist does not name, and containers
// that become empty.
func prune(n *node, prefix string, nm names, allow []string, withhold func(field, value string)) []string {
	var removed []string
	switch n.kind {
	case kindObject:
		for i := 0; i < len(n.keys); i++ {
			field := join(prefix, classify.NormalizeField(n.keys[i]))
			k := n.kids[i]
			if k.kind == kindObject || k.kind == kindArray {
				removed = append(removed, prune(k, field, nm, allow, withhold)...)
				if len(k.kids) > 0 || nm.allowed(allow, field) {
					continue
				}
			} else if nm.allowed(allow, field) {
				continue
			} else {
				name := nm.of(field)[0]
				removed = append(removed, name)
				if k.text != "null" {
					withhold(name, k.text)
				}
			}
			n.keys = append(n.keys[:i:i], n.keys[i+1:]...)
			n.kids = append(n.kids[:i:i], n.kids[i+1:]...)
			i--
		}
	case kindArray:
		for i := 0; i < len(n.kids); i++ {
			k := n.kids[i]
			if k.kind == kindObject || k.kind == kindArray {
				removed = append(removed, prune(k, prefix, nm, allow, withhold)...)
				if len(k.kids) > 0 {
					continue
				}
			} else if nm.allowed(allow, prefix) {
				continue
			} else {
				name := nm.of(prefix)[0]
				removed = append(removed, name)
				withhold(name, k.text)
			}
			n.kids = append(n.kids[:i:i], n.kids[i+1:]...)
			i--
		}
	}
	return removed
}

// rewrite replaces matches of the listed classes and withheld values.
func (x *inspectedText) rewrite(redact map[string]string) int {
	type cut struct {
		start, end int
		with       string
	}
	var cuts []cut
	for _, m := range x.matches {
		if s, ok := strategyFor(redact, m.Class); ok {
			cuts = append(cuts, cut{m.Start, m.End, replacement(s, m.Class)})
		}
	}
	for _, h := range x.taints {
		cuts = append(cuts, cut{h.start, h.end, "[removed: " + h.field + "]"})
	}
	if len(cuts) == 0 {
		return 0
	}
	slices.SortFunc(cuts, func(a, b cut) int { return a.start - b.start })
	var b strings.Builder
	at, n := 0, 0
	for _, c := range cuts {
		if c.start < at {
			at = max(at, c.end)
			continue
		}
		b.WriteString(x.node.text[at:c.start])
		b.WriteString(c.with)
		at = c.end
		n++
	}
	if at < len(x.node.text) {
		b.WriteString(x.node.text[at:])
	}
	x.node.kind, x.node.text = kindString, b.String()
	return n
}

func replacement(strategy, class string) string {
	switch strategy {
	case "remove":
		return ""
	case "mask":
		return "****"
	}
	name := class
	if c, ok := taxonomy.Lookup(class); ok {
		name = c.Name
	}
	return "[removed: " + name + "]"
}

// decodeDataURL reads "data:image/png;base64,…" attachments.
func decodeDataURL(url string) *attachment {
	rest, ok := strings.CutPrefix(url, "data:")
	if !ok {
		// A remote address would make the provider fetch content that the
		// gateway never saw.
		return &attachment{name: "attachment", err: "refers to a remote address instead of including the content"}
	}
	head, data, ok := strings.Cut(rest, ",")
	media, isB64 := strings.CutSuffix(head, ";base64")
	if !ok || !isB64 {
		return &attachment{name: "attachment", media: media, err: "is not base64 data"}
	}
	return decodeBase64(data, media, "")
}

func decodeBase64(data, media, name string) *attachment {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimRight(data, "\r\n "))
	if err != nil {
		if raw, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(data, "=\r\n ")); err != nil {
			return &attachment{name: "attachment", media: media, err: "is not valid base64"}
		}
	}
	if name == "" {
		name = "attachment"
		if exts, err := mime.ExtensionsByType(media); err == nil && len(exts) > 0 {
			name += exts[0]
		}
	}
	return &attachment{name: name, media: media, data: raw}
}

func digest(b []byte) string { return crypto.Digest(b) }

// untiedTally counts the different values of each class that nothing ties to
// anybody, up to the number that makes them a list. The values stay in memory.
type untiedTally struct {
	values  map[string]map[string]bool
	counted map[string]int64 // different values already counted by a parser's report
}

func (t *untiedTally) add(class, value string) {
	if t.values == nil {
		t.values = map[string]map[string]bool{}
	}
	if t.values[class] == nil {
		t.values[class] = map[string]bool{}
	}
	if len(t.values[class]) < classify.BulkUntied {
		t.values[class][value] = true
	}
}

func (t *untiedTally) addCounted(class string, n int64) {
	if n == 0 {
		return
	}
	if t.counted == nil {
		t.counted = map[string]int64{}
	}
	t.counted[class] += n
}

func (t *untiedTally) bulk(class string) bool {
	return int64(len(t.values[class]))+t.counted[class] >= classify.BulkUntied
}
