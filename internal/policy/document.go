package policy

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/ctlplne/datactl/internal/decision"
)

// SchemaV1 identifies the policy document format.
const SchemaV1 = "datactl.policy/v1"

// Limits keep hostile or broken documents cheap to reject.
const (
	MaxDocumentBytes = 1 << 20
	maxDepth         = 24
	maxRules         = 5000
)

// Tier is a rule's place in the precedence order.
type Tier string

// Rule tiers, highest precedence first.
const (
	TierGuardrail Tier = "guardrail"
	TierException Tier = "exception"
	TierStandard  Tier = "standard"
	TierDefault   Tier = "default"
)

// Effect is what a rule does when it applies.
type Effect string

// Rule effects.
const (
	EffectAllow                Effect = "allow"
	EffectDeny                 Effect = "deny"
	EffectHold                 Effect = "hold"
	EffectQuarantine           Effect = "quarantine"
	EffectRequireJustification Effect = "require_justification"
)

// Restricting reports whether the effect limits the operation.
func (e Effect) Restricting() bool { return e != EffectAllow }

// Outcome is the decision outcome the effect produces.
func (e Effect) Outcome() decision.Outcome {
	switch e {
	case EffectAllow:
		return decision.Allow
	case EffectHold:
		return decision.Hold
	case EffectQuarantine:
		return decision.Quarantine
	case EffectRequireJustification:
		return decision.RequireJustification
	}
	return decision.Deny
}

// Unknown handling choices.
const (
	UnknownApply = "apply"
	UnknownSkip  = "skip"
)

// FailMode says what an enforcement point does when its bundle is stale,
// expired or missing. Neither mode ever relaxes enforcement.
type FailMode string

// Failure modes.
const (
	FailDenyAll    FailMode = "deny_all"
	FailPublicOnly FailMode = "public_only" // evaluate normally, but permit only provably public content
)

// Op is a comparison operator.
type Op string

// Operators.
const (
	OpEq        Op = "eq"
	OpNe        Op = "ne"
	OpIn        Op = "in"
	OpNotIn     Op = "not_in"
	OpLt        Op = "lt"
	OpLte       Op = "lte"
	OpGt        Op = "gt"
	OpGte       Op = "gte"
	OpBetween   Op = "between"
	OpHasAny    Op = "has_any"
	OpHasAll    Op = "has_all"
	OpHasNone   Op = "has_none"
	OpSubsetOf  Op = "subset_of"
	OpIsEmpty   Op = "is_empty"
	OpNotEmpty  Op = "not_empty"
	OpIsKnown   Op = "is_known"
	OpIsUnknown Op = "is_unknown"
)

// Cond is a node of a rule's match tree: all, any, not, or a leaf test.
type Cond struct {
	All   []*Cond
	Any   []*Cond
	Not   *Cond
	Fact  string
	Op    string
	Value any // string, float64, bool or []any of those; nil when absent
	Line  int
}

// Sets are named lists reused by rules. A string beginning with $ in a leaf
// value refers to a set of the kind the fact accepts.
type Sets struct {
	Destinations map[string][]string
	Classes      map[string][]string
	Groups       map[string][]string
}

// Exception is the audit metadata of an exception rule.
type Exception struct {
	ApprovalRef string
	EndsAt      time.Time
	Overrides   []string // IDs of exceptable guardrails this exception lifts
	ApprovedBy  string
	Note        string
}

// Rule is one policy rule.
type Rule struct {
	ID          string
	Title       string
	Tier        Tier
	Mode        decision.Mode
	Effect      Effect
	Match       *Cond
	Obligations []decision.Obligation
	OnUnknown   string
	ValidFrom   time.Time
	ValidUntil  time.Time
	Exception   *Exception
	Exceptable  bool // guardrails only: an approved exception may lift it
	Code        string
	Reason      string
	Alternative string
	Owner       string
	Line        int
}

// CanApply reports whether the rule could match some request for the action.
// Conditions on other facts count as open, so the answer errs toward yes.
func (r *Rule) CanApply(action string) bool {
	var eval func(c *Cond) (known, value bool)
	eval = func(c *Cond) (bool, bool) {
		switch {
		case c == nil:
			return false, false
		case c.Not != nil:
			k, v := eval(c.Not)
			return k, !v
		case len(c.All) > 0:
			all := true
			for _, x := range c.All {
				k, v := eval(x)
				if k && !v {
					return true, false
				}
				all = all && k
			}
			return all, true
		case len(c.Any) > 0:
			none := true
			for _, x := range c.Any {
				k, v := eval(x)
				if k && v {
					return true, true
				}
				none = none && k
			}
			return none, false
		case c.Fact != "action":
			return false, false
		}
		var in bool
		switch v := c.Value.(type) {
		case string:
			in = v == action
		case []any:
			in = slices.Contains(v, any(action))
		}
		switch c.Op {
		case "eq", "in":
			return true, in
		case "ne", "not_in":
			return true, !in
		}
		return false, false
	}
	known, value := eval(r.Match)
	return !known || value
}

// Document is a parsed policy in datactl.policy/v1 form. It is syntactically
// valid; Compile checks it against the fact schema.
type Document struct {
	Schema   string
	ID       string
	Title    string
	Revision int64
	TimeZone string
	Mode     decision.Mode // deployment mode
	TTL      time.Duration // how long a decision may be reused
	MaxAge   time.Duration // staleness limit of a bundle; zero means none
	OnStale  FailMode
	OnExpiry FailMode
	Sets     Sets
	Rules    []Rule
}

// PosError is a problem at a position in the source.
type PosError struct {
	Line int
	Msg  string
}

func (e PosError) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("line %d: %s", e.Line, e.Msg)
	}
	return e.Msg
}

// ParseError lists every structural problem found.
type ParseError struct{ Errors []PosError }

func (e *ParseError) Error() string {
	var b strings.Builder
	for i, pe := range e.Errors {
		if i > 0 {
			b.WriteString("; ")
		}
		b.WriteString(pe.Error())
	}
	return b.String()
}

type parser struct{ errs []PosError }

func (p *parser) fail(n *yaml.Node, format string, args ...any) {
	if len(p.errs) >= 20 {
		return
	}
	line := 0
	if n != nil {
		line = n.Line
	}
	p.errs = append(p.errs, PosError{Line: line, Msg: fmt.Sprintf(format, args...)})
}

// Parse reads a policy document from YAML or JSON. Decoding is strict: an
// unknown key, a duplicate key, an alias, a wrong type or a missing required
// field is an error that names its line. Facts, operators and class names are
// checked later, by Compile and Lint.
func Parse(data []byte) (*Document, error) {
	if len(data) > MaxDocumentBytes {
		return nil, &ParseError{Errors: []PosError{{Msg: fmt.Sprintf("document is larger than %d bytes", MaxDocumentBytes)}}}
	}
	if t := bytes.TrimSpace(data); len(t) > 0 && t[0] == '{' {
		// JSON is read by the YAML parser, which is more lenient (trailing commas, comments).
		// A document that looks like JSON must be strictly valid JSON.
		var v any
		if err := json.Unmarshal(data, &v); err != nil {
			var se *json.SyntaxError
			line := 0
			if errors.As(err, &se) {
				line = 1 + bytes.Count(data[:min(int(se.Offset), len(data))], []byte("\n"))
			}
			return nil, &ParseError{Errors: []PosError{{Line: line, Msg: "syntax error: invalid JSON"}}}
		}
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var root yaml.Node
	if err := dec.Decode(&root); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, &ParseError{Errors: []PosError{{Msg: "document is empty"}}}
		}
		return nil, &ParseError{Errors: []PosError{{Msg: "syntax error: " + strings.TrimPrefix(err.Error(), "yaml: ")}}}
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err == nil {
		return nil, &ParseError{Errors: []PosError{{Line: extra.Line, Msg: "more than one document in the input"}}}
	}
	p := &parser{}
	doc := p.document(&root)
	if len(p.errs) > 0 {
		return nil, &ParseError{Errors: p.errs}
	}
	return doc, nil
}

func (p *parser) mapping(n *yaml.Node, what string, allowed ...string) map[string]*yaml.Node {
	if n == nil {
		return nil
	}
	if n.Kind == yaml.AliasNode || n.Anchor != "" {
		p.fail(n, "anchors and aliases are not allowed")
		return nil
	}
	if n.Kind != yaml.MappingNode {
		p.fail(n, "%s must be a mapping", what)
		return nil
	}
	out := make(map[string]*yaml.Node, len(n.Content)/2)
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i]
		if k.Kind != yaml.ScalarNode {
			p.fail(k, "keys of %s must be plain words", what)
			continue
		}
		if !slices.Contains(allowed, k.Value) {
			p.fail(k, "unknown key %q in %s", k.Value, what)
			continue
		}
		if _, dup := out[k.Value]; dup {
			p.fail(k, "key %q appears twice in %s", k.Value, what)
			continue
		}
		out[k.Value] = n.Content[i+1]
	}
	return out
}

func (p *parser) scalar(n *yaml.Node, what string) (string, bool) {
	if n == nil {
		return "", false
	}
	if n.Kind != yaml.ScalarNode || n.Anchor != "" || n.Tag == "!!null" {
		p.fail(n, "%s must be a single value", what)
		return "", false
	}
	return n.Value, true
}

func (p *parser) str(n *yaml.Node, what string) string {
	s, _ := p.scalar(n, what)
	return s
}

func (p *parser) boolean(n *yaml.Node, what string) bool {
	s, ok := p.scalar(n, what)
	if !ok {
		return false
	}
	switch s {
	case "true":
		return true
	case "false":
		return false
	}
	p.fail(n, "%s must be true or false", what)
	return false
}

func (p *parser) integer(n *yaml.Node, what string) int64 {
	s, ok := p.scalar(n, what)
	if !ok {
		return 0
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v < 0 {
		p.fail(n, "%s must be a non-negative whole number", what)
	}
	return v
}

func (p *parser) duration(n *yaml.Node, what string) time.Duration {
	s, ok := p.scalar(n, what)
	if !ok {
		return 0
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		p.fail(n, "%s must be a duration such as 15m or 24h", what)
	}
	return d
}

func (p *parser) timestamp(n *yaml.Node, what string) time.Time {
	s, ok := p.scalar(n, what)
	if !ok {
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	p.fail(n, "%s must be an RFC 3339 time such as 2026-12-31T23:59:59Z, or a date", what)
	return time.Time{}
}

func (p *parser) strList(n *yaml.Node, what string) []string {
	if n == nil {
		return nil
	}
	if n.Kind != yaml.SequenceNode || n.Anchor != "" {
		p.fail(n, "%s must be a list", what)
		return nil
	}
	out := make([]string, 0, len(n.Content))
	for _, c := range n.Content {
		if s, ok := p.scalar(c, what+" entries"); ok {
			out = append(out, s)
		}
	}
	return out
}

func (p *parser) document(root *yaml.Node) *Document {
	n := root
	if n.Kind == yaml.DocumentNode && len(n.Content) == 1 {
		n = n.Content[0]
	}
	m := p.mapping(n, "the policy document", "schema", "id", "title", "revision", "timezone", "mode", "decision_ttl", "bundle", "sets", "rules")
	if m == nil {
		return nil
	}
	d := &Document{}
	d.Schema = p.str(m["schema"], "schema")
	if d.Schema != SchemaV1 {
		p.fail(cmpNode(m["schema"], n), "schema must be %q", SchemaV1)
	}
	d.ID = p.str(m["id"], "id")
	if d.ID == "" {
		p.fail(n, "id is required: it names the policy set")
	}
	d.Title = p.str(m["title"], "title")
	if v, ok := m["revision"]; ok {
		d.Revision = p.integer(v, "revision")
	}
	d.TimeZone = p.str(m["timezone"], "timezone")
	if v, ok := m["mode"]; ok {
		d.Mode = p.mode(v)
	}
	if v, ok := m["decision_ttl"]; ok {
		d.TTL = p.duration(v, "decision_ttl")
	}
	if b, ok := m["bundle"]; ok {
		bm := p.mapping(b, "bundle", "max_age", "on_stale", "on_expired")
		if v, ok := bm["max_age"]; ok {
			d.MaxAge = p.duration(v, "max_age")
		}
		if v, ok := bm["on_stale"]; ok {
			d.OnStale = p.failMode(v)
		}
		if v, ok := bm["on_expired"]; ok {
			d.OnExpiry = p.failMode(v)
		}
	}
	if s, ok := m["sets"]; ok {
		sm := p.mapping(s, "sets", "destinations", "classes", "groups")
		d.Sets.Destinations = p.setGroup(sm["destinations"], "destinations")
		d.Sets.Classes = p.setGroup(sm["classes"], "classes")
		d.Sets.Groups = p.setGroup(sm["groups"], "groups")
	}
	if r, ok := m["rules"]; ok {
		if r.Kind != yaml.SequenceNode {
			p.fail(r, "rules must be a list")
		} else {
			if len(r.Content) > maxRules {
				p.fail(r, "more than %d rules", maxRules)
			} else {
				for _, rn := range r.Content {
					d.Rules = append(d.Rules, p.rule(rn))
				}
			}
		}
	}
	return d
}

func cmpNode(n, fallback *yaml.Node) *yaml.Node {
	if n != nil {
		return n
	}
	return fallback
}

func (p *parser) mode(n *yaml.Node) decision.Mode {
	s := p.str(n, "mode")
	switch decision.Mode(s) {
	case decision.ModeEnforce, decision.ModeCoach, decision.ModeObserve:
		return decision.Mode(s)
	}
	p.fail(n, "mode must be enforce, coach or observe")
	return ""
}

func (p *parser) failMode(n *yaml.Node) FailMode {
	s := p.str(n, "failure mode")
	switch FailMode(s) {
	case FailDenyAll, FailPublicOnly:
		return FailMode(s)
	}
	p.fail(n, "failure mode must be deny_all or public_only")
	return ""
}

func (p *parser) setGroup(n *yaml.Node, what string) map[string][]string {
	if n == nil {
		return nil
	}
	if n.Kind != yaml.MappingNode || n.Anchor != "" {
		p.fail(n, "sets.%s must be a mapping of names to lists", what)
		return nil
	}
	out := map[string][]string{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		name := n.Content[i].Value
		if _, dup := out[name]; dup {
			p.fail(n.Content[i], "set %q appears twice", name)
			continue
		}
		if !validName(name) {
			p.fail(n.Content[i], "set name %q must be lower-case words with underscores", name)
		}
		out[name] = p.strList(n.Content[i+1], "set "+name)
	}
	return out
}

func validName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i, r := range s {
		ok := r >= 'a' && r <= 'z' || r >= '0' && r <= '9' && i > 0 || r == '_' && i > 0
		if !ok {
			return false
		}
	}
	return true
}

func (p *parser) rule(n *yaml.Node) Rule {
	r := Rule{Line: n.Line}
	m := p.mapping(n, "a rule", "id", "title", "tier", "mode", "effect", "match", "obligations", "on_unknown",
		"valid_from", "valid_until", "exception", "exceptable", "code", "reason", "alternative", "owner")
	if m == nil {
		return r
	}
	r.ID = p.str(m["id"], "id")
	if r.ID == "" {
		p.fail(n, "every rule needs an id")
	}
	r.Title = p.str(m["title"], "title")
	if v, ok := m["tier"]; ok {
		switch t := Tier(p.str(v, "tier")); t {
		case TierGuardrail, TierException, TierStandard, TierDefault:
			r.Tier = t
		default:
			p.fail(v, "tier must be guardrail, exception, standard or default")
		}
	}
	if v, ok := m["mode"]; ok {
		r.Mode = p.mode(v)
	}
	if v, ok := m["effect"]; ok {
		switch e := Effect(p.str(v, "effect")); e {
		case EffectAllow, EffectDeny, EffectHold, EffectQuarantine, EffectRequireJustification:
			r.Effect = e
		default:
			p.fail(v, "effect must be allow, deny, hold, quarantine or require_justification")
		}
	} else {
		p.fail(n, "rule %q needs an effect", r.ID)
	}
	if v, ok := m["match"]; ok {
		r.Match = p.cond(v, 0)
	}
	if v, ok := m["obligations"]; ok {
		r.Obligations = p.obligations(v)
	}
	if v, ok := m["on_unknown"]; ok {
		r.OnUnknown = p.str(v, "on_unknown")
		if r.OnUnknown != UnknownApply && r.OnUnknown != UnknownSkip {
			p.fail(v, "on_unknown must be apply or skip")
		}
	}
	if v, ok := m["valid_from"]; ok {
		r.ValidFrom = p.timestamp(v, "valid_from")
	}
	if v, ok := m["valid_until"]; ok {
		r.ValidUntil = p.timestamp(v, "valid_until")
	}
	if v, ok := m["exception"]; ok {
		em := p.mapping(v, "exception", "approval_ref", "ends_at", "overrides", "approved_by", "note")
		ex := &Exception{}
		ex.ApprovalRef = p.str(em["approval_ref"], "approval_ref")
		if t, ok := em["ends_at"]; ok {
			ex.EndsAt = p.timestamp(t, "ends_at")
		}
		ex.Overrides = p.strList(em["overrides"], "overrides")
		ex.ApprovedBy = p.str(em["approved_by"], "approved_by")
		ex.Note = p.str(em["note"], "note")
		r.Exception = ex
	}
	if v, ok := m["exceptable"]; ok {
		r.Exceptable = p.boolean(v, "exceptable")
	}
	r.Code = p.str(m["code"], "code")
	r.Reason = p.str(m["reason"], "reason")
	r.Alternative = p.str(m["alternative"], "alternative")
	r.Owner = p.str(m["owner"], "owner")
	return r
}

func (p *parser) obligations(n *yaml.Node) []decision.Obligation {
	if n.Kind != yaml.SequenceNode {
		p.fail(n, "obligations must be a list")
		return nil
	}
	var out []decision.Obligation
	for _, on := range n.Content {
		m := p.mapping(on, "an obligation", "type", "allow_fields", "classes", "strategy", "params")
		if m == nil {
			continue
		}
		o := decision.Obligation{Type: p.str(m["type"], "type")}
		if v, ok := m["allow_fields"]; ok {
			o.AllowFields = p.strList(v, "allow_fields")
			if o.AllowFields == nil {
				o.AllowFields = []string{}
			}
		}
		o.Classes = p.strList(m["classes"], "classes")
		o.Strategy = p.str(m["strategy"], "strategy")
		if v, ok := m["params"]; ok && v.Kind == yaml.MappingNode {
			o.Params = map[string]string{}
			for i := 0; i+1 < len(v.Content); i += 2 {
				o.Params[v.Content[i].Value] = p.str(v.Content[i+1], "params values")
			}
		} else if ok {
			p.fail(v, "params must be a mapping of words to text")
		}
		out = append(out, o)
	}
	return out
}

func (p *parser) cond(n *yaml.Node, depth int) *Cond {
	if depth > maxDepth {
		p.fail(n, "conditions are nested more than %d levels deep", maxDepth)
		return nil
	}
	m := p.mapping(n, "a condition", "all", "any", "not", "fact", "op", "value")
	if m == nil {
		return nil
	}
	c := &Cond{Line: n.Line}
	forms := 0
	for _, k := range []string{"all", "any"} {
		v, ok := m[k]
		if !ok {
			continue
		}
		forms++
		if v.Kind != yaml.SequenceNode || len(v.Content) == 0 {
			p.fail(v, "%s needs a non-empty list of conditions", k)
			continue
		}
		var kids []*Cond
		for _, kn := range v.Content {
			if kc := p.cond(kn, depth+1); kc != nil {
				kids = append(kids, kc)
			}
		}
		if k == "all" {
			c.All = kids
		} else {
			c.Any = kids
		}
	}
	if v, ok := m["not"]; ok {
		forms++
		c.Not = p.cond(v, depth+1)
	}
	if v, ok := m["fact"]; ok {
		forms++
		c.Fact = p.str(v, "fact")
		if o, ok := m["op"]; ok {
			c.Op = p.str(o, "op")
		} else {
			p.fail(n, "a test on %q needs an op", c.Fact)
		}
		if val, ok := m["value"]; ok {
			c.Value = p.value(val)
		}
	} else if _, ok := m["op"]; ok {
		p.fail(n, "op without fact")
	} else if _, ok := m["value"]; ok {
		p.fail(n, "value without fact")
	}
	if forms != 1 {
		p.fail(n, "a condition has exactly one of all, any, not or fact/op/value")
	}
	return c
}

func (p *parser) value(n *yaml.Node) any {
	if n.Kind == yaml.SequenceNode && n.Anchor == "" {
		out := make([]any, 0, len(n.Content))
		for _, c := range n.Content {
			if c.Kind != yaml.ScalarNode {
				p.fail(c, "lists in a value hold plain values only")
				continue
			}
			out = append(out, p.scalarValue(c))
		}
		return out
	}
	if n.Kind != yaml.ScalarNode {
		p.fail(n, "a value is a plain value or a list of them")
		return nil
	}
	return p.scalarValue(n)
}

func (p *parser) scalarValue(n *yaml.Node) any {
	switch n.Tag {
	case "!!bool":
		return n.Value == "true"
	case "!!int", "!!float":
		var f float64
		if err := n.Decode(&f); err != nil {
			p.fail(n, "%q is not a usable number", n.Value)
			return nil
		}
		return f
	case "!!null":
		p.fail(n, "a value cannot be empty")
		return nil
	}
	return n.Value
}

// ---------------------------------------------------------------------------
// Canonical form

// Canonical returns the canonical JSON of the document: defaults made
// explicit, keys sorted, sets and commutative lists sorted and de-duplicated,
// rules ordered by ID and times in UTC. YAML and JSON sources of the same
// policy, however their keys and rules are ordered, produce identical bytes.
func (d *Document) Canonical() ([]byte, error) {
	t, err := d.canonicalTree()
	if err != nil {
		return nil, err
	}
	return marshalCanonical(t)
}

func marshalCanonical(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// Digest returns "sha256:" and the hex SHA-256 of the canonical form. The
// hash function comes from the caller because this package performs no
// cryptography; production callers pass the one from internal/crypto.
func (d *Document) Digest(sum func([]byte) [32]byte) (string, error) {
	if sum == nil {
		return "", errors.New("policy: no hash function supplied")
	}
	b, err := d.Canonical()
	if err != nil {
		return "", err
	}
	h := sum(b)
	return "sha256:" + hex.EncodeToString(h[:]), nil
}

const defaultTTL = 5 * time.Minute

func (d *Document) canonicalTree() (map[string]any, error) {
	m := map[string]any{"schema": SchemaV1, "id": d.ID}
	if d.Title != "" {
		m["title"] = d.Title
	}
	m["revision"] = d.Revision
	tz := d.TimeZone
	if tz == "" {
		tz = "UTC"
	}
	m["timezone"] = tz
	mode := d.Mode
	if mode == "" {
		mode = decision.ModeEnforce
	}
	m["mode"] = string(mode)
	ttl := d.TTL
	if ttl == 0 {
		ttl = defaultTTL
	}
	m["decision_ttl"] = ttl.String()
	b := map[string]any{"on_stale": string(orFail(d.OnStale)), "on_expired": string(orFail(d.OnExpiry))}
	if d.MaxAge > 0 {
		b["max_age"] = d.MaxAge.String()
	}
	m["bundle"] = b
	sets := map[string]any{}
	for name, g := range map[string]map[string][]string{"destinations": d.Sets.Destinations, "classes": d.Sets.Classes, "groups": d.Sets.Groups} {
		if len(g) == 0 {
			continue
		}
		gm := map[string]any{}
		for k, v := range g {
			gm[k] = sortedUnique(v)
		}
		sets[name] = gm
	}
	m["sets"] = sets
	type ruleDoc struct {
		id string
		m  map[string]any
	}
	rules := make([]ruleDoc, 0, len(d.Rules))
	for i := range d.Rules {
		rm, err := d.Rules[i].canonical()
		if err != nil {
			return nil, err
		}
		rules = append(rules, ruleDoc{d.Rules[i].ID, rm})
	}
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].id < rules[j].id })
	rl := make([]any, len(rules))
	for i, r := range rules {
		rl[i] = r.m
	}
	m["rules"] = rl
	return m, nil
}

func orFail(f FailMode) FailMode {
	if f == "" {
		return FailDenyAll
	}
	return f
}

func sortedUnique(in []string) []string {
	out := slices.Clone(in)
	if out == nil {
		out = []string{}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (r *Rule) effectiveTier() Tier {
	if r.Tier == "" {
		return TierStandard
	}
	return r.Tier
}

func (r *Rule) effectiveMode() decision.Mode {
	if r.Mode == "" {
		return decision.ModeEnforce
	}
	return r.Mode
}

func (r *Rule) effectiveOnUnknown() string {
	if r.OnUnknown != "" {
		return r.OnUnknown
	}
	if r.Effect.Restricting() {
		return UnknownApply
	}
	return UnknownSkip
}

func (r *Rule) canonical() (map[string]any, error) {
	m := map[string]any{
		"id":         r.ID,
		"tier":       string(r.effectiveTier()),
		"mode":       string(r.effectiveMode()),
		"effect":     string(r.Effect),
		"on_unknown": r.effectiveOnUnknown(),
	}
	set := func(k, v string) {
		if v != "" {
			m[k] = v
		}
	}
	set("title", r.Title)
	set("code", r.Code)
	set("reason", r.Reason)
	set("alternative", r.Alternative)
	set("owner", r.Owner)
	if r.Match != nil {
		cm, err := r.Match.canonical()
		if err != nil {
			return nil, err
		}
		m["match"] = cm
	}
	if len(r.Obligations) > 0 {
		obs := make([]any, len(r.Obligations))
		for i, o := range r.Obligations {
			om := map[string]any{"type": o.Type}
			if o.AllowFields != nil {
				om["allow_fields"] = sortedUnique(o.AllowFields)
			}
			if len(o.Classes) > 0 {
				om["classes"] = sortedUnique(o.Classes)
			}
			if o.Strategy != "" {
				om["strategy"] = o.Strategy
			}
			if len(o.Params) > 0 {
				om["params"] = o.Params
			}
			obs[i] = om
		}
		sort.Slice(obs, func(i, j int) bool { return jsonKey(obs[i]) < jsonKey(obs[j]) })
		m["obligations"] = obs
	}
	if !r.ValidFrom.IsZero() {
		m["valid_from"] = r.ValidFrom.UTC().Format(time.RFC3339)
	}
	if !r.ValidUntil.IsZero() {
		m["valid_until"] = r.ValidUntil.UTC().Format(time.RFC3339)
	}
	if r.Exceptable {
		m["exceptable"] = true
	}
	if e := r.Exception; e != nil {
		em := map[string]any{}
		if e.ApprovalRef != "" {
			em["approval_ref"] = e.ApprovalRef
		}
		if !e.EndsAt.IsZero() {
			em["ends_at"] = e.EndsAt.UTC().Format(time.RFC3339)
		}
		if len(e.Overrides) > 0 {
			em["overrides"] = sortedUnique(e.Overrides)
		}
		if e.ApprovedBy != "" {
			em["approved_by"] = e.ApprovedBy
		}
		if e.Note != "" {
			em["note"] = e.Note
		}
		m["exception"] = em
	}
	return m, nil
}

func jsonKey(v any) string {
	b, _ := marshalCanonical(v)
	return string(b)
}

// listOps hold unordered lists of values.
func isListOp(op string) bool {
	switch Op(op) {
	case OpIn, OpNotIn, OpHasAny, OpHasAll, OpHasNone, OpSubsetOf:
		return true
	}
	return false
}

func (c *Cond) canonical() (map[string]any, error) {
	switch {
	case c.All != nil:
		return canonicalGroup("all", c.All, func(k *Cond) []*Cond { return k.All })
	case c.Any != nil:
		return canonicalGroup("any", c.Any, func(k *Cond) []*Cond { return k.Any })
	case c.Not != nil:
		inner, err := c.Not.canonical()
		if err != nil {
			return nil, err
		}
		return map[string]any{"not": inner}, nil
	}
	m := map[string]any{"fact": c.Fact, "op": c.Op}
	if c.Value != nil {
		v := c.Value
		list, isList := v.([]any)
		switch {
		case isList && isListOp(c.Op):
			strs := make([]string, len(list))
			for i, x := range list {
				strs[i] = canonScalarKey(x)
			}
			// Keep the type of each entry: sort by a typed key, drop repeats.
			sort.SliceStable(list, func(i, j int) bool { return canonScalarKey(list[i]) < canonScalarKey(list[j]) })
			out := make([]any, 0, len(list))
			for i, x := range list {
				if i > 0 && canonScalarKey(x) == canonScalarKey(list[i-1]) {
					continue
				}
				out = append(out, x)
			}
			v = out
		case !isList && isListOp(c.Op):
			v = []any{c.Value} // a single value is a list of one
		}
		m["value"] = v
	}
	return m, nil
}

func canonScalarKey(x any) string {
	switch t := x.(type) {
	case string:
		return "s:" + t
	case float64:
		return "n:" + strconv.FormatFloat(t, 'g', -1, 64)
	case bool:
		return "b:" + strconv.FormatBool(t)
	}
	return fmt.Sprintf("?:%v", x)
}

func canonicalGroup(kind string, kids []*Cond, same func(*Cond) []*Cond) (map[string]any, error) {
	var flat []*Cond
	var walk func([]*Cond)
	walk = func(in []*Cond) {
		for _, k := range in {
			if inner := same(k); inner != nil {
				walk(inner) // all-in-all and any-in-any are associative
			} else {
				flat = append(flat, k)
			}
		}
	}
	walk(kids)
	keyed := make([]struct {
		key string
		m   map[string]any
	}, 0, len(flat))
	for _, k := range flat {
		km, err := k.canonical()
		if err != nil {
			return nil, err
		}
		keyed = append(keyed, struct {
			key string
			m   map[string]any
		}{jsonKey(km), km})
	}
	sort.SliceStable(keyed, func(i, j int) bool { return keyed[i].key < keyed[j].key })
	out := make([]any, 0, len(keyed))
	for i, k := range keyed {
		if i > 0 && k.key == keyed[i-1].key {
			continue
		}
		out = append(out, k.m)
	}
	if len(out) == 1 {
		return out[0].(map[string]any), nil
	}
	return map[string]any{kind: out}, nil
}
