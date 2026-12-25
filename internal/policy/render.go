package policy

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/taxonomy"
)

var opPhrase = map[Op]string{
	OpEq: "is", OpNe: "is not", OpIn: "is one of", OpNotIn: "is not one of",
	OpLt: "is below", OpLte: "is at most", OpGt: "is above", OpGte: "is at least",
	OpHasAny: "includes any of", OpHasAll: "includes all of", OpHasNone: "includes none of", OpSubsetOf: "contains nothing but",
	OpIsEmpty: "is empty", OpNotEmpty: "is not empty", OpIsKnown: "is known", OpIsUnknown: "is not known",
}

// RenderCondition turns a match tree into plain English.
func RenderCondition(c *Cond) string { return renderCond(c, false) }

func renderCond(c *Cond, nested bool) string {
	switch {
	case c == nil:
		return "the operation is requested"
	case c.All != nil:
		parts := make([]string, len(c.All))
		for i, k := range c.All {
			parts[i] = renderCond(k, true)
		}
		s := strings.Join(parts, " and ")
		if nested && len(parts) > 1 {
			return "(" + s + ")"
		}
		return s
	case c.Any != nil:
		parts := make([]string, len(c.Any))
		for i, k := range c.Any {
			parts[i] = renderCond(k, true)
		}
		s := strings.Join(parts, " or ")
		if nested && len(parts) > 1 {
			return "(" + s + ")"
		}
		return s
	case c.Not != nil:
		return "it is not the case that " + renderCond(c.Not, true)
	}
	return renderLeaf(c)
}

func displayValue(f *Fact, x any) string {
	switch t := x.(type) {
	case string:
		if strings.HasPrefix(t, "$") {
			return "the set " + t[1:]
		}
		if f != nil && f.ClassSet && !strings.Contains(t, "*") {
			if cl, ok := taxonomy.Lookup(t); ok {
				return fmt.Sprintf("%s (%s)", cl.Name, t)
			}
		}
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	}
	return fmt.Sprint(x)
}

func displayList(f *Fact, v any) string {
	list, ok := v.([]any)
	if !ok {
		return displayValue(f, v)
	}
	parts := make([]string, len(list))
	for i, x := range list {
		parts[i] = displayValue(f, x)
	}
	switch len(parts) {
	case 0:
		return "nothing"
	case 1:
		return parts[0]
	}
	return strings.Join(parts[:len(parts)-1], ", ") + " or " + parts[len(parts)-1]
}

func renderLeaf(c *Cond) string {
	f, ok := factByName[c.Fact]
	if !ok {
		return fmt.Sprintf("%s %s %v", c.Fact, c.Op, c.Value)
	}
	op := Op(c.Op)
	if f.Type == TypeBoolean && (op == OpEq || op == OpNe) {
		want, _ := c.Value.(bool)
		if op == OpNe {
			want = !want
		}
		s := strings.TrimPrefix(f.Label, "whether ")
		if want {
			return s
		}
		return "it is not so that " + s
	}
	ph, ok := opPhrase[op]
	if !ok && op != OpBetween {
		return fmt.Sprintf("%s %s %v", f.Label, c.Op, c.Value)
	}
	subject := f.Label
	switch op {
	case OpBetween:
		list, _ := c.Value.([]any)
		if len(list) == 2 {
			return fmt.Sprintf("%s is between %s and %s", subject, displayValue(f, list[0]), displayValue(f, list[1]))
		}
	case OpIsEmpty, OpNotEmpty, OpIsKnown, OpIsUnknown:
		return subject + " " + ph
	}
	if op == OpHasAny || op == OpHasAll || op == OpHasNone || op == OpSubsetOf {
		if op == OpHasAll {
			list, _ := c.Value.([]any)
			parts := make([]string, len(list))
			for i, x := range list {
				parts[i] = displayValue(f, x)
			}
			return subject + " " + ph + " " + strings.Join(parts, " and ")
		}
	}
	return subject + " " + ph + " " + displayList(f, c.Value)
}

func effectPhrase(e Effect) string {
	switch e {
	case EffectAllow:
		return "Allow the operation"
	case EffectDeny:
		return "Refuse the operation"
	case EffectHold:
		return "Hold the operation for an independent approval"
	case EffectQuarantine:
		return "Quarantine the content"
	case EffectRequireJustification:
		return "Require a justification before the operation"
	}
	return string(e)
}

func renderObligation(o decision.Obligation) string {
	switch o.Type {
	case "minimize":
		if len(o.AllowFields) == 0 {
			return "release no fields"
		}
		return "release only the fields " + strings.Join(o.AllowFields, ", ")
	case "redact":
		s := o.Strategy
		if s == "" {
			s = "remove"
		}
		return fmt.Sprintf("redact (%s) %s", s, strings.Join(o.Classes, ", "))
	case "tokenize":
		return "tokenize " + strings.Join(o.Classes, ", ")
	case "local_only":
		return "process only inside the customer's control"
	case "notify":
		return "notify the owner"
	case "coach":
		return "show a coaching message"
	case "log_reason":
		return "record the reason"
	}
	return o.Type
}

// RenderRule describes a rule as one English sentence, for the console and for
// decision explanations.
func RenderRule(r *Rule) string {
	var b strings.Builder
	switch r.effectiveTier() {
	case TierGuardrail:
		b.WriteString("Guardrail: ")
	case TierException:
		b.WriteString("Exception: ")
	case TierDefault:
		b.WriteString("By default: ")
	}
	b.WriteString(effectPhrase(r.Effect))
	if r.Match != nil {
		b.WriteString(" when " + renderCond(r.Match, false))
	} else {
		b.WriteString(" in every case")
	}
	if len(r.Obligations) > 0 {
		parts := make([]string, len(r.Obligations))
		for i, o := range r.Obligations {
			parts[i] = renderObligation(o)
		}
		b.WriteString(", provided it will " + strings.Join(parts, " and "))
	}
	if r.Effect.Restricting() && r.effectiveOnUnknown() == UnknownSkip {
		b.WriteString(", but not when a fact it tests is unknown")
	}
	if !r.ValidFrom.IsZero() {
		b.WriteString(", from " + r.ValidFrom.UTC().Format("2 January 2006"))
	}
	if !r.ValidUntil.IsZero() {
		b.WriteString(", until " + r.ValidUntil.UTC().Format("2 January 2006"))
	}
	switch r.effectiveMode() {
	case decision.ModeCoach:
		b.WriteString(" (coaching only: the person is told, nothing is blocked)")
	case decision.ModeObserve:
		b.WriteString(" (observing only: the outcome is recorded, nothing is enforced)")
	}
	b.WriteString(".")
	return b.String()
}

// Change is one difference between two revisions of a policy.
type Change struct {
	Kind   string `json:"kind"` // added, removed, changed or setting
	RuleID string `json:"rule_id,omitempty"`
	Text   string `json:"text"`
}

func (c Change) String() string { return c.Text }

func label(r *Rule) string {
	if r.Title != "" {
		return fmt.Sprintf("%q (%s)", r.Title, r.ID)
	}
	return fmt.Sprintf("%q", r.ID)
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "no limit"
	}
	return t.UTC().Format("2 January 2006")
}

// Diff describes in plain language how to get from the old revision to the
// new one. Equal documents give no changes, whatever their order or notation.
func Diff(old, nw *Document) []Change {
	var out []Change
	add := func(kind, id, format string, args ...any) {
		out = append(out, Change{Kind: kind, RuleID: id, Text: fmt.Sprintf(format, args...)})
	}
	mode := func(m decision.Mode) string {
		if m == "" {
			return string(decision.ModeEnforce)
		}
		return string(m)
	}
	if mode(old.Mode) != mode(nw.Mode) {
		add("setting", "", "The deployment mode changes from %s to %s.", mode(old.Mode), mode(nw.Mode))
	}
	if old.TimeZone != nw.TimeZone && (!isUTC(old.TimeZone) || !isUTC(nw.TimeZone)) {
		add("setting", "", "The time zone changes from %s to %s.", orUTC(old.TimeZone), orUTC(nw.TimeZone))
	}
	if ttlOf(old) != ttlOf(nw) {
		add("setting", "", "Decisions may be reused for %s instead of %s.", ttlOf(nw), ttlOf(old))
	}
	if old.MaxAge != nw.MaxAge || orFail(old.OnStale) != orFail(nw.OnStale) || orFail(old.OnExpiry) != orFail(nw.OnExpiry) {
		add("setting", "", "The rules for a stale or expired bundle change (limit %s, stale: %s, expired: %s).", nw.MaxAge, orFail(nw.OnStale), orFail(nw.OnExpiry))
	}
	diffSets(&out, "destination", old.Sets.Destinations, nw.Sets.Destinations)
	diffSets(&out, "class", old.Sets.Classes, nw.Sets.Classes)
	diffSets(&out, "group", old.Sets.Groups, nw.Sets.Groups)

	oldBy := map[string]*Rule{}
	for i := range old.Rules {
		oldBy[old.Rules[i].ID] = &old.Rules[i]
	}
	newBy := map[string]*Rule{}
	for i := range nw.Rules {
		newBy[nw.Rules[i].ID] = &nw.Rules[i]
	}
	ids := make([]string, 0, len(oldBy)+len(newBy))
	for id := range oldBy {
		ids = append(ids, id)
	}
	for id := range newBy {
		if _, ok := oldBy[id]; !ok {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	for _, id := range ids {
		o, n := oldBy[id], newBy[id]
		switch {
		case o == nil:
			add("added", id, "Added rule %s: %s", label(n), RenderRule(n))
		case n == nil:
			add("removed", id, "Removed rule %s: it used to read: %s", label(o), RenderRule(o))
		default:
			for _, d := range ruleDiffs(o, n) {
				add("changed", id, "Rule %s: %s", label(n), d)
			}
		}
	}
	return out
}

func isUTC(s string) bool { return s == "" || s == "UTC" }

func orUTC(s string) string {
	if s == "" {
		return "UTC"
	}
	return s
}

func ttlOf(d *Document) time.Duration {
	if d.TTL == 0 {
		return defaultTTL
	}
	return d.TTL
}

func diffSets(out *[]Change, kind string, a, b map[string][]string) {
	names := map[string]struct{}{}
	for k := range a {
		names[k] = struct{}{}
	}
	for k := range b {
		names[k] = struct{}{}
	}
	keys := make([]string, 0, len(names))
	for k := range names {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		av, aok := a[k]
		bv, bok := b[k]
		switch {
		case !aok:
			*out = append(*out, Change{Kind: "setting", Text: fmt.Sprintf("The %s set %q is new, with %d entries.", kind, k, len(sortedUnique(bv)))})
		case !bok:
			*out = append(*out, Change{Kind: "setting", Text: fmt.Sprintf("The %s set %q is removed.", kind, k)})
		default:
			added, removed := setDelta(av, bv)
			if len(added)+len(removed) == 0 {
				continue
			}
			var parts []string
			if len(added) > 0 {
				parts = append(parts, "adds "+strings.Join(added, ", "))
			}
			if len(removed) > 0 {
				parts = append(parts, "removes "+strings.Join(removed, ", "))
			}
			*out = append(*out, Change{Kind: "setting", Text: fmt.Sprintf("The %s set %q %s.", kind, k, strings.Join(parts, " and "))})
		}
	}
}

func setDelta(a, b []string) (added, removed []string) {
	a, b = sortedUnique(a), sortedUnique(b)
	for _, x := range b {
		if !slices.Contains(a, x) {
			added = append(added, x)
		}
	}
	for _, x := range a {
		if !slices.Contains(b, x) {
			removed = append(removed, x)
		}
	}
	return
}

func ruleDiffs(o, n *Rule) []string {
	var ds []string
	if o.effectiveTier() != n.effectiveTier() {
		ds = append(ds, fmt.Sprintf("moves from the %s tier to the %s tier.", o.effectiveTier(), n.effectiveTier()))
	}
	if o.Effect != n.Effect {
		ds = append(ds, fmt.Sprintf("now reads \"%s\" where it used to read \"%s\".", strings.ToLower(effectPhrase(n.Effect)), strings.ToLower(effectPhrase(o.Effect))))
	}
	oc, nc := canonCondText(o.Match), canonCondText(n.Match)
	if oc != nc {
		ds = append(ds, fmt.Sprintf("the condition changes. It used to apply when %s. It now applies when %s.", renderCond(o.Match, false), renderCond(n.Match, false)))
	}
	if obl(o) != obl(n) {
		ds = append(ds, fmt.Sprintf("the obligations change from [%s] to [%s].", obl(o), obl(n)))
	}
	if o.effectiveMode() != n.effectiveMode() {
		ds = append(ds, fmt.Sprintf("the mode changes from %s to %s.", o.effectiveMode(), n.effectiveMode()))
	}
	if o.effectiveOnUnknown() != n.effectiveOnUnknown() {
		if n.effectiveOnUnknown() == UnknownSkip {
			ds = append(ds, "it no longer applies when a fact it tests is unknown.")
		} else {
			ds = append(ds, "it now applies when a fact it tests is unknown.")
		}
	}
	if !o.ValidFrom.Equal(n.ValidFrom) || !o.ValidUntil.Equal(n.ValidUntil) {
		ds = append(ds, fmt.Sprintf("the validity window changes from %s - %s to %s - %s.", fmtTime(o.ValidFrom), fmtTime(o.ValidUntil), fmtTime(n.ValidFrom), fmtTime(n.ValidUntil)))
	}
	if o.Exceptable != n.Exceptable {
		if n.Exceptable {
			ds = append(ds, "an approved exception may now lift it.")
		} else {
			ds = append(ds, "an approved exception can no longer lift it.")
		}
	}
	if exText(o.Exception) != exText(n.Exception) {
		ds = append(ds, fmt.Sprintf("the exception details change from (%s) to (%s).", exText(o.Exception), exText(n.Exception)))
	}
	if o.Reason != n.Reason || o.Alternative != n.Alternative || o.Code != n.Code {
		ds = append(ds, "the explanation shown to people changes.")
	}
	if o.Owner != n.Owner {
		ds = append(ds, fmt.Sprintf("the owner changes from %q to %q.", o.Owner, n.Owner))
	}
	return ds
}

func canonCondText(c *Cond) string {
	if c == nil {
		return ""
	}
	m, err := c.canonical()
	if err != nil {
		return "?"
	}
	return jsonKey(m)
}

func obl(r *Rule) string {
	parts := make([]string, len(r.Obligations))
	for i, o := range r.Obligations {
		parts[i] = renderObligation(decision.Obligation{Type: o.Type, AllowFields: sortedUnique(o.AllowFields), Classes: sortedUnique(o.Classes), Strategy: o.Strategy})
	}
	sort.Strings(parts)
	return strings.Join(parts, "; ")
}

func exText(e *Exception) string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("approval %s, ends %s, lifts %s", e.ApprovalRef, fmtTime(e.EndsAt), strings.Join(sortedUnique(e.Overrides), ", "))
}
