// Package policy is datactl's policy engine: a pure, deterministic library
// that decides whether a subject may use data for a purpose and send the
// result somewhere. It runs identically in the server, the gateway and
// endpoint agents, so it performs no I/O, reads no clock and uses no
// randomness: the only time it knows is the one in the request.
//
// The semantics are fixed by docs/architecture/decisions/0003-policy-semantics.md.
// This file holds the fact schema, the closed registry of values a rule may
// test and the function that derives them from a decision.Request.
package policy

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // identical zone rules on every host the engine runs on

	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/taxonomy"
)

// Type is the kind of value a fact holds.
type Type string

// Fact value types.
const (
	TypeEnum    Type = "enum"
	TypeString  Type = "string"
	TypeSet     Type = "set"
	TypeTier    Type = "tier"
	TypeNumber  Type = "number"
	TypeBoolean Type = "boolean"
	TypeTime    Type = "time" // time of day, compared as minutes since midnight
)

// Fact describes one value that rules may test.
type Fact struct {
	Name         string   `json:"name"`
	Type         Type     `json:"type"`
	Values       []string `json:"values,omitempty"` // closed domain for enums and set elements
	Description  string   `json:"description"`
	Label        string   `json:"label"`               // noun phrase used in sentences
	From         []string `json:"from"`                // request fields the fact is derived from
	CanBeUnknown bool     `json:"can_be_unknown"`      // false when the request always determines it
	ClassSet     bool     `json:"class_set,omitempty"` // set elements are class IDs; patterns use taxonomy.Within

	index   int
	compute func(*factCtx) Val
}

// Val is the value of a fact for one request. An unknown value carries the
// reason. A Partial value is a lower bound (numbers, tiers) or an incomplete
// collection (sets): what it reports is certainly there, but more may exist.
type Val struct {
	Known   bool
	Partial bool
	S       string
	Set     []string // sorted, without duplicates
	N       float64  // number, tier rank or minutes since midnight
	B       bool
	Why     string
}

func unk(why string) Val { return Val{Why: why} }

func strVal(s string) Val { return Val{Known: true, S: s} }

func numVal(n float64) Val { return Val{Known: true, N: n} }

func boolVal(b bool) Val { return Val{Known: true, B: b} }

func tierVal(t taxonomy.Tier) Val {
	r := t.Rank()
	if r < 0 { // a typo never lowers care
		return Val{Known: true, S: string(taxonomy.TierRestricted), N: float64(taxonomy.TierRestricted.Rank())}
	}
	return Val{Known: true, S: string(t), N: float64(r)}
}

func setVal(items []string, partial bool) Val {
	cp := slices.Clone(items)
	slices.Sort(cp)
	return Val{Known: true, Set: slices.Compact(cp), Partial: partial}
}

// enumVal treats an empty or "unknown" report as unknown.
func enumVal(s, why string) Val {
	if s == "" || s == "unknown" {
		return unk(why)
	}
	return strVal(s)
}

// Render returns a safe, short rendering of the value: enumerations, classes,
// counts and identifiers only, with control characters removed and length
// bounded.
func (v Val) Render(f *Fact) string {
	if !v.Known {
		return "unknown"
	}
	var s string
	switch f.Type {
	case TypeBoolean:
		s = strconv.FormatBool(v.B)
	case TypeNumber:
		s = strconv.FormatFloat(v.N, 'f', -1, 64)
	case TypeTime:
		s = fmt.Sprintf("%02d:%02d", int(v.N)/60, int(v.N)%60)
	case TypeSet:
		const maxShown = 8
		parts := v.Set
		more := 0
		if len(parts) > maxShown {
			parts, more = parts[:maxShown], len(parts)-maxShown
		}
		cp := make([]string, len(parts))
		for i, p := range parts {
			cp[i] = safeText(p)
		}
		s = "[" + strings.Join(cp, ", ")
		if more > 0 {
			s += fmt.Sprintf(", +%d more", more)
		}
		s += "]"
	default:
		s = safeText(v.S)
	}
	if v.Partial {
		s += " (incomplete)"
	}
	return s
}

func safeText(s string) string {
	const maxLen = 64
	if len(s) <= maxLen {
		clean := true
		for i := 0; i < len(s); i++ {
			if c := s[i]; c < 0x20 || c == 0x7f || c >= 0x80 {
				clean = false
				break
			}
		}
		if clean {
			return s // the common case allocates nothing
		}
	}
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= maxLen {
			b.WriteString("...")
			break
		}
		if r < 0x20 || r == 0x7f {
			r = ' '
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// factCtx carries the inputs one evaluation derives facts from.
type factCtx struct {
	req *decision.Request
	loc *time.Location
}

var channels = []string{
	string(decision.ChannelGatewayModel), string(decision.ChannelGatewayMCP), string(decision.ChannelGatewayFile), string(decision.ChannelGatewayICAP),
	string(decision.ChannelAPI), string(decision.ChannelSDK), string(decision.ChannelBrowser),
	string(decision.ChannelEndpoint), string(decision.ChannelEmail), string(decision.ChannelSaaS), string(decision.ChannelMCPHost),
}

func actionNames() []string {
	as := decision.Actions()
	out := make([]string, len(as))
	for i, a := range as {
		out[i] = string(a)
	}
	return out
}

var weekdays = []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}

// inspectState says how far content facts can be trusted.
type inspectState int

const (
	inspNone    inspectState = iota // nothing usable
	inspPartial                     // what is reported is certainly there; more may exist
	inspComplete
)

func (c *factCtx) inspection() (*decision.Content, inspectState, string) {
	ct := c.req.Content
	if ct == nil {
		return nil, inspNone, "no content summary was supplied"
	}
	switch ct.Inspection {
	case "complete":
		return ct, inspComplete, ""
	case "partial":
		return ct, inspPartial, ""
	case "uninspectable":
		return ct, inspNone, "content was not inspected (uninspectable)"
	case "not_inspected":
		return ct, inspNone, "content was not inspected (not_inspected)"
	}
	return ct, inspNone, "content inspection state was not reported"
}

func (c *factCtx) delegation() (*decision.Delegation, string) {
	if c.req.Delegation == nil {
		return nil, "no delegation applies to this request"
	}
	return c.req.Delegation, ""
}

func resourceStrings(c *factCtx, pick func(decision.Resource) []string, what string, partialWhenEmpty bool) Val {
	rs := c.req.Resources
	if len(rs) == 0 {
		return unk("the request names no resources")
	}
	var all []string
	partial := false
	for _, r := range rs {
		items := pick(r)
		if len(items) == 0 && partialWhenEmpty {
			partial = true
		}
		for _, it := range items {
			if it == "" || it == "unknown" {
				partial = true
				continue
			}
			all = append(all, it)
		}
	}
	v := setVal(all, partial)
	if len(v.Set) == 0 && partial {
		return unk("no resource reported the " + what + " this fact needs")
	}
	return v
}

func contentSet(c *factCtx, pick func(*decision.Content) []string, partialWhenEmpty bool) Val {
	ct, st, why := c.inspection()
	if st == inspNone {
		return unk(why)
	}
	items := pick(ct)
	if len(items) == 0 && partialWhenEmpty {
		return unk("no values were reported")
	}
	return setVal(items, st == inspPartial)
}

// tierOfSummary is the tier that a class gives to content. The address of a
// company in the footer of a letter does not make the letter confidential, just
// as it does not where the letter is stored. Other states, such as test, count in
// full here: a sender could claim them.
func tierOfSummary(cs decision.ClassSummary) taxonomy.Tier {
	t := taxonomy.Tier(cs.Tier)
	if t == "" {
		t = taxonomy.TierOf(cs.Class)
	}
	if cs.State == "unattributed" && t.Rank() > taxonomy.TierInternal.Rank() {
		return taxonomy.TierInternal
	}
	return t
}

var factList = []*Fact{
	{Name: "action", Type: TypeEnum, Values: actionNames(), Label: "the action", CanBeUnknown: true,
		Description: "What the request does with data, for example sending a file or submitting content to a model.",
		From:        []string{"action"},
		compute: func(c *factCtx) Val {
			return enumVal(string(c.req.Action), "the request did not name an action")
		}},
	{Name: "channel", Type: TypeEnum, Values: channels, Label: "the enforcement channel", CanBeUnknown: true,
		Description: "The enforcement surface that asked, such as the model gateway or an endpoint agent.",
		From:        []string{"channel"},
		compute: func(c *factCtx) Val {
			return enumVal(string(c.req.Channel), "the request did not name a channel")
		}},
	{Name: "purpose", Type: TypeString, Label: "the stated purpose", CanBeUnknown: true,
		Description: "The business purpose the operation was requested for.",
		From:        []string{"purpose"},
		compute: func(c *factCtx) Val {
			return enumVal(c.req.Purpose, "no purpose was supplied")
		}},
	{Name: "subject.kind", Type: TypeEnum, Values: []string{"human", "agent", "workload", "service"}, Label: "the kind of subject", CanBeUnknown: true,
		Description: "Whether a person, an AI agent, a workload or a service is acting.",
		From:        []string{"subject.kind"},
		compute: func(c *factCtx) Val {
			return enumVal(c.req.Subject.Kind, "the subject kind was not supplied")
		}},
	{Name: "subject.id", Type: TypeString, Label: "the subject", CanBeUnknown: true,
		Description: "The identifier of the acting principal.",
		From:        []string{"subject.id"},
		compute:     func(c *factCtx) Val { return enumVal(c.req.Subject.ID, "the subject was not identified") }},
	{Name: "subject.groups", Type: TypeSet, Label: "the subject's groups", CanBeUnknown: true,
		Description: "Groups the subject belongs to. An empty list is treated as not supplied, never as no membership.",
		From:        []string{"subject.groups"},
		compute: func(c *factCtx) Val {
			if len(c.req.Subject.Groups) == 0 {
				return unk("no group membership was supplied")
			}
			return setVal(c.req.Subject.Groups, false)
		}},
	{Name: "subject.roles", Type: TypeSet, Label: "the subject's roles", CanBeUnknown: true,
		Description: "Roles held by the subject. An empty list is treated as not supplied.",
		From:        []string{"subject.roles"},
		compute: func(c *factCtx) Val {
			if len(c.req.Subject.Roles) == 0 {
				return unk("no roles were supplied")
			}
			return setVal(c.req.Subject.Roles, false)
		}},
	{Name: "subject.device_trust", Type: TypeEnum, Values: []string{"managed", "unmanaged"}, Label: "the subject's device trust", CanBeUnknown: true,
		Description: "Whether the device is managed by the organisation.",
		From:        []string{"subject.device_trust"},
		compute: func(c *factCtx) Val {
			return enumVal(c.req.Subject.DeviceTrust, "device trust was not established")
		}},
	{Name: "subject.account_type", Type: TypeEnum, Values: []string{"business", "personal"}, Label: "the subject's account type", CanBeUnknown: true,
		Description: "Whether the subject signed in with a business or a personal account.",
		From:        []string{"subject.account_type"},
		compute: func(c *factCtx) Val {
			return enumVal(c.req.Subject.AccountType, "the account type was not established")
		}},
	{Name: "subject.assurance", Type: TypeString, Label: "the subject's identity assurance", CanBeUnknown: true,
		Description: "How the subject's identity was established, for example mtls or oidc.",
		From:        []string{"subject.assurance"},
		compute: func(c *factCtx) Val {
			return enumVal(c.req.Subject.Assurance, "identity assurance was not reported")
		}},

	{Name: "delegation.status", Type: TypeEnum, Values: []string{"valid", "expired", "revoked", "mismatch", "missing", "unverified"}, Label: "the delegation status",
		Description: "State of the authority passed to the subject. A request with no delegation has status missing.",
		From:        []string{"delegation.status"},
		compute: func(c *factCtx) Val {
			d := c.req.Delegation
			if d == nil || d.Status == "" {
				return strVal("missing")
			}
			return strVal(d.Status)
		}},
	{Name: "delegation.purpose", Type: TypeString, Label: "the delegated purpose", CanBeUnknown: true,
		Description: "The purpose named in the delegation.",
		From:        []string{"delegation.purpose"},
		compute: func(c *factCtx) Val {
			d, why := c.delegation()
			if d == nil {
				return unk(why)
			}
			return enumVal(d.Purpose, "the delegation names no purpose")
		}},
	{Name: "delegation.purpose_match", Type: TypeBoolean, Label: "whether the delegated purpose matches the request", CanBeUnknown: true,
		Description: "True when the request's purpose equals the purpose in the delegation.",
		From:        []string{"delegation.purpose", "purpose"},
		compute: func(c *factCtx) Val {
			d, why := c.delegation()
			if d == nil {
				return unk(why)
			}
			if d.Purpose == "" || c.req.Purpose == "" {
				return unk("the purpose of the request or the delegation is missing")
			}
			return boolVal(d.Purpose == c.req.Purpose)
		}},
	{Name: "delegation.resource_match", Type: TypeEnum, Values: []string{"match", "mismatch"}, Label: "whether the delegation covers the resource", CanBeUnknown: true,
		Description: "Whether the resources of the request fall within the delegation.",
		From:        []string{"delegation.resource_match"},
		compute: func(c *factCtx) Val {
			d, why := c.delegation()
			if d == nil {
				return unk(why)
			}
			return enumVal(d.ResourceMatch, "resource coverage of the delegation was not checked")
		}},
	{Name: "delegation.destination_match", Type: TypeBoolean, Label: "whether the delegation covers the destination", CanBeUnknown: true,
		Description: "True when the destination is among those the delegation permits. A delegation that lists none is treated as not saying.",
		From:        []string{"delegation.destinations", "destination.id"},
		compute: func(c *factCtx) Val {
			d, why := c.delegation()
			if d == nil {
				return unk(why)
			}
			if len(d.Destinations) == 0 {
				return unk("the delegation lists no destinations")
			}
			if c.req.Destination.ID == "" {
				return unk("the destination is not registered")
			}
			return boolVal(slices.Contains(d.Destinations, c.req.Destination.ID))
		}},
	{Name: "delegation.action_allowed", Type: TypeBoolean, Label: "whether the delegation permits the action", CanBeUnknown: true,
		Description: "True when the action is among those the delegation permits. A delegation that lists none is treated as not saying.",
		From:        []string{"delegation.actions", "action"},
		compute: func(c *factCtx) Val {
			d, why := c.delegation()
			if d == nil {
				return unk(why)
			}
			if len(d.Actions) == 0 {
				return unk("the delegation lists no actions")
			}
			if c.req.Action == "" {
				return unk("the request did not name an action")
			}
			return boolVal(slices.Contains(d.Actions, c.req.Action))
		}},
	{Name: "delegation.audience", Type: TypeString, Label: "the delegation audience", CanBeUnknown: true,
		Description: "The audience the delegation was issued for.",
		From:        []string{"delegation.audience"},
		compute: func(c *factCtx) Val {
			d, why := c.delegation()
			if d == nil {
				return unk(why)
			}
			return enumVal(d.Audience, "the delegation names no audience")
		}},

	{Name: "resource.kind", Type: TypeSet, Label: "the kinds of resource", CanBeUnknown: true,
		Description: "Kinds of the resources the operation touches, such as table, file or tool.",
		From:        []string{"resources[].kind"},
		compute: func(c *factCtx) Val {
			return resourceStrings(c, func(r decision.Resource) []string { return []string{r.Kind} }, "kind", false)
		}},
	{Name: "resource.source", Type: TypeSet, Label: "the sources of the resources", CanBeUnknown: true,
		Description: "Registered sources the resources belong to.",
		From:        []string{"resources[].source"},
		compute: func(c *factCtx) Val {
			return resourceStrings(c, func(r decision.Resource) []string { return []string{r.Source} }, "source", false)
		}},
	{Name: "resource.classes", Type: TypeSet, ClassSet: true, Label: "the classes of the resources", CanBeUnknown: true,
		Description: "Data classes known from the inventory for the resources. A resource with no inventory classes makes the set incomplete, never empty.",
		From:        []string{"resources[].classes"},
		compute: func(c *factCtx) Val {
			return resourceStrings(c, func(r decision.Resource) []string { return r.Classes }, "classes", true)
		}},
	{Name: "resource.tier", Type: TypeTier, Label: "the sensitivity tier of the resources", CanBeUnknown: true,
		Description: "The highest sensitivity tier among the resources. A resource without a tier makes the value a lower bound.",
		From:        []string{"resources[].tier"},
		compute: func(c *factCtx) Val {
			if len(c.req.Resources) == 0 {
				return unk("the request names no resources")
			}
			best, have, partial := -1.0, false, false
			var name string
			for _, r := range c.req.Resources {
				if r.Tier == "" {
					partial = true
					continue
				}
				v := tierVal(taxonomy.Tier(r.Tier))
				if !have || v.N > best {
					best, name, have = v.N, v.S, true
				}
			}
			if !have {
				return unk("no resource reported a tier")
			}
			return Val{Known: true, S: name, N: best, Partial: partial}
		}},
	{Name: "resource.labels", Type: TypeSet, Label: "the labels of the resources", CanBeUnknown: true,
		Description: "Labels attached to the resources.",
		From:        []string{"resources[].labels"},
		compute: func(c *factCtx) Val {
			return resourceStrings(c, func(r decision.Resource) []string { return r.Labels }, "labels", false)
		}},
	{Name: "resource.tenant_match", Type: TypeBoolean, Label: "whether the resources belong to the tenant", CanBeUnknown: true,
		Description: "False when any resource belongs to another customer or tenant; unknown until every resource says it matches.",
		From:        []string{"resources[].tenant_match"},
		compute: func(c *factCtx) Val {
			if len(c.req.Resources) == 0 {
				return unk("the request names no resources")
			}
			missing := false
			for _, r := range c.req.Resources {
				if r.TenantMatch == nil {
					missing = true
				} else if !*r.TenantMatch {
					return boolVal(false)
				}
			}
			if missing {
				return unk("tenant ownership of a resource was not established")
			}
			return boolVal(true)
		}},
	{Name: "resource.environment", Type: TypeSet, Values: []string{"production", "test"}, Label: "the environments of the resources", CanBeUnknown: true,
		Description: "Environments the resources live in. A resource with unknown environment makes the set incomplete.",
		From:        []string{"resources[].environment"},
		compute: func(c *factCtx) Val {
			return resourceStrings(c, func(r decision.Resource) []string { return []string{r.Environment} }, "environment", false)
		}},

	{Name: "tool.definition", Type: TypeEnum, Values: []string{"approved", "unapproved"}, Label: "whether the tool definition is the approved one", CanBeUnknown: true,
		Description: "Unapproved when a tool has no approved definition in the AI inventory, or offers another one now. Unknown when no tool is called or the gateway has not seen the definition.",
		From:        []string{"resources[].definition"},
		compute: func(c *factCtx) Val {
			value := ""
			for _, r := range c.req.Resources {
				if r.Kind != "tool" {
					continue
				}
				if r.Definition == "unapproved" {
					return strVal("unapproved")
				}
				if r.Definition != "approved" {
					return unk("the gateway has not seen the definition of this tool")
				}
				value = r.Definition
			}
			return enumVal(value, "the request calls no tool")
		}},

	{Name: "destination.id", Type: TypeString, Label: "the destination", CanBeUnknown: true,
		Description: "The registered destination. An unregistered destination has no identifier and is unknown.",
		From:        []string{"destination.id"},
		compute: func(c *factCtx) Val {
			return enumVal(c.req.Destination.ID, "the destination is not registered")
		}},
	{Name: "destination.kind", Type: TypeEnum, Values: []string{"model", "tool", "partner", "person", "storage", "device", "application"}, Label: "the kind of destination", CanBeUnknown: true,
		Description: "What sort of place the result goes to.",
		From:        []string{"destination.kind"},
		compute: func(c *factCtx) Val {
			return enumVal(c.req.Destination.Kind, "the destination kind was not supplied")
		}},
	{Name: "destination.trust", Type: TypeEnum, Values: []string{"approved", "approved_external", "unapproved"}, Label: "the trust level of the destination", CanBeUnknown: true,
		Description: "Whether the organisation approved the destination, and whether it is inside or outside its control.",
		From:        []string{"destination.trust"},
		compute: func(c *factCtx) Val {
			return enumVal(c.req.Destination.Trust, "destination trust was not established")
		}},
	{Name: "destination.provider", Type: TypeString, Label: "the destination provider", CanBeUnknown: true,
		Description: "The service provider operating the destination.",
		From:        []string{"destination.provider"},
		compute: func(c *factCtx) Val {
			return enumVal(c.req.Destination.Provider, "the destination provider was not supplied")
		}},
	{Name: "destination.account_type", Type: TypeEnum, Values: []string{"business", "personal"}, Label: "the destination account type", CanBeUnknown: true,
		Description: "Whether the destination account is a business or a personal account.",
		From:        []string{"destination.account_type"},
		compute: func(c *factCtx) Val {
			return enumVal(c.req.Destination.AccountType, "the destination account type was not established")
		}},
	{Name: "destination.region", Type: TypeString, Label: "the destination region", CanBeUnknown: true,
		Description: "The region the destination stores or processes data in.",
		From:        []string{"destination.region"},
		compute: func(c *factCtx) Val {
			return enumVal(c.req.Destination.Region, "the destination region was not supplied")
		}},
	{Name: "destination.locality", Type: TypeEnum, Values: []string{"local", "external"}, Label: "the destination locality", CanBeUnknown: true,
		Description: "Whether the destination is inside the customer's control (local) or outside it (external).",
		From:        []string{"destination.locality"},
		compute: func(c *factCtx) Val {
			return enumVal(c.req.Destination.Locality, "destination locality was not established")
		}},

	{Name: "content.inspection", Type: TypeEnum, Values: []string{"complete", "partial", "uninspectable", "not_inspected"}, Label: "the inspection state of the content", CanBeUnknown: true,
		Description: "How completely the content was inspected.",
		From:        []string{"content.inspection"},
		compute: func(c *factCtx) Val {
			if c.req.Content == nil {
				return unk("no content summary was supplied")
			}
			return enumVal(c.req.Content.Inspection, "content inspection state was not reported")
		}},
	{Name: "content.classes", Type: TypeSet, ClassSet: true, Label: "the classes found in the content", CanBeUnknown: true,
		Description: "Data classes found in the content. When inspection was partial the set is incomplete, so absence of a class is unknown; when the content was not inspected the set is unknown.",
		From:        []string{"content.classes[].class", "content.inspection"},
		compute: func(c *factCtx) Val {
			return contentSet(c, func(ct *decision.Content) []string {
				out := make([]string, len(ct.Classes))
				for i, cs := range ct.Classes {
					out[i] = cs.Class
				}
				return out
			}, false)
		}},
	{Name: "content.max_tier", Type: TypeTier, Label: "the highest sensitivity tier in the content", CanBeUnknown: true,
		Description: "The most sensitive tier among the classes found. A contact point of an organisation, or one that nothing ties to a person, counts as internal at most. With partial inspection it is a lower bound.",
		From:        []string{"content.classes[].tier", "content.inspection"},
		compute: func(c *factCtx) Val {
			ct, st, why := c.inspection()
			if st == inspNone {
				return unk(why)
			}
			best := taxonomy.TierPublic
			for _, cs := range ct.Classes {
				t := tierOfSummary(cs)
				if t.Rank() < 0 {
					t = taxonomy.TierRestricted
				}
				best = taxonomy.MaxTier(best, t)
			}
			v := tierVal(best)
			v.Partial = st == inspPartial
			return v
		}},
	{Name: "content.max_confidence", Type: TypeNumber, Label: "the highest detection confidence", CanBeUnknown: true,
		Description: "The highest confidence among detected classes, from 0 to 1. With partial inspection it is a lower bound.",
		From:        []string{"content.classes[].max_confidence", "content.inspection"},
		compute: func(c *factCtx) Val {
			ct, st, why := c.inspection()
			if st == inspNone {
				return unk(why)
			}
			if len(ct.Classes) == 0 {
				return unk("no classes were detected")
			}
			best := ct.Classes[0].MaxConfidence
			for _, cs := range ct.Classes[1:] {
				best = max(best, cs.MaxConfidence)
			}
			return Val{Known: true, N: best, Partial: st == inspPartial}
		}},
	{Name: "content.min_confidence", Type: TypeNumber, Label: "the lowest detection confidence", CanBeUnknown: true,
		Description: "The lowest confidence among detected classes, from 0 to 1. Unknown unless inspection was complete.",
		From:        []string{"content.classes[].max_confidence", "content.inspection"},
		compute: func(c *factCtx) Val {
			ct, st, why := c.inspection()
			if st != inspComplete {
				if st == inspPartial {
					why = "inspection was partial, so more classes with lower confidence may exist"
				}
				return unk(why)
			}
			if len(ct.Classes) == 0 {
				return unk("no classes were detected")
			}
			low := ct.Classes[0].MaxConfidence
			for _, cs := range ct.Classes[1:] {
				low = min(low, cs.MaxConfidence)
			}
			return numVal(low)
		}},
	{Name: "content.fields", Type: TypeSet, Label: "the field names in the content", CanBeUnknown: true,
		Description: "Field names present in structured content. Content that reports no field names is unknown, never an empty list.",
		From:        []string{"content.fields", "content.inspection"},
		compute: func(c *factCtx) Val {
			return contentSet(c, func(ct *decision.Content) []string { return ct.Fields }, true)
		}},
	{Name: "content.records", Type: TypeNumber, Label: "the number of records", CanBeUnknown: true,
		Description: "Number of records in the content. With partial inspection it is a lower bound.",
		From:        []string{"content.records", "content.inspection"},
		compute: func(c *factCtx) Val {
			ct, st, why := c.inspection()
			if st == inspNone {
				return unk(why)
			}
			return Val{Known: true, N: float64(ct.Records), Partial: st == inspPartial}
		}},
	{Name: "content.unique_subjects", Type: TypeNumber, Label: "the number of distinct people", CanBeUnknown: true,
		Description: "Number of distinct data subjects in the content. Unknown when the sender did not count them.",
		From:        []string{"content.unique_subjects", "content.inspection"},
		compute: func(c *factCtx) Val {
			ct, st, why := c.inspection()
			if st == inspNone {
				return unk(why)
			}
			if ct.UniqueSubjects == nil {
				return unk("distinct subjects were not counted")
			}
			return Val{Known: true, N: float64(*ct.UniqueSubjects), Partial: st == inspPartial}
		}},
	{Name: "content.bytes", Type: TypeNumber, Label: "the size of the content in bytes", CanBeUnknown: true,
		Description: "Size of the content the decision covers.",
		From:        []string{"content.bytes"},
		compute: func(c *factCtx) Val {
			if c.req.Content == nil {
				return unk("no content summary was supplied")
			}
			return numVal(float64(c.req.Content.Bytes))
		}},
	{Name: "content.states", Type: TypeSet, Values: []string{"production", "test", "masked", "tokenized", "anonymized", "unattributed", "unknown"}, Label: "the data states in the content", CanBeUnknown: true,
		Description: "States of the detected classes: production, test, masked, tokenized, anonymized, unattributed (a contact point of an organisation, or one that nothing ties to a person) or unknown.",
		From:        []string{"content.classes[].state", "content.inspection"},
		compute: func(c *factCtx) Val {
			return contentSet(c, func(ct *decision.Content) []string {
				out := make([]string, len(ct.Classes))
				for i, cs := range ct.Classes {
					out[i] = cmpOr(cs.State, "unknown")
				}
				return out
			}, false)
		}},
	{Name: "content.labels", Type: TypeSet, Label: "the labels on the content", CanBeUnknown: true,
		Description: "Labels carried by the content.",
		From:        []string{"content.labels", "content.inspection"},
		compute: func(c *factCtx) Val {
			if c.req.Content == nil {
				return unk("no content summary was supplied")
			}
			return setVal(c.req.Content.Labels, c.req.Content.Inspection != "complete")
		}},

	{Name: "approval.status", Type: TypeEnum, Values: []string{"none", "pending", "approved", "refused", "expired", "mismatch"}, Label: "the approval status",
		Description: "State of the independent approval for this exact operation. No approval is none; an approved one past its end time is expired.",
		From:        []string{"approval.status", "approval.expires_at", "context.time"},
		compute: func(c *factCtx) Val {
			a := c.req.Approval
			if a == nil || a.Status == "" {
				return strVal("none")
			}
			if a.Status == "approved" && !a.ExpiresAt.IsZero() && !c.req.Context.Time.Before(a.ExpiresAt) {
				return strVal("expired")
			}
			return strVal(a.Status)
		}},

	{Name: "context.justification", Type: TypeBoolean, Label: "whether a justification was given",
		Description: "True when the requester supplied a justification. Only presence is tested, never the text.",
		From:        []string{"context.justification"},
		compute:     func(c *factCtx) Val { return boolVal(c.req.Context.Justification != "") }},
	{Name: "context.streaming", Type: TypeBoolean, Label: "whether the output is streamed",
		Description: "True when the result is released as a stream.",
		From:        []string{"context.streaming"},
		compute:     func(c *factCtx) Val { return boolVal(c.req.Context.Streaming) }},
	{Name: "context.region", Type: TypeString, Label: "the region of the request", CanBeUnknown: true,
		Description: "The region the request originates from.",
		From:        []string{"context.region"},
		compute: func(c *factCtx) Val {
			return enumVal(c.req.Context.Region, "the request region was not supplied")
		}},
	{Name: "context.time_of_day", Type: TypeTime, Label: "the time of day", CanBeUnknown: true,
		Description: "Local time of day in the policy's time zone, written HH:MM.",
		From:        []string{"context.time"},
		compute: func(c *factCtx) Val {
			if c.req.Context.Time.IsZero() {
				return unk("the request carries no time")
			}
			t := c.req.Context.Time.In(c.loc)
			return numVal(float64(t.Hour()*60 + t.Minute()))
		}},
	{Name: "context.weekday", Type: TypeEnum, Values: []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}, Label: "the day of the week", CanBeUnknown: true,
		Description: "Day of the week in the policy's time zone.",
		From:        []string{"context.time"},
		compute: func(c *factCtx) Val {
			if c.req.Context.Time.IsZero() {
				return unk("the request carries no time")
			}
			return strVal(weekdays[c.req.Context.Time.In(c.loc).Weekday()])
		}},
}

func cmpOr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

var factByName = func() map[string]*Fact {
	m := make(map[string]*Fact, len(factList))
	for i, f := range factList {
		f.index = i
		if _, dup := m[f.Name]; dup {
			panic("policy: duplicate fact " + f.Name)
		}
		m[f.Name] = f
	}
	if len(factList) > 64 {
		panic("policy: fact masks hold at most 64 facts")
	}
	return m
}()

// Facts returns the fact schema in a stable order.
func Facts() []Fact {
	out := make([]Fact, len(factList))
	for i, f := range factList {
		out[i] = *f
	}
	return out
}

// LookupFact returns the fact with the given name.
func LookupFact(name string) (Fact, bool) {
	f, ok := factByName[name]
	if !ok {
		return Fact{}, false
	}
	return *f, true
}

// FactSet is the value of every fact for one request.
type FactSet struct {
	vals [64]Val
}

// ResolveFacts maps a request to facts. Every input that is missing becomes
// unknown with a reason; nothing defaults to a value that would permit. A nil
// location means UTC.
func ResolveFacts(req *decision.Request, loc *time.Location) *FactSet {
	fs := &FactSet{}
	fs.fill(req, loc, ^uint64(0))
	return fs
}

func (fs *FactSet) fill(req *decision.Request, loc *time.Location, mask uint64) {
	if loc == nil {
		loc = time.UTC
	}
	c := &factCtx{req: req, loc: loc}
	for i, f := range factList {
		if mask&(1<<uint(i)) != 0 {
			fs.vals[i] = f.compute(c)
		}
	}
}

// Value returns the value of the named fact.
func (fs *FactSet) Value(name string) (Val, bool) {
	f, ok := factByName[name]
	if !ok {
		return Val{}, false
	}
	return fs.vals[f.index], true
}

// Unknown lists the facts that are unknown, with reasons, in schema order.
func (fs *FactSet) Unknown() map[string]string {
	out := map[string]string{}
	for i, f := range factList {
		if !fs.vals[i].Known {
			out[f.Name] = fs.vals[i].Why
		}
	}
	return out
}

// channelUnsupported lists fact prefixes a channel cannot supply. The table is
// deliberately conservative: a rule that needs one of these on that channel
// can only ever see unknown.
var channelUnsupported = map[string][]string{
	string(decision.ChannelGatewayModel): gatewayUnsupported,
	string(decision.ChannelGatewayMCP):   gatewayUnsupported,
	string(decision.ChannelGatewayFile):  gatewayUnsupported,
	string(decision.ChannelBrowser):      {"resource.", "delegation."},
	string(decision.ChannelEndpoint):     {"delegation.", "resource.tenant_match"},
	string(decision.ChannelEmail):        {"delegation.", "resource."},
	string(decision.ChannelSaaS):         {"delegation.", "context.streaming"},
	string(decision.ChannelMCPHost):      {"resource.tenant_match"},
}

// gatewayUnsupported: a gateway names the resource that a request is about and
// inspects the content itself. It does not hold the inventory.
var gatewayUnsupported = []string{"resource.source", "resource.classes", "resource.tier", "resource.labels", "resource.tenant_match", "resource.environment"}

// gatewayChannels are the ways through a gateway. A policy is deployed to
// groups of gateways, so a rule that names no channel has to work on these.
var gatewayChannels = []string{string(decision.ChannelGatewayModel), string(decision.ChannelGatewayMCP), string(decision.ChannelGatewayFile)}

// ChannelCannotSupply reports whether the channel never supplies the fact.
func ChannelCannotSupply(channel, fact string) bool {
	for _, p := range channelUnsupported[channel] {
		if strings.HasPrefix(fact, p) {
			return true
		}
	}
	return false
}
