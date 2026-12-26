package exposure

import (
	"fmt"
	"math"
	"slices"
)

// Factor names. They are part of the API: challenges and weights use them.
const (
	Sensitivity = "sensitivity"
	Volume      = "volume"
	Base        = "base"
	Public      = "public"
	Everybody   = "everybody"
	Outside     = "outside"
	Agents      = "agents"
	People      = "people"
	Machines    = "machines"
	Unapproved  = "unapproved"
	Coverage    = "coverage"
	Unowned     = "unowned"
	Unused      = "unused"
)

// Weights say how much each factor counts. They are whole numbers, never
// negative, so that more of anything can never rank lower.
type Weights map[string]int

// DefaultWeights are version 0. Sensitivity and volume say how bad the data is
// and multiply the sum of all the other points.
func DefaultWeights() Weights {
	return Weights{Sensitivity: 80, Volume: 20,
		Base: 100, Public: 300, Everybody: 200, Outside: 150, Agents: 80, Unapproved: 80, People: 60, Machines: 40, Coverage: 50, Unowned: 50, Unused: 30}
}

const mostWeight = 1000

// order is the order in which factors are shown and added.
var order = []string{Sensitivity, Volume, Base, Public, Everybody, Outside, Agents, Unapproved, People, Machines, Coverage, Unowned, Unused}

func dataFactor(name string) bool { return name == Sensitivity || name == Volume }

// Check refuses weights that cannot be used.
func (w Weights) Check() error {
	for k, v := range w {
		if !slices.Contains(order, k) {
			return fmt.Errorf("%w: there is no factor %q", ErrInvalid, k)
		}
		if v < 0 || v > mostWeight {
			return fmt.Errorf("%w: the weight of %s is not between 0 and %d", ErrInvalid, k, mostWeight)
		}
	}
	for _, k := range order {
		if _, ok := w[k]; !ok {
			return fmt.Errorf("%w: give every factor a weight; %s is missing", ErrInvalid, k)
		}
	}
	if w[Sensitivity]+w[Volume] == 0 {
		return fmt.Errorf("%w: sensitivity and volume cannot both count for nothing", ErrInvalid)
	}
	return nil
}

// Class counts one class of sensitive data in an object.
type Class struct {
	Class string `json:"class"`
	Tier  string `json:"tier"`
	Count int64  `json:"count"`
}

// Facts are what datactl knows about one object. Counts are identities that can
// read it now or after a step of their own, and are at least true when the
// matching Unknown flag is set. They hold no names and no values.
type Facts struct {
	Tier        string  `json:"tier,omitempty"`
	Classes     []Class `json:"classes,omitempty"`
	Occurrences int64   `json:"occurrences,omitempty"`
	Content     string  `json:"content"` // inspection state
	Stale       bool    `json:"stale,omitempty"`

	People     int  `json:"people,omitempty"`
	Outsiders  int  `json:"outside,omitempty"`
	Machines   int  `json:"machines,omitempty"`
	Agents     int  `json:"agents,omitempty"`
	Everybody  bool `json:"everybody,omitempty"`
	Public     bool `json:"public,omitempty"`
	Approved   int  `json:"approved,omitempty"`
	Unapproved int  `json:"unapproved,omitempty"`
	// Paths counts readers by the shortest way: direct, group or everybody.
	Paths map[string]int `json:"paths,omitempty"`

	// ReachUnknown says why nobody can say who reads it.
	ReachUnknown string `json:"reach_unknown,omitempty"`
	// Opaque counts groups and roles that reach it and whose members the source
	// does not reveal.
	Opaque int `json:"opaque,omitempty"`

	Owned       bool `json:"owned"`
	UsageKnown  bool `json:"usage_known,omitempty"`
	UnusedCount int  `json:"unused,omitempty"`
}

// inspected reports whether the content was looked at well enough to say what
// is not in it.
func (f Facts) inspected() bool {
	switch f.Content {
	case "complete", "empty":
		return !f.Stale
	}
	return false
}

// SetAside is a confirmed challenge: the factor counts for nothing while it is
// no larger than it was then.
type SetAside struct {
	Value float64
	ID    string
}

// Factor is one part of a rank.
type Factor struct {
	Name     string  `json:"name"`
	Value    float64 `json:"value" doc:"From 0 to 1, from what is known"`
	Unknown  bool    `json:"unknown,omitempty" doc:"datactl cannot tell; the factor then counts as 1"`
	Weight   int     `json:"weight"`
	Points   float64 `json:"points" doc:"data multiplier times weight times the value that counts; for sensitivity and volume their share of the multiplier"`
	Why      string  `json:"why" doc:"The fact behind the value, without names"`
	SetAside string  `json:"set_aside_by,omitempty" doc:"The confirmed challenge that makes it count for nothing"`
}

// Result is a computed rank.
type Result struct {
	Score      int // unknown factors at their worst
	KnownScore int // only what is known
	Uncertain  bool
	Data       float64 // the multiplier, from sensitivity and volume
	Factors    []Factor
}

// some maps a count to 0..1. It grows with the logarithm, so that the step from
// nobody to one counts more than from a hundred to a hundred and one.
func some(n, full int64) float64 {
	if n <= 0 {
		return 0
	}
	return math.Min(1, math.Log1p(float64(n))/math.Log1p(float64(full)))
}

func quantity[T int | int64](n T, singular, plural string) string {
	if n == 1 {
		return "1 " + singular
	}
	return fmt.Sprintf("%d %s", n, plural)
}

func flag(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

var tierValue = map[string]float64{"public": 0, "internal": 0.2, "confidential": 0.7, "restricted": 1}

// factors states the value of every factor from the facts.
func factors(f Facts) map[string]Factor {
	data := !f.inspected()
	reach := f.ReachUnknown != ""
	who := reach || f.Opaque > 0
	out := map[string]Factor{}
	put := func(name string, v float64, unknown bool, why string) {
		out[name] = Factor{Name: name, Value: v, Unknown: unknown, Why: why}
	}
	state := "content " + f.Content
	if f.Stale {
		state += ", changed since it was read"
	}
	tier := f.Tier
	volume := quantity(f.Occurrences, "occurrence", "occurrences") + " in " + quantity(len(f.Classes), "class", "classes")
	switch {
	case !data && tier == "":
		tier = "no sensitive data found"
	case data:
		// A sample or previous read describes observations, never a total.
		if tier == "" {
			tier = "sensitivity unknown"
		} else if tier != "restricted" {
			tier += " observed, highest sensitivity unknown"
		}
		if f.Occurrences == 0 {
			volume = "number of occurrences unknown"
		} else {
			volume += " observed, total unknown"
		}
		volume += " (" + state + ")"
	}
	// A restricted finding cannot be outranked by anything that was not read.
	put(Sensitivity, tierValue[f.Tier], data && f.Tier != "restricted", tier+" ("+state+")")
	put(Volume, some(f.Occurrences, 1_000_000), data, volume)
	put(Base, 1, false, "the object exists")
	why := func(text string) string {
		switch {
		case f.ReachUnknown != "":
			return text + "; " + f.ReachUnknown
		case f.Opaque > 0:
			return text + ". Membership is unknown for " + quantity(f.Opaque, "group or role", "groups or roles")
		}
		return text
	}
	put(Public, flag(f.Public), reach && !f.Public, why(fmt.Sprintf("anybody without signing in: %t", f.Public)))
	put(Everybody, flag(f.Everybody), reach && !f.Everybody, why(fmt.Sprintf("everybody at the source: %t", f.Everybody)))
	put(Outside, some(int64(f.Outsiders), 50), who, why(quantity(f.Outsiders, "identity from another organisation", "identities from other organisations")))
	put(Agents, some(int64(f.Agents), 5), who, why(quantity(f.Agents, "AI agent", "AI agents")))
	put(Unapproved, some(int64(f.Unapproved), 100), who, why(quantity(f.Unapproved, "reader", "readers")+fmt.Sprintf(" without approval, %d with approval", f.Approved)))
	put(People, some(int64(f.People), 1000), who, why(quantity(f.People, "person", "people")))
	put(Machines, some(int64(f.Machines), 20), who, why(quantity(f.Machines, "service or application", "services and applications")))
	coverage := 0.0
	switch {
	case f.Stale || f.Content == "partial" || f.Content == "sampled":
		coverage = 0.5
	case !f.inspected():
		coverage = 1
	}
	put(Coverage, coverage, false, state)
	put(Unowned, flag(!f.Owned), false, map[bool]string{true: "somebody accepted it", false: "nobody accepted it"}[f.Owned])
	if f.UsageKnown {
		put(Unused, some(int64(f.UnusedCount), 100), who, why(quantity(f.UnusedCount, "reader", "readers")+" did not use it for 90 days"))
	} else {
		put(Unused, 0, true, "the activity feed is missing, has gaps or does not identify every reader")
	}
	return out
}

// Rank computes the rank of one object. It is a pure function of the facts, the
// weights and the confirmed challenges.
func Rank(f Facts, w Weights, aside map[string]SetAside) Result {
	all := factors(f)
	out := Result{Factors: make([]Factor, 0, len(order))}
	worst := func(x Factor) float64 {
		if x.Unknown {
			return 1
		}
		return x.Value
	}
	for _, name := range order {
		x := all[name]
		x.Weight = w[name]
		// An unknown factor cannot be set aside, and one that has grown since
		// the confirmation counts again.
		if a, ok := aside[name]; ok && !x.Unknown && x.Value <= a.Value {
			x.SetAside = a.ID
		}
		out.Factors = append(out.Factors, x)
		// Use that is not collected anywhere would mark every object, so it does
		// not make an object uncertain on its own.
		if x.Unknown && (name != Unused || f.UsageKnown) {
			out.Uncertain = true
		}
	}
	span := float64(w[Sensitivity] + w[Volume])
	var data, known float64
	for i := range out.Factors {
		x := &out.Factors[i]
		if !dataFactor(x.Name) || x.SetAside != "" {
			continue
		}
		x.Points = float64(x.Weight) * worst(*x) / span
		data += x.Points
		known += float64(x.Weight) * x.Value / span
	}
	var total, knownTotal float64
	for i := range out.Factors {
		x := &out.Factors[i]
		if dataFactor(x.Name) || x.SetAside != "" {
			continue
		}
		v := float64(x.Weight) * worst(*x)
		total += v
		knownTotal += float64(x.Weight) * x.Value
		x.Points = data * v
	}
	out.Data = data
	out.Score, out.KnownScore = int(math.Round(data*total)), int(math.Round(known*knownTotal))
	return out
}
