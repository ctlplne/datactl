package policy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"

	"github.com/ctlplne/datactl/internal/decision"
)

// SimItem is one stored request to replay. Legitimate is the reviewer's
// verdict when there is one: false marks an operation known to be improper, so
// that blocking it is not counted against the draft. Nil means the operation
// was accepted in practice and counts as legitimate.
type SimItem struct {
	Request    *decision.Request
	Legitimate *bool
}

// SimSource yields stored requests one at a time and io.EOF at the end, so
// that a million requests never have to be in memory together.
type SimSource interface {
	Next() (SimItem, error)
}

// SliceSource replays requests held in memory.
func SliceSource(reqs []*decision.Request) SimSource { return &sliceSource{reqs: reqs} }

type sliceSource struct {
	reqs []*decision.Request
	i    int
}

func (s *sliceSource) Next() (SimItem, error) {
	if s.i >= len(s.reqs) {
		return SimItem{}, io.EOF
	}
	s.i++
	return SimItem{Request: s.reqs[s.i-1]}, nil
}

const maxLineBytes = 1 << 20

// JSONLSource reads one request per line. A line is either a decision.Request
// or {"request": {...}, "legitimate": false}. Blank lines are skipped. A
// line that does not parse ends the replay with an error that names the line
// number and never echoes the content.
func JSONLSource(r io.Reader) SimSource {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxLineBytes)
	return &jsonlSource{sc: sc}
}

type jsonlSource struct {
	sc   *bufio.Scanner
	line int
}

func (j *jsonlSource) Next() (SimItem, error) {
	for j.sc.Scan() {
		j.line++
		b := bytes.TrimSpace(j.sc.Bytes())
		if len(b) == 0 {
			continue
		}
		var probe struct {
			Request    *decision.Request `json:"request"`
			Legitimate *bool             `json:"legitimate"`
			Schema     string            `json:"schema"`
		}
		if err := json.Unmarshal(b, &probe); err != nil {
			return SimItem{}, fmt.Errorf("simulate: line %d is not a request: %w", j.line, errors.New("invalid JSON"))
		}
		if probe.Request != nil {
			return SimItem{Request: probe.Request, Legitimate: probe.Legitimate}, nil
		}
		var req decision.Request
		if err := json.Unmarshal(b, &req); err != nil {
			return SimItem{}, fmt.Errorf("simulate: line %d is not a request: %w", j.line, errors.New("invalid JSON"))
		}
		return SimItem{Request: &req}, nil
	}
	if err := j.sc.Err(); err != nil {
		return SimItem{}, fmt.Errorf("simulate: reading line %d: %w", j.line+1, err)
	}
	return SimItem{}, io.EOF
}

// SimOptions bound what a simulation keeps.
type SimOptions struct {
	MaxGroups  int // distinct keys kept per grouping; the rest are counted under "(other)"
	MaxUnknown int // sample requests with unknown facts to keep
}

func (o SimOptions) withDefaults() SimOptions {
	if o.MaxGroups <= 0 {
		o.MaxGroups = 500
	}
	if o.MaxUnknown <= 0 {
		o.MaxUnknown = 100
	}
	return o
}

// Transition counts requests whose outcome moved from one value to another.
type Transition struct {
	From  decision.Outcome `json:"from"`
	To    decision.Outcome `json:"to"`
	Count int64            `json:"count"`
}

// Group counts outcome changes under one key.
type Group struct {
	Key          string `json:"key"`
	Changed      int64  `json:"changed"`
	NewlyBlocked int64  `json:"newly_blocked"`
	NewlyAllowed int64  `json:"newly_allowed"`
}

// UnknownSample is a request in which a tested fact was unknown.
type UnknownSample struct {
	RequestID string   `json:"request_id"`
	Facts     []string `json:"facts"`
}

// SimReport is the result of replaying stored requests against two policies.
type SimReport struct {
	Total                  int64            `json:"total"`
	Unchanged              int64            `json:"unchanged"`
	Changed                int64            `json:"changed"`
	NewlyBlocked           int64            `json:"newly_blocked"`            // permitted now, not by the draft
	NewlyBlockedLegitimate int64            `json:"newly_blocked_legitimate"` // of those, operations not marked improper
	NewlyAllowed           int64            `json:"newly_allowed"`
	Transitions            []Transition     `json:"transitions"`
	ByRule                 []Group          `json:"by_rule"`
	BySubject              []Group          `json:"by_subject"`
	ByDestination          []Group          `json:"by_destination"`
	ByClass                []Group          `json:"by_class"`
	UnknownTotal           int64            `json:"unknown_total"` // requests where either policy tested an unknown fact
	UnknownFacts           map[string]int64 `json:"unknown_facts,omitempty"`
	Unknown                []UnknownSample  `json:"unknown,omitempty"`
}

type groupSet struct {
	max     int
	m       map[string]*Group
	overflo *Group
}

func newGroupSet(max int) *groupSet { return &groupSet{max: max, m: map[string]*Group{}} }

func (g *groupSet) add(key string, blocked, allowed bool) {
	x, ok := g.m[key]
	if !ok {
		if len(g.m) >= g.max {
			if g.overflo == nil {
				g.overflo = &Group{Key: "(other)"}
			}
			x = g.overflo
		} else {
			x = &Group{Key: key}
			g.m[key] = x
		}
	}
	x.Changed++
	if blocked {
		x.NewlyBlocked++
	}
	if allowed {
		x.NewlyAllowed++
	}
}

func (g *groupSet) list() []Group {
	out := make([]Group, 0, len(g.m)+1)
	for _, x := range g.m {
		out = append(out, *x)
	}
	if g.overflo != nil {
		out = append(out, *g.overflo)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Changed != out[j].Changed {
			return out[i].Changed > out[j].Changed
		}
		return out[i].Key < out[j].Key
	})
	return out
}

func primaryRule(d *decision.Decision) string {
	if len(d.Reasons) == 0 || d.Reasons[0].RuleID == "" {
		return "(no rule)"
	}
	return d.Reasons[0].RuleID
}

func unknownFacts(ds ...*decision.Decision) []string {
	var out []string
	for _, d := range ds {
		for _, r := range d.Reasons {
			for _, t := range r.Tests {
				if t.Result == "unknown" {
					out = append(out, t.Fact)
				}
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Simulate replays the requests against the current and the draft policy and
// reports what would change. It reads the source once and keeps only bounded
// counters, so a million requests use the same memory as ten.
func Simulate(ctx context.Context, current, draft *Policy, src SimSource, opt SimOptions) (*SimReport, error) {
	opt = opt.withDefaults()
	rep := &SimReport{UnknownFacts: map[string]int64{}}
	trans := map[[2]decision.Outcome]int64{}
	byRule, bySubject, byDest, byClass := newGroupSet(opt.MaxGroups), newGroupSet(opt.MaxGroups), newGroupSet(opt.MaxGroups), newGroupSet(opt.MaxGroups)
	for {
		if rep.Total&1023 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		it, err := src.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		rep.Total++
		cur := current.Evaluate(it.Request)
		nw := draft.Evaluate(it.Request)
		if u := unknownFacts(&cur, &nw); len(u) > 0 {
			rep.UnknownTotal++
			for _, f := range u {
				rep.UnknownFacts[f]++
			}
			if len(rep.Unknown) < opt.MaxUnknown {
				rep.Unknown = append(rep.Unknown, UnknownSample{RequestID: it.Request.ID, Facts: u})
			}
		}
		if cur.Outcome == nw.Outcome {
			rep.Unchanged++
			continue
		}
		rep.Changed++
		trans[[2]decision.Outcome{cur.Outcome, nw.Outcome}]++
		blocked := cur.Outcome.Permits() && !nw.Outcome.Permits()
		allowed := !cur.Outcome.Permits() && nw.Outcome.Permits()
		if blocked {
			rep.NewlyBlocked++
			if it.Legitimate == nil || *it.Legitimate {
				rep.NewlyBlockedLegitimate++
			}
		}
		if allowed {
			rep.NewlyAllowed++
		}
		cr, nr := primaryRule(&cur), primaryRule(&nw)
		key := nr
		if cr != nr {
			key = cr + " -> " + nr
		}
		byRule.add(key, blocked, allowed)
		bySubject.add(orDash(it.Request.Subject.ID), blocked, allowed)
		byDest.add(orDash(it.Request.Destination.ID), blocked, allowed)
		seen := map[string]struct{}{}
		note := func(c string) {
			if _, ok := seen[c]; ok {
				return
			}
			seen[c] = struct{}{}
			byClass.add(c, blocked, allowed)
		}
		if it.Request.Content != nil {
			for _, cs := range it.Request.Content.Classes {
				note(cs.Class)
			}
		}
		for _, r := range it.Request.Resources {
			for _, c := range r.Classes {
				note(c)
			}
		}
		if len(seen) == 0 {
			note("(no class)")
		}
	}
	for k, n := range trans {
		rep.Transitions = append(rep.Transitions, Transition{From: k[0], To: k[1], Count: n})
	}
	sort.Slice(rep.Transitions, func(i, j int) bool {
		if rep.Transitions[i].Count != rep.Transitions[j].Count {
			return rep.Transitions[i].Count > rep.Transitions[j].Count
		}
		if rep.Transitions[i].From != rep.Transitions[j].From {
			return rep.Transitions[i].From < rep.Transitions[j].From
		}
		return rep.Transitions[i].To < rep.Transitions[j].To
	})
	rep.ByRule, rep.BySubject, rep.ByDestination, rep.ByClass = byRule.list(), bySubject.list(), byDest.list(), byClass.list()
	return rep, nil
}

func orDash(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}
