package policies

import (
	"errors"
	"fmt"
	"io"

	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/policy"
)

// rowSource adapts a database cursor, so a long history is never in memory.
type rowSource struct {
	next func() (*decision.Request, error)
}

func (r *rowSource) Next() (policy.SimItem, error) {
	req, err := r.next()
	if err != nil {
		return policy.SimItem{}, err
	}
	if req == nil {
		return policy.SimItem{}, io.EOF
	}
	return policy.SimItem{Request: req}, nil
}

func simulationSentence(r *SimulationResult) string {
	rep := r.Report
	if rep.Total == 0 {
		return "No requests were recorded in this period, so the simulation says nothing about disruption. Run the policy in observe mode first."
	}
	s := fmt.Sprintf("Of %d recorded requests, %d would have a different outcome: %d newly blocked and %d newly allowed.", rep.Total, rep.Changed, rep.NewlyBlocked, rep.NewlyAllowed)
	if rep.UnknownTotal > 0 {
		s += fmt.Sprintf(" In %d requests a tested fact was unknown.", rep.UnknownTotal)
	}
	return s
}

// TemplateInfo is a ready policy with its text.
type TemplateInfo struct {
	Name   string        `json:"name"`
	Title  string        `json:"title"`
	Source string        `json:"source"`
	Rules  []RuleSummary `json:"rules"`
}

func templates() ([]TemplateInfo, error) {
	var out []TemplateInfo
	var errs error
	for _, t := range policy.Templates() {
		p, err := Check(string(t.Source))
		if err != nil {
			errs = errors.Join(errs, fmt.Errorf("template %s: %w", t.Name, err))
			continue
		}
		out = append(out, TemplateInfo{Name: t.Name, Title: p.Doc.Title, Source: string(t.Source), Rules: p.Rules})
	}
	return out, errs
}
