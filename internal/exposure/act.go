package exposure

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/cases"
	"github.com/ctlplne/datactl/internal/changes"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// ToCases is the input for turning objects of the list into cases.
type ToCases struct {
	Objects  []string `json:"object_ids" minItems:"1" maxItems:"20" nullable:"false"`
	Severity string   `json:"severity" enum:"critical,high,medium,low"`
}

// OpenedCase names the case of one object.
type OpenedCase struct {
	Object string `json:"object_id"`
	Case   string `json:"case_id"`
	Name   string `json:"name,omitempty"`
	Old    bool   `json:"existing,omitempty" doc:"There was an open case about the object already"`
}

// OpenCases opens one case for each object that has none open.
func (s *Service) OpenCases(ctx context.Context, p *authn.Principal, in ToCases) ([]OpenedCase, error) {
	out := []OpenedCase{}
	type chosen struct {
		object, source ids.UUID
		score          int
		title          string
		why            string
		existing       string
	}
	var list []chosen
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		for _, o := range in.Objects {
			id, err := ids.Parse("obj", o)
			if err != nil {
				return err
			}
			r, err := load(ctx, tx, id)
			if err != nil {
				return err
			}
			if err := may(ctx, tx, p, r.source, authz.CasesWork); err != nil {
				return err
			}
			version, w, err := activeWeights(ctx, tx)
			if err != nil {
				return err
			}
			res := Rank(r.facts.Facts, w, r.facts.Aside)
			x := chosen{object: id, source: r.source, score: res.Score}
			var why []string
			for _, f := range res.Factors {
				if f.Points > 0 && !dataFactor(f.Name) && f.Name != Base {
					why = append(why, f.Why)
				}
			}
			tier := r.facts.Tier
			if tier == "" {
				tier = "unclassified"
			}
			x.title = fmt.Sprintf("Exposed %s data, rank %d", tier, res.Score)
			x.why = fmt.Sprintf("Ranked %d with weights version %d. %s.", res.Score, version, strings.Join(why, ". "))
			err = tx.QueryRow(ctx, "SELECT c.id::text FROM cases c JOIN case_links l ON l.case_id = c.id WHERE c.closed_at IS NULL AND c.kind = 'exposure' AND l.type = 'object' AND l.ref = $1 ORDER BY c.id LIMIT 1", o).Scan(&x.existing)
			if err != nil && !db.IsNoRows(err) {
				return err
			}
			list = append(list, x)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, x := range list {
		object := ids.Format("obj", x.object)
		if x.existing != "" {
			u, err := ids.ParseUUID(x.existing)
			if err != nil {
				return nil, err
			}
			out = append(out, OpenedCase{Object: object, Case: ids.Format("cas", u), Old: true})
			continue
		}
		c, err := s.Cases.Open(ctx, p, cases.New{Kind: "exposure", Severity: in.Severity, Title: x.title, Summary: x.why, Source: ids.Format("src", x.source)})
		if err != nil {
			return nil, err
		}
		id, err := ids.Parse("cas", c.ID)
		if err != nil {
			return nil, err
		}
		if _, err := s.Cases.Link(ctx, p, id, "object", object, "opened from the exposure list"); err != nil {
			return nil, err
		}
		out = append(out, OpenedCase{Object: object, Case: c.ID, Name: c.Name})
	}
	return out, nil
}

// ToChange is the input for proposing to remove access to one object.
type ToChange struct {
	Principals  []string `json:"principal_ids" minItems:"1" maxItems:"50" nullable:"false" doc:"Accounts whose access to the object should end"`
	Reason      string   `json:"reason" minLength:"10" maxLength:"2000"`
	AllowOthers bool     `json:"allow_others,omitempty" doc:"Accept that the removals also end the access of others; the plan lists them"`
}

// ProposeChange turns a choice from the list into a change that another person
// has to approve. Nothing is changed by it.
func (s *Service) ProposeChange(ctx context.Context, p *authn.Principal, object ids.UUID, in ToChange) (*changes.Change, error) {
	rm := Removals{Memberships: []string{}, Grants: []string{}}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		r, err := load(ctx, tx, object)
		if err != nil {
			return err
		}
		if err := may(ctx, tx, p, r.source, authz.ChangesPropose); err != nil {
			return err
		}
		e, err := access.LoadEvaluator(ctx, tx, object, "read", time.Time{})
		if err != nil {
			return err
		}
		for _, x := range in.Principals {
			who, err := ids.Parse("prn", x)
			if err != nil {
				return err
			}
			if err := rm.Add(e, who, in.AllowOthers); err != nil {
				return err
			}
		}
		return nil
	})
	if errors.Is(err, access.ErrNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	proposal := changes.Proposal{Title: "Remove access to exposed data", Reason: in.Reason, Memberships: rm.Memberships, Grants: rm.Grants}
	if len(in.Principals) == 1 {
		proposal.Goal = &changes.Goal{Principal: in.Principals[0], Object: ids.Format("obj", object), Action: "read"}
	}
	return s.Changes.Propose(ctx, p, proposal)
}

// Removals collects what has to go so that accounts lose an access.
type Removals struct {
	Memberships, Grants []string
}

// Add puts in the removals that end the access of one account to the object of
// the evaluator: the way that datactl can carry out and that touches the fewest
// others. Without consent it never takes one that affects somebody else.
func (r *Removals) Add(e *access.Evaluator, who ids.UUID, others bool) error {
	fix, err := e.FixFor(who)
	if err != nil {
		return err
	}
	if len(fix.Others) > 0 && !others {
		return fmt.Errorf("%w: every way to end this access also ends the access of %d others. Say that you accept it, or choose the memberships and grants yourself", ErrState, len(fix.Others))
	}
	for _, step := range fix.Steps {
		list := &r.Grants
		if step.Kind == "membership" {
			list = &r.Memberships
		}
		if !slices.Contains(*list, step.ID) {
			*list = append(*list, step.ID)
		}
	}
	return nil
}
