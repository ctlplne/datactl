package cases

import (
	"context"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
)

// Rules about AI systems. They are not tied to one source, so they are settled
// together for the whole organisation.
const (
	RuleAIUnapproved  = "ai.unapproved"
	RuleAIProhibited  = "ai.prohibited"
	RuleAIUnowned     = "ai.unowned"
	RuleAIToolChanged = "ai.tool_changed"
	RuleAIRestricted  = "ai.restricted_reach"
)

func init() {
	rules = append(rules,
		Rule{ID: RuleAIUnapproved, Title: "An unapproved AI system is in use", What: "A gateway reported the use of a model, agent, application or tool server that nobody approved, within the last 7 days.", Closes: "The entry is approved, or no use is reported for 7 days.", Severity: "medium"},
		Rule{ID: RuleAIProhibited, Title: "A prohibited AI system was seen", What: "An AI system was observed after somebody prohibited it.", Closes: "It is not observed for 7 days, or the prohibition is lifted.", Severity: "high"},
		Rule{ID: RuleAIUnowned, Title: "An approved AI system has no owner", What: "Nobody has accepted to be the owner of an approved application, assistant or agent.", Closes: "Somebody accepts it.", Severity: "medium"},
		Rule{ID: RuleAIToolChanged, Title: "The definition of a tool in use changed", What: "A tool that was used in the last 30 days no longer has the definition that was approved.", Closes: "A person accepts or rejects the change, or the server offers the approved definition again.", Severity: "high"},
		Rule{ID: RuleAIRestricted, Title: "An AI system reaches restricted data without approval", What: "An application, assistant or agent has accounts that can read restricted data, and restricted data is not among its approved tiers.", Closes: "The access is removed, or restricted data is approved for it.", Severity: "high"},
	)
}

func (c *row) aboutAI() bool { return strings.HasPrefix(c.rule, "ai.") }

// Finding is one problem that another part of datactl sees.
type Finding struct {
	Rule, Key, Severity, Title, Summary string
	Target                              ids.UUID // an entry of the AI inventory
}

// JobEvaluateAI settles the cases about AI systems.
const JobEvaluateAI = "cases.evaluate_ai"

// EnqueueAI asks for a look at the AI systems in the background.
func EnqueueAI(ctx context.Context, tx db.Tx, tenant ids.UUID) error {
	_, _, err := jobs.Enqueue(ctx, tx, tenant, jobs.Spec{Kind: JobEvaluateAI, DedupeKey: "ai", Priority: 50, MaxAttempts: 6})
	return err
}

// HandleAI is the job behind JobEvaluateAI.
func (s *Service) HandleAI(ctx context.Context, j *jobs.Job) (any, error) {
	return s.EvaluateAI(ctx, j.Tenant)
}

// EvaluateAI runs the rules about AI systems and settles their cases.
func (s *Service) EvaluateAI(ctx context.Context, tenant ids.UUID) (*Report, error) {
	r := &Report{}
	if s.AI == nil {
		return r, nil
	}
	err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		*r = Report{}
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('cases-ai/' || $1, 0))", tenant.String()); err != nil {
			return err
		}
		found, undecided, err := s.AI(ctx, tx)
		if err != nil {
			return err
		}
		set, err := s.settings(ctx, tx)
		if err != nil {
			return err
		}
		l := &look{s: s, tx: tx}
		seen := map[string]bool{}
		for _, f := range found {
			cfg := set[f.Rule]
			seen[f.Key] = true
			x := signal{key: f.Key, rule: f.Rule, kind: "ai", severity: f.Severity, title: f.Title, summary: f.Summary, target: "ai", targetID: f.Target}
			if cfg.severity != "" {
				x.severity = cfg.severity
			}
			r.Signals++
			if err := s.signal(ctx, tx, tenant, l, x, cfg.enabled, r); err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, "SELECT id::text, rule, signal_key FROM cases WHERE closed_at IS NULL AND rule LIKE 'ai.%' ORDER BY id LIMIT 5000")
		if err != nil {
			return err
		}
		var gone []string
		for rows.Next() {
			var id, rule, key string
			if err := rows.Scan(&id, &rule, &key); err != nil {
				rows.Close()
				return err
			}
			if !seen[key] && !slices.Contains(undecided, key) && !slices.Contains(undecided, rule) {
				gone = append(gone, id)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range gone {
			c, err := lock(ctx, tx, "c.id = $1", id)
			if err != nil {
				return err
			}
			r.Solved++
			if err := s.solved(ctx, tx, tenant, c, 0); err != nil {
				return err
			}
		}
		return nil
	})
	return r, err
}
