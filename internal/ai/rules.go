package ai

import (
	"context"
	"fmt"
	"time"

	"github.com/ctlplne/datactl/internal/cases"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// seenWithin is how recent a use has to be for a system to count as in use.
const seenWithin = 7 * 24 * time.Hour

const maxFound = 500

// Findings says which problems with AI systems exist now, for the case rules,
// and which ones nobody can currently tell about. A case of the second kind
// stays open: a blind spot never looks like an improvement.
func (s *Service) Findings(ctx context.Context, tx db.Tx) (found []cases.Finding, undecided []string, err error) {
	now := s.now()
	for _, q := range []struct {
		rule, severity, where string
		args                  []any
		title                 func(name, kind string, n int) string
		summary               string
	}{
		{cases.RuleAIUnapproved, "medium", "a.status IN ('discovered','under_review') AND a.parent_id IS NULL AND a.kind <> 'framework' AND a.used_at > $1", []any{now.Add(-seenWithin)},
			func(name, kind string, _ int) string { return "An AI system that nobody approved is in use: " + name },
			"A gateway reported a use of it. Review the entry in the AI inventory and approve, restrict or prohibit it."},
		{cases.RuleAIProhibited, "high", "a.status = 'prohibited' AND (a.used_at > GREATEST(a.status_at, $1) OR a.last_seen_at > GREATEST(a.status_at, $1))", []any{now.Add(-seenWithin)},
			func(name, _ string, _ int) string { return "A prohibited AI system was seen: " + name },
			"It was observed after somebody prohibited it. Remove it, or block the way to it."},
		{cases.RuleAIUnowned, "medium", `a.status IN ('approved','restricted') AND a.kind IN ('application','assistant','agent') AND NOT EXISTS (SELECT 1 FROM stewardships w JOIN users u ON u.id = w.user_id
				WHERE w.target_type = 'ai' AND w.target_id = a.id AND w.role = 'owner' AND w.status = 'accepted' AND u.status = 'active')`, nil,
			func(name, _ string, _ int) string { return "An approved AI system has no owner: " + name },
			"Nobody has accepted to answer for it. Ask somebody."},
		{cases.RuleAIToolChanged, "high", "a.used_at > $1 AND EXISTS (SELECT 1 FROM ai_reviews r WHERE r.asset_id = a.id AND r.state = 'open' AND r.kind = 'definition_changed')", []any{now.Add(-usedWithin)},
			func(name, _ string, _ int) string { return "The definition of a tool in use changed: " + name },
			"Agents call a tool whose description or parameters are not those that were approved. Look at the differences and accept or reject them."},
		{cases.RuleAIRestricted, "high", "a.kind IN ('application','assistant','agent') AND a.status <> 'retired' AND a.reach_restricted > 0 AND NOT ('restricted' = ANY(a.approved_tiers))", nil,
			func(name, _ string, n int) string {
				return fmt.Sprintf("%s can read %d restricted objects without approval", name, n)
			},
			"Look at what it can reach, remove the access it does not need, or approve restricted data for it."},
	} {
		rows, err := tx.Query(ctx, "SELECT a.id::text, a.name, a.kind, a.reach_restricted FROM ai_assets a WHERE a.merged_into IS NULL AND "+q.where+fmt.Sprintf(" ORDER BY a.id LIMIT %d", maxFound), q.args...)
		if err != nil {
			return nil, nil, err
		}
		n := 0
		for rows.Next() {
			var id, name, kind string
			var restricted int
			if err := rows.Scan(&id, &name, &kind, &restricted); err != nil {
				rows.Close()
				return nil, nil, err
			}
			n++
			u, err := ids.ParseUUID(id)
			if err != nil {
				rows.Close()
				return nil, nil, err
			}
			found = append(found, cases.Finding{Rule: q.rule, Key: q.rule + "/" + u.String(), Severity: q.severity, Title: q.title(clean(name, 150), kind, restricted), Summary: q.summary, Target: u})
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, nil, err
		}
		if n == maxFound {
			// More than are listed: close nothing of this rule on a partial view.
			undecided = append(undecided, q.rule)
		}
	}
	// An entry whose reach could not be counted completely may still reach it.
	rows, err := tx.Query(ctx, "SELECT id::text FROM ai_assets WHERE merged_into IS NULL AND status <> 'retired' AND reach_at IS NOT NULL AND NOT reach_complete AND reach_restricted = 0 ORDER BY id LIMIT 5000")
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, nil, err
		}
		undecided = append(undecided, cases.RuleAIRestricted+"/"+id)
	}
	return found, undecided, rows.Err()
}
