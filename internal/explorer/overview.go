package explorer

import (
	"context"
	"fmt"
	"slices"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/inventory"
)

// Overview is the first screen: what needs a person, what is known and what
// is not.
type Overview struct {
	Attention []Attention     `json:"attention" doc:"Most urgent first"`
	Coverage  CoverageSummary `json:"coverage"`
	Sensitive SensitiveCounts `json:"sensitive"`
	Unknown   []UnknownItem   `json:"unknown" doc:"What datactl could not see, and why it matters"`
}

// Attention is one thing a person should do next.
type Attention struct {
	Kind     string `json:"kind"`
	Severity string `json:"severity" enum:"critical,high,medium,low"`
	Title    string `json:"title"`
	Why      string `json:"why"`
	Action   string `json:"action" doc:"Label of the next step"`
	Link     string `json:"link" doc:"Console path of the next step"`
}

// AttentionSource lets another domain contribute attention items. It runs in a
// read-only transaction of the caller's tenant.
type AttentionSource func(ctx context.Context, tx db.Tx, p *authn.Principal) ([]Attention, error)

// CoverageSummary says how much of the known estate was inspected.
type CoverageSummary struct {
	Sources     int64            `json:"sources"`
	Active      int64            `json:"active_sources"`
	Objects     int64            `json:"objects_with_content"`
	ByState     map[string]int64 `json:"by_state"`
	Inspected   int64            `json:"inspected"`
	NotSeen     int64            `json:"not_seen" doc:"Objects whose content no one has seen, for any reason"`
	Stale       int64            `json:"stale"`
	OldestStale string           `json:"oldest_content,omitempty"`
}

// SensitiveCounts counts objects by most sensitive finding.
type SensitiveCounts struct {
	ByTier   map[string]int64 `json:"by_tier"`
	Unowned  int64            `json:"unowned"`
	Classes  []ClassCount     `json:"classes"`
	Findings int64            `json:"open_findings"`
}

// ClassCount counts objects that contain a class.
type ClassCount struct {
	Class   string `json:"class"`
	Tier    string `json:"tier"`
	Objects int64  `json:"objects"`
}

// UnknownItem groups objects that could not be inspected for one reason.
type UnknownItem struct {
	Reason  string `json:"reason"`
	Objects int64  `json:"objects"`
	Meaning string `json:"meaning"`
	Link    string `json:"link"`
}

var meanings = map[string]string{
	"denied":        "The credential may not read these. They could contain sensitive data.",
	"encrypted":     "These need a key datactl does not have. They could contain sensitive data.",
	"unsupported":   "datactl does not read this format yet.",
	"corrupt":       "The content claims a format it does not follow, so it was not read.",
	"failed":        "Reading failed. The next scan tries again.",
	"throttled":     "The source refused more requests. The next scan tries again.",
	"not_inspected": "Not inspected yet, or the source reads metadata only.",
	"partial":       "Part of these objects could not be read.",
	"masked":        "Columns are masked at the source, so they were not looked at. They could contain sensitive data.",
}

// classesShown is how many classes the first screen names.
const classesShown = 12

// findingCounts reads the findings of objects that are there once, and counts
// both the objects of each class and the findings that nobody has looked at.
func findingCounts(ctx context.Context, tx db.Tx, p *authn.Principal) ([]ClassCount, int64, error) {
	// The empty grouping is the row of all classes; it exists also when there
	// is nothing to count, and then carries zero.
	rows, err := tx.Query(ctx, `SELECT GROUPING(f.class_id) = 1, COALESCE(f.class_id, ''), COALESCE(max(f.tier), ''),
			count(DISTINCT f.object_id), count(*) FILTER (WHERE f.status = 'open')
		FROM findings f JOIN objects o ON o.id = f.object_id
		WHERE `+fmt.Sprintf(visible, "f")+` AND f.status IN ('open','confirmed') AND o.removed_at IS NULL
		GROUP BY GROUPING SETS ((f.class_id), ()) ORDER BY 1 DESC, 4 DESC, 2 LIMIT $4`, append(scopeArgs(p), classesShown+1)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	classes := []ClassCount{}
	var open int64
	for rows.Next() {
		var total bool
		var c ClassCount
		var n int64
		if err := rows.Scan(&total, &c.Class, &c.Tier, &c.Objects, &n); err != nil {
			return nil, 0, err
		}
		if total {
			open = n
			continue
		}
		classes = append(classes, c)
	}
	return classes, open, rows.Err()
}

// Overview computes the summary for the caller's scope.
func (s *Service) Overview(ctx context.Context, p *authn.Principal) (*Overview, error) {
	o := &Overview{Attention: []Attention{}, Coverage: CoverageSummary{ByState: map[string]int64{}}, Sensitive: SensitiveCounts{ByTier: map[string]int64{}, Classes: []ClassCount{}}, Unknown: []UnknownItem{}}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		args := scopeArgs(p)
		sourceVisible := "($1 OR s.id = ANY($2::uuid[]) OR s.site_id = ANY($3::uuid[]))"
		if err := tx.QueryRow(ctx, "SELECT count(*) FILTER (WHERE s.status <> 'retired'), count(*) FILTER (WHERE s.status = 'active') FROM sources s WHERE "+sourceVisible, args...).Scan(&o.Coverage.Sources, &o.Coverage.Active); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT o.content_state, o.max_tier,
			COALESCE(o.content_at IS NOT NULL AND (o.content_revision <> o.revision OR o.source_modified > o.content_at), false),
			o.max_tier IN ('confidential','restricted') AND `+inventory.Unowned("o")+`, count(*)
			FROM objects o WHERE `+fmt.Sprintf(visible, "o")+` AND o.removed_at IS NULL AND o.content_state <> 'not_applicable' GROUP BY 1,2,3,4`, args...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var state, tier string
			var stale, unowned bool
			var n int64
			if err := rows.Scan(&state, &tier, &stale, &unowned, &n); err != nil {
				rows.Close()
				return err
			}
			c := &o.Coverage
			c.Objects += n
			c.ByState[state] += n
			switch state {
			case "complete", "sampled", "empty", "partial", "masked":
				c.Inspected += n
			default:
				c.NotSeen += n
			}
			if stale {
				c.Stale += n
			}
			if tier != "" {
				o.Sensitive.ByTier[tier] += n
			}
			if unowned {
				o.Sensitive.Unowned += n
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, k := range []string{"denied", "encrypted", "failed", "throttled", "corrupt", "unsupported", "partial", "masked", "not_inspected"} {
			if n := o.Coverage.ByState[k]; n > 0 {
				o.Unknown = append(o.Unknown, UnknownItem{Reason: k, Objects: n, Meaning: meanings[k], Link: "/explore?inspection=" + k})
			}
		}
		classes, findings, err := findingCounts(ctx, tx, p)
		if err != nil {
			return err
		}
		o.Sensitive.Classes, o.Sensitive.Findings = classes, findings
		rows, err = tx.Query(ctx, "SELECT s.id::text, s.name, s.alert, s.alert_detail FROM sources s WHERE "+sourceVisible+" AND s.alert <> '' AND s.status <> 'retired' ORDER BY s.updated_at DESC LIMIT 20", args...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id, name, code, detail string
			if err := rows.Scan(&id, &name, &code, &detail); err != nil {
				rows.Close()
				return err
			}
			src, err := format("src", id)
			if err != nil {
				rows.Close()
				return err
			}
			at := Attention{Kind: "source." + code, Severity: "high", Link: "/sources/" + src, Action: "Open the source"}
			switch code {
			case "access_lost":
				at.Title, at.Why = name+" can no longer be read", "datactl keeps showing what it saw before. New sensitive data would go unnoticed until access returns."
			case "mass_disappearance":
				at.Title, at.Why = "Many objects vanished from "+name, "This can mean a deletion or a lost permission. datactl changed nothing and waits for a person."
			default:
				at.Title, at.Why = "The last scan of "+name+" failed", detail
			}
			o.Attention = append(o.Attention, at)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if o.Coverage.Sources == 0 && p.Access.CanSomewhere(authz.SourcesManage) {
			o.Attention = append(o.Attention, Attention{Kind: "start", Severity: "medium", Title: "Connect your first data source", Why: "Nothing is monitored yet. Start with a database or bucket you can read.", Action: "Add a source", Link: "/sources/new"})
		}
		if o.Sensitive.Unowned > 0 && p.Access.CanSomewhere(authz.OwnershipManage) {
			o.Attention = append(o.Attention, Attention{Kind: "ownership", Severity: "medium", Title: fmt.Sprintf("%d sensitive objects have no accepted owner", o.Sensitive.Unowned),
				Why: "Without an owner, nobody decides who should have access or answers for an incident.", Action: "Assign owners", Link: "/explore?unowned=true"})
		}
		for _, src := range s.Attention {
			more, err := src(ctx, tx, p)
			if err != nil {
				return err
			}
			o.Attention = append(o.Attention, more...)
		}
		rank := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}
		slices.SortStableFunc(o.Attention, func(a, b Attention) int { return rank[a.Severity] - rank[b.Severity] })
		return nil
	})
	return o, err
}
