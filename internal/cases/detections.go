package cases

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// Detection rules on observed activity. The activity package finds them; a case
// about one is closed by a person, because only a person can say whether use
// that happened was wanted.
const (
	RuleBulkRead       = "activity.bulk_read"
	RuleFirstAccess    = "activity.first_access"
	RuleNewNetwork     = "activity.new_network"
	RuleDormantAccess  = "activity.dormant_access"
	RuleOutsideWindow  = "activity.outside_window"
	RuleDenied         = "activity.denied"
	RuleMassSharing    = "activity.mass_sharing"
	RuleMassDelete     = "activity.mass_delete"
	RuleExceptionEnded = "activity.exception_ended"

	// ruleFeed is about datactl being unable to see activity. A look closes it.
	ruleFeed = "coverage.activity"
)

const activityPrefix = "activity."

func init() {
	decide := "A person decides what it was."
	rules = append(rules,
		Rule{ID: RuleBulkRead, Title: "Much more sensitive data was read than usual", What: "One identity read or exported more sensitive rows or bytes on a day than a fixed limit, or many times its own usual day.", Closes: decide, Severity: "medium or high"},
		Rule{ID: RuleFirstAccess, Title: "Sensitive data was used for the first time", What: "An identity with enough history used a sensitive object that it had not used before.", Closes: decide, Severity: "medium or high"},
		Rule{ID: RuleNewNetwork, Title: "Sensitive data was used from a new network", What: "An identity with enough history used sensitive data from a network it had not used before.", Closes: decide, Severity: "medium"},
		Rule{ID: RuleDormantAccess, Title: "Long unused access was used", What: "An identity used a sensitive object again after it had not used it for a long time.", Closes: decide, Severity: "medium"},
		Rule{ID: RuleOutsideWindow, Title: "A service worked outside its window", What: "A service identity used sensitive data outside every maintenance window set for it.", Closes: decide, Severity: "medium or high"},
		Rule{ID: RuleDenied, Title: "Many refused attempts", What: "One identity was refused many times within an hour.", Closes: decide, Severity: "medium"},
		Rule{ID: RuleMassSharing, Title: "Sharing or permissions changed many times", What: "One identity changed who may reach data many times within an hour.", Closes: decide, Severity: "high"},
		Rule{ID: RuleMassDelete, Title: "Many objects were deleted or overwritten", What: "One identity deleted or overwrote many objects or rows within an hour.", Closes: decide, Severity: "high"},
		Rule{ID: RuleExceptionEnded, Title: "Access was used after its approval ended", What: "An identity used an access after the approved exception for it had ended.", Closes: decide, Severity: "high"},
		Rule{ID: ruleFeed, Title: "datactl cannot see activity", What: "An activity feed cannot be read, is silent for longer than expected, or lost records.", Closes: "The feed is read again and nothing new was lost for a day.", Severity: "by sensitivity"},
	)
}

// Alert explains a detection: what was counted, what is normal, what would make
// it quiet and what nobody can say.
type Alert struct {
	Rule     string    `json:"rule"`
	Numbers  []Number  `json:"numbers"`
	Normal   string    `json:"normal" doc:"What is usual for this identity, or that there is not enough history to say"`
	Quiet    string    `json:"quiet" doc:"What would keep this rule quiet for this case"`
	Unknown  []string  `json:"unknown,omitempty"`
	Affected *Affected `json:"affected,omitempty"`
	At       time.Time `json:"at"`
}

// Number is one measured value.
type Number struct {
	Name  string `json:"name"`
	Value int64  `json:"value"`
	Unit  string `json:"unit,omitempty"`
}

// Affected keeps apart what could have been reached, what was seen being used
// and what is known to have left.
type Affected struct {
	Possible    *int `json:"possible_objects,omitempty" doc:"Sensitive objects the identity can read; absent when the permissions are not known"`
	Observed    int  `json:"observed_objects" doc:"Sensitive objects seen being used"`
	Transferred int  `json:"transferred_objects" doc:"Sensitive objects whose data is known to have left the source"`
}

// Detection is one thing the activity rules found.
type Detection struct {
	Rule, Key, Severity, Title, Summary string
	Source, Principal                   ids.UUID
	Facts                               Facts
}

// Detected opens a case for a detection, or adds it to the open case of the
// same rule, source and identity. It returns the case, or the zero ID when the
// rule is off.
func (s *Service) Detected(ctx context.Context, tx db.Tx, tenant ids.UUID, d Detection) (ids.UUID, error) {
	if !strings.HasPrefix(d.Rule, activityPrefix) {
		return ids.Nil, fmt.Errorf("%w: %s is not an activity rule", ErrInvalid, d.Rule)
	}
	// The same lock as an evaluation of the source, so that two looks do not
	// open the same case.
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('cases/' || $1, 0))", d.Source.String()); err != nil {
		return ids.Nil, err
	}
	set, err := s.settings(ctx, tx)
	if err != nil {
		return ids.Nil, err
	}
	cfg := set[d.Rule]
	x := signal{key: d.Key, rule: d.Rule, kind: "incident", severity: d.Severity, title: d.Title, summary: d.Summary, facts: d.Facts, target: "source", targetID: d.Source}
	if !d.Principal.IsNil() {
		x.target, x.targetID = "principal", d.Principal
	}
	if cfg.severity != "" {
		x.severity = cfg.severity
	}
	r := &Report{}
	if err := s.signal(ctx, tx, tenant, &look{s: s, tx: tx, source: d.Source}, x, cfg.enabled, r); err != nil {
		return ids.Nil, err
	}
	var id string
	err = tx.QueryRow(ctx, "SELECT id::text FROM cases WHERE signal_key = $1 ORDER BY opened_at DESC LIMIT 1", d.Key).Scan(&id)
	if db.IsNoRows(err) {
		return ids.Nil, nil
	}
	if err != nil {
		return ids.Nil, err
	}
	return ids.ParseUUID(id)
}

// Feeds that nobody read for this long are not watched, whatever their state
// says.
const (
	feedStale = time.Hour
	lossShown = 24 * time.Hour
)

// feeds finds activity feeds that show less than they should.
func (l *look) feeds(ctx context.Context) error {
	l.looked[ruleFeed] = true
	var status string
	var sensitive bool
	if err := l.tx.QueryRow(ctx, `SELECT s.status, EXISTS (SELECT 1 FROM objects o WHERE o.source_id = s.id AND o.removed_at IS NULL AND o.max_tier IN ('restricted','confidential')) FROM sources s WHERE s.id = $1`,
		l.source.String()).Scan(&status, &sensitive); err != nil || status != "active" {
		return err
	}
	now := l.s.now()
	rows, err := l.tx.Query(ctx, `SELECT f.name, f.state, f.state_code, f.state_detail, f.failures, f.checked_at, f.created_at, f.known_through,
		(SELECT string_agg(DISTINCT g.reason, ', ' ORDER BY g.reason) FROM activity_gaps g WHERE g.feed_id = f.id AND g.lost AND g.found_at > $2)
		FROM activity_feeds f WHERE f.source_id = $1 AND f.enabled ORDER BY f.name`, l.source.String(), now.Add(-lossShown))
	if err != nil {
		return err
	}
	defer rows.Close()
	var what []string
	f := Facts{}
	for rows.Next() {
		var name, state, code, detail string
		var failures int
		var checked, through *time.Time
		var created time.Time
		var lost *string
		if err := rows.Scan(&name, &state, &code, &detail, &failures, &checked, &created, &through, &lost); err != nil {
			return err
		}
		problem := ""
		switch {
		case state == "blind" && (failures > 1 || code != "unreachable"):
			problem = "cannot be read: " + detail
		case state == "quiet":
			problem = "is silent: " + detail
		case checked == nil && now.Sub(created) > feedStale || checked != nil && now.Sub(*checked) > feedStale:
			problem = "has not been looked at for over an hour"
		case lost != nil:
			problem = "lost records (" + *lost + ")"
		}
		if problem == "" {
			continue
		}
		known := "Nothing is known."
		if through != nil {
			known = "Known through " + through.UTC().Format(time.RFC3339) + "."
		}
		what = append(what, "The feed "+name+" "+strings.TrimSuffix(problem, ".")+". "+known)
		f.Examples = append(f.Examples, Example{Type: "activity_feed", Text: name + ": " + known})
	}
	if err := rows.Err(); err != nil || len(what) == 0 {
		return err
	}
	severity := "medium"
	if sensitive {
		severity = "high"
	}
	l.add(signal{key: ruleFeed + "/" + l.source.String(), rule: ruleFeed, kind: "coverage", severity: severity, target: "source", targetID: l.source, facts: f,
		title:   "Activity in " + l.name + " cannot be seen",
		summary: strings.Join(what, " ") + " An empty timeline for this time is not evidence that nothing happened."})
	return nil
}
