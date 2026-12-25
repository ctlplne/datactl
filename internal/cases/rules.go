package cases

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/inventory"
	"github.com/ctlplne/datactl/internal/jobs"
)

// The rules that find problems by themselves.
const (
	ruleEveryone = "exposure.everyone"
	ruleOutside  = "exposure.outside"
	ruleAgent    = "exposure.agent"
	ruleNew      = "access.new"
	ruleUnowned  = "ownership.missing"
	ruleCoverage = "coverage.lost"
	ruleChange   = "change.open"
	ruleBlocked  = "agent.blocked"
)

// Rule describes a detection rule.
type Rule struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	What     string `json:"what" doc:"When it opens a case"`
	Closes   string `json:"closes" doc:"What closes the case"`
	Severity string `json:"severity" enum:"critical,high,medium,low" doc:"The usual severity, or the one you fixed"`
	Note     string `json:"severity_note,omitempty" doc:"When the rule chooses another severity than the usual one. Empty when you fixed it"`
	Enabled  bool   `json:"enabled"`
	Fixed    bool   `json:"severity_fixed" doc:"Somebody has set the severity"`
}

var rules = []Rule{
	{ID: ruleEveryone, Title: "Everybody can read sensitive data", What: "Confidential or restricted data can be read by everybody at the source, or by anybody on the network.", Closes: "A fresh look shows that nobody unnamed can read it any more.", Severity: "medium", Note: "Medium; high when restricted data can be read, critical when anybody without signing in can read it."},
	{ID: ruleOutside, Title: "Somebody outside can read sensitive data", What: "An account, role or group of another organisation can read confidential or restricted data at the source.", Closes: "A fresh look shows that they cannot read it any more.", Severity: "medium", Note: "Medium; high when restricted data can be read."},
	{ID: ruleAgent, Title: "An AI agent can read restricted data", What: "An account that belongs to an AI agent can read restricted data directly at the source, past the gateway.", Closes: "A fresh look shows that the agent cannot read it any more.", Severity: "high"},
	{ID: ruleNew, Title: "More people can read restricted data", What: "Permissions that appeared since the last look give identities access to restricted data they did not have before.", Closes: "A person decides that it was intended, or the access is taken away.", Severity: "medium"},
	{ID: ruleUnowned, Title: "Sensitive data has no owner", What: "Nobody has accepted responsibility for sensitive data in a source.", Closes: "Somebody accepts it.", Severity: "medium"},
	{ID: ruleCoverage, Title: "datactl can no longer see a source", What: "A source cannot be read, many of its objects vanished at once, or it was not looked at for a long time.", Closes: "The source is read again.", Severity: "medium", Note: "Medium; higher when the source holds more sensitive data."},
	{ID: ruleChange, Title: "A change did not end as planned", What: "A change at a provider is partial, failed or could not be confirmed.", Closes: "The change is taken back, or a person accepts what is left.", Severity: "high", Note: "High when the change failed; medium when it only could not be confirmed."},
	{ID: ruleBlocked, Title: "An agent keeps trying something that is blocked", What: "The gateway blocked the same agent for the same reason at least 10 times within an hour.", Closes: "A person decides what it was.", Severity: "medium"},
}

const (
	blockedTimes  = 10
	blockedWithin = time.Hour
	newMost       = 20000 // permissions of one look that are examined for new access
)

type setting struct {
	enabled  bool
	severity string
}

func (s *Service) settings(ctx context.Context, tx db.Tx) (map[string]setting, error) {
	out := map[string]setting{}
	for _, r := range rules {
		out[r.ID] = setting{enabled: true}
	}
	rows, err := tx.Query(ctx, "SELECT rule, enabled, severity FROM case_rules")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var x setting
		if err := rows.Scan(&id, &x.enabled, &x.severity); err != nil {
			return nil, err
		}
		out[id] = x
	}
	return out, rows.Err()
}

// Rules lists the detection rules with their settings.
func (s *Service) Rules(ctx context.Context, p *authn.Principal) ([]Rule, error) {
	out := slices.Clone(rules)
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		set, err := s.settings(ctx, tx)
		if err != nil {
			return err
		}
		for i := range out {
			x := set[out[i].ID]
			out[i].Enabled = x.enabled
			if x.severity != "" {
				out[i].Severity, out[i].Fixed, out[i].Note = x.severity, true, ""
			}
		}
		return nil
	})
	return out, err
}

// SetRule turns a rule on or off, or fixes its severity. Turning one off
// leaves its open cases open.
func (s *Service) SetRule(ctx context.Context, p *authn.Principal, id string, enabled bool, severity string) ([]Rule, error) {
	if !slices.ContainsFunc(rules, func(r Rule) bool { return r.ID == id }) {
		return nil, ErrNotFound
	}
	if severity != "" && !slices.Contains(Severities, severity) {
		return nil, fmt.Errorf("%w: unknown severity", ErrInvalid)
	}
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if !p.Access.Can(authz.CasesManage) {
			return ErrForbidden
		}
		if _, err := tx.Exec(ctx, `INSERT INTO case_rules (tenant_id, rule, enabled, severity, updated_by, updated_at) VALUES ($1,$2,$3,$4,$5,$6)
			ON CONFLICT (tenant_id, rule) DO UPDATE SET enabled = EXCLUDED.enabled, severity = EXCLUDED.severity, updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at`,
			p.Tenant.String(), id, enabled, severity, p.ID.String(), s.now()); err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "case_rule.set", Outcome: audit.Success, Target: audit.Target{Type: "case_rule", ID: id}, Detail: map[string]any{"enabled": enabled, "severity": severity}})
	})
	if err != nil {
		return nil, err
	}
	return s.Rules(ctx, p)
}

// Handle is the job behind JobEvaluate.
func (s *Service) Handle(ctx context.Context, j *jobs.Job) (any, error) {
	var p payload
	if err := json.Unmarshal(j.Payload, &p); err != nil {
		return nil, jobs.Permanent(err)
	}
	source, err := ids.Parse("src", p.Source)
	if err != nil {
		return nil, jobs.Permanent(err)
	}
	if p.Fresh {
		if _, err := s.Exec.CollectAccess(ctx, j.Tenant, source); err != nil {
			why := "the source could not be read"
			var c *jobs.Coded
			if errors.As(err, &c) {
				why = c.Text
			} else if errors.Is(err, connector.ErrIncomplete) {
				why = "the source could only be read in part"
			}
			if !j.Last() && !jobs.IsPermanent(err) {
				return nil, &jobs.Coded{Code: "source_error", Text: why}
			}
			return nil, s.cannotCheck(ctx, j.Tenant, source, why)
		}
	}
	return s.Evaluate(ctx, j.Tenant, source)
}

// cannotCheck tells the people who wait for a confirmation that there is none.
func (s *Service) cannotCheck(ctx context.Context, tenant, source ids.UUID, why string) error {
	return s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		list, err := people(ctx, tx, "SELECT id::text FROM cases WHERE source_id = $1 AND state = 'fixed' ORDER BY id LIMIT 500", source.String())
		if err != nil {
			return err
		}
		for _, id := range list {
			c, err := lock(ctx, tx, "c.id = $1", id.String())
			if err != nil {
				return err
			}
			if err := s.event(ctx, tx, tenant, c.id, ids.Nil, "not_checked", "Nobody can say yet whether it is fixed: "+why+".", nil); err != nil {
				return err
			}
			if err := s.informHolder(ctx, tx, tenant, c, "unchecked", "The fix could not be confirmed, because "+why+". The case stays open."); err != nil {
				return err
			}
		}
		return nil
	})
}

// Report says what an evaluation did.
type Report struct {
	Signals int `json:"signals"`
	Opened  int `json:"opened"`
	Back    int `json:"back"`
	Solved  int `json:"solved"`
}

// Evaluate runs the rules on what is known about a source and settles its
// cases.
func (s *Service) Evaluate(ctx context.Context, tenant, source ids.UUID) (*Report, error) {
	r := &Report{}
	err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		*r = Report{}
		// One evaluation per source at a time. Two would open the same case.
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('cases/' || $1, 0))", source.String()); err != nil {
			return err
		}
		l := &look{s: s, tx: tx, source: source, looked: map[string]bool{}, wanted: map[string]int{}}
		if err := l.run(ctx); err != nil {
			return err
		}
		return s.settle(ctx, tx, tenant, l, r)
	})
	return r, err
}

// look is one evaluation of a source.
type look struct {
	s        *Service
	tx       db.Tx
	source   ids.UUID
	name     string
	accessAt *time.Time // when the permissions were last read completely
	graph    *access.Graph
	approved *access.Approvals
	signals  []signal
	looked   map[string]bool // rules whose silence means that a problem is gone
	wanted   map[string]int  // by signal key: accesses left out because somebody approved them
}

func (l *look) add(x signal) { l.signals = append(l.signals, x) }

func (l *look) run(ctx context.Context) error {
	var status, kind string
	err := l.tx.QueryRow(ctx, "SELECT name, status, kind, access_at FROM sources WHERE id = $1", l.source.String()).Scan(&l.name, &status, &kind, &l.accessAt)
	if db.IsNoRows(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if status == "retired" {
		// Nothing is watched there any more, which is not the same as solved.
		return nil
	}
	if l.accessAt != nil {
		if l.graph, err = access.LoadGraph(ctx, l.tx, l.source, time.Time{}); err != nil {
			return err
		}
		if l.approved, err = access.LoadApprovals(ctx, l.tx, l.source, l.s.now()); err != nil {
			return err
		}
		for _, f := range []func(context.Context) error{l.everyone, l.outside, l.agents, l.newAccess} {
			if err := f(ctx); err != nil {
				return err
			}
		}
	}
	for _, f := range []func(context.Context) error{l.unowned, l.coverage, l.changes, l.feeds} {
		if err := f(ctx); err != nil {
			return err
		}
	}
	return nil
}

func things(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

func (l *look) factsOf(sum *access.Sum, account ids.UUID) Facts {
	f := Facts{Principal: ids.Format("prn", account), Objects: sum.Restricted + sum.Confidential, Restricted: sum.Restricted, AtLeast: !sum.Complete}
	for _, e := range sum.Examples {
		f.Examples = append(f.Examples, Example{"object", e.Object, e.Path + " (" + e.Tier + "): " + e.Summary})
	}
	return f
}

// everyone finds sensitive data that people nobody listed can read.
func (l *look) everyone(ctx context.Context) error {
	l.looked[ruleEveryone] = true
	for _, p := range l.graph.Principals(func(p *access.Principal) bool { return p.Broad() }) {
		sum, err := access.SumOf(ctx, l.tx, l.graph, p.ID, "read", l.approved)
		if err != nil {
			return err
		}
		n := sum.Restricted + sum.Confidential
		if n == 0 || sum.Own == 0 {
			// What another such principal passes on is told once, under its name.
			l.wanted[ruleEveryone+"/"+l.source.String()+"/"+p.ID.String()] = sum.Approved
			continue
		}
		who, severity := "Everybody at "+l.name, "medium"
		if sum.Restricted > 0 {
			severity = "high"
		}
		if p.Kind == "anonymous" {
			who, severity = "Anybody, without signing in,", "high"
			if sum.Restricted > 0 {
				severity = "critical"
			}
		}
		l.add(signal{key: ruleEveryone + "/" + l.source.String() + "/" + p.ID.String(), rule: ruleEveryone, kind: "exposure", severity: severity, target: "source", targetID: l.source, facts: l.factsOf(sum, p.ID),
			title:   who + " can read " + things(n, "sensitive object") + " in " + l.name,
			summary: fmt.Sprintf("%d restricted and %d confidential objects can be read through %s. Look at the ways that lead there and end those that nobody needs.", sum.Restricted, sum.Confidential, p.Name)})
	}
	return nil
}

// outside finds accounts, roles and groups of other organisations that can
// read sensitive data for a reason of their own, not because everybody can.
func (l *look) outside(ctx context.Context) error {
	l.looked[ruleOutside] = true
	for _, p := range l.graph.Principals(func(p *access.Principal) bool { return p.Outside() && p.Actor() && !p.Broad() }) {
		sum, err := access.SumOf(ctx, l.tx, l.graph, p.ID, "read", l.approved)
		if err != nil {
			return err
		}
		n := sum.Restricted + sum.Confidential
		if n == 0 || sum.Own == 0 {
			l.wanted[ruleOutside+"/"+l.source.String()+"/"+p.ID.String()] = sum.Approved
			continue
		}
		severity := "medium"
		if sum.Restricted > 0 {
			severity = "high"
		}
		who := "It belongs to another organisation"
		if p.Opaque() {
			who += ", and the source does not say who uses it"
		}
		l.add(signal{key: ruleOutside + "/" + l.source.String() + "/" + p.ID.String(), rule: ruleOutside, kind: "exposure", severity: severity, target: "source", targetID: l.source, facts: l.factsOf(sum, p.ID),
			title:   "Somebody outside can read " + things(n, "sensitive object") + " in " + l.name,
			summary: fmt.Sprintf("%s can read %d restricted and %d confidential objects. %s. If that is agreed, have somebody responsible approve it; otherwise end it.", p.Name, sum.Restricted, sum.Confidential, who)})
	}
	return nil
}

// agents finds AI agents that can read restricted data at the source itself,
// where no gateway sees them.
func (l *look) agents(ctx context.Context) error {
	l.looked[ruleAgent] = true
	names := map[ids.UUID]string{}
	rows, err := l.tx.Query(ctx, "SELECT p.id::text, i.name FROM principals p JOIN identities i ON i.id = p.identity_id WHERE p.source_id = $1 AND p.ended_at IS NULL AND i.kind = 'agent'", l.source.String())
	if err != nil {
		return err
	}
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			rows.Close()
			return err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			rows.Close()
			return err
		}
		names[u] = name
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, p := range l.graph.Principals(func(p *access.Principal) bool { return p.Kind == "agent" || names[p.ID] != "" }) {
		sum, err := access.SumOf(ctx, l.tx, l.graph, p.ID, "read", l.approved)
		if err != nil {
			return err
		}
		if sum.Restricted == 0 {
			l.wanted[ruleAgent+"/"+l.source.String()+"/"+p.ID.String()] = sum.Approved
			continue
		}
		name := names[p.ID]
		if name == "" {
			name = p.Name
		}
		l.add(signal{key: ruleAgent + "/" + l.source.String() + "/" + p.ID.String(), rule: ruleAgent, kind: "exposure", severity: "high", target: "source", targetID: l.source, facts: l.factsOf(sum, p.ID),
			title:   "The agent " + name + " can read " + things(sum.Restricted, "restricted object") + " in " + l.name,
			summary: "It signs in as " + p.Name + " and reads the source directly, so no policy at the gateway applies. End the ways it does not need. If it needs one, have somebody responsible approve that access."})
	}
	return nil
}

// newAccess compares the present permissions with themselves without those
// that appeared in the last look. What would be missing is new.
func (l *look) newAccess(ctx context.Context) error {
	var first bool
	if err := l.tx.QueryRow(ctx, "SELECT NOT EXISTS (SELECT 1 FROM principals WHERE source_id = $1 AND first_seen_at < $2)", l.source.String(), *l.accessAt).Scan(&first); err != nil || first {
		return err
	}
	var rm access.Removal
	for _, x := range []struct {
		table string
		to    *[]ids.UUID
	}{{"memberships", &rm.Memberships}, {"grants", &rm.Grants}} {
		// What datactl itself put back was approved by a person.
		list, err := people(ctx, l.tx, "SELECT f.id::text FROM "+x.table+` f WHERE f.source_id = $1 AND f.first_seen_at = $2 AND f.ended_at IS NULL
			AND NOT EXISTS (SELECT 1 FROM change_items i JOIN changes c ON c.id = i.change_id WHERE c.source_id = $1 AND c.kind = 'restore_access' AND i.state = 'done' AND md5(i.ref) = md5(f.change_ref) AND i.ref = f.change_ref AND i.finished_at > $2 - interval '1 day')
			ORDER BY f.id LIMIT $3`, l.source.String(), *l.accessAt, newMost)
		if err != nil {
			return err
		}
		*x.to = list
	}
	if len(rm.Memberships)+len(rm.Grants) == 0 {
		return nil
	}
	im, err := access.ImpactOf(ctx, l.tx, l.graph, "read", rm)
	if err != nil {
		return err
	}
	ok, err := l.intended(ctx, im)
	if err != nil {
		return err
	}
	who, what := map[string]string{}, map[string]string{}
	f := Facts{AtLeast: !im.Complete || im.Total > len(im.Losses) || len(rm.Memberships) == newMost || len(rm.Grants) == newMost}
	for _, x := range im.Losses {
		if x.Tier != "restricted" || x.After == access.Allowed || ok[x.Principal.ID+x.Object] { // it had the access before, or somebody wants it
			continue
		}
		who[x.Principal.ID], what[x.Object] = x.Principal.Name, x.Path
		if len(f.Examples) < 10 {
			f.Examples = append(f.Examples, Example{"object", x.Object, x.Principal.Name + " on " + x.Path})
		}
	}
	if len(who) == 0 {
		return nil
	}
	f.Identities, f.Objects, f.Restricted = len(who), len(what), len(what)
	can := " can now read "
	subject := fmt.Sprintf("%d identities", len(who))
	if len(who) == 1 {
		for _, n := range who {
			subject = n
		}
	}
	l.add(signal{key: fmt.Sprintf("%s/%s/%d", ruleNew, l.source, l.accessAt.UnixMicro()), rule: ruleNew, kind: "access_change", severity: "medium", target: "source", targetID: l.source, facts: f,
		title:   subject + can + things(len(what), "restricted object") + " in " + l.name,
		summary: "Permissions that were added since the last look make this possible. Decide whether it was intended."})
	return nil
}

// intended finds the new accesses that somebody responsible has approved.
func (l *look) intended(ctx context.Context, im *access.Impact) (map[string]bool, error) {
	out := map[string]bool{}
	var objects []ids.UUID
	for _, x := range im.Losses {
		o, err := ids.Parse("obj", x.Object)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(objects, o) {
			objects = append(objects, o)
		}
	}
	evs, err := access.Evaluators(ctx, l.tx, l.graph, objects, "read", time.Time{})
	if err != nil {
		return nil, err
	}
	for _, x := range im.Losses {
		o, err := ids.Parse("obj", x.Object)
		if err != nil {
			return nil, err
		}
		who, err := ids.Parse("prn", x.Principal.ID)
		if err != nil {
			return nil, err
		}
		if ev := evs[o]; ev != nil && l.approved.Of(who, ev.Object(), "read") != nil {
			out[x.Principal.ID+x.Object] = true
		}
	}
	return out, nil
}

func (l *look) unowned(ctx context.Context) error {
	l.looked[ruleUnowned] = true
	var restricted, sensitive int
	if err := l.tx.QueryRow(ctx, "SELECT count(*) FILTER (WHERE o.max_tier = 'restricted'), count(*) FROM objects o WHERE o.source_id = $1 AND o.removed_at IS NULL AND o.max_tier IN ('restricted','confidential') AND "+inventory.Unowned("o"), l.source.String()).
		Scan(&restricted, &sensitive); err != nil || sensitive == 0 {
		return err
	}
	severity := "low"
	if restricted > 0 {
		severity = "medium"
	}
	l.add(signal{key: ruleUnowned + "/" + l.source.String(), rule: ruleUnowned, kind: "ownership", severity: severity, target: "source", targetID: l.source, facts: Facts{Objects: sensitive, Restricted: restricted},
		title:   things(sensitive, "sensitive object") + " in " + l.name + " have no owner",
		summary: "Without an owner nobody decides who should have access, and nobody answers for an incident. Ask somebody to accept it."})
	return nil
}

var intervals = map[string]time.Duration{"hourly": time.Hour, "daily": 24 * time.Hour, "weekly": 7 * 24 * time.Hour, "monthly": 31 * 24 * time.Hour}

func (l *look) coverage(ctx context.Context) error {
	l.looked[ruleCoverage] = true
	var status, alert, detail, schedule string
	var last *time.Time
	var sensitive bool
	if err := l.tx.QueryRow(ctx, `SELECT s.status, s.alert, s.alert_detail, s.schedule, (SELECT max(c.finished_at) FROM scans c WHERE c.source_id = s.id AND c.status IN ('succeeded','partial')),
		EXISTS (SELECT 1 FROM objects o WHERE o.source_id = s.id AND o.removed_at IS NULL AND o.max_tier IN ('restricted','confidential')) FROM sources s WHERE s.id = $1`, l.source.String()).
		Scan(&status, &alert, &detail, &schedule, &last, &sensitive); err != nil {
		return err
	}
	if status != "active" {
		return nil
	}
	title := map[string]string{"access_lost": l.name + " can no longer be read", "mass_disappearance": "Many objects vanished from " + l.name, "scan_failed": "The last scan of " + l.name + " failed"}[alert]
	why := map[string]string{"access_lost": "datactl keeps showing what it saw before. New sensitive data would go unnoticed until access returns."}[alert]
	if why == "" {
		why = detail
	}
	if every := intervals[schedule]; alert == "" && every > 0 && last != nil && l.s.now().Sub(*last) > 3*every {
		title, why = l.name+" was not looked at since "+last.Format("2 January 2006"), "It should be read "+schedule+". What changed since then is not known."
	}
	if title == "" {
		return nil
	}
	severity := "medium"
	if sensitive {
		severity = "high"
	}
	l.add(signal{key: ruleCoverage + "/" + l.source.String(), rule: ruleCoverage, kind: "coverage", severity: severity, target: "source", targetID: l.source, title: title, summary: why})
	return nil
}

func (l *look) changes(ctx context.Context) error {
	l.looked[ruleChange] = true
	rows, err := l.tx.Query(ctx, "SELECT id::text, title, state, outcome FROM changes WHERE source_id = $1 AND closed_at IS NULL AND state IN ('partial','unverified','failed') ORDER BY id LIMIT 200", l.source.String())
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, title, state, outcome string
		if err := rows.Scan(&id, &title, &state, &outcome); err != nil {
			return err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return err
		}
		severity := "high"
		if state == "failed" {
			severity = "medium"
		}
		l.add(signal{key: ruleChange + "/" + id, rule: ruleChange, kind: "change", severity: severity, target: "source", targetID: l.source, title: "A change is " + state + ": " + title, summary: outcome,
			facts: Facts{Examples: []Example{{"change", ids.Format("chg", u), title}}}})
	}
	return rows.Err()
}

// settle compares what the rules see with the cases that exist.
func (s *Service) settle(ctx context.Context, tx db.Tx, tenant ids.UUID, l *look, r *Report) error {
	set, err := s.settings(ctx, tx)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, x := range l.signals {
		cfg := set[x.rule]
		seen[x.key] = true
		if cfg.severity != "" {
			x.severity = cfg.severity
		}
		r.Signals++
		if err := s.signal(ctx, tx, tenant, l, x, cfg.enabled, r); err != nil {
			return err
		}
	}
	rows, err := tx.Query(ctx, "SELECT id::text, rule, signal_key, goal FROM cases WHERE source_id = $1 AND closed_at IS NULL AND (rule <> '' OR goal IS NOT NULL) ORDER BY id", l.source.String())
	if err != nil {
		return err
	}
	type open struct {
		id, rule, key string
		goal          *Goal
	}
	var list []open
	for rows.Next() {
		var o open
		var goal []byte
		if err := rows.Scan(&o.id, &o.rule, &o.key, &goal); err != nil {
			rows.Close()
			return err
		}
		if len(goal) > 0 {
			o.goal = &Goal{}
			if err := json.Unmarshal(goal, o.goal); err != nil {
				rows.Close()
				return err
			}
		}
		list = append(list, o)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, o := range list {
		there := false
		switch {
		case o.goal != nil:
			if l.accessAt == nil {
				continue
			}
			if there, err = s.goalOpen(ctx, tx, *o.goal); err != nil {
				return err
			}
		case !l.looked[o.rule] || seen[o.key]:
			continue // signals were handled above
		}
		c, err := lock(ctx, tx, "c.id = $1", o.id)
		if err != nil {
			return err
		}
		if there {
			err = s.stillThere(ctx, tx, tenant, l, c)
		} else {
			r.Solved++
			err = s.solved(ctx, tx, tenant, c, l.wanted[o.key])
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// signal opens a case for a problem, or brings an earlier one up to date.
func (s *Service) signal(ctx context.Context, tx db.Tx, tenant ids.UUID, l *look, x signal, enabled bool, r *Report) error {
	where, args := "c.signal_key = $1", []any{x.key}
	event := x.rule == ruleNew || x.rule == ruleBlocked || strings.HasPrefix(x.rule, activityPrefix)
	if event {
		// Looking at the same facts twice reports nothing new, even when a person
		// has closed the case in between.
		var known bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM cases WHERE signal_key = $1)", x.key).Scan(&known); err != nil || known {
			return err
		}
		// More of the same joins a case that nobody has finished yet.
		where, args = "c.rule = $1 AND c.source_id IS NOT DISTINCT FROM $2::uuid AND c.target_id IS NOT DISTINCT FROM $3::uuid AND c.closed_at IS NULL", []any{x.rule, text(l.source), text(x.targetID)}
	}
	c, err := lock(ctx, tx, where, args...)
	if errors.Is(err, ErrNotFound) {
		if !enabled {
			return nil
		}
		r.Opened++
		c, err = s.open(ctx, tx, tenant, opening{kind: x.kind, severity: x.severity, title: x.title, summary: x.summary, source: l.source, target: x.target, targetID: x.targetID, rule: x.rule, key: x.key, facts: x.facts})
		if err != nil {
			return err
		}
		return audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.System, Action: "case.open", Outcome: audit.Success, Target: target(c.id), Detail: map[string]any{"rule": x.rule, "severity": x.severity}})
	}
	if err != nil {
		return err
	}
	facts, err := json.Marshal(x.facts)
	if err != nil {
		return err
	}
	now := s.now()
	// What people were told has changed. Say so, better or worse.
	if c.closedAt == nil && !event && c.title != x.title {
		if err := s.event(ctx, tx, tenant, c.id, ids.Nil, "changed", x.title, nil); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, "UPDATE cases SET title = $1, summary = $2, facts = $3, last_seen_at = $4, checked_at = $4, present = true, signal_key = $5 WHERE id = $6", clip(x.title, 290), clip(x.summary, 4000), facts, now, x.key, c.id.String()); err != nil {
		return err
	}
	switch {
	case c.closedAt != nil:
		if !enabled {
			return nil
		}
		r.Back++
		return s.back(ctx, tx, tenant, c, "back", "The problem is back.")
	case event:
		if slices.Index(Severities, x.severity) < slices.Index(Severities, c.severity) {
			if _, err := tx.Exec(ctx, "UPDATE cases SET severity = $1 WHERE id = $2", x.severity, c.id.String()); err != nil {
				return err
			}
		}
		return s.event(ctx, tx, tenant, c.id, ids.Nil, "more", x.title, nil)
	}
	// It got worse.
	if slices.Index(Severities, x.severity) < slices.Index(Severities, c.severity) {
		if _, err := tx.Exec(ctx, "UPDATE cases SET severity = $1 WHERE id = $2", x.severity, c.id.String()); err != nil {
			return err
		}
		if err := s.event(ctx, tx, tenant, c.id, ids.Nil, "worse", "Now "+x.severity+" instead of "+c.severity+". "+x.title, nil); err != nil {
			return err
		}
		c.severity = x.severity
		if err := s.informHolder(ctx, tx, tenant, c, "worse/"+x.severity, "It got worse and is now "+x.severity+"."); err != nil {
			return err
		}
	}
	return s.stillThere(ctx, tx, tenant, l, c)
}

// stillThere answers a claimed fix with what the look showed.
func (s *Service) stillThere(ctx context.Context, tx db.Tx, tenant ids.UUID, l *look, c *row) error {
	now := s.now()
	if _, err := tx.Exec(ctx, "UPDATE cases SET last_seen_at = $1, checked_at = $1, present = true WHERE id = $2", now, c.id.String()); err != nil {
		return err
	}
	if c.state != "fixed" || c.fixedAt == nil {
		return nil
	}
	if (c.goal != nil || strings.HasPrefix(c.rule, "exposure.")) && (l.accessAt == nil || !l.accessAt.After(*c.fixedAt)) {
		return nil // these permissions are older than the fix
	}
	if _, err := tx.Exec(ctx, "UPDATE cases SET state = 'taken', next_at = $1, fixed_by = NULL, fixed_at = NULL WHERE id = $2", s.nextReminder(c, now), c.id.String()); err != nil {
		return err
	}
	c.state = "taken"
	if err := s.event(ctx, tx, tenant, c.id, ids.Nil, "still_there", "A fresh look shows that the problem is still there.", nil); err != nil {
		return err
	}
	return s.informHolder(ctx, tx, tenant, c, fmt.Sprintf("still/%d", now.Unix()), "It was reported as fixed, and a fresh look shows that it is still there.")
}

// solved closes a case because a look at the facts shows that the problem is
// gone. Nothing else does that.
func (s *Service) solved(ctx context.Context, tx db.Tx, tenant ids.UUID, c *row, wanted int) error {
	now := s.now()
	if _, err := tx.Exec(ctx, "UPDATE cases SET state = 'verified', present = false, checked_at = $1, closed_at = $1, next_at = NULL, answer_by = NULL, exception_until = NULL WHERE id = $2", now, c.id.String()); err != nil {
		return err
	}
	why := "A fresh look shows that the problem is gone."
	if wanted > 0 {
		why = "A fresh look finds nothing that nobody wants. " + many(wanted, "access that remains was approved.", "accesses that remain were approved.")
	}
	if err := s.event(ctx, tx, tenant, c.id, ids.Nil, "verified", why, nil); err != nil {
		return err
	}
	if err := s.informHolder(ctx, tx, tenant, c, fmt.Sprintf("r%d/verified", c.round), why+" The case is closed."); err != nil {
		return err
	}
	if err := s.tellRooms(ctx, tx, tenant, c, "resolve", fmt.Sprintf("r%d/closed", c.round), "A fresh look shows that the problem is gone."); err != nil {
		return err
	}
	return audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.System, Action: "case.verified", Outcome: audit.Success, Target: target(c.id)})
}

// back opens a closed or accepted case again and starts its plan from the
// beginning.
func (s *Service) back(ctx context.Context, tx db.Tx, tenant ids.UUID, c *row, name, why string) error {
	now := s.now()
	plan, err := s.planFor(ctx, tx, c.severity)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(plan)
	if err != nil {
		return err
	}
	c.plan, c.step, c.state, c.closedAt = plan, -1, "open", nil
	c.round++
	if _, err := tx.Exec(ctx, `UPDATE cases SET state = 'open', reopened = $1, step = -1, plan = $2, fix_by = $3, present = true, closed_at = NULL, closed_by = NULL, close_note = '', taken_by = NULL, taken_at = NULL, fixed_by = NULL, fixed_at = NULL,
		exception_until = NULL, exception_reason = '', exception_asked = NULL, exception_by = NULL WHERE id = $4`, c.round, raw, plan.after(now, time.Duration(plan.Hours)*time.Hour), c.id.String()); err != nil {
		return err
	}
	if err := s.event(ctx, tx, tenant, c.id, ids.Nil, name, why, nil); err != nil {
		return err
	}
	if err := audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.System, Action: "case.reopen", Outcome: audit.Success, Reason: name, Target: target(c.id)}); err != nil {
		return err
	}
	return s.escalate(ctx, tx, tenant, c)
}

// goalOpen tells whether an access that should end still exists.
func (s *Service) goalOpen(ctx context.Context, tx db.Tx, g Goal) (bool, error) {
	object, err := ids.Parse("obj", g.Object)
	if err != nil {
		return false, err
	}
	who, err := ids.Parse("prn", g.Principal)
	if err != nil {
		return false, err
	}
	ev, err := access.LoadEvaluator(ctx, tx, object, g.Action, time.Time{})
	if errors.Is(err, access.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// What could not be read again is not shown to be gone.
	if _, unread := ev.Unconfirmed(); unread {
		return true, nil
	}
	st := ev.StateOf(who)
	return st == access.Allowed || st == access.Limited || st == access.Possible, nil
}

// blocked finds agents that keep running into the same refusal.
func (s *Service) blocked(ctx context.Context, tx db.Tx, tenant ids.UUID, r *Report) error {
	now := s.now()
	rows, err := tx.Query(ctx, `SELECT d.subject_id, d.code, count(*), max(d.at) FROM decisions d
		WHERE d.at > $1 AND d.outcome = 'deny' AND d.mode = 'enforce' GROUP BY d.subject_id, d.code HAVING count(*) >= $2 ORDER BY 3 DESC LIMIT 50`, now.Add(-blockedWithin), blockedTimes)
	if err != nil {
		return err
	}
	type hit struct {
		subject, code, name string
		n                   int
		last                time.Time
	}
	var list []hit
	for rows.Next() {
		var h hit
		if err := rows.Scan(&h.subject, &h.code, &h.n, &h.last); err != nil {
			rows.Close()
			return err
		}
		list = append(list, h)
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(list) == 0 {
		return err
	}
	set, err := s.settings(ctx, tx)
	if err != nil {
		return err
	}
	for _, h := range list {
		u, err := ids.Parse("svc", h.subject)
		if err != nil {
			continue // people are coached, not reported
		}
		if err := tx.QueryRow(ctx, "SELECT name FROM service_identities WHERE id = $1", u.String()).Scan(&h.name); err != nil && !db.IsNoRows(err) {
			return err
		}
		// The same burst is one signal, however often this runs.
		key := fmt.Sprintf("%s/%s/%s/%d", ruleBlocked, h.subject, h.code, h.last.Truncate(blockedWithin).Unix())
		var known bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM cases WHERE rule = $1 AND target_id = $2 AND (closed_at IS NULL AND last_seen_at > $3 OR closed_at > $3))`, ruleBlocked, u.String(), now.Add(-blockedWithin)).Scan(&known); err != nil {
			return err
		}
		if known {
			continue
		}
		x := signal{key: key, rule: ruleBlocked, kind: "blocked", severity: "medium", target: "agent", targetID: u,
			title:   fmt.Sprintf("The agent %s was blocked %d times within an hour", h.name, h.n),
			summary: "The reason was always " + strings.ReplaceAll(h.code, "_", " ") + ". It can be a mistake in the agent, a missing permission, or somebody trying to get data out."}
		if v := set[ruleBlocked].severity; v != "" {
			x.severity = v
		}
		if err := s.signal(ctx, tx, tenant, &look{s: s, tx: tx}, x, set[ruleBlocked].enabled, r); err != nil {
			return err
		}
	}
	return nil
}
