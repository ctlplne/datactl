package activity

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/cases"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// Detection looks at each event once, in the order of its time, against small
// aggregates of what each identity did before. A rule that has too little
// history says nothing.

const (
	detectBatch = 2000
	// alertWindow keeps the import of old logs from raising alerts about last
	// year. Older events still build the history.
	alertWindow = 14 * 24 * time.Hour
)

// seenEvent is a stored event as detection reads it.
type seenEvent struct {
	id           ids.UUID
	at           time.Time
	quiet        bool
	principal    ids.UUID
	principalRef string
	object       ids.UUID
	objectRef    string
	action       string
	outcome      string
	volume       int64
	unit         string
	address      string
	transferred  bool

	tier    string
	name    string
	service bool
}

// actor names one identity of a source in the aggregates.
func (e *seenEvent) actor() string {
	if !e.principal.IsNil() {
		return e.principal.String()
	}
	if e.principalRef != "" {
		return "ref:" + e.principalRef
	}
	return ""
}

func (e *seenEvent) sensitive() bool { return e.tier == "restricted" || e.tier == "confidential" }

func (e *seenEvent) who() string { return firstOf(e.name, e.principalRef, "An unknown identity") }

// network is the neighbourhood of an address: a /24 or a /48.
func network(address string) string {
	a, err := netip.ParseAddr(address)
	if err != nil {
		return ""
	}
	a = a.Unmap()
	bits := 48
	if a.Is4() {
		bits = 24
	}
	p, err := a.Prefix(bits)
	if err != nil {
		return ""
	}
	return p.String()
}

type aggregate struct {
	events, sensitive, rows, bytes int64
}

type dayKey struct {
	actor string
	day   time.Time
}

type detection struct {
	s        *Service
	tx       db.Tx
	tenant   ids.UUID
	source   ids.UUID
	name     string
	set      Settings
	now      time.Time
	days     map[string]map[time.Time]*aggregate // history of the actors of this batch
	added    map[dayKey]*aggregate
	seen     map[string]*sight // actor, kind and ref
	changed  map[string]bool
	windows  []window
	networks map[string]int    // known networks of each actor
	ended    map[ids.UUID]bool // accounts with an approval or exception that ended
	queued   int
	found    []found
	raised   int
}

type sight struct {
	actor, kind, ref string
	first, last      time.Time
}

// found is an alert before it is stored.
type found struct {
	rule, key, severity, title, summary string
	principal                           ids.UUID
	actor                               string
	at                                  time.Time
	alert                               cases.Alert
	day                                 time.Time
}

// DetectResult says what a pass did.
type DetectResult struct {
	Events int `json:"events"`
	Alerts int `json:"alerts"`
}

// Detect runs the rules over the events of a source that have not been looked
// at yet.
func (s *Service) Detect(ctx context.Context, tenant, source ids.UUID) (*DetectResult, error) {
	res := &DetectResult{}
	for {
		n, raised := 0, 0
		err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
			if err := lockSource(ctx, tx, source); err != nil {
				return err
			}
			d := &detection{s: s, tx: tx, tenant: tenant, source: source, now: s.now(), days: map[string]map[time.Time]*aggregate{}, added: map[dayKey]*aggregate{}, seen: map[string]*sight{}, changed: map[string]bool{}, networks: map[string]int{}, ended: map[ids.UUID]bool{}}
			var err error
			if _, err = d.run(ctx); err != nil {
				return err
			}
			n = d.queued
			raised = d.raised
			return nil
		})
		if err != nil {
			return res, err
		}
		res.Events += n
		res.Alerts += raised
		if n < detectBatch {
			return res, nil
		}
		if s.Interrupt != nil {
			if err := s.Interrupt(); err != nil {
				return res, err
			}
		}
	}
}

// pending reads the oldest events that wait. The ids are read first, so that
// the join with activity can be limited to the months that hold them.
func (d *detection) pending(ctx context.Context) ([]*seenEvent, error) {
	queued, err := d.tx.Query(ctx, "SELECT at, id::text, quiet FROM activity_pending WHERE source_id = $1 ORDER BY at, id LIMIT $2", d.source.String(), detectBatch)
	if err != nil {
		return nil, err
	}
	defer queued.Close()
	var ats []time.Time
	var idList []string
	var quiet []bool
	for queued.Next() {
		var at time.Time
		var id string
		var q bool
		if err := queued.Scan(&at, &id, &q); err != nil {
			return nil, err
		}
		ats, idList, quiet = append(ats, at), append(idList, id), append(quiet, q)
	}
	if err := queued.Err(); err != nil || len(ats) == 0 {
		return nil, err
	}
	rows, err := d.tx.Query(ctx, `SELECT a.id::text, a.at, p.quiet, COALESCE(a.principal_id::text,''), a.principal_ref, COALESCE(a.object_id::text,''), a.object_ref, a.action, a.outcome, COALESCE(a.volume,0), a.volume_unit, a.address, a.transferred,
			COALESCE(o.max_tier,''), COALESCE(pr.name,''), COALESCE(pr.kind IN ('service','application','agent') OR i.kind IN ('service','agent','shared'), false)
		FROM unnest($2::timestamptz[], $3::uuid[], $4::boolean[]) p(at, id, quiet)
		JOIN activity a ON a.at = p.at AND a.id = p.id AND a.source_id = $1 AND a.at >= $5 AND a.at <= $6
		LEFT JOIN objects o ON o.id = a.object_id
		LEFT JOIN principals pr ON pr.id = a.principal_id
		LEFT JOIN identities i ON i.id = pr.identity_id
		ORDER BY a.at, a.id`, d.source.String(), ats, idList, quiet, ats[0], ats[len(ats)-1])
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*seenEvent
	for rows.Next() {
		e := &seenEvent{}
		var id, principal, object string
		if err := rows.Scan(&id, &e.at, &e.quiet, &principal, &e.principalRef, &object, &e.objectRef, &e.action, &e.outcome, &e.volume, &e.unit, &e.address, &e.transferred, &e.tier, &e.name, &e.service); err != nil {
			return nil, err
		}
		for _, x := range []struct {
			to *ids.UUID
			s  string
		}{{&e.id, id}, {&e.principal, principal}, {&e.object, object}} {
			if x.s != "" {
				if *x.to, err = ids.ParseUUID(x.s); err != nil {
					return nil, err
				}
			}
		}
		out = append(out, e)
	}
	// Events that waited and are no longer stored have nothing to say.
	if len(out) < len(ats) {
		if _, err := d.tx.Exec(ctx, `DELETE FROM activity_pending p USING unnest($2::timestamptz[], $3::uuid[]) x(at, id) WHERE p.source_id = $1 AND p.at = x.at AND p.id = x.id
			AND NOT EXISTS (SELECT 1 FROM activity a WHERE a.source_id = $1 AND a.at = x.at AND a.id = x.id)`, d.source.String(), ats, idList); err != nil {
			return nil, err
		}
	}
	d.queued = len(ats)
	return out, rows.Err()
}

func day(t time.Time) time.Time { return t.UTC().Truncate(24 * time.Hour) }

// load reads the history of the actors of a batch.
func (d *detection) load(ctx context.Context, actors, objects []string, since time.Time) error {
	rows, err := d.tx.Query(ctx, "SELECT actor, day, events, sensitive_events, sensitive_rows, sensitive_bytes FROM activity_baselines WHERE source_id = $1 AND actor = ANY($2) AND day >= $3", d.source.String(), actors, since)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var actor string
		var at time.Time
		a := &aggregate{}
		if err := rows.Scan(&actor, &at, &a.events, &a.sensitive, &a.rows, &a.bytes); err != nil {
			return err
		}
		if d.days[actor] == nil {
			d.days[actor] = map[time.Time]*aggregate{}
		}
		d.days[actor][at.UTC()] = a
	}
	if err := rows.Err(); err != nil {
		return err
	}
	seen, err := d.tx.Query(ctx, "SELECT actor, kind, ref, first_at, last_at FROM activity_seen WHERE source_id = $1 AND actor = ANY($2) AND (kind = 'network' OR ref = ANY($3))", d.source.String(), actors, objects)
	if err != nil {
		return err
	}
	defer seen.Close()
	for seen.Next() {
		s := &sight{}
		if err := seen.Scan(&s.actor, &s.kind, &s.ref, &s.first, &s.last); err != nil {
			return err
		}
		d.seen[s.actor+"\x00"+s.kind+"\x00"+s.ref] = s
		if s.kind == "network" {
			d.networks[s.actor]++
		}
	}
	return seen.Err()
}

// history counts the days with activity before a day, within the baseline.
func (d *detection) history(actor string, at time.Time) int {
	today, from := day(at), day(at).AddDate(0, 0, -d.set.BaselineDays)
	n := 0
	for t := range d.days[actor] {
		if t.Before(today) && !t.Before(from) {
			n++
		}
	}
	return n
}

func (d *detection) sight(actor, kind, ref string) *sight {
	return d.seen[actor+"\x00"+kind+"\x00"+ref]
}

func (d *detection) see(actor, kind, ref string, at time.Time) {
	k := actor + "\x00" + kind + "\x00" + ref
	s := d.seen[k]
	if s == nil {
		s = &sight{actor: actor, kind: kind, ref: ref, first: at, last: at}
		d.seen[k] = s
		if kind == "network" {
			d.networks[actor]++
		}
	}
	if at.Before(s.first) {
		s.first = at
	}
	if at.After(s.last) {
		s.last = at
	}
	d.changed[k] = true
}

func (d *detection) count(e *seenEvent) {
	actor, at := e.actor(), day(e.at)
	for _, m := range []*aggregate{d.total(actor, at), d.delta(actor, at)} {
		m.events++
		if e.sensitive() && e.outcome == OutcomeSuccess {
			m.sensitive++
			if e.action == ActionRead {
				switch e.unit {
				case UnitRows:
					m.rows += e.volume
				case UnitBytes:
					m.bytes += e.volume
				}
			}
		}
	}
}

func (d *detection) total(actor string, at time.Time) *aggregate {
	if d.days[actor] == nil {
		d.days[actor] = map[time.Time]*aggregate{}
	}
	if d.days[actor][at] == nil {
		d.days[actor][at] = &aggregate{}
	}
	return d.days[actor][at]
}

func (d *detection) delta(actor string, at time.Time) *aggregate {
	k := dayKey{actor, at}
	if d.added[k] == nil {
		d.added[k] = &aggregate{}
	}
	return d.added[k]
}

func (d *detection) run(ctx context.Context) (int, error) {
	events, err := d.pending(ctx)
	if err != nil || len(events) == 0 {
		return 0, err
	}
	if d.set, err = loadSettings(ctx, d.tx); err != nil {
		return 0, err
	}
	if err := d.tx.QueryRow(ctx, "SELECT name FROM sources WHERE id = $1", d.source.String()).Scan(&d.name); err != nil {
		return 0, err
	}
	if err := d.loadWindows(ctx); err != nil {
		return 0, err
	}
	actors := []string{}
	for _, e := range events {
		if a := e.actor(); a != "" && !slices.Contains(actors, a) {
			actors = append(actors, a)
		}
	}
	objects := []string{}
	touched := map[ids.UUID]bool{}
	for _, e := range events {
		if !e.object.IsNil() && !touched[e.object] {
			touched[e.object] = true
			objects = append(objects, e.object.String())
		}
	}
	if err := d.load(ctx, actors, objects, day(events[0].at).AddDate(0, 0, -d.set.BaselineDays)); err != nil {
		return 0, err
	}
	if err := d.loadEnded(ctx); err != nil {
		return 0, err
	}
	var recent []*seenEvent
	for _, e := range events {
		actor := e.actor()
		if actor == "" {
			continue
		}
		alerts := !e.quiet && d.now.Sub(e.at) <= alertWindow
		if alerts {
			recent = append(recent, e)
		}
		d.count(e)
		if e.outcome != OutcomeSuccess || !e.sensitive() {
			continue
		}
		if alerts {
			if err := d.each(ctx, e); err != nil {
				return 0, err
			}
		}
		if !e.object.IsNil() {
			d.see(actor, "object", e.object.String(), e.at)
		}
		if n := network(e.address); n != "" {
			d.see(actor, "network", n, e.at)
		}
	}
	if err := d.save(ctx, events); err != nil {
		return 0, err
	}
	if err := d.aggregates(ctx, recent); err != nil {
		return 0, err
	}
	return len(events), d.raise(ctx)
}

// save writes the aggregates of a batch in as few statements as there are
// tables.
func (d *detection) save(ctx context.Context, events []*seenEvent) error {
	var actors []string
	var days []time.Time
	var n, sensitive, rows, bytes_ []int64
	for k, a := range d.added {
		actors, days = append(actors, k.actor), append(days, k.day)
		n, sensitive, rows, bytes_ = append(n, a.events), append(sensitive, a.sensitive), append(rows, a.rows), append(bytes_, a.bytes)
	}
	if _, err := d.tx.Exec(ctx, `INSERT INTO activity_baselines (tenant_id, source_id, actor, day, events, sensitive_events, sensitive_rows, sensitive_bytes)
		SELECT $1, $2, * FROM unnest($3::text[], $4::date[], $5::bigint[], $6::bigint[], $7::bigint[], $8::bigint[])
		ON CONFLICT (tenant_id, source_id, actor, day) DO UPDATE SET events = activity_baselines.events + EXCLUDED.events, sensitive_events = activity_baselines.sensitive_events + EXCLUDED.sensitive_events,
		sensitive_rows = activity_baselines.sensitive_rows + EXCLUDED.sensitive_rows, sensitive_bytes = activity_baselines.sensitive_bytes + EXCLUDED.sensitive_bytes`,
		d.tenant.String(), d.source.String(), actors, days, n, sensitive, rows, bytes_); err != nil {
		return err
	}
	var who, kinds_, refs_ []string
	var first, last []time.Time
	for k := range d.changed {
		s := d.seen[k]
		who, kinds_, refs_, first, last = append(who, s.actor), append(kinds_, s.kind), append(refs_, s.ref), append(first, s.first), append(last, s.last)
	}
	if len(who) > 0 {
		if _, err := d.tx.Exec(ctx, `INSERT INTO activity_seen (tenant_id, source_id, actor, kind, ref, first_at, last_at)
			SELECT $1, $2, * FROM unnest($3::text[], $4::text[], $5::text[], $6::timestamptz[], $7::timestamptz[])
			ON CONFLICT (tenant_id, source_id, actor, kind, ref) DO UPDATE SET first_at = LEAST(activity_seen.first_at, EXCLUDED.first_at), last_at = GREATEST(activity_seen.last_at, EXCLUDED.last_at)`,
			d.tenant.String(), d.source.String(), who, kinds_, refs_, first, last); err != nil {
			return err
		}
	}
	ats, idList := make([]time.Time, len(events)), make([]string, len(events))
	for i, e := range events {
		ats[i], idList[i] = e.at, e.id.String()
	}
	_, err := d.tx.Exec(ctx, "DELETE FROM activity_pending p USING unnest($2::timestamptz[], $3::uuid[]) x(at, id) WHERE p.source_id = $1 AND p.at = x.at AND p.id = x.id", d.source.String(), ats, idList)
	return err
}

// loadEnded finds the accounts for which something that allowed access has
// ended, so that only their events are checked against it.
func (d *detection) loadEnded(ctx context.Context) error {
	rows, err := d.tx.Query(ctx, `SELECT a.principal_id::text FROM access_approvals a WHERE a.source_id = $1 AND a.decided_at IS NOT NULL
		UNION SELECT c.goal->>'principal_id' FROM cases c WHERE c.source_id = $1 AND c.exception_by IS NOT NULL AND c.goal IS NOT NULL`, d.source.String())
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return err
		}
		u, err := ids.ParseUUID(v)
		if err != nil {
			if u, err = ids.Parse("prn", v); err != nil {
				continue
			}
		}
		d.ended[u] = true
	}
	return rows.Err()
}

func severityFor(tier string) string {
	if tier == "restricted" {
		return "high"
	}
	return "medium"
}

func unknowns(e *seenEvent, extra ...string) []string {
	out := []string{"Only what the activity feeds record is seen."}
	if e.principal.IsNil() {
		out = append(out, "The actor is not an account that datactl knows.")
	}
	return append(out, extra...)
}

func objectName(ctx context.Context, tx db.Tx, id ids.UUID) (string, error) {
	var path string
	err := tx.QueryRow(ctx, "SELECT path FROM objects WHERE id = $1", id.String()).Scan(&path)
	if db.IsNoRows(err) {
		return "an object", nil
	}
	return path, err
}

// each runs the rules that judge one successful use of sensitive data.
func (d *detection) each(ctx context.Context, e *seenEvent) error {
	actor := e.actor()
	history := d.history(actor, e.at)
	enough := history >= d.set.MinHistoryDays
	if e.object.IsNil() {
		return nil
	}
	prev := d.sight(actor, "object", e.object.String())
	var path string
	name := func() (string, error) {
		if path == "" {
			var err error
			if path, err = objectName(ctx, d.tx, e.object); err != nil {
				return "", err
			}
		}
		return path, nil
	}
	add := func(rule, key, severity, title, summary string, a cases.Alert) {
		a.Rule, a.At = rule, e.at
		d.found = append(d.found, found{rule: rule, key: rule + "/" + d.source.String() + "/" + actor + "/" + key, severity: severity, title: title, summary: summary, principal: e.principal, actor: actor, at: e.at, alert: a, day: day(e.at)})
	}
	if prev == nil && enough {
		p, err := name()
		if err != nil {
			return err
		}
		add(cases.RuleFirstAccess, e.object.String(), severityFor(e.tier), e.who()+" used sensitive data for the first time in "+d.name,
			fmt.Sprintf("%s (%s) was used on %s. This identity has %d earlier days of activity and never used it.", p, e.tier, e.at.UTC().Format(time.RFC3339), history),
			cases.Alert{Numbers: []cases.Number{{Name: "days_of_history", Value: int64(history)}, {Name: "earlier_uses", Value: 0}},
				Normal: fmt.Sprintf("In the %d days with activity that are kept, this identity did not use %s.", history, p),
				Quiet:  "If this is wanted, nothing needs to change: the next use is not the first. To stop the rule, turn off activity.first_access.", Unknown: unknowns(e, "Use before the history began, or through a feed that was not read, is not known.")})
	}
	if prev != nil {
		if idle := e.at.Sub(prev.last); idle >= time.Duration(d.set.DormantDays)*24*time.Hour {
			p, err := name()
			if err != nil {
				return err
			}
			var lost int
			if err := d.tx.QueryRow(ctx, "SELECT count(*) FROM activity_gaps g JOIN activity_feeds f ON f.id = g.feed_id WHERE f.source_id = $1 AND g.lost AND g.to_at >= $2 AND g.from_at <= $3", d.source.String(), prev.last, e.at).Scan(&lost); err != nil {
				return err
			}
			var extra []string
			if lost > 0 {
				extra = append(extra, "Records were lost in the meantime, so it may have been used.")
			}
			days := int(idle.Hours() / 24)
			add(cases.RuleDormantAccess, e.object.String()+"/"+day(e.at).Format(time.DateOnly), severityFor(e.tier), e.who()+" used access again that was unused for a long time in "+d.name,
				fmt.Sprintf("%s (%s) had not been used by this identity for %d days.", p, e.tier, days),
				cases.Alert{Numbers: []cases.Number{{Name: "days_without_use", Value: int64(days), Unit: "days"}, {Name: "limit_days", Value: int64(d.set.DormantDays), Unit: "days"}},
					Normal: "The last use seen before this one was on " + prev.last.UTC().Format(time.DateOnly) + ".",
					Quiet:  "Raise dormant_days, or end the access if it is not needed.", Unknown: unknowns(e, extra...)})
		}
	}
	if n := network(e.address); n != "" && enough && d.sight(actor, "network", n) == nil && d.networks[actor] > 0 {
		add(cases.RuleNewNetwork, n, "medium", e.who()+" used sensitive data from a new network in "+d.name,
			fmt.Sprintf("Sensitive data was used from %s, a network this identity had not used.", n),
			cases.Alert{Numbers: []cases.Number{{Name: "days_of_history", Value: int64(history)}, {Name: "known_networks", Value: int64(d.networks[actor])}},
				Normal: fmt.Sprintf("This identity used sensitive data from %d other networks before.", d.networks[actor]),
				Quiet:  "The network is known from now on. To stop the rule, turn off activity.new_network.", Unknown: unknowns(e, "A network is the /24 or /48 of the address that the source logged; behind a proxy it is the proxy.")})
	}
	if e.service {
		if outside, set := d.outsideWindow(e); set && outside {
			p, err := name()
			if err != nil {
				return err
			}
			add(cases.RuleOutsideWindow, day(e.at).Format(time.DateOnly), severityFor(e.tier), e.who()+" worked outside its maintenance window in "+d.name,
				fmt.Sprintf("%s (%s) was used at %s, outside every window set for this service.", p, e.tier, e.at.UTC().Format(time.RFC3339)),
				cases.Alert{Numbers: []cases.Number{{Name: "windows", Value: int64(len(d.windows))}},
					Normal: "This service is expected to use sensitive data only within its windows.", Quiet: "Add or change a window if this time is expected; the change is audited.", Unknown: unknowns(e)})
		}
	}
	return d.exceptions(ctx, e, name, add)
}

// exceptions finds use of an access after the approval or accepted exception
// for it ended.
func (d *detection) exceptions(ctx context.Context, e *seenEvent, name func() (string, error), add func(rule, key, severity, title, summary string, a cases.Alert)) error {
	if e.principal.IsNil() || !d.ended[e.principal] {
		return nil
	}
	action := e.action
	if action != ActionRead && action != ActionWrite && action != ActionDelete && action != ActionShare && action != ActionAdmin && action != ActionList {
		return nil
	}
	var approval string
	var ended time.Time
	err := d.tx.QueryRow(ctx, `WITH covered AS (
			SELECT $2::uuid AS id UNION SELECT parent_id FROM objects WHERE id = $2 AND parent_id IS NOT NULL
			UNION SELECT p.parent_id FROM objects o JOIN objects p ON p.id = o.parent_id WHERE o.id = $2 AND p.parent_id IS NOT NULL)
		SELECT x.id::text, x.ended FROM (
			SELECT a.id, CASE WHEN a.state = 'ended' THEN a.ended_at ELSE a.until END AS ended FROM access_approvals a WHERE a.principal_id = $1 AND a.object_id IN (SELECT id FROM covered) AND a.action = $3 AND a.state IN ('ended','expired','approved') AND a.decided_at IS NOT NULL
			UNION ALL
			SELECT c.id, c.exception_until FROM cases c WHERE c.exception_by IS NOT NULL AND c.goal->>'principal_id' = $4 AND c.goal->>'object_id' = $5 AND c.goal->>'action' = $3
		) x WHERE x.ended < $6
		AND NOT EXISTS (SELECT 1 FROM access_approvals a WHERE a.principal_id = $1 AND a.object_id IN (SELECT id FROM covered) AND a.action = $3 AND a.state = 'approved' AND a.until > $6)
		ORDER BY x.ended DESC LIMIT 1`, e.principal.String(), e.object.String(), action, ids.Format("prn", e.principal), ids.Format("obj", e.object), e.at).Scan(&approval, &ended)
	if db.IsNoRows(err) {
		return nil
	}
	if err != nil {
		return err
	}
	p, err := name()
	if err != nil {
		return err
	}
	add(cases.RuleExceptionEnded, approval+"/"+day(e.at).Format(time.DateOnly), "high", e.who()+" used access after its approval ended in "+d.name,
		fmt.Sprintf("%s was used on %s. The approval for it ended on %s.", p, e.at.UTC().Format(time.RFC3339), ended.UTC().Format(time.RFC3339)),
		cases.Alert{Numbers: []cases.Number{{Name: "hours_after_end", Value: int64(e.at.Sub(ended).Hours()), Unit: "hours"}},
			Normal: "Somebody responsible approved this access only until " + ended.UTC().Format(time.DateOnly) + ".", Quiet: "Approve the access again, or take it away at the source.", Unknown: unknowns(e)})
	return nil
}

func median(v []int64) int64 {
	if len(v) == 0 {
		return 0
	}
	slices.Sort(v)
	n := len(v)
	if n%2 == 1 {
		return v[n/2]
	}
	return (v[n/2-1] + v[n/2]) / 2
}

// usual is the median of the earlier days of an actor within the baseline.
func (d *detection) usual(actor string, at time.Time, of func(*aggregate) int64) int64 {
	today, from := day(at), day(at).AddDate(0, 0, -d.set.BaselineDays)
	var v []int64
	for t, a := range d.days[actor] {
		if t.Before(today) && !t.Before(from) {
			v = append(v, of(a))
		}
	}
	return median(v)
}

func (d *detection) bulk(ctx context.Context, e *seenEvent) error {
	actor, at := e.actor(), day(e.at)
	today := d.total(actor, at)
	history := d.history(actor, e.at)
	for _, x := range []struct {
		unit         string
		limit, floor int64
		of           func(*aggregate) int64
	}{{UnitRows, d.set.BulkRows, d.set.BulkRowsFloor, func(a *aggregate) int64 { return a.rows }}, {UnitBytes, d.set.BulkBytes, d.set.BulkBytesFloor, func(a *aggregate) int64 { return a.bytes }}} {
		got := x.of(today)
		if got == 0 {
			continue
		}
		usual := d.usual(actor, e.at, x.of)
		var why, normal, quiet string
		switch {
		case got >= x.limit:
			why = fmt.Sprintf("%d sensitive %s were read on %s, at or above the fixed limit of %d.", got, x.unit, at.Format(time.DateOnly), x.limit)
			quiet = fmt.Sprintf("Raise the limit for %s above %d, or have the export approved and close the case.", x.unit, got)
		case history >= d.set.MinHistoryDays && got >= x.floor && got >= multiply(max(usual, 1), int64(d.set.BulkFactor)):
			why = fmt.Sprintf("%d sensitive %s were read on %s, %d or more times the usual day of %d.", got, x.unit, at.Format(time.DateOnly), d.set.BulkFactor, usual)
			quiet = fmt.Sprintf("Raise bulk_factor, or the floor for %s above %d.", x.unit, got)
		default:
			continue
		}
		if history >= d.set.MinHistoryDays {
			normal = fmt.Sprintf("The usual day of this identity is %d sensitive %s (median of %d days with activity).", usual, x.unit, history)
		} else {
			normal = fmt.Sprintf("There is not enough history to say what is normal: %d of the %d days needed.", history, d.set.MinHistoryDays)
		}
		severity := "medium"
		var restricted bool
		if err := d.tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM activity a JOIN objects o ON o.id = a.object_id WHERE a.source_id = $1 AND a.principal_id IS NOT DISTINCT FROM $2::uuid AND a.at >= $3 AND a.at < $4 AND o.max_tier = 'restricted' AND a.action = 'read')`,
			d.source.String(), nilText(e.principal), at, at.Add(24*time.Hour)).Scan(&restricted); err != nil {
			return err
		}
		if restricted {
			severity = "high"
		}
		a := cases.Alert{Rule: cases.RuleBulkRead, At: e.at, Numbers: []cases.Number{{Name: "today", Value: got, Unit: x.unit}, {Name: "usual_day", Value: usual, Unit: x.unit}, {Name: "fixed_limit", Value: x.limit, Unit: x.unit}, {Name: "days_of_history", Value: int64(history)}},
			Normal: normal, Quiet: quiet, Unknown: unknowns(e, "A source that does not report how much was read is not counted.")}
		d.found = append(d.found, found{rule: cases.RuleBulkRead, key: cases.RuleBulkRead + "/" + d.source.String() + "/" + actor + "/" + at.Format(time.DateOnly), severity: severity,
			title: e.who() + " read much more sensitive data than usual in " + d.name, summary: why, principal: e.principal, actor: actor, at: e.at, alert: a, day: at})
	}
	return nil
}

func multiply(a, b int64) int64 {
	if a > 0 && b > math.MaxInt64/a {
		return math.MaxInt64
	}
	return a * b
}

type hourKey struct {
	actor string
	hour  time.Time
}

// aggregates runs the rules that count within a day or an hour.
func (d *detection) aggregates(ctx context.Context, recent []*seenEvent) error {
	days := map[dayKey]*seenEvent{}
	hours := map[hourKey]map[string]*seenEvent{}
	for _, e := range recent {
		if e.sensitive() && e.action == ActionRead && e.outcome == OutcomeSuccess {
			days[dayKey{e.actor(), day(e.at)}] = e
		}
		kind := ""
		switch {
		case e.outcome == OutcomeDenied:
			kind = "denied"
		case e.outcome != OutcomeSuccess:
		case e.action == ActionShare:
			kind = "share"
		case e.action == ActionDelete || e.action == ActionWrite && !e.object.IsNil() && e.unit != UnitRows:
			kind = "delete"
		}
		if kind == "" {
			continue
		}
		k := hourKey{e.actor(), e.at.UTC().Truncate(time.Hour)}
		if hours[k] == nil {
			hours[k] = map[string]*seenEvent{}
		}
		hours[k][kind] = e
	}
	for _, e := range days {
		if err := d.bulk(ctx, e); err != nil {
			return err
		}
	}
	var writes bool
	if err := d.tx.QueryRow(ctx, "SELECT kind = 's3' FROM sources WHERE id = $1", d.source.String()).Scan(&writes); err != nil {
		return err
	}
	for k, what := range hours {
		for kind, e := range what {
			var n, objects, rows int64
			where := "a.outcome = 'denied'"
			switch kind {
			case "share":
				where = "a.outcome = 'success' AND a.action = 'share'"
			case "delete":
				where = "a.outcome = 'success' AND (a.action = 'delete'"
				if writes {
					// Writing to an object that the inventory knows replaces it.
					where += " OR a.action = 'write' AND a.object_id IS NOT NULL"
				}
				where += ")"
			}
			if err := d.tx.QueryRow(ctx, `SELECT count(*), count(DISTINCT COALESCE(a.object_id::text, NULLIF(a.object_ref,''), a.id::text)), COALESCE(sum(a.volume) FILTER (WHERE a.volume_unit = 'rows' AND a.action = 'delete'), 0)::bigint
				FROM activity a WHERE a.source_id = $1 AND a.principal_id IS NOT DISTINCT FROM $2::uuid AND ($2::uuid IS NOT NULL OR a.principal_ref = $3) AND a.at >= $4 AND a.at < $5 AND `+where,
				d.source.String(), nilText(e.principal), e.principalRef, k.hour, k.hour.Add(time.Hour)).Scan(&n, &objects, &rows); err != nil {
				return err
			}
			var rule, title, summary, normal, quiet, severity string
			numbers := []cases.Number{{Name: "events_in_the_hour", Value: n}}
			switch {
			case kind == "denied" && n >= int64(d.set.DeniedPerHour):
				rule, severity = cases.RuleDenied, "medium"
				title = e.who() + " was refused many times in " + d.name
				summary = fmt.Sprintf("%d attempts were refused between %s and one hour later.", n, k.hour.Format(time.RFC3339))
				numbers = append(numbers, cases.Number{Name: "limit", Value: int64(d.set.DeniedPerHour)})
				quiet = "Fix what keeps trying, or raise denied_per_hour."
			case kind == "share" && n >= int64(d.set.SharingPerHour):
				rule, severity = cases.RuleMassSharing, "high"
				title = e.who() + " changed who may reach data many times in " + d.name
				summary = fmt.Sprintf("%d changes of sharing or permissions within an hour from %s.", n, k.hour.Format(time.RFC3339))
				numbers = append(numbers, cases.Number{Name: "limit", Value: int64(d.set.SharingPerHour)}, cases.Number{Name: "objects", Value: objects})
				quiet = "Raise sharing_per_hour if this identity manages access."
			case kind == "delete" && (objects >= int64(d.set.DeletesPerHour) || rows >= d.set.RowsDeletedPerHour):
				rule, severity = cases.RuleMassDelete, "high"
				title = e.who() + " deleted or overwrote a lot of data in " + d.name
				summary = fmt.Sprintf("%d objects, %d rows, within an hour from %s.", objects, rows, k.hour.Format(time.RFC3339))
				numbers = append(numbers, cases.Number{Name: "objects", Value: objects}, cases.Number{Name: "rows", Value: rows, Unit: UnitRows}, cases.Number{Name: "object_limit", Value: int64(d.set.DeletesPerHour)}, cases.Number{Name: "row_limit", Value: d.set.RowsDeletedPerHour, Unit: UnitRows})
				quiet = "Raise deletes_per_hour or rows_deleted_per_hour if this identity cleans up data."
			default:
				continue
			}
			history := d.history(e.actor(), e.at)
			if history >= d.set.MinHistoryDays {
				normal = fmt.Sprintf("The usual day of this identity has %d events in all (median of %d days).", d.usual(e.actor(), e.at, func(a *aggregate) int64 { return a.events }), history)
			} else {
				normal = fmt.Sprintf("There is not enough history to say what is normal: %d of the %d days needed. The limit is fixed.", history, d.set.MinHistoryDays)
			}
			d.found = append(d.found, found{rule: rule, key: rule + "/" + d.source.String() + "/" + e.actor() + "/" + k.hour.Format(time.RFC3339), severity: severity, title: title, summary: summary,
				principal: e.principal, actor: e.actor(), at: e.at, day: day(e.at), alert: cases.Alert{Rule: rule, At: e.at, Numbers: numbers, Normal: normal, Quiet: quiet, Unknown: unknowns(e)}})
		}
	}
	return nil
}

// affected keeps apart what could be reached, what was seen being used and what
// left.
func (d *detection) affected(ctx context.Context, f *found, possible map[ids.UUID]*int) (*cases.Affected, error) {
	a := &cases.Affected{}
	if err := d.tx.QueryRow(ctx, `SELECT count(DISTINCT a.object_id), count(DISTINCT a.object_id) FILTER (WHERE a.transferred) FROM activity a JOIN objects o ON o.id = a.object_id
		WHERE a.source_id = $1 AND a.principal_id IS NOT DISTINCT FROM $2::uuid AND ($2::uuid IS NOT NULL OR a.principal_ref = $3) AND a.at >= $4 AND a.at < $5 AND a.outcome = 'success' AND o.max_tier IN ('restricted','confidential')`,
		d.source.String(), nilText(f.principal), strings.TrimPrefix(f.actor, "ref:"), f.day, f.day.Add(24*time.Hour)).Scan(&a.Observed, &a.Transferred); err != nil {
		return nil, err
	}
	if f.principal.IsNil() {
		return a, nil
	}
	if v, ok := possible[f.principal]; ok {
		a.Possible = v
		return a, nil
	}
	var collected *time.Time
	if err := d.tx.QueryRow(ctx, "SELECT access_at FROM sources WHERE id = $1", d.source.String()).Scan(&collected); err != nil {
		return nil, err
	}
	if collected != nil {
		g, err := access.LoadGraph(ctx, d.tx, d.source, time.Time{})
		if err != nil {
			return nil, err
		}
		if g.Principal(f.principal) != nil {
			sum, err := access.SumOf(ctx, d.tx, g, f.principal, "read", nil)
			if err != nil {
				return nil, err
			}
			n := sum.Restricted + sum.Confidential
			a.Possible = &n
		}
	}
	possible[f.principal] = a.Possible
	return a, nil
}

// raise stores new alerts and puts them into cases.
func (d *detection) raise(ctx context.Context) error {
	slices.SortFunc(d.found, func(a, b found) int {
		if c := a.at.Compare(b.at); c != 0 {
			return c
		}
		return strings.Compare(a.key, b.key)
	})
	possible := map[ids.UUID]*int{}
	for i := range d.found {
		f := &d.found[i]
		var known bool
		if err := d.tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM activity_alerts WHERE rule = $1 AND key = $2)", f.rule, f.key).Scan(&known); err != nil {
			return err
		}
		if known {
			continue
		}
		a, err := d.affected(ctx, f, possible)
		if err != nil {
			return err
		}
		f.alert.Affected = a
		facts, err := json.Marshal(f.alert)
		if err != nil {
			return err
		}
		var caseID ids.UUID
		if d.s.Cases != nil {
			summary := f.summary + " " + f.alert.Normal + " " + f.alert.Quiet
			cf := cases.Facts{Alert: &f.alert, Objects: a.Observed}
			if caseID, err = d.s.Cases.Detected(ctx, d.tx, d.tenant, cases.Detection{Rule: f.rule, Key: f.key, Severity: f.severity, Title: f.title, Summary: summary, Source: d.source, Principal: f.principal, Facts: cf}); err != nil {
				return err
			}
		}
		id := ids.New()
		if _, err := d.tx.Exec(ctx, `INSERT INTO activity_alerts (tenant_id, id, rule, key, source_id, principal_id, actor, at, severity, title, facts, case_id, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
			d.tenant.String(), id.String(), f.rule, f.key, d.source.String(), nilText(f.principal), clip(f.actor, 800), f.at, f.severity, clip(f.title, 290), facts, nilText(caseID), d.now); err != nil {
			return err
		}
		if err := audit.Append(ctx, d.tx, d.tenant, audit.Event{Actor: audit.System, Action: "activity.alert", Outcome: audit.Success, Target: audit.Target{Type: "activity_alert", ID: ids.Format("alt", id)}, Detail: map[string]any{"rule": f.rule, "severity": f.severity}}); err != nil {
			return err
		}
		d.raised++
	}
	return nil
}

// Rebuild drops the aggregates of a source and builds them again from the
// stored activity, without raising anything.
func (s *Service) Rebuild(ctx context.Context, tenant, source ids.UUID) error {
	err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		if err := lockSource(ctx, tx, source); err != nil {
			return err
		}
		for _, q := range []string{"DELETE FROM activity_baselines WHERE source_id = $1", "DELETE FROM activity_seen WHERE source_id = $1", "DELETE FROM activity_pending WHERE source_id = $1"} {
			if _, err := tx.Exec(ctx, q, source.String()); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, "INSERT INTO activity_pending (tenant_id, source_id, at, id, quiet) SELECT tenant_id, source_id, at, id, true FROM activity WHERE source_id = $1", source.String())
		return err
	})
	if err != nil {
		return err
	}
	_, err = s.Detect(ctx, tenant, source)
	return err
}
