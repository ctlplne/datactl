package cloud

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudstore"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// maxStores bounds how many stores one answer is computed from.
const maxStores = 200_000

// unusedAfter is when a store counts as unused, where the provider says when it
// was last used.
const unusedAfter = 90 * 24 * time.Hour

// Errors mapped to API answers.
var (
	ErrInvalid  = errors.New("cloud: invalid request")
	ErrNotFound = errors.New("cloud: there is no such cloud account source, or it is outside your scope")
	ErrTooMany  = errors.New("cloud: there are too many data stores to answer at once; ask for one source")
)

// Service answers about the stores of cloud accounts.
type Service struct {
	DB *db.DB
	// Now allows tests to control time.
	Now func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now().UTC()
}

// Reason is why a store matters.
type Reason struct {
	Code   string `json:"code" doc:"public, public_unknown, shared_outside, shared, unencrypted, no_backup, unused or unread"`
	Detail string `json:"detail,omitempty"`
}

// Store is one data store of a cloud account.
type Store struct {
	ID         string            `json:"id"`
	SourceID   string            `json:"source_id"`
	Source     string            `json:"source"`
	ProviderID string            `json:"provider_id"`
	Provider   string            `json:"provider"`
	Type       string            `json:"type"`
	Category   string            `json:"category"`
	Name       string            `json:"name"`
	Account    string            `json:"account"`
	Region     string            `json:"region"`
	Coverage   string            `json:"coverage" enum:"covered,partly,not_covered"`
	CoveredBy  []Match           `json:"covered_by"`
	Proposal   *Proposal         `json:"proposal,omitempty"`
	NoProposal string            `json:"no_proposal,omitempty" doc:"Why datactl cannot read this store"`
	Matters    []Reason          `json:"matters" doc:"Why this store needs attention, the most urgent first"`
	Priority   int               `json:"priority" doc:"Higher needs attention sooner"`
	Attributes map[string]string `json:"attributes"`
	FirstSeen  time.Time         `json:"first_seen_at"`
	Missing    *time.Time        `json:"missing_since,omitempty"`
}

// Filter narrows a list of stores.
type Filter struct {
	Source             ids.UUID
	Coverage, Fact     string
	Type, After, Query string
	Limit              int
}

var weights = map[string]int{"public": 100, "shared_outside": 50, "public_unknown": 30, "unencrypted": 20, "no_backup": 10, "unused": 5, "unread": 5, "shared": 3}

// matters lists why a store needs attention. accounts are the accounts that
// the source of the store reads, so that a share with one of them is not a
// share with outsiders.
func matters(s *store, accounts map[string]bool, now time.Time) ([]Reason, int) {
	a := s.attrs
	out := []Reason{}
	add := func(code, detail string) { out = append(out, Reason{code, detail}) }
	switch a[cloudstore.AttrPublic] {
	case string(cloudstore.Yes):
		add("public", a[cloudstore.AttrPublicReasons])
	case string(cloudstore.Unknown):
		add("public_unknown", a[cloudstore.AttrPublicReasons])
	}
	var outside, inside []string
	for _, x := range strings.Fields(a[cloudstore.AttrSharedWith]) {
		if accounts[x] {
			inside = append(inside, x)
		} else {
			outside = append(outside, x)
		}
	}
	if len(outside) > 0 {
		add("shared_outside", "shared with or copied to "+strings.Join(outside, ", "))
	}
	if len(inside) > 0 {
		add("shared", "shared with or copied to "+strings.Join(inside, ", "))
	}
	if a[cloudstore.AttrEncrypted] == string(cloudstore.No) {
		add("unencrypted", "")
	}
	if a[cloudstore.AttrBackup] == string(cloudstore.No) {
		add("no_backup", a[cloudstore.AttrBackupNote])
	}
	if t, err := time.Parse(time.RFC3339, a[cloudstore.AttrLastUsed]); err == nil && now.Sub(t) > unusedAfter {
		add("unused", "last used on "+t.Format(time.DateOnly))
	}
	if a[cloudstore.AttrUnread] != "" {
		add("unread", a[cloudstore.AttrUnread])
	}
	score := 0
	for _, r := range out {
		score += weights[r.Code]
	}
	slices.SortStableFunc(out, func(x, y Reason) int { return weights[y.Code] - weights[x.Code] })
	return out, score
}

// estate is everything that an answer is computed from.
type estate struct {
	stores   []*store
	readers  []*reader
	accounts map[string]map[string]bool // cloud source to the accounts it reads
}

// load reads the stores that the caller may see and every source that reads
// data. A source that the caller may not see still counts as covering a store,
// without its name: otherwise the store would look unread.
func (s *Service) load(ctx context.Context, tx db.Tx, p *authn.Principal, only ids.UUID, gone bool) (*estate, error) {
	all, srcs, sites := p.Access.Filter(authz.SourcesRead)
	visible := map[string]bool{}
	e := &estate{accounts: map[string]map[string]bool{}}
	rows, err := tx.Query(ctx, `SELECT s.id::text, s.name, s.kind, s.status, s.read_mode, s.settings, s.scope, s.discovered_at IS NOT NULL, COALESCE(s.check_report->>'identity', ''),
		($1 OR s.id = ANY($2::uuid[]) OR s.site_id = ANY($3::uuid[])) FROM sources s WHERE s.status <> 'retired'`, all, srcs, sites)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byID := map[string]*reader{}
	for rows.Next() {
		r := &reader{containers: map[string]bool{}}
		var id string
		var settings, scope []byte
		if err := rows.Scan(&id, &r.name, &r.kind, &r.status, &r.readMode, &settings, &scope, &r.listed, &r.identity, &r.visible); err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return nil, err
		}
		r.id = ids.Format("src", u)
		var sc connector.Scope
		if err := errors.Join(json.Unmarshal(settings, &r.settings), json.Unmarshal(scope, &sc)); err != nil {
			return nil, err
		}
		r.scoped = len(sc.Include)+len(sc.Exclude) > 0
		byID[id], visible[id] = r, r.visible
		if !slices.Contains(Kinds, r.kind) {
			r.hosts = endpointsOf(r.kind, r.settings)
			e.readers = append(e.readers, r)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	slices.SortFunc(e.readers, func(a, b *reader) int { return strings.Compare(a.id, b.id) })
	if !only.IsNil() {
		r := byID[only.String()]
		if r == nil || !r.visible || !slices.Contains(Kinds, r.kind) {
			return nil, ErrNotFound
		}
	}
	brows, err := tx.Query(ctx, `SELECT o.source_id::text, o.name FROM objects o JOIN sources s ON s.id = o.source_id
		WHERE o.kind = 'bucket' AND o.removed_at IS NULL AND o.state = 'present' AND s.kind IN ('s3','gcs') AND s.status <> 'retired' LIMIT $1`, maxStores)
	if err != nil {
		return nil, err
	}
	defer brows.Close()
	for brows.Next() {
		var id, name string
		if err := brows.Scan(&id, &name); err != nil {
			return nil, err
		}
		if r := byID[id]; r != nil {
			r.containers[name] = true
		}
	}
	if err := brows.Err(); err != nil {
		return nil, err
	}
	removed := " AND o.removed_at IS NULL"
	if gone {
		removed = ""
	}
	srows, err := tx.Query(ctx, `SELECT o.id::text, o.source_id::text, o.provider_id, o.name, o.account, o.region, o.attributes, o.first_seen_at, o.missing_since, o.removed_at, x.public_since
		FROM objects o JOIN sources s ON s.id = o.source_id LEFT JOIN cloud_exposure x ON x.object_id = o.id
		WHERE o.kind = 'data_store' AND s.kind = ANY($1) AND s.status <> 'retired'`+removed+` AND ($2::uuid IS NULL OR o.source_id = $2) ORDER BY o.id LIMIT $3`,
		Kinds, nullable(only), maxStores+1)
	if err != nil {
		return nil, err
	}
	defer srows.Close()
	for srows.Next() {
		st := &store{}
		var id, source string
		var attrs []byte
		if err := srows.Scan(&id, &source, &st.providerID, &st.name, &st.account, &st.region, &attrs, &st.firstSeen, &st.missingSince, &st.removedAt, &st.publicSince); err != nil {
			return nil, err
		}
		if !visible[source] {
			continue
		}
		if len(e.stores) >= maxStores {
			return nil, ErrTooMany
		}
		if err := json.Unmarshal(attrs, &st.attrs); err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return nil, err
		}
		st.id, st.source, st.sourceName = ids.Format("obj", u), byID[source].id, byID[source].name
		if e.accounts[st.source] == nil {
			e.accounts[st.source] = map[string]bool{}
		}
		e.accounts[st.source][st.account] = true
		e.stores = append(e.stores, st)
	}
	return e, srows.Err()
}

func nullable(u ids.UUID) *string {
	if u.IsNil() {
		return nil
	}
	v := u.String()
	return &v
}

func (e *estate) describe(s *store, now time.Time) Store {
	m := matches(s, e.readers)
	out := Store{ID: s.id, SourceID: s.source, Source: s.sourceName, ProviderID: s.providerID, Provider: s.attrs[cloudstore.AttrProvider],
		Type: s.kind(), Category: s.attrs[cloudstore.AttrCategory], Name: s.name, Account: s.account, Region: s.region,
		Coverage: coverage(m), CoveredBy: m, Attributes: s.attrs, FirstSeen: s.firstSeen, Missing: s.missingSince}
	if out.CoveredBy == nil {
		out.CoveredBy = []Match{}
	}
	if out.Coverage != Covered {
		out.Proposal, out.NoProposal = propose(s)
		// A source that exists needs no second one.
		if len(m) > 0 {
			out.Proposal = nil
		}
	}
	out.Matters, out.Priority = matters(s, e.accounts[s.source], now)
	return out
}

func hasFact(s Store, fact string) bool {
	switch fact {
	case "":
		return true
	case "unknown":
		a := s.Attributes
		return a[cloudstore.AttrPublic] == "unknown" || a[cloudstore.AttrEncrypted] == "unknown" || a[cloudstore.AttrBackup] == "unknown" || a[cloudstore.AttrUnread] != ""
	}
	return slices.ContainsFunc(s.Matters, func(r Reason) bool { return r.Code == fact })
}

// position orders stores by priority and then by ID, so that pages are stable.
func position(s Store) string { return fmt.Sprintf("%06d:%s", 999999-s.Priority, s.ID) }

// Stores lists the data stores, the ones that matter most first.
func (s *Service) Stores(ctx context.Context, p *authn.Principal, f Filter) (items []Store, next string, err error) {
	if f.After != "" {
		n, _, ok := strings.Cut(f.After, ":")
		if _, err := strconv.Atoi(n); !ok || err != nil {
			return nil, "", fmt.Errorf("%w: after is the next value of an earlier page", ErrInvalid)
		}
	}
	var e *estate
	err = s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
		e, err = s.load(ctx, tx, p, f.Source, false)
		return err
	})
	if err != nil {
		return nil, "", err
	}
	now, q := s.now(), strings.ToLower(f.Query)
	list := []Store{}
	for _, x := range e.stores {
		if f.Type != "" && x.kind() != f.Type || q != "" && !strings.Contains(strings.ToLower(x.name+" "+x.providerID), q) {
			continue
		}
		d := e.describe(x, now)
		if f.Coverage != "" && d.Coverage != f.Coverage || !hasFact(d, f.Fact) || f.After != "" && position(d) <= f.After {
			continue
		}
		list = append(list, d)
	}
	slices.SortFunc(list, func(a, b Store) int { return strings.Compare(position(a), position(b)) })
	if f.Limit > 0 && len(list) > f.Limit {
		list, next = list[:f.Limit], position(list[f.Limit-1])
	}
	return list, next, nil
}

// BlindSpot is a part of an account that datactl could not look into. It may
// hold data stores that no list here shows.
type BlindSpot struct {
	SourceID string    `json:"source_id"`
	Source   string    `json:"source"`
	Part     string    `json:"part" doc:"account/region/service"`
	State    string    `json:"state" enum:"denied,throttled,unreadable,off"`
	Note     string    `json:"note"`
	LastSeen time.Time `json:"looked_at"`
}

// Summary counts the stores and names what is not known.
type Summary struct {
	Stores     int            `json:"stores"`
	Coverage   map[string]int `json:"coverage"`
	Matters    map[string]int `json:"matters" doc:"Stores by reason"`
	Types      map[string]int `json:"types"`
	BlindSpots []BlindSpot    `json:"blind_spots" doc:"Parts that were not listed; an empty list of stores there does not mean that there are none"`
	TurnedOff  []BlindSpot    `json:"turned_off" doc:"Services and regions that the provider says are turned off and where no store was ever seen"`
	OffNote    string         `json:"off_note,omitempty" doc:"What is off, in one sentence"`
	NeverRead  []string       `json:"never_looked_for" doc:"Kinds of store that no cloud source finds"`
	Sources    []SourceState  `json:"sources"`
}

// SourceState says how current what is known of one cloud source is.
type SourceState struct {
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Kind     string     `json:"kind"`
	ListedAt *time.Time `json:"listed_at,omitempty" doc:"Last complete listing; absent means never, and then nothing here is complete"`
	Alert    string     `json:"alert,omitempty"`
}

var neverRead = []string{
	"databases that run on virtual machines or in containers",
	"data kept by services of other providers",
	"kinds of store that the permission list of the connector does not name",
}

// Summarise counts.
func (s *Service) Summarise(ctx context.Context, p *authn.Principal, source ids.UUID) (*Summary, error) {
	out := &Summary{Coverage: map[string]int{Covered: 0, Partly: 0, NotCovered: 0}, Matters: map[string]int{}, Types: map[string]int{},
		BlindSpots: []BlindSpot{}, TurnedOff: []BlindSpot{}, NeverRead: neverRead, Sources: []SourceState{}}
	var e *estate
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
		if e, err = s.load(ctx, tx, p, source, false); err != nil {
			return err
		}
		all, srcs, sites := p.Access.Filter(authz.SourcesRead)
		rows, err := tx.Query(ctx, `SELECT s.id::text, s.name, s.kind, s.discovered_at, s.alert FROM sources s WHERE s.kind = ANY($1) AND s.status <> 'retired'
			AND ($2 OR s.id = ANY($3::uuid[]) OR s.site_id = ANY($4::uuid[])) AND ($5::uuid IS NULL OR s.id = $5) ORDER BY s.id`, Kinds, all, srcs, sites, nullable(source))
		if err != nil {
			return err
		}
		defer rows.Close()
		var raw []string
		for rows.Next() {
			var st SourceState
			var id string
			if err := rows.Scan(&id, &st.Name, &st.Kind, &st.ListedAt, &st.Alert); err != nil {
				return err
			}
			u, err := ids.ParseUUID(id)
			if err != nil {
				return err
			}
			st.ID = ids.Format("src", u)
			raw = append(raw, id)
			out.Sources = append(out.Sources, st)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		// A part that is turned off and where a store was seen before is a blind
		// spot like any other: the store may still be there.
		brows, err := tx.Query(ctx, `SELECT o.source_id::text, s.name, o.path, o.state, o.state_note, o.last_seen_at, o.state = 'off' AND NOT EXISTS (
				WITH RECURSIVE below AS (
					SELECT id, kind FROM objects WHERE source_id = o.source_id AND parent_id = o.id AND removed_at IS NULL
					UNION
					SELECT c.id, c.kind FROM objects c JOIN below b ON c.parent_id = b.id WHERE c.source_id = o.source_id AND c.removed_at IS NULL)
				SELECT 1 FROM below WHERE kind = 'data_store')
			FROM objects o JOIN sources s ON s.id = o.source_id
			WHERE o.source_id = ANY($1::uuid[]) AND o.kind IN ('cloud_account','cloud_region','cloud_service') AND o.state <> 'present' AND o.removed_at IS NULL
			ORDER BY o.source_id, o.path LIMIT 1000`, raw)
		if err != nil {
			return err
		}
		defer brows.Close()
		for brows.Next() {
			var b BlindSpot
			var id string
			var quiet bool
			if err := brows.Scan(&id, &b.Source, &b.Part, &b.State, &b.Note, &b.LastSeen, &quiet); err != nil {
				return err
			}
			u, err := ids.ParseUUID(id)
			if err != nil {
				return err
			}
			b.SourceID = ids.Format("src", u)
			if quiet {
				out.TurnedOff = append(out.TurnedOff, b)
			} else {
				out.BlindSpots = append(out.BlindSpots, b)
			}
		}
		return brows.Err()
	})
	if err != nil {
		return nil, err
	}
	out.OffNote = offNote(out.TurnedOff)
	now := s.now()
	for _, x := range e.stores {
		d := e.describe(x, now)
		out.Stores++
		out.Coverage[d.Coverage]++
		out.Types[d.Type]++
		for _, r := range d.Matters {
			out.Matters[r.Code]++
		}
	}
	return out, nil
}

// offNote says in one sentence what is turned off.
func offNote(off []BlindSpot) string {
	if len(off) == 0 {
		return ""
	}
	parts := make([]string, 0, min(len(off), 10))
	for _, b := range off[:min(len(off), 10)] {
		parts = append(parts, b.Part)
	}
	more := ""
	if len(off) > len(parts) {
		more = fmt.Sprintf(" and %d more", len(off)-len(parts))
	}
	return "Turned off at the provider: " + strings.Join(parts, ", ") + more + ". Stores left behind by a service that was turned off cannot be seen."
}

// Changes is what happened since a point in time.
type Changes struct {
	Since       *time.Time `json:"since,omitempty" doc:"Absent when there is no earlier look to compare with"`
	New         []Store    `json:"new"`
	Vanished    []Store    `json:"vanished" doc:"Not listed any more. A store is removed after two listings missed it."`
	NewlyPublic []Store    `json:"newly_public"`
	Cut         bool       `json:"cut,omitempty" doc:"A list was longer than 500 and was cut"`
}

const maxChanges = 500

// Since reports new, vanished and newly public stores. Without a time it
// compares with the listing before the latest one of each source.
func (s *Service) Since(ctx context.Context, p *authn.Principal, source ids.UUID, since time.Time) (*Changes, error) {
	out := &Changes{New: []Store{}, Vanished: []Store{}, NewlyPublic: []Store{}}
	var e *estate
	previous := map[string]time.Time{}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
		if e, err = s.load(ctx, tx, p, source, true); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT source_id::text, started_at FROM (
			SELECT c.source_id, c.started_at, row_number() OVER (PARTITION BY c.source_id ORDER BY c.started_at DESC) AS n
			FROM scans c JOIN sources s ON s.id = c.source_id WHERE s.kind = ANY($1) AND c.kind IN ('full','discovery') AND c.status IN ('succeeded','partial')) x WHERE n = 2`, Kinds)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var at time.Time
			if err := rows.Scan(&id, &at); err != nil {
				return err
			}
			u, err := ids.ParseUUID(id)
			if err != nil {
				return err
			}
			previous[ids.Format("src", u)] = at
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	if !since.IsZero() {
		out.Since = &since
	}
	now := s.now()
	add := func(list *[]Store, x *store) {
		if len(*list) >= maxChanges {
			out.Cut = true
			return
		}
		*list = append(*list, e.describe(x, now))
	}
	for _, x := range e.stores {
		from := since
		if from.IsZero() {
			at, ok := previous[x.source]
			if !ok {
				continue // the first look: everything would be new
			}
			from = at
			if out.Since == nil || at.Before(*out.Since) {
				out.Since = &at
			}
		}
		gone := x.removedAt
		if gone == nil {
			gone = x.missingSince
		}
		switch {
		case gone != nil:
			if gone.After(from) {
				add(&out.Vanished, x)
			}
			continue
		case x.firstSeen.After(from):
			add(&out.New, x)
		}
		if x.publicSince != nil && x.publicSince.After(from) && x.attrs[cloudstore.AttrPublic] == "yes" {
			add(&out.NewlyPublic, x)
		}
	}
	return out, nil
}

// AfterScan remembers since when each store of a cloud source is public. It
// runs in the transaction that finishes a scan. A store whose answer is unknown
// keeps what was known.
func AfterScan(ctx context.Context, tx db.Tx, tenant, source ids.UUID) error {
	var kind string
	if err := tx.QueryRow(ctx, "SELECT kind FROM sources WHERE id = $1", source.String()).Scan(&kind); err != nil {
		return err
	}
	if !slices.Contains(Kinds, kind) {
		return nil
	}
	if _, err := tx.Exec(ctx, `DELETE FROM cloud_exposure x USING objects o WHERE o.id = x.object_id AND o.source_id = $1
		AND (o.attributes->>'public' = 'no' OR o.removed_at IS NOT NULL)`, source.String()); err != nil {
		return fmt.Errorf("end exposure: %w", err)
	}
	_, err := tx.Exec(ctx, `INSERT INTO cloud_exposure (tenant_id, object_id, public_since)
		SELECT $1, o.id, o.last_seen_at FROM objects o WHERE o.source_id = $2 AND o.kind = 'data_store' AND o.removed_at IS NULL AND o.attributes->>'public' = 'yes'
		ON CONFLICT (tenant_id, object_id) DO NOTHING`, tenant.String(), source.String())
	if err != nil {
		return fmt.Errorf("record exposure: %w", err)
	}
	return nil
}
