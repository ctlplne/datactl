package access

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// ErrInvalid means a question that cannot be answered as asked.
var ErrInvalid = errors.New("access: invalid input")

func init() {
	api.MapError(ErrNotFound, http.StatusNotFound, "not_found")
	api.MapError(ErrInvalid, http.StatusBadRequest, "invalid_request")
	api.MapError(ErrTooLarge, http.StatusUnprocessableEntity, "source_too_large")
}

// Service answers access questions.
type Service struct {
	DB  *db.DB
	Now func() time.Time
	// Changed hears when an approval changes what counts as excess in a source.
	Changed func(ctx context.Context, tx db.Tx, tenant, source ids.UUID) error

	mu     sync.Mutex
	graphs map[graphKey]*Graph
	order  []graphKey
}

type graphKey struct {
	tenant, source ids.UUID
	collected      int64
}

const keptGraphs = 32

// graph returns the current graph of a source, kept in memory until the next
// permission collection.
func (s *Service) graph(ctx context.Context, tx db.Tx, tenant, source ids.UUID, at time.Time) (*Graph, error) {
	if !at.IsZero() {
		return LoadGraph(ctx, tx, source, at)
	}
	var collected *time.Time
	if err := tx.QueryRow(ctx, "SELECT access_at FROM sources WHERE id = $1", source.String()).Scan(&collected); err != nil {
		if db.IsNoRows(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	key := graphKey{tenant: tenant, source: source}
	if collected != nil {
		key.collected = collected.UnixMicro()
	}
	s.mu.Lock()
	g := s.graphs[key]
	s.mu.Unlock()
	// Expiries pass while a graph is kept, so it never gets old.
	if g != nil && time.Since(g.at) < 5*time.Minute {
		// Gaps can appear between two complete reads, which a kept graph does
		// not notice.
		unread, err := groupGaps(ctx, tx, source, time.Time{})
		if err != nil {
			return nil, err
		}
		return g.withGaps(unread), nil
	}
	g, err := LoadGraph(ctx, tx, source, time.Time{})
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.graphs == nil {
		s.graphs = map[graphKey]*Graph{}
	}
	if _, ok := s.graphs[key]; !ok {
		s.order = append(s.order, key)
	}
	s.graphs[key] = g
	for len(s.order) > keptGraphs {
		delete(s.graphs, s.order[0])
		s.order = s.order[1:]
	}
	return g, nil
}

func (s *Service) evaluator(ctx context.Context, tx db.Tx, tenant ids.UUID, object ids.UUID, action string, at time.Time) (*Evaluator, error) {
	o, source, err := LoadObject(ctx, tx, object)
	if err != nil {
		return nil, err
	}
	g, err := s.graph(ctx, tx, tenant, source, at)
	if err != nil {
		return nil, err
	}
	if err := markObjects(ctx, tx, []*Object{o}, at); err != nil {
		return nil, err
	}
	grants, err := LoadGrants(ctx, tx, objectIDs(o), at)
	if err != nil {
		return nil, err
	}
	return NewEvaluator(g, o, action, grants), nil
}

// PrincipalBrief names an account, group or role.
type PrincipalBrief struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Email    string `json:"email,omitempty"`
	Members  string `json:"members,omitempty" enum:"unknown" doc:"Set for a group or role whose members datactl cannot see; it then stands for all of them"`
	Outside  bool   `json:"outside,omitempty" doc:"Belongs to another organisation"`
	Enabled  *bool  `json:"enabled,omitempty" doc:"Absent when the provider does not say"`
	Identity string `json:"identity_id,omitempty" doc:"The person, service or agent behind the account, when known"`
}

func brief(p *Principal) PrincipalBrief {
	b := PrincipalBrief{ID: ids.Format("prn", p.ID), Name: p.Name, Kind: p.Kind, Email: p.Email, Enabled: p.Enabled, Outside: p.Outside()}
	if p.Opaque() {
		b.Members = connector.MembersUnknown
	}
	if !p.Identity.IsNil() {
		b.Identity = ids.Format("idn", p.Identity)
	}
	return b
}

// Reader is one identity that can reach an object, or nearly can.
type Reader struct {
	Principal  PrincipalBrief `json:"principal"`
	State      State          `json:"state" enum:"allowed,limited,possible,blocked"`
	Summary    string         `json:"summary" doc:"The shortest way, in words"`
	Columns    []string       `json:"columns,omitempty" doc:"Present when only these columns are readable"`
	Conditions []string       `json:"conditions,omitempty" doc:"Row conditions, or what has to be true or done first"`
	Paths      int            `json:"paths" doc:"Number of ways that lead there"`
	Since      time.Time      `json:"since" doc:"When datactl first saw the grant of the shortest way"`
	LastUsed   *time.Time     `json:"last_used,omitempty" doc:"Last observed use; absent when the source reports no activity"`
	Approval   *ApprovalBrief `json:"approval,omitempty" doc:"Somebody responsible wants this access"`
}

// ObjectAccess answers who can reach an object.
type ObjectAccess struct {
	Object      string     `json:"object_id"`
	Path        string     `json:"path"`
	Action      string     `json:"action"`
	AsOf        *time.Time `json:"as_of,omitempty"`
	CollectedAt *time.Time `json:"collected_at,omitempty" doc:"When the permissions were last read; absent means never"`
	// Set when the answer rests on permissions that could not be read again.
	UnconfirmedSince *time.Time       `json:"unconfirmed_since,omitempty" doc:"The permissions here could not be confirmed since this time; what is shown is what was last known"`
	Everybody        bool             `json:"everybody" doc:"A grant to everybody of the source applies"`
	Limits           []string         `json:"limits" doc:"What this answer cannot see"`
	Counts           map[string]int64 `json:"counts" doc:"Identities by state, and by kind for those who can reach the object"`
	Items            []Reader         `json:"items"`
	Next             string           `json:"next,omitempty"`
}

// visible checks that the caller may see an object's source.
func visible(ctx context.Context, tx db.Tx, p *authn.Principal, perm authz.Permission, object ids.UUID) error {
	all, sources, sites := p.Access.Filter(perm)
	var ok bool
	err := tx.QueryRow(ctx, `SELECT $2 OR s.id = ANY($3::uuid[]) OR s.site_id = ANY($4::uuid[]) FROM objects o JOIN sources s ON s.id = o.source_id WHERE o.id = $1`,
		object.String(), all, sources, sites).Scan(&ok)
	if db.IsNoRows(err) || err == nil && !ok {
		return ErrNotFound
	}
	return err
}

// Query narrows a list of readers.
type Query struct {
	Action string
	State  string
	Kind   string
	At     time.Time
	After  string
	Limit  int
}

var actions = []string{"read", "write", "delete", "admin", "share", "list"}

// Readers answers who can perform an action on an object.
func (s *Service) Readers(ctx context.Context, p *authn.Principal, object ids.UUID, q Query) (*ObjectAccess, error) {
	if q.Action == "" {
		q.Action = "read"
	}
	if !slices.Contains(actions, q.Action) {
		return nil, fmt.Errorf("%w: unknown action %q", ErrInvalid, q.Action)
	}
	var out *ObjectAccess
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if err := visible(ctx, tx, p, authz.AccessRead, object); err != nil {
			return err
		}
		e, err := s.evaluator(ctx, tx, p.Tenant, object, q.Action, q.At)
		if err != nil {
			return err
		}
		out = describeObject(e, object, q)
		used, err := lastUse(ctx, tx, object, out.Items)
		if err != nil {
			return err
		}
		approved, err := LoadApprovals(ctx, tx, e.g.Source, s.now())
		if err != nil {
			return err
		}
		for i := range out.Items {
			r := &out.Items[i]
			if t, ok := used[r.Principal.ID]; ok {
				r.LastUsed = &t
			}
			who, err := ids.Parse("prn", r.Principal.ID)
			if err != nil {
				return err
			}
			r.Approval = approved.Of(who, e.o, q.Action)
		}
		return nil
	})
	return out, err
}

func describeObject(e *Evaluator, object ids.UUID, q Query) *ObjectAccess {
	out := &ObjectAccess{Object: ids.Format("obj", object), Path: e.o.Path, Action: q.Action, Limits: []string{}, Counts: map[string]int64{}, Items: []Reader{}}
	if !q.At.IsZero() {
		at := q.At
		out.AsOf = &at
	}
	if e.g.Complete {
		at := e.g.CollectedAt
		out.CollectedAt = &at
	} else {
		out.Limits = append(out.Limits, "The permissions of this source were never read completely. Run an access scan.")
	}
	if e.r.missing != "" {
		out.Limits = append(out.Limits, e.r.missing)
	}
	if since, ok := e.Unconfirmed(); ok {
		out.UnconfirmedSince = &since
		out.Limits = append(out.Limits, unconfirmedSentence(since))
	}
	_, out.Everybody = e.Actors()
	var all []Access
	unknown := 0
	for _, a := range e.All() {
		if a.Principal.Opaque() && stateRank[a.State] >= stateRank[Possible] {
			unknown++
		}
		out.Counts[string(a.State)]++
		if stateRank[a.State] >= stateRank[Limited] {
			out.Counts["kind."+a.Principal.Kind]++
		}
		if (q.State == "" || string(a.State) == q.State) && (q.Kind == "" || a.Principal.Kind == q.Kind) {
			all = append(all, a)
		}
	}
	slices.SortFunc(all, func(a, b Access) int {
		if c := stateRank[b.State] - stateRank[a.State]; c != 0 {
			return c
		}
		if c := strings.Compare(a.Principal.Name, b.Principal.Name); c != 0 {
			return c
		}
		return strings.Compare(a.Principal.ID.String(), b.Principal.ID.String())
	})
	if unknown > 0 {
		out.Limits = append(out.Limits, fmt.Sprintf("The source does not say who belongs to %d of the groups and roles in this list. Each stands for everybody in it.", unknown))
	}
	from := 0
	if q.After != "" {
		for i, a := range all {
			if ids.Format("prn", a.Principal.ID) == q.After {
				from = i + 1
			}
		}
	}
	for _, a := range all[from:] {
		if len(out.Items) == q.Limit {
			out.Next = out.Items[len(out.Items)-1].Principal.ID
			break
		}
		out.Items = append(out.Items, e.reader(a))
	}
	return out
}

func (e *Evaluator) reader(a Access) Reader {
	best := a.Paths[0]
	r := Reader{Principal: brief(a.Principal), State: a.State, Summary: e.words(best), Columns: a.Columns, Paths: len(a.Paths), Since: best.Grant.Since}
	r.Conditions = append(append(r.Conditions, best.Limits...), best.Open...)
	if best.Why != "" {
		r.Conditions = append(r.Conditions, best.Why)
	}
	return r
}

// words tells a path in one sentence.
func (e *Evaluator) words(pa Path) string {
	var chain []string
	for _, s := range pa.Steps {
		if g := e.g.principals[s.Group]; g != nil {
			chain = append(chain, g.Name)
		}
	}
	native := pa.Grant.Native
	on := ""
	if pa.On.ID != e.o.ID {
		on = " on " + pa.On.Kind + " " + pa.On.Name
	}
	switch {
	case pa.Broad:
		return "everybody has " + native + on
	case len(chain) == 0:
		return "has " + native + on + " directly"
	}
	return "member of " + strings.Join(chain, ", then ") + ", which has " + native + on
}

func lastUse(ctx context.Context, tx db.Tx, object ids.UUID, items []Reader) (map[string]time.Time, error) {
	out := map[string]time.Time{}
	if len(items) == 0 {
		return out, nil
	}
	var list []string
	for _, r := range items {
		u, err := ids.Parse("prn", r.Principal.ID)
		if err != nil {
			return nil, err
		}
		list = append(list, u.String())
	}
	rows, err := tx.Query(ctx, "SELECT principal_id::text, max(at) FROM activity WHERE object_id = $1 AND principal_id = ANY($2::uuid[]) AND outcome = 'success' GROUP BY 1", object.String(), list)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var at time.Time
		if err := rows.Scan(&id, &at); err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return nil, err
		}
		out[ids.Format("prn", u)] = at
	}
	return out, rows.Err()
}

// StepInfo is one membership on a path.
type StepInfo struct {
	ID        string         `json:"id"`
	Member    PrincipalBrief `json:"member"`
	Group     PrincipalBrief `json:"group"`
	Inherits  bool           `json:"inherits"`
	Condition string         `json:"condition,omitempty" doc:"Provider wording"`
	Since     time.Time      `json:"since"`
	Removable bool           `json:"removable" doc:"datactl knows how to remove exactly this membership"`
}

// GrantInfo is the permission at the end of a path.
type GrantInfo struct {
	ID        string         `json:"id"`
	Holder    PrincipalBrief `json:"holder"`
	On        string         `json:"on" doc:"The object or container that carries the grant"`
	OnID      string         `json:"on_id"`
	Native    string         `json:"native" doc:"Provider wording"`
	Deny      bool           `json:"deny,omitempty"`
	Columns   []string       `json:"columns,omitempty"`
	Condition string         `json:"condition,omitempty"`
	Since     time.Time      `json:"since"`
	Removable bool           `json:"removable"`
}

// PathInfo is one explained way.
type PathInfo struct {
	State  State      `json:"state"`
	Steps  []StepInfo `json:"steps"`
	Grant  GrantInfo  `json:"grant"`
	Limits []string   `json:"limits,omitempty" doc:"Conditions on the rows"`
	Open   []string   `json:"open,omitempty" doc:"What has to be true or done first"`
	Why    string     `json:"why,omitempty" doc:"Why this way does not work"`
}

// Explanation answers why one identity can or cannot reach an object.
type Explanation struct {
	Object           string         `json:"object_id"`
	Path             string         `json:"path"`
	Action           string         `json:"action"`
	Principal        PrincipalBrief `json:"principal"`
	State            State          `json:"state" enum:"allowed,limited,possible,blocked,none"`
	Summary          string         `json:"summary"`
	Columns          []string       `json:"columns,omitempty"`
	Paths            []PathInfo     `json:"paths"`
	Denials          []PathInfo     `json:"denials"`
	Fixes            []Fix          `json:"fixes" doc:"Single removals that end this access, those with the fewest side effects first"`
	Limits           []string       `json:"limits"`
	UnconfirmedSince *time.Time     `json:"unconfirmed_since,omitempty" doc:"The permissions here could not be confirmed since this time"`
}

// FixStep is one removal in a fix.
type FixStep struct {
	Kind     string `json:"kind" enum:"membership,grant"`
	ID       string `json:"id" doc:"The membership or grant to remove"`
	Text     string `json:"text"`
	Possible bool   `json:"possible" doc:"datactl knows how to make exactly this change"`
}

// Fix is a set of removals that ends an access. None of its steps can be left
// out.
type Fix struct {
	Steps    []FixStep        `json:"steps"`
	Others   []PrincipalBrief `json:"others" doc:"Other identities that would also lose access to this object"`
	Keeps    int              `json:"keeps" doc:"Identities that keep their access to this object"`
	Impact   *Impact          `json:"impact,omitempty" doc:"Everything else the removals change in this source"`
	Possible bool             `json:"possible" doc:"datactl knows how to make every step"`

	removal Removal
}

func (e *Evaluator) pathInfo(pa Path) PathInfo {
	out := PathInfo{State: pa.State, Steps: []StepInfo{}, Limits: pa.Limits, Open: pa.Open, Why: pa.Why}
	for _, s := range pa.Steps {
		out.Steps = append(out.Steps, StepInfo{ID: ids.Format("mem", s.ID), Member: brief(e.g.principals[s.Member]), Group: brief(e.g.principals[s.Group]), Inherits: s.Inherits,
			Condition: s.Condition, Since: s.Since, Removable: s.ChangeRef != ""})
	}
	g := pa.Grant
	out.Grant = GrantInfo{ID: ids.Format("agr", g.ID), Holder: brief(e.g.principals[g.Principal]), On: strings.TrimSpace(pa.On.Kind + " " + pa.On.Name), OnID: ids.Format("obj", pa.On.ID),
		Native: g.Native, Deny: g.Deny, Columns: g.Columns, Condition: g.Condition, Since: g.Since, Removable: g.ChangeRef != ""}
	return out
}

// Explain answers why an identity can or cannot act on an object.
func (s *Service) Explain(ctx context.Context, p *authn.Principal, object, principal ids.UUID, action string, at time.Time) (*Explanation, error) {
	if action == "" {
		action = "read"
	}
	if !slices.Contains(actions, action) {
		return nil, fmt.Errorf("%w: unknown action %q", ErrInvalid, action)
	}
	var out *Explanation
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if err := visible(ctx, tx, p, authz.AccessRead, object); err != nil {
			return err
		}
		e, err := s.evaluator(ctx, tx, p.Tenant, object, action, at)
		if err != nil {
			return err
		}
		who := e.g.principals[principal]
		if who == nil {
			return ErrNotFound
		}
		a := e.For(who)
		out = &Explanation{Object: ids.Format("obj", object), Path: e.o.Path, Action: action, Principal: brief(who), State: a.State, Columns: a.Columns,
			Paths: []PathInfo{}, Denials: []PathInfo{}, Fixes: []Fix{}, Limits: []string{}}
		for _, pa := range a.Paths {
			out.Paths = append(out.Paths, e.pathInfo(pa))
		}
		for _, pa := range a.Denied {
			out.Denials = append(out.Denials, e.pathInfo(pa))
		}
		if a.Missing != "" {
			out.Limits = append(out.Limits, a.Missing)
		}
		if since, ok := e.Unconfirmed(); ok {
			out.UnconfirmedSince = &since
			out.Limits = append(out.Limits, unconfirmedSentence(since))
		}
		if len(a.Paths) > 0 {
			out.Summary = who.Name + " " + e.words(a.Paths[0])
		} else {
			out.Summary = "No permission leads from " + who.Name + " to " + e.o.Path + "."
		}
		if stateRank[a.State] < stateRank[Possible] || !at.IsZero() {
			return nil
		}
		var more bool
		if out.Fixes, more = e.fixes(who); more {
			out.Limits = append(out.Limits, "There are more ways to end this access than are shown.")
		}
		removals := make([]Removal, len(out.Fixes))
		for i := range out.Fixes {
			removals[i] = out.Fixes[i].removal
		}
		impacts, err := impactsOf(ctx, tx, e.g, action, removals, explanationPairs)
		if err != nil {
			return err
		}
		partly := 0
		for i, im := range impacts {
			out.Fixes[i].Impact = im
			if !im.Complete {
				partly = max(partly, im.Examined)
			}
		}
		if partly > 0 {
			out.Limits = append(out.Limits, fmt.Sprintf("What the removals would change was compared on no more than %d objects for each, the most sensitive first. Where an impact says it is not complete, its numbers are at least this high.", partly))
		}
		slices.SortStableFunc(out.Fixes, func(a, b Fix) int {
			if c := a.order(b); c != 0 {
				return c
			}
			return cmp.Compare(a.Impact.Total, b.Impact.Total)
		})
		return nil
	})
	return out, err
}

func (f Fix) order(o Fix) int {
	if f.Possible != o.Possible {
		if f.Possible {
			return -1
		}
		return 1
	}
	return cmp.Or(cmp.Compare(len(f.Others), len(o.Others)), cmp.Compare(len(f.Steps), len(o.Steps)))
}

const (
	fixSteps = 4   // removals that one proposal combines
	fixTries = 300 // evaluations for one question
	fixShown = 6   // proposals whose full side effects are worked out
)

type closing struct {
	kind     string
	id       ids.UUID
	text     string
	possible bool
}

func removalOf(set []closing) Removal {
	var rm Removal
	for _, c := range set {
		if c.kind == "membership" {
			rm.Memberships = append(rm.Memberships, c.id)
		} else {
			rm.Grants = append(rm.Grants, c.id)
		}
	}
	return rm
}

// cuts lists what could be removed to close the best way that is still open.
func (e *Evaluator) cuts(who *Principal, after *Evaluator) []closing {
	for _, pa := range after.For(who).Paths {
		if stateRank[pa.State] < stateRank[Possible] {
			continue
		}
		var out []closing
		for _, s := range pa.Steps {
			out = append(out, closing{"membership", s.ID, "Remove " + e.g.principals[s.Member].Name + " from " + e.g.principals[s.Group].Name, s.ChangeRef != ""})
		}
		return append(out, closing{"grant", pa.Grant.ID, "Remove " + pa.Grant.Native + " on " + pa.On.Name + " from " + e.g.principals[pa.Grant.Principal].Name, pa.Grant.ChangeRef != ""})
	}
	return nil
}

// fixes finds the smallest sets of removals that end an access. Any set that
// works has to close the best way that is still open, so only its steps are
// tried, smaller sets first. Every result is evaluated for everybody who can
// reach the object. The second value tells that more would exist.
func (e *Evaluator) fixes(who *Principal) (out []Fix, more bool) {
	var found [][]closing
	covers := func(set []closing) bool {
		return slices.ContainsFunc(found, func(f []closing) bool {
			return !slices.ContainsFunc(f, func(c closing) bool { return !slices.Contains(set, c) })
		})
	}
	queue, seen := [][]closing{nil}, map[string]bool{}
	for tries := 0; len(queue) > 0; tries++ {
		if tries == fixTries {
			more = true
			break
		}
		set := queue[0]
		queue = queue[1:]
		if covers(set) {
			continue
		}
		next := e.cuts(who, e.After(removalOf(set)))
		if len(next) == 0 {
			found = append(found, set)
			continue
		}
		if len(set) == fixSteps {
			more = true
			continue
		}
		for _, c := range next {
			with := append(slices.Clone(set), c)
			keys := make([]string, len(with))
			for i, x := range with {
				keys[i] = x.id.String()
			}
			slices.Sort(keys)
			if k := strings.Join(keys, " "); !seen[k] {
				seen[k] = true
				queue = append(queue, with)
			}
		}
	}
	if len(found) == 0 {
		// Many separate ways. Closing each one at the identity itself always
		// works and touches nobody else.
		var set []closing
		for next := e.cuts(who, e); len(next) > 0 && len(set) < 200; next = e.cuts(who, e.After(removalOf(set))) {
			set = append(set, next[0])
		}
		found = append(found, set)
	}
	before := map[ids.UUID]State{}
	for _, a := range e.All() {
		before[a.Principal.ID] = a.State
	}
	for _, set := range found {
		f := Fix{Others: []PrincipalBrief{}, Possible: true, removal: removalOf(set)}
		for _, c := range set {
			f.Steps = append(f.Steps, FixStep{Kind: c.kind, ID: ids.Format(map[string]string{"membership": "mem", "grant": "agr"}[c.kind], c.id), Text: c.text, Possible: c.possible})
			f.Possible = f.Possible && c.possible
		}
		still := map[ids.UUID]State{}
		for _, a := range e.After(f.removal).All() {
			still[a.Principal.ID] = a.State
		}
		for pid, was := range before {
			switch {
			case pid == who.ID || stateRank[was] < stateRank[Possible]:
			case stateRank[still[pid]] < stateRank[was]:
				f.Others = append(f.Others, brief(e.g.principals[pid]))
			default:
				f.Keeps++
			}
		}
		slices.SortFunc(f.Others, func(a, b PrincipalBrief) int { return strings.Compare(a.Name, b.Name) })
		out = append(out, f)
	}
	slices.SortStableFunc(out, Fix.order)
	if len(out) > fixShown {
		out, more = out[:fixShown], true
	}
	return out, more
}
