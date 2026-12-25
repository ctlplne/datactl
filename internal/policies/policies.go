// Package policies stores policy sets and revisions and runs their life
// cycle: draft, lint and simulation, proposal, independent approval. Deploying
// an approved revision to gateways is the job of package gatewayctl.
package policies

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/policy"
)

// Errors mapped to API answers.
var (
	ErrInvalid  = errors.New("policies: invalid policy")
	ErrNotFound = errors.New("policies: not found")
	ErrConflict = errors.New("policies: conflict")
	ErrOwnWork  = errors.New("policies: someone other than the author must decide")
)

func init() {
	api.MapError(ErrInvalid, http.StatusBadRequest, "invalid_request")
	api.MapError(ErrNotFound, http.StatusNotFound, "not_found")
	api.MapError(ErrConflict, http.StatusConflict, "conflict")
	api.MapError(ErrOwnWork, http.StatusForbidden, "own_work")
}

// Service manages policies.
type Service struct {
	DB *db.DB
}

// Set is a named policy with its history.
type Set struct {
	ID          string     `json:"id"`
	Slug        string     `json:"slug"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Latest      int64      `json:"latest_revision"`
	Approved    *int64     `json:"approved_revision,omitempty"`
	DeployedTo  []string   `json:"deployed_to" doc:"Gateway groups that run a revision of this policy"`
	CreatedAt   time.Time  `json:"created_at"`
	RetiredAt   *time.Time `json:"retired_at,omitempty"`
}

// Revision is one immutable version.
type Revision struct {
	SetID        string           `json:"set_id"`
	Revision     int64            `json:"revision"`
	Status       string           `json:"status" enum:"draft,proposed,approved,rejected"`
	Source       string           `json:"source" doc:"The YAML as written"`
	Digest       string           `json:"digest"`
	Title        string           `json:"title"`
	Rules        []RuleSummary    `json:"rules"`
	Findings     []policy.Finding `json:"findings" doc:"Problems and warnings found by analysis"`
	Simulation   json.RawMessage  `json:"simulation,omitempty"`
	Note         string           `json:"note"`
	CreatedBy    string           `json:"created_by"`
	CreatedAt    time.Time        `json:"created_at"`
	ProposedAt   *time.Time       `json:"proposed_at,omitempty"`
	DecidedBy    string           `json:"decided_by,omitempty"`
	DecidedAt    *time.Time       `json:"decided_at,omitempty"`
	DecisionNote string           `json:"decision_note,omitempty"`
}

// RuleSummary renders a rule for people.
type RuleSummary struct {
	ID       string        `json:"id"`
	Tier     string        `json:"tier"`
	Mode     decision.Mode `json:"mode"`
	Effect   string        `json:"effect"`
	Title    string        `json:"title"`
	Sentence string        `json:"sentence"`
}

func sum(b []byte) [32]byte { return [32]byte(crypto.HashBytes(b)) }

// Parsed is a checked document.
type Parsed struct {
	Doc       *policy.Document
	Canonical string
	Digest    string
	Findings  []policy.Finding
	Rules     []RuleSummary
}

// Check parses, compiles and analyses a policy source.
func Check(source string) (*Parsed, error) {
	doc, err := policy.Parse([]byte(source))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	canonical, err := doc.Canonical()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	digest, err := doc.Digest(sum)
	if err != nil {
		return nil, err
	}
	p := &Parsed{Doc: doc, Canonical: string(canonical), Digest: digest, Findings: policy.Lint(doc, policy.LintOptions{Now: time.Now().UTC()})}
	if p.Findings == nil {
		p.Findings = []policy.Finding{}
	}
	for i := range doc.Rules {
		r := &doc.Rules[i]
		mode := r.Mode
		if mode == "" {
			mode = decision.ModeEnforce
		}
		tier := r.Tier
		if tier == "" {
			tier = policy.TierStandard
		}
		p.Rules = append(p.Rules, RuleSummary{ID: r.ID, Tier: string(tier), Mode: mode, Effect: string(r.Effect), Title: r.Title, Sentence: policy.RenderRule(r)})
	}
	return p, nil
}

func hasErrors(fs []policy.Finding) bool {
	return slices.ContainsFunc(fs, func(f policy.Finding) bool { return f.Severity == policy.SeverityError })
}

var slug = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// CreateSet creates a policy with its first draft.
func (s *Service) CreateSet(ctx context.Context, p *authn.Principal, name, source, note string) (*Set, *Revision, error) {
	parsed, err := Check(source)
	if err != nil {
		return nil, nil, err
	}
	name = strings.TrimSpace(name)
	id := ids.New()
	sl := strings.Trim(regexp.MustCompile(`[^a-z0-9]+`).ReplaceAllString(strings.ToLower(name), "-"), "-")
	if len(sl) > 60 {
		sl = strings.Trim(sl[:60], "-")
	}
	if !slug.MatchString(sl) {
		return nil, nil, fmt.Errorf("%w: give the policy a name with letters or digits", ErrInvalid)
	}
	var set *Set
	var rev *Revision
	err = s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if _, err := tx.Exec(ctx, "INSERT INTO policy_sets (tenant_id, id, slug, name, description, owner_id, created_by) VALUES ($1,$2,$3,$4,$5,$6,$6)",
			p.Tenant.String(), id.String(), sl, name, parsed.Doc.Title, p.ID.String()); err != nil {
			if _, dup := db.IsUnique(err); dup {
				return fmt.Errorf("%w: a policy named %q already exists", ErrConflict, name)
			}
			return err
		}
		if rev, err = s.addRevision(ctx, tx, p, id, parsed, source, note); err != nil {
			return err
		}
		set, err = getSet(ctx, tx, id)
		return err
	})
	return set, rev, err
}

// AddRevision stores a new draft on top of the latest revision the author saw.
func (s *Service) AddRevision(ctx context.Context, p *authn.Principal, set ids.UUID, source, note string, basedOn int64) (*Revision, error) {
	parsed, err := Check(source)
	if err != nil {
		return nil, err
	}
	var rev *Revision
	err = s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		var latest int64
		if err := tx.QueryRow(ctx, "SELECT COALESCE((SELECT max(revision) FROM policy_revisions r WHERE r.set_id = s.id), 0) FROM policy_sets s WHERE s.id = $1 AND s.retired_at IS NULL FOR UPDATE", set.String()).Scan(&latest); err != nil {
			if db.IsNoRows(err) {
				return ErrNotFound
			}
			return err
		}
		if latest != basedOn {
			return fmt.Errorf("%w: revision %d was added meanwhile; compare with it before saving yours", ErrConflict, latest)
		}
		rev, err = s.addRevision(ctx, tx, p, set, parsed, source, note)
		return err
	})
	return rev, err
}

func (s *Service) addRevision(ctx context.Context, tx db.Tx, p *authn.Principal, set ids.UUID, parsed *Parsed, source, note string) (*Revision, error) {
	lint, err := json.Marshal(parsed.Findings)
	if err != nil {
		return nil, err
	}
	var n int64
	if err := tx.QueryRow(ctx, "SELECT COALESCE(max(revision), 0) + 1 FROM policy_revisions WHERE set_id = $1", set.String()).Scan(&n); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, "INSERT INTO policy_revisions (tenant_id, set_id, revision, source, canonical, digest, lint, note, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
		p.Tenant.String(), set.String(), n, source, parsed.Canonical, parsed.Digest, lint, note, p.ID.String()); err != nil {
		return nil, err
	}
	if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "policy.revision.create", Outcome: audit.Success,
		Target: audit.Target{Type: "policy", ID: ids.Format("pol", set)}, Detail: map[string]any{"revision": n, "digest": parsed.Digest, "rules": len(parsed.Rules)}}); err != nil {
		return nil, err
	}
	return getRevision(ctx, tx, set, n)
}

// Propose asks for an independent decision. A policy with errors cannot be
// proposed.
func (s *Service) Propose(ctx context.Context, p *authn.Principal, set ids.UUID, revision int64) (*Revision, error) {
	var out *Revision
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		r, err := getRevision(ctx, tx, set, revision)
		if err != nil {
			return err
		}
		if r.Status != "draft" {
			return fmt.Errorf("%w: only a draft can be proposed", ErrConflict)
		}
		if hasErrors(r.Findings) {
			return fmt.Errorf("%w: fix the errors found by the analysis first", ErrConflict)
		}
		if _, err := tx.Exec(ctx, "UPDATE policy_revisions SET status = 'proposed', proposed_at = now() WHERE set_id = $1 AND revision = $2", set.String(), revision); err != nil {
			return err
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "policy.propose", Outcome: audit.Success,
			Target: audit.Target{Type: "policy", ID: ids.Format("pol", set)}, Detail: map[string]any{"revision": revision, "digest": r.Digest}}); err != nil {
			return err
		}
		out, err = getRevision(ctx, tx, set, revision)
		return err
	})
	return out, err
}

// Decide approves or rejects a proposed revision. The database also refuses an
// approval by the author.
func (s *Service) Decide(ctx context.Context, p *authn.Principal, set ids.UUID, revision int64, approve bool, digest, note string) (*Revision, error) {
	var out *Revision
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		r, err := getRevision(ctx, tx, set, revision)
		if err != nil {
			return err
		}
		if r.Status != "proposed" {
			return fmt.Errorf("%w: the revision is %s", ErrConflict, r.Status)
		}
		if r.CreatedBy == ids.Format("usr", p.ID) {
			return ErrOwnWork
		}
		if digest != r.Digest {
			return fmt.Errorf("%w: the digest does not match the revision you reviewed", ErrConflict)
		}
		status, outcome := "rejected", audit.Denied
		if approve {
			status, outcome = "approved", audit.Success
		}
		if _, err := tx.Exec(ctx, "UPDATE policy_revisions SET status = $1, decided_by = $2, decided_at = now(), decision_note = $3 WHERE set_id = $4 AND revision = $5",
			status, p.ID.String(), note, set.String(), revision); err != nil {
			return err
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "policy.decide", Outcome: outcome,
			Target: audit.Target{Type: "policy", ID: ids.Format("pol", set)}, Detail: map[string]any{"revision": revision, "digest": r.Digest, "decision": status}}); err != nil {
			return err
		}
		out, err = getRevision(ctx, tx, set, revision)
		return err
	})
	return out, err
}

func getSet(ctx context.Context, tx db.Tx, id ids.UUID) (*Set, error) {
	sets, err := listSets(ctx, tx, id.String())
	if err != nil {
		return nil, err
	}
	if len(sets) == 0 {
		return nil, ErrNotFound
	}
	return &sets[0], nil
}

func listSets(ctx context.Context, tx db.Tx, one string) ([]Set, error) {
	rows, err := tx.Query(ctx, `SELECT s.id::text, s.slug, s.name, s.description, s.created_at, s.retired_at,
		COALESCE((SELECT max(revision) FROM policy_revisions r WHERE r.set_id = s.id), 0),
		(SELECT max(revision) FROM policy_revisions r WHERE r.set_id = s.id AND r.status = 'approved'),
		ARRAY(SELECT g.name FROM gateway_groups g WHERE g.set_id = s.id ORDER BY g.name)
		FROM policy_sets s WHERE ($1 = '' OR s.id::text = $1) ORDER BY s.id DESC LIMIT 1000`, one)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Set{}
	for rows.Next() {
		var x Set
		var id string
		if err := rows.Scan(&id, &x.Slug, &x.Name, &x.Description, &x.CreatedAt, &x.RetiredAt, &x.Latest, &x.Approved, &x.DeployedTo); err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return nil, err
		}
		x.ID = ids.Format("pol", u)
		out = append(out, x)
	}
	return out, rows.Err()
}

func getRevision(ctx context.Context, tx db.Tx, set ids.UUID, n int64) (*Revision, error) {
	var r Revision
	var lint, sim []byte
	var by, decided string
	err := tx.QueryRow(ctx, `SELECT revision, status, source, digest, lint, simulation, note, created_by::text, created_at, proposed_at, COALESCE(decided_by::text,''), decided_at, decision_note
		FROM policy_revisions WHERE set_id = $1 AND revision = $2`, set.String(), n).
		Scan(&r.Revision, &r.Status, &r.Source, &r.Digest, &lint, &sim, &r.Note, &by, &r.CreatedAt, &r.ProposedAt, &decided, &r.DecidedAt, &r.DecisionNote)
	if db.IsNoRows(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.SetID = ids.Format("pol", set)
	for _, x := range []struct {
		raw string
		out *string
	}{{by, &r.CreatedBy}, {decided, &r.DecidedBy}} {
		if x.raw == "" {
			continue
		}
		u, err := ids.ParseUUID(x.raw)
		if err != nil {
			return nil, err
		}
		*x.out = ids.Format("usr", u)
	}
	if err := json.Unmarshal(lint, &r.Findings); err != nil {
		return nil, err
	}
	r.Simulation = sim
	parsed, err := Check(r.Source)
	if err != nil {
		return nil, err
	}
	r.Title, r.Rules = parsed.Doc.Title, parsed.Rules
	return &r, nil
}

// Revisions lists the history of a set, newest first.
func (s *Service) Revisions(ctx context.Context, tenant, set ids.UUID) ([]Revision, error) {
	var out []Revision
	err := s.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, "SELECT revision FROM policy_revisions WHERE set_id = $1 ORDER BY revision DESC LIMIT 200", set.String())
		if err != nil {
			return err
		}
		var ns []int64
		for rows.Next() {
			var n int64
			if err := rows.Scan(&n); err != nil {
				rows.Close()
				return err
			}
			ns = append(ns, n)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(ns) == 0 {
			return ErrNotFound
		}
		for _, n := range ns {
			r, err := getRevision(ctx, tx, set, n)
			if err != nil {
				return err
			}
			out = append(out, *r)
		}
		return nil
	})
	return out, err
}

// SimulationResult reports what a draft would change for past requests.
type SimulationResult struct {
	From     time.Time         `json:"from"`
	To       time.Time         `json:"to"`
	Against  string            `json:"against" doc:"What the draft was compared with"`
	Report   *policy.SimReport `json:"report"`
	Sentence string            `json:"sentence"`
}

// Simulate replays recorded requests against a revision and stores the result
// with it, so that an approver sees the predicted disruption.
func (s *Service) Simulate(ctx context.Context, p *authn.Principal, set ids.UUID, revision int64, days int) (*SimulationResult, error) {
	to := time.Now().UTC()
	from := to.AddDate(0, 0, -days)
	res := &SimulationResult{From: from, To: to}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		var canonical string
		if err := tx.QueryRow(ctx, "SELECT canonical FROM policy_revisions WHERE set_id = $1 AND revision = $2", set.String(), revision).Scan(&canonical); err != nil {
			if db.IsNoRows(err) {
				return ErrNotFound
			}
			return err
		}
		draft, err := compile(canonical)
		if err != nil {
			return err
		}
		var current *policy.Policy
		var cur *string
		var curRev *int64
		err = tx.QueryRow(ctx, `SELECT r.canonical, r.revision FROM gateway_groups g JOIN policy_revisions r ON r.set_id = g.set_id AND r.revision = g.revision
			WHERE g.set_id = $1 ORDER BY g.updated_at DESC LIMIT 1`, set.String()).Scan(&cur, &curRev)
		switch {
		case db.IsNoRows(err):
			res.Against = "no deployed revision; every request counts as undecided before"
		case err != nil:
			return err
		default:
			if current, err = compile(*cur); err != nil {
				return err
			}
			res.Against = fmt.Sprintf("deployed revision %d", *curRev)
		}
		rows, err := tx.Query(ctx, "SELECT record->'request' FROM decisions WHERE at >= $1 AND at < $2 ORDER BY at", from, to)
		if err != nil {
			return err
		}
		defer rows.Close()
		src := &rowSource{next: func() (*decision.Request, error) {
			if !rows.Next() {
				return nil, rows.Err()
			}
			var raw []byte
			if err := rows.Scan(&raw); err != nil {
				return nil, err
			}
			var r decision.Request
			if err := json.Unmarshal(raw, &r); err != nil {
				return nil, err
			}
			return &r, nil
		}}
		if current == nil {
			current = draft
		}
		res.Report, err = policy.Simulate(ctx, current, draft, src, policy.SimOptions{})
		return err
	})
	if err != nil {
		return nil, err
	}
	res.Sentence = simulationSentence(res)
	doc, err := json.Marshal(res)
	if err != nil {
		return nil, err
	}
	err = s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE policy_revisions SET simulation = $1 WHERE set_id = $2 AND revision = $3", doc, set.String(), revision)
		return err
	})
	return res, err
}

func compile(canonical string) (*policy.Policy, error) {
	doc, err := policy.Parse([]byte(canonical))
	if err != nil {
		return nil, err
	}
	return policy.Compile(doc, policy.CompileOptions{Sum: sum})
}

type body[T any] struct{ Body T }

// Register adds the policy operations to the API.
func (s *Service) Register(a *api.API) {
	const tag = "Policies"
	api.Register(a, api.Op{ID: "list-policy-templates", Method: http.MethodGet, Path: "/api/v1/policy-templates", Tag: tag, Permission: authz.PoliciesRead, Summary: "List ready policies to start from"},
		func(context.Context, *authn.Principal, *struct{}) (*body[api.Page[TemplateInfo]], error) {
			ts, err := templates()
			if err != nil {
				return nil, err
			}
			return &body[api.Page[TemplateInfo]]{api.PageOf(ts, 1000, func(TemplateInfo) string { return "" })}, nil
		})
	api.Register(a, api.Op{ID: "list-policy-facts", Method: http.MethodGet, Path: "/api/v1/policy-facts", Tag: tag, Permission: authz.PoliciesRead, Summary: "List the facts that rules can test"},
		func(context.Context, *authn.Principal, *struct{}) (*body[api.Page[policy.Fact]], error) {
			return &body[api.Page[policy.Fact]]{api.PageOf(policy.Facts(), 1000, func(policy.Fact) string { return "" })}, nil
		})
	type checkIn struct {
		Body struct {
			Source string `json:"source" maxLength:"500000"`
		}
	}
	type checkOut struct {
		Valid    bool              `json:"valid"`
		Title    string            `json:"title"`
		Digest   string            `json:"digest"`
		Rules    []RuleSummary     `json:"rules"`
		Findings []policy.Finding  `json:"findings"`
		Errors   []policy.PosError `json:"errors"`
	}
	api.Register(a, api.Op{ID: "check-policy", Method: http.MethodPost, Path: "/api/v1/policy-check", Tag: tag, Permission: authz.PoliciesRead, Summary: "Analyse a policy text without storing it"},
		func(_ context.Context, _ *authn.Principal, in *checkIn) (*body[checkOut], error) {
			out := checkOut{Rules: []RuleSummary{}, Findings: []policy.Finding{}, Errors: []policy.PosError{}}
			p, err := Check(in.Body.Source)
			var pe *policy.ParseError
			if errors.As(err, &pe) {
				out.Errors = pe.Errors
				return &body[checkOut]{out}, nil
			}
			if err != nil {
				return nil, err
			}
			out.Valid, out.Title, out.Digest, out.Rules, out.Findings = !hasErrors(p.Findings), p.Doc.Title, p.Digest, p.Rules, p.Findings
			return &body[checkOut]{out}, nil
		})
	api.Register(a, api.Op{ID: "list-policies", Method: http.MethodGet, Path: "/api/v1/policies", Tag: tag, Permission: authz.PoliciesRead, Summary: "List policies"},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*body[api.Page[Set]], error) {
			var out []Set
			err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) { out, err = listSets(ctx, tx, ""); return err })
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Set]]{api.PageOf(out, 1000, func(Set) string { return "" })}, nil
		})
	type createIn struct {
		Body struct {
			Name   string `json:"name" minLength:"1" maxLength:"200"`
			Source string `json:"source" maxLength:"500000"`
			Note   string `json:"note" maxLength:"1000"`
		}
	}
	type createOut struct {
		Policy   Set      `json:"policy"`
		Revision Revision `json:"revision"`
	}
	api.Register(a, api.Op{ID: "create-policy", Method: http.MethodPost, Path: "/api/v1/policies", Tag: tag, Permission: authz.PoliciesAuthor, Status: http.StatusCreated, Summary: "Create a policy with its first draft"},
		func(ctx context.Context, p *authn.Principal, in *createIn) (*body[createOut], error) {
			set, rev, err := s.CreateSet(ctx, p, in.Body.Name, in.Body.Source, in.Body.Note)
			if err != nil {
				return nil, err
			}
			return &body[createOut]{createOut{*set, *rev}}, nil
		})
	api.Register(a, api.Op{ID: "list-policy-revisions", Method: http.MethodGet, Path: "/api/v1/policies/{id}/revisions", Tag: tag, Permission: authz.PoliciesRead, Summary: "Show the history of a policy"},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[api.Page[Revision]], error) {
			id, err := ids.Parse("pol", in.ID)
			if err != nil {
				return nil, err
			}
			rs, err := s.Revisions(ctx, p.Tenant, id)
			if err != nil {
				return nil, err
			}
			return &body[api.Page[Revision]]{api.PageOf(rs, 1000, func(Revision) string { return "" })}, nil
		})
	type reviseIn struct {
		api.PathID
		Body struct {
			Source  string `json:"source" maxLength:"500000"`
			Note    string `json:"note" maxLength:"1000"`
			BasedOn int64  `json:"based_on" doc:"The latest revision you saw"`
		}
	}
	api.Register(a, api.Op{ID: "add-policy-revision", Method: http.MethodPost, Path: "/api/v1/policies/{id}/revisions", Tag: tag, Permission: authz.PoliciesAuthor, Status: http.StatusCreated, Summary: "Save a new draft revision"},
		func(ctx context.Context, p *authn.Principal, in *reviseIn) (*body[Revision], error) {
			id, err := ids.Parse("pol", in.ID)
			if err != nil {
				return nil, err
			}
			r, err := s.AddRevision(ctx, p, id, in.Body.Source, in.Body.Note, in.Body.BasedOn)
			if err != nil {
				return nil, err
			}
			return &body[Revision]{*r}, nil
		})
	type RevisionPath struct {
		ID       string `path:"id" maxLength:"40"`
		Revision int64  `path:"revision" minimum:"1"`
	}
	type compareIn struct {
		RevisionPath
		With int64 `query:"with" minimum:"1" doc:"The older revision to compare with"`
	}
	type compareOut struct {
		Changes []policy.Change `json:"changes"`
	}
	api.Register(a, api.Op{ID: "compare-policy-revisions", Method: http.MethodGet, Path: "/api/v1/policies/{id}/revisions/{revision}/changes", Tag: tag, Permission: authz.PoliciesRead, Summary: "Describe in plain language what changed between two revisions"},
		func(ctx context.Context, p *authn.Principal, in *compareIn) (*body[compareOut], error) {
			id, err := ids.Parse("pol", in.ID)
			if err != nil {
				return nil, err
			}
			out := compareOut{Changes: []policy.Change{}}
			err = s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
				a, err := getRevision(ctx, tx, id, in.With)
				if err != nil {
					return err
				}
				b, err := getRevision(ctx, tx, id, in.Revision)
				if err != nil {
					return err
				}
				da, err := policy.Parse([]byte(a.Source))
				if err != nil {
					return err
				}
				dbb, err := policy.Parse([]byte(b.Source))
				if err != nil {
					return err
				}
				if c := policy.Diff(da, dbb); c != nil {
					out.Changes = c
				}
				return nil
			})
			if err != nil {
				return nil, err
			}
			return &body[compareOut]{out}, nil
		})
	type simIn struct {
		RevisionPath
		Body struct {
			Days int `json:"days" minimum:"1" maximum:"90"`
		}
	}
	api.Register(a, api.Op{ID: "simulate-policy", Method: http.MethodPost, Path: "/api/v1/policies/{id}/revisions/{revision}/simulate", Tag: tag, Permission: authz.PoliciesAuthor, Summary: "Replay past requests to see who a revision would affect"},
		func(ctx context.Context, p *authn.Principal, in *simIn) (*body[SimulationResult], error) {
			id, err := ids.Parse("pol", in.ID)
			if err != nil {
				return nil, err
			}
			r, err := s.Simulate(ctx, p, id, in.Revision, in.Body.Days)
			if err != nil {
				return nil, err
			}
			return &body[SimulationResult]{*r}, nil
		})
	api.Register(a, api.Op{ID: "propose-policy", Method: http.MethodPost, Path: "/api/v1/policies/{id}/revisions/{revision}/propose", Tag: tag, Permission: authz.PoliciesAuthor, Summary: "Ask an independent person to approve a revision"},
		func(ctx context.Context, p *authn.Principal, in *RevisionPath) (*body[Revision], error) {
			id, err := ids.Parse("pol", in.ID)
			if err != nil {
				return nil, err
			}
			r, err := s.Propose(ctx, p, id, in.Revision)
			if err != nil {
				return nil, err
			}
			return &body[Revision]{*r}, nil
		})
	type decideIn struct {
		RevisionPath
		Body struct {
			Approve bool   `json:"approve"`
			Digest  string `json:"digest" doc:"Digest of the revision you reviewed"`
			Note    string `json:"note" minLength:"3" maxLength:"1000"`
		}
	}
	api.Register(a, api.Op{ID: "decide-policy", Method: http.MethodPost, Path: "/api/v1/policies/{id}/revisions/{revision}/decision", Tag: tag, Permission: authz.PoliciesApprove, StepUp: true, Summary: "Approve or reject a proposed revision"},
		func(ctx context.Context, p *authn.Principal, in *decideIn) (*body[Revision], error) {
			id, err := ids.Parse("pol", in.ID)
			if err != nil {
				return nil, err
			}
			r, err := s.Decide(ctx, p, id, in.Revision, in.Body.Approve, in.Body.Digest, in.Body.Note)
			if err != nil {
				return nil, err
			}
			return &body[Revision]{*r}, nil
		})
}
