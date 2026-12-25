package exposure

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// activeWeights are those that count now: the last activated version, or the
// built-in ones.
func activeWeights(ctx context.Context, tx db.Tx) (int, Weights, error) {
	var version int
	var raw []byte
	err := tx.QueryRow(ctx, "SELECT version, weights FROM exposure_weights WHERE activated_at IS NOT NULL ORDER BY activated_at DESC, version DESC LIMIT 1").Scan(&version, &raw)
	if db.IsNoRows(err) {
		return 0, DefaultWeights(), nil
	}
	if err != nil {
		return 0, nil, err
	}
	w := Weights{}
	return version, w, json.Unmarshal(raw, &w)
}

func weightsOf(ctx context.Context, tx db.Tx, version int) (Weights, error) {
	if version == 0 {
		return DefaultWeights(), nil
	}
	var raw []byte
	if err := tx.QueryRow(ctx, "SELECT weights FROM exposure_weights WHERE version = $1", version).Scan(&raw); err != nil {
		return nil, err
	}
	w := Weights{}
	return w, json.Unmarshal(raw, &w)
}

// Move is one object in a preview.
type Move struct {
	Object   string `json:"object_id"`
	Path     string `json:"path"`
	Score    int    `json:"score"`
	Previous int    `json:"previous"`
	Position int    `json:"position" doc:"Place in the new list, from 1"`
	Was      int    `json:"was,omitempty" doc:"Place in the present list; absent when it was not among the first hundred"`
}

// Preview says what new weights would do to the data as it is now.
type Preview struct {
	Objects   int64  `json:"objects"`
	Higher    int64  `json:"higher"`
	Lower     int64  `json:"lower"`
	Unchanged int64  `json:"unchanged"`
	Top       []Move `json:"top" doc:"The first twenty under the new weights"`
	Limited   bool   `json:"limited,omitempty" doc:"There are more objects than a preview looks at"`
}

// Version is one version of the weights.
type Version struct {
	Version     int        `json:"version"`
	Weights     Weights    `json:"weights"`
	Reason      string     `json:"reason,omitempty"`
	BasedOn     int        `json:"based_on"`
	Active      bool       `json:"active"`
	CreatedBy   string     `json:"created_by,omitempty"`
	CreatedAt   *time.Time `json:"created_at,omitempty"`
	ActivatedBy string     `json:"activated_by,omitempty"`
	ActivatedAt *time.Time `json:"activated_at,omitempty"`
	Preview     *Preview   `json:"preview,omitempty"`
}

const (
	previewMost = 2_000_000
	previewPage = 5000
	previewTop  = 20
)

type placed struct {
	object          string
	score, previous int
}

// best keeps the highest of many, in order.
func best(list []placed, x placed, n int) []placed {
	i, _ := slices.BinarySearchFunc(list, x, func(a, b placed) int {
		if a.score != b.score {
			return b.score - a.score
		}
		return strings.Compare(a.object, b.object)
	})
	if i >= n {
		return list
	}
	list = slices.Insert(list, i, x)
	return list[:min(len(list), n)]
}

// preview computes every rank again from the stored facts.
func (s *Service) preview(ctx context.Context, tx db.Tx, w Weights) (*Preview, error) {
	out := &Preview{Top: []Move{}}
	now := s.now()
	var top, present []placed
	after := ids.Nil.String()
	for {
		rows, err := tx.Query(ctx, "SELECT object_id::text, score, facts FROM exposure_scores WHERE object_id > $1 ORDER BY object_id LIMIT $2", after, previewPage)
		if err != nil {
			return nil, err
		}
		var objects []string
		var scores []int
		var facts []record
		for rows.Next() {
			var id string
			var score int
			var raw []byte
			var f record
			if err := rows.Scan(&id, &score, &raw); err != nil {
				rows.Close()
				return nil, err
			}
			if err := json.Unmarshal(raw, &f); err != nil {
				rows.Close()
				return nil, err
			}
			objects, scores, facts = append(objects, id), append(scores, score), append(facts, f)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		if len(objects) == 0 {
			break
		}
		aside, err := loadAside(ctx, tx, objects, now)
		if err != nil {
			return nil, err
		}
		for i, id := range objects {
			u, err := ids.ParseUUID(id)
			if err != nil {
				return nil, err
			}
			x := placed{object: id, score: Rank(facts[i].Facts, w, aside[u]).Score, previous: scores[i]}
			switch {
			case x.score > x.previous:
				out.Higher++
			case x.score < x.previous:
				out.Lower++
			default:
				out.Unchanged++
			}
			top = best(top, x, previewTop)
			present = best(present, placed{object: id, score: scores[i]}, 100)
			after = id
		}
		out.Objects += int64(len(objects))
		if len(objects) < previewPage {
			break
		}
		if out.Objects >= previewMost {
			out.Limited = true
			break
		}
	}
	was := map[string]int{}
	for i, p := range present {
		was[p.object] = i + 1
	}
	for i, p := range top {
		u, err := ids.ParseUUID(p.object)
		if err != nil {
			return nil, err
		}
		out.Top = append(out.Top, Move{Object: ids.Format("obj", u), Score: p.score, Previous: p.previous, Position: i + 1, Was: was[p.object]})
	}
	return out, nil
}

// NewWeights is a proposal of other weights.
type NewWeights struct {
	Weights Weights `json:"weights" doc:"A weight from 0 to 1000 for every factor"`
	Reason  string  `json:"reason" minLength:"10" maxLength:"2000"`
}

// Draft stores new weights with what they would change. They count for nothing
// until they are activated.
func (s *Service) Draft(ctx context.Context, p *authn.Principal, in NewWeights) (*Version, error) {
	if !p.Access.Can(authz.ExposureWeights) {
		return nil, ErrDenied
	}
	if err := in.Weights.Check(); err != nil {
		return nil, err
	}
	var version int
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		active, _, err := activeWeights(ctx, tx)
		if err != nil {
			return err
		}
		preview, err := s.preview(ctx, tx, in.Weights)
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, "SELECT COALESCE(max(version), 0) + 1 FROM exposure_weights").Scan(&version); err != nil {
			return err
		}
		w, err := json.Marshal(in.Weights)
		if err != nil {
			return err
		}
		pv, err := json.Marshal(preview)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO exposure_weights (tenant_id, version, weights, reason, based_on, preview, created_by, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
			p.Tenant.String(), version, w, strings.TrimSpace(in.Reason), active, pv, p.ID.String(), s.now()); err != nil {
			if _, dup := db.IsUnique(err); dup {
				return fmt.Errorf("%w: somebody else saved a draft at the same moment; try again", ErrState)
			}
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "exposure.weights.draft", Outcome: audit.Success, Target: audit.Target{Type: "exposure_weights", ID: fmt.Sprint(version)},
			Detail: map[string]any{"version": version, "based_on": active}})
	})
	if err != nil {
		return nil, err
	}
	return s.WeightsVersion(ctx, p, version)
}

// Activate makes a draft count. It is refused when other weights were activated
// since its preview was made: then the preview compared with something else.
func (s *Service) Activate(ctx context.Context, p *authn.Principal, version int) (*Version, error) {
	if !p.Access.Can(authz.ExposureWeights) {
		return nil, ErrDenied
	}
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('exposure-weights/' || $1, 0))", p.Tenant.String()); err != nil {
			return err
		}
		var based int
		var done *time.Time
		err := tx.QueryRow(ctx, "SELECT based_on, activated_at FROM exposure_weights WHERE version = $1", version).Scan(&based, &done)
		if db.IsNoRows(err) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		active, _, err := activeWeights(ctx, tx)
		switch {
		case err != nil:
			return err
		case done != nil:
			return fmt.Errorf("%w: this version was activated before. Save it again as a new draft", ErrState)
		case based != active:
			return fmt.Errorf("%w: other weights were activated since the preview. Save a new draft and look again", ErrState)
		}
		if _, err := tx.Exec(ctx, "UPDATE exposure_weights SET activated_by = $1, activated_at = $2 WHERE version = $3", p.ID.String(), s.now(), version); err != nil {
			return err
		}
		if err := enqueueAll(ctx, tx, p.Tenant); err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "exposure.weights.activate", Outcome: audit.Success, Target: audit.Target{Type: "exposure_weights", ID: fmt.Sprint(version)},
			Detail: map[string]any{"version": version, "replaces": based}})
	})
	if err != nil {
		return nil, err
	}
	return s.WeightsVersion(ctx, p, version)
}

func enqueueAll(ctx context.Context, tx db.Tx, tenant ids.UUID) error {
	rows, err := tx.Query(ctx, "SELECT id::text FROM sources WHERE status <> 'retired' ORDER BY id LIMIT 10000")
	if err != nil {
		return err
	}
	list, err := scanIDs(rows)
	if err != nil {
		return err
	}
	for _, id := range list {
		if err := Enqueue(ctx, tx, tenant, id); err != nil {
			return err
		}
	}
	return nil
}

type idRows interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close()
}

func scanIDs(rows idRows) ([]ids.UUID, error) {
	defer rows.Close()
	var out []ids.UUID
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(s)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

const versionColumns = `version, weights, reason, based_on, COALESCE((SELECT display_name FROM users u WHERE u.id = w.created_by),''), created_at,
	COALESCE((SELECT display_name FROM users u WHERE u.id = w.activated_by),''), activated_at, preview`

func scanVersion(r interface{ Scan(...any) error }) (Version, error) {
	var v Version
	var w, pv []byte
	if err := r.Scan(&v.Version, &w, &v.Reason, &v.BasedOn, &v.CreatedBy, &v.CreatedAt, &v.ActivatedBy, &v.ActivatedAt, &pv); err != nil {
		return v, err
	}
	v.Preview = &Preview{}
	if err := json.Unmarshal(w, &v.Weights); err != nil {
		return v, err
	}
	return v, json.Unmarshal(pv, v.Preview)
}

// paths fills in the names of objects that the caller may see. A preview counts
// every object, and names only those.
func paths(ctx context.Context, tx db.Tx, p *authn.Principal, top []Move) error {
	all, sources, sites := p.Access.Filter(authz.AccessRead)
	for i := range top {
		u, err := ids.Parse("obj", top[i].Object)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, "SELECT o.path FROM objects o JOIN sources s ON s.id = o.source_id WHERE o.id = $1 AND ($2 OR s.id = ANY($3::uuid[]) OR s.site_id = ANY($4::uuid[]))",
			u.String(), all, sources, sites).Scan(&top[i].Path)
		if err != nil && !db.IsNoRows(err) {
			return err
		}
	}
	return nil
}

// Versions lists the weights: the active ones first, then newest first.
func (s *Service) Versions(ctx context.Context, p *authn.Principal) ([]Version, error) {
	out := []Version{}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		active, _, err := activeWeights(ctx, tx)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT "+versionColumns+" FROM exposure_weights w ORDER BY (version = $1) DESC, version DESC LIMIT 50", active)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			v, err := scanVersion(rows)
			if err != nil {
				return err
			}
			v.Active, v.Preview = v.Version == active, nil
			out = append(out, v)
		}
		if active == 0 {
			out = append([]Version{{Weights: DefaultWeights(), Active: true, Reason: "built in"}}, out...)
		}
		return rows.Err()
	})
	return out, err
}

// WeightsVersion shows one version with its preview.
func (s *Service) WeightsVersion(ctx context.Context, p *authn.Principal, version int) (*Version, error) {
	var out Version
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		active, _, err := activeWeights(ctx, tx)
		if err != nil {
			return err
		}
		out, err = scanVersion(tx.QueryRow(ctx, "SELECT "+versionColumns+" FROM exposure_weights w WHERE version = $1", version))
		if db.IsNoRows(err) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		out.Active = version == active
		return paths(ctx, tx, p, out.Preview.Top)
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}
