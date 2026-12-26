package exposure

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// Item is one object in the ranked list.
type Item struct {
	Object     string    `json:"object_id"`
	Source     string    `json:"source_id"`
	SourceName string    `json:"source_name"`
	Path       string    `json:"path"`
	Kind       string    `json:"kind"`
	Tier       string    `json:"tier,omitempty"`
	Score      int       `json:"score" doc:"Unknown factors count at their worst"`
	KnownScore int       `json:"known_score" doc:"From what is known alone"`
	Uncertain  bool      `json:"uncertain"`
	Readers    int       `json:"readers" doc:"People, services and agents that can read it, as far as known"`
	Everybody  bool      `json:"everybody,omitempty"`
	Public     bool      `json:"public,omitempty"`
	Outside    int       `json:"outside,omitempty"`
	ChangedAt  time.Time `json:"changed_at"`
}

// Filter narrows the ranked list.
type Filter struct {
	Source ids.UUID
	Tier   string
	Sure   bool // only ranks without unknown factors
	After  string
	Limit  int
}

// List returns objects, the most exposed first.
func (s *Service) List(ctx context.Context, p *authn.Principal, f Filter) ([]Item, string, error) {
	out := []Item{}
	var next string
	score, after := 1<<30, ids.Nil.String()
	if f.After != "" {
		a, b, ok := strings.Cut(f.After, ":")
		n, err := strconv.Atoi(a)
		u, uerr := ids.Parse("obj", b)
		if !ok || err != nil || uerr != nil {
			return nil, "", fmt.Errorf("%w: the page marker is not valid", ErrInvalid)
		}
		score, after = n, u.String()
	}
	all, sources, sites := p.Access.Filter(authz.AccessRead)
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		// The default badge ignores a missing activity feed. The explicit
		// filter promises every factor is known, including unused access.
		// Apply it before LIMIT so skipped objects never consume a page.
		rows, err := tx.Query(ctx, `SELECT e.object_id::text, e.source_id::text, s.name, o.path, o.kind, e.tier, e.score, e.known_score, e.uncertain, e.facts, e.changed_at
			FROM exposure_scores e JOIN objects o ON o.id = e.object_id JOIN sources s ON s.id = e.source_id
			WHERE (e.score < $1 OR e.score = $1 AND e.object_id > $2) AND o.removed_at IS NULL AND ($3 OR s.id = ANY($4::uuid[]) OR s.site_id = ANY($5::uuid[]))
			AND ($6::uuid IS NULL OR e.source_id = $6) AND ($7 = '' OR e.tier = $7)
			AND (NOT $8 OR (NOT e.uncertain AND e.facts @> '{"usage_known": true}'::jsonb))
			ORDER BY e.score DESC, e.object_id LIMIT $9`, score, after, all, sources, sites, optional(f.Source), f.Tier, f.Sure, f.Limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var x Item
			var object, source string
			var raw []byte
			var facts Facts
			if err := rows.Scan(&object, &source, &x.SourceName, &x.Path, &x.Kind, &x.Tier, &x.Score, &x.KnownScore, &x.Uncertain, &raw, &x.ChangedAt); err != nil {
				return err
			}
			if err := json.Unmarshal(raw, &facts); err != nil {
				return err
			}
			o, err := ids.ParseUUID(object)
			if err != nil {
				return err
			}
			src, err := ids.ParseUUID(source)
			if err != nil {
				return err
			}
			x.Object, x.Source = ids.Format("obj", o), ids.Format("src", src)
			x.Readers = facts.People + facts.Machines + facts.Agents
			x.Everybody, x.Public, x.Outside = facts.Everybody, facts.Public, facts.Outsiders
			if len(out) == f.Limit {
				last := out[len(out)-1]
				next = fmt.Sprintf("%d:%s", last.Score, last.Object)
				break
			}
			out = append(out, x)
		}
		return rows.Err()
	})
	return out, next, err
}

// Movement is one change of a rank.
type Movement struct {
	At             time.Time `json:"at"`
	Score          int       `json:"score"`
	Previous       *int      `json:"previous,omitempty" doc:"Absent for the first rank"`
	WeightsVersion int       `json:"weights_version"`
	Causes         []Cause   `json:"causes"`
}

// Detail explains the rank of one object.
type Detail struct {
	Object         string      `json:"object_id"`
	Source         string      `json:"source_id"`
	Path           string      `json:"path"`
	Score          int         `json:"score"`
	KnownScore     int         `json:"known_score"`
	Uncertain      bool        `json:"uncertain"`
	Multiplier     float64     `json:"data_multiplier" doc:"From sensitivity and volume; the points of the other factors already include it"`
	Factors        []Factor    `json:"factors"`
	Facts          Facts       `json:"facts"`
	WeightsVersion int         `json:"weights_version"`
	ComputedAt     time.Time   `json:"computed_at"`
	Stale          bool        `json:"stale" doc:"Something changed since it was computed"`
	Challenges     []Challenge `json:"challenges"`
	History        []Movement  `json:"history" doc:"Newest first"`
}

// Get explains one rank.
func (s *Service) Get(ctx context.Context, p *authn.Principal, object ids.UUID) (*Detail, error) {
	out := &Detail{Object: ids.Format("obj", object), Challenges: []Challenge{}, History: []Movement{}}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		var source string
		var raw []byte
		err := tx.QueryRow(ctx, `SELECT e.source_id::text, o.path, e.score, e.known_score, e.uncertain, e.facts, e.weights_version, e.computed_at,
			COALESCE((SELECT x.dirty > x.computed FROM exposure_sources x WHERE x.source_id = e.source_id), true)
			FROM exposure_scores e JOIN objects o ON o.id = e.object_id WHERE e.object_id = $1 AND o.removed_at IS NULL`, object.String()).
			Scan(&source, &out.Path, &out.Score, &out.KnownScore, &out.Uncertain, &raw, &out.WeightsVersion, &out.ComputedAt, &out.Stale)
		if db.IsNoRows(err) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		src, err := ids.ParseUUID(source)
		if err != nil {
			return err
		}
		if err := may(ctx, tx, p, src, authz.AccessRead); err != nil {
			return err
		}
		out.Source = ids.Format("src", src)
		var r record
		if err := json.Unmarshal(raw, &r); err != nil {
			return err
		}
		w, err := weightsOf(ctx, tx, out.WeightsVersion)
		if err != nil {
			return err
		}
		res := Rank(r.Facts, w, r.Aside)
		out.Factors, out.Facts, out.Multiplier = res.Factors, r.Facts, res.Data
		rows, err := tx.Query(ctx, "SELECT "+challengeColumns+challengeFrom+"WHERE c.object_id = $1 ORDER BY c.id DESC LIMIT 50", object.String())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			c, err := scanChallenge(rows)
			if err != nil {
				return err
			}
			out.Challenges = append(out.Challenges, c)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, "SELECT at, score, previous, weights_version, causes FROM exposure_history WHERE object_id = $1 ORDER BY at DESC, id DESC LIMIT 50", object.String())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m Movement
			var causes []byte
			if err := rows.Scan(&m.At, &m.Score, &m.Previous, &m.WeightsVersion, &causes); err != nil {
				return err
			}
			if err := json.Unmarshal(causes, &m.Causes); err != nil {
				return err
			}
			out.History = append(out.History, m)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// SourceStatus says how current the ranks of one source are.
type SourceStatus struct {
	Source         string     `json:"source_id"`
	Name           string     `json:"name"`
	Objects        int64      `json:"objects"`
	ComputedAt     *time.Time `json:"computed_at,omitempty" doc:"Absent when it was never ranked"`
	Waiting        bool       `json:"waiting" doc:"Something changed and it is not ranked again yet"`
	Problem        string     `json:"problem,omitempty" doc:"Why who can read its objects is unknown"`
	WeightsVersion int        `json:"weights_version"`
	Milliseconds   int64      `json:"duration_ms"`
}

// Status lists the sources within the caller's scope.
func (s *Service) Status(ctx context.Context, p *authn.Principal) ([]SourceStatus, error) {
	out := []SourceStatus{}
	all, sources, sites := p.Access.Filter(authz.AccessRead)
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, `SELECT s.id::text, s.name, COALESCE(x.objects, 0), x.computed_at, COALESCE(x.dirty > x.computed, true), COALESCE(x.problem, ''), COALESCE(x.weights_version, 0), COALESCE(x.duration_ms, 0)
			FROM sources s LEFT JOIN exposure_sources x ON x.source_id = s.id WHERE s.status <> 'retired' AND ($1 OR s.id = ANY($2::uuid[]) OR s.site_id = ANY($3::uuid[])) ORDER BY s.name LIMIT 1000`, all, sources, sites)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var x SourceStatus
			var id string
			if err := rows.Scan(&id, &x.Name, &x.Objects, &x.ComputedAt, &x.Waiting, &x.Problem, &x.WeightsVersion, &x.Milliseconds); err != nil {
				return err
			}
			u, err := ids.ParseUUID(id)
			if err != nil {
				return err
			}
			x.Source = ids.Format("src", u)
			out = append(out, x)
		}
		return rows.Err()
	})
	return out, err
}
