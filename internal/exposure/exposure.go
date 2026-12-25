// Package exposure ranks every data object by what datactl knows about it: how
// bad the data is, who can read it and by which way, whether somebody wants
// that, whether it was looked at, and whether anybody answers for it. There is
// no hidden formula: the factors, their weights and the version of the weights
// are part of every answer, weights are changed by a person after a preview,
// and one factor of one object can be challenged by one person and confirmed by
// another. What is not known counts as the worst case and is shown as unknown.
package exposure

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/cases"
	"github.com/ctlplne/datactl/internal/changes"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
)

// Errors mapped to API answers.
var (
	ErrInvalid  = errors.New("exposure: invalid request")
	ErrNotFound = errors.New("exposure: not found or outside your scope")
	ErrState    = errors.New("exposure: not possible in this state")
	ErrOwnWork  = errors.New("exposure: somebody other than the person who asked must decide")
	ErrDenied   = errors.New("exposure: you may not do this")
)

func init() {
	api.MapError(ErrInvalid, http.StatusBadRequest, "invalid_request")
	api.MapError(ErrNotFound, http.StatusNotFound, "not_found")
	api.MapError(ErrState, http.StatusConflict, "wrong_state")
	api.MapError(ErrOwnWork, http.StatusForbidden, "own_work")
	api.MapError(ErrDenied, http.StatusForbidden, "forbidden")
}

// Usage tells when readers last used objects. The observed activity of sources
// provides it. Without one, use is unknown.
type Usage interface {
	// LastUsed returns since when the use of a source has been collected, the
	// zero time when it is not, and the last use of the objects by principal.
	LastUsed(ctx context.Context, tx db.Tx, source ids.UUID, objects []ids.UUID) (since time.Time, used map[ids.UUID]map[ids.UUID]time.Time, err error)
}

// Recent reads what a Usage said about one account and one object. last is the
// use that names both. unsure reports a use since then that could have been
// theirs: of this object by nobody named, or by this account of nothing named.
// Without it nobody can say that the access was not used.
func Recent(used map[ids.UUID]map[ids.UUID]time.Time, object, principal ids.UUID, since time.Time) (last time.Time, unsure bool) {
	last = used[object][principal]
	for _, at := range []time.Time{used[object][ids.Nil], used[ids.Nil][principal], used[ids.Nil][ids.Nil]} {
		unsure = unsure || !at.IsZero() && !at.Before(since)
	}
	return last, unsure
}

// unusedAfter is how long a reader has to leave an object alone before its
// access counts as unused.
const unusedAfter = 90 * 24 * time.Hour

// Service ranks objects and answers questions about the ranks.
type Service struct {
	DB      *db.DB
	Log     *slog.Logger
	Now     func() time.Time
	Usage   Usage
	Cases   *cases.Service
	Changes *changes.Service
	// BatchSize is how many objects one transaction ranks; 500 when zero.
	BatchSize int
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC().Truncate(time.Microsecond)
	}
	return time.Now().UTC().Truncate(time.Microsecond)
}

// JobCompute ranks the objects of one source.
const JobCompute = "exposure.compute"

type computePayload struct {
	Source string `json:"source"`
}

// Enqueue records inside the caller's transaction that something about a source
// changed, and has its objects ranked again.
func Enqueue(ctx context.Context, tx db.Tx, tenant, source ids.UUID) error {
	if _, err := tx.Exec(ctx, `INSERT INTO exposure_sources (tenant_id, source_id) VALUES ($1,$2)
		ON CONFLICT (tenant_id, source_id) DO UPDATE SET dirty = exposure_sources.dirty + 1`, tenant.String(), source.String()); err != nil {
		return err
	}
	return enqueueJob(ctx, tx, tenant, source)
}

func enqueueJob(ctx context.Context, tx db.Tx, tenant, source ids.UUID) error {
	_, _, err := jobs.Enqueue(ctx, tx, tenant, jobs.Spec{Kind: JobCompute, Payload: computePayload{ids.Format("src", source)}, DedupeKey: source.String(), Priority: 120, MaxAttempts: 5})
	return err
}

// Handle runs a computation from the job queue.
func (s *Service) Handle(ctx context.Context, j *jobs.Job) (any, error) {
	var p computePayload
	if err := json.Unmarshal(j.Payload, &p); err != nil {
		return nil, jobs.Permanent(err)
	}
	source, err := ids.Parse("src", p.Source)
	if err != nil {
		return nil, jobs.Permanent(err)
	}
	return s.Compute(ctx, j.Tenant, source)
}
