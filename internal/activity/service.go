package activity

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/cases"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/keys"
	"github.com/ctlplne/datactl/internal/scan"
)

// Errors mapped to API answers.
var (
	ErrInvalid   = errors.New("activity: invalid request")
	ErrNotFound  = errors.New("activity: not found or outside your scope")
	ErrForbidden = errors.New("activity: you may not do this")
	ErrSignature = errors.New("activity: the signature does not fit the body, or is too old")
)

func init() {
	api.MapError(ErrInvalid, http.StatusBadRequest, "invalid_request")
	api.MapError(ErrNotFound, http.StatusNotFound, "not_found")
	api.MapError(ErrForbidden, http.StatusForbidden, "forbidden")
	api.MapError(ErrSignature, http.StatusForbidden, "bad_signature")
}

// Service collects, keeps and judges activity.
type Service struct {
	DB    *db.DB
	Keys  *keys.Manager
	Exec  *scan.Executor
	Cases *cases.Service
	Log   *slog.Logger
	Now   func() time.Time
	// Interrupt, when set, is asked after each stored batch. Tests use it to
	// stop a reader in the middle of its work.
	Interrupt func() error
	// BatchSize bounds the events written in one transaction.
	BatchSize int
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC().Truncate(time.Microsecond)
	}
	return time.Now().UTC().Truncate(time.Microsecond)
}

func (s *Service) batch() int {
	if s.BatchSize > 0 {
		return s.BatchSize
	}
	return 1000
}

// allowed checks a permission on a source.
func allowed(ctx context.Context, tx db.Tx, p *authn.Principal, perm authz.Permission, source ids.UUID) error {
	var site *string
	if err := tx.QueryRow(ctx, "SELECT site_id::text FROM sources WHERE id = $1", source.String()).Scan(&site); err != nil {
		if db.IsNoRows(err) {
			return ErrNotFound
		}
		return err
	}
	var at ids.UUID
	if site != nil {
		var err error
		if at, err = ids.ParseUUID(*site); err != nil {
			return err
		}
	}
	if !p.Access.CanOn(perm, source, at) {
		return ErrNotFound
	}
	return nil
}

func nilText(u ids.UUID) *string {
	if u.IsNil() {
		return nil
	}
	t := u.String()
	return &t
}
