// Package privacy handles the requests that people make about their own data:
// intake, identity checks, deadlines, the search of the sources, review,
// fulfilment as tasks, legal holds and the package that is handed over.
//
// Three rules hold everywhere in it. What a requester told us is sealed and is
// deleted after a time. Values read from a source stay in memory. Nothing is
// disclosed or deleted that a person other than the approver did not work on
// and the approver did not see.
package privacy

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/canon"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/keys"
	"github.com/ctlplne/datactl/internal/scan"
)

// Errors mapped to API answers.
var (
	ErrInvalid    = errors.New("privacy: invalid input")
	ErrNotFound   = errors.New("privacy: not found")
	ErrState      = errors.New("privacy: not possible in this state")
	ErrOwnWork    = errors.New("privacy: somebody who did not work on this has to approve it")
	ErrStale      = errors.New("privacy: what you approved is not what is there now; look again")
	ErrUndecided  = errors.New("privacy: a record that may be somebody else's has to be decided first")
	ErrIdentity   = errors.New("privacy: no identity check has passed")
	ErrIncomplete = errors.New("privacy: not every source has been searched")
	ErrHeld       = errors.New("privacy: a legal hold covers this record")
	ErrCode       = errors.New("privacy: the code is not right or has expired")
)

func init() {
	api.MapError(ErrInvalid, http.StatusBadRequest, "invalid_request")
	api.MapError(ErrNotFound, http.StatusNotFound, "not_found")
	api.MapError(ErrState, http.StatusConflict, "wrong_state")
	api.MapError(ErrOwnWork, http.StatusForbidden, "own_work")
	api.MapError(ErrStale, http.StatusConflict, "content_changed")
	api.MapError(ErrUndecided, http.StatusConflict, "undecided_records")
	api.MapError(ErrIdentity, http.StatusConflict, "identity_not_checked")
	api.MapError(ErrIncomplete, http.StatusConflict, "search_incomplete")
	api.MapError(ErrHeld, http.StatusConflict, "on_hold")
	api.MapError(ErrCode, http.StatusForbidden, "wrong_code")
}

// Service runs the privacy workspace.
type Service struct {
	DB   *db.DB
	Keys *keys.Manager
	// Exec opens read-only sessions to sources and parses files.
	Exec *scan.Executor
	Log  *slog.Logger
	Now  func() time.Time
	// PublicURL is the address people reach the server at, for links.
	PublicURL string
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC().Truncate(time.Microsecond)
	}
	return time.Now().UTC().Truncate(time.Microsecond)
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalid}, args...)...)
}

// sealer holds the two keys of an organisation that this package uses.
type sealer struct {
	tenant ids.UUID
	data   crypto.Key // seals what people told us
	lookup crypto.Key // keyed hashes for comparing
}

func (s *Service) keysOf(ctx context.Context, tx db.Tx, tenant ids.UUID) (sealer, error) {
	k := sealer{tenant: tenant}
	var err error
	if k.data, err = s.Keys.Data(ctx, tx, tenant, keys.Secrets); err != nil {
		return k, err
	}
	k.lookup, err = s.Keys.Data(ctx, tx, tenant, keys.Lookup)
	return k, err
}

// seal binds a value to its table and row, so that it cannot be moved.
func (k sealer) seal(v any, row string, id ids.UUID) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return k.data.Seal(b, "privacy/"+row+"/"+k.tenant.String()+"/"+id.String())
}

func (k sealer) open(sealed []byte, row string, id ids.UUID, out any) error {
	if len(sealed) == 0 {
		return nil
	}
	b, err := k.data.Open(sealed, "privacy/"+row+"/"+k.tenant.String()+"/"+id.String())
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

// hash is the keyed hash of a normalised value of one kind.
func (k sealer) hash(kind, value string) []byte { return k.lookup.Lookup("privacy/"+kind, value) }

func digestOf(v any) (string, error) {
	b, err := canon.Marshal(v)
	if err != nil {
		return "", err
	}
	return crypto.Digest(b), nil
}

func hexes(b []byte) string { return hex.EncodeToString(b) }

// record writes the audit record of an action. Details are codes, counts and
// identifiers, never anything about the person.
func (s *Service) record(ctx context.Context, tx db.Tx, p *authn.Principal, action, kind, target string, detail map[string]any) error {
	actor := audit.System
	tenant := ids.Nil
	if p != nil {
		actor, tenant = p.Actor(), p.Tenant
	}
	if tenant.IsNil() {
		var t string
		if err := tx.QueryRow(ctx, "SELECT datactl.current_tenant()::text").Scan(&t); err != nil {
			return err
		}
		u, err := ids.ParseUUID(t)
		if err != nil {
			return err
		}
		tenant = u
	}
	return audit.Append(ctx, tx, tenant, audit.Event{Actor: actor, Action: action, Outcome: audit.Success, Target: audit.Target{Type: kind, ID: target},
		RequestID: api.RequestID(ctx), Detail: detail})
}

// note adds a line to the history of a request and writes the audit record.
func (s *Service) note(ctx context.Context, tx db.Tx, p *authn.Principal, k sealer, request ids.UUID, event, text string, detail map[string]any) error {
	id := ids.New()
	var sealed []byte
	if text != "" {
		var err error
		if sealed, err = k.seal(text, "event", id); err != nil {
			return err
		}
	}
	if detail == nil {
		detail = map[string]any{}
	}
	raw, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	var user *string
	if p != nil {
		t := p.ID.String()
		user = &t
	}
	if _, err := tx.Exec(ctx, "INSERT INTO privacy_events (tenant_id, id, request_id, at, user_id, event, detail, note) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
		k.tenant.String(), id.String(), request.String(), s.now(), user, event, raw, sealed); err != nil {
		return err
	}
	return s.record(ctx, tx, p, "privacy.request."+event, "privacy_request", ids.Format("prq", request), detail)
}

// worked remembers that somebody shaped the outcome of a request, which bars
// them from approving it.
func worked(ctx context.Context, tx db.Tx, p *authn.Principal, request ids.UUID) error {
	_, err := tx.Exec(ctx, "INSERT INTO privacy_workers (tenant_id, request_id, user_id) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING", p.Tenant.String(), request.String(), p.ID.String())
	return err
}

func didWork(ctx context.Context, tx db.Tx, request, user ids.UUID) (bool, error) {
	var yes bool
	err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM privacy_workers WHERE request_id = $1 AND user_id = $2)", request.String(), user.String()).Scan(&yes)
	return yes, err
}

func nilText(u ids.UUID) *string {
	if u.IsNil() {
		return nil
	}
	t := u.String()
	return &t
}

func public(prefix, stored string) (string, error) {
	if stored == "" {
		return "", nil
	}
	u, err := ids.ParseUUID(stored)
	if err != nil {
		return "", err
	}
	return ids.Format(prefix, u), nil
}

func bounded(field, value string, lo, hi int) (string, error) {
	value = strings.TrimSpace(value)
	if n := len([]rune(value)); n < lo || n > hi {
		return "", invalid("%s needs %d to %d characters", field, lo, hi)
	}
	return value, nil
}

func oneOf(field, value string, allowed ...string) error {
	if !slices.Contains(allowed, value) {
		return invalid("%s must be one of %s", field, strings.Join(allowed, ", "))
	}
	return nil
}
