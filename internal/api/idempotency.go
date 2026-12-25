package api

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/canon"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
)

func idempotencyKey(ctx context.Context) string {
	s, _ := ctx.Value(idempotencyCtx).(string)
	return s
}

// idempotent makes a POST safe to retry. The first request with a key runs. A
// repeat with the same input returns the stored answer, a repeat with another
// input is refused, and a repeat while the first still runs is told to wait. A
// failed request stores nothing, so it can be corrected and sent again.
//
// Answers are stored for a day in the tenant's own table. Operations that
// return a one-time secret opt out by not storing it: their retry reports that
// the first request succeeded.
func idempotent[I, O any](ctx context.Context, a *API, o Op, p *authn.Principal, key string, in *I, handler func(context.Context, *authn.Principal, *I) (*O, error)) (*O, error) {
	doc, err := canon.Marshal(struct {
		Operation string `json:"operation"`
		Input     *I     `json:"input"`
	}{o.ID, in})
	if err != nil {
		return nil, err
	}
	hash := crypto.HashBytes(doc)
	who := p.Actor().ID
	const claimed, replay, running, mismatch = 0, 1, 2, 3
	state := claimed
	var stored []byte
	err = a.deps.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		state = claimed
		if _, err := tx.Exec(ctx, "DELETE FROM idempotency WHERE expires_at < now() OR (response_code IS NULL AND created_at < now() - interval '10 minutes')"); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, "INSERT INTO idempotency (tenant_id, principal, key, request_hash, expires_at) VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING",
			p.Tenant.String(), who, key, hash, time.Now().Add(24*time.Hour))
		if err != nil || tag.RowsAffected() == 1 {
			return err
		}
		var h []byte
		var code *int
		if err := tx.QueryRow(ctx, "SELECT request_hash, response_code, response FROM idempotency WHERE principal = $1 AND key = $2", who, key).Scan(&h, &code, &stored); err != nil {
			return err
		}
		switch {
		case !crypto.EqualHash(h, hash):
			state = mismatch
		case code == nil:
			state = running
		default:
			state = replay
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	switch state {
	case mismatch:
		return nil, Fail(http.StatusUnprocessableEntity, "idempotency_key_reused", "This Idempotency-Key was already used with a different request.")
	case running:
		return nil, Fail(http.StatusConflict, "idempotency_in_progress", "The first request with this Idempotency-Key is still running. Try again shortly.")
	case replay:
		if stored == nil {
			return nil, Fail(http.StatusConflict, "already_done", "The first request with this Idempotency-Key succeeded. Its answer contained a one-time secret and was not stored.")
		}
		out := new(O)
		if err := json.Unmarshal(stored, out); err != nil {
			return nil, err
		}
		return out, nil
	}
	out, err := handler(ctx, p, in)
	finish := context.WithoutCancel(ctx)
	if err != nil {
		if derr := a.deps.DB.InTenant(finish, p.Tenant, func(ctx context.Context, tx db.Tx) error {
			_, err := tx.Exec(ctx, "DELETE FROM idempotency WHERE principal = $1 AND key = $2 AND request_hash = $3 AND response_code IS NULL", who, key, hash)
			return err
		}); derr != nil {
			a.deps.Log.ErrorContext(ctx, "idempotency record not cleared", "error", derr)
		}
		return nil, err
	}
	var body []byte
	if !o.Secret {
		if body, err = json.Marshal(out); err != nil {
			return nil, err
		}
	}
	if err := a.deps.DB.InTenant(finish, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE idempotency SET response_code = 200, response = $1 WHERE principal = $2 AND key = $3 AND request_hash = $4", body, who, key, hash)
		return err
	}); err != nil {
		a.deps.Log.ErrorContext(ctx, "idempotency record not stored", "error", err)
	}
	return out, nil
}
