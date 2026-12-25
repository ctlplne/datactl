package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/keys"
	"github.com/ctlplne/datactl/internal/scan"
)

// Rehearse assembles the product on a restored copy and tries what a restore
// has to give back. It opens no port, runs no job and connects to nothing but
// the database. It returns what it found, also when something is wrong.
func Rehearse(ctx context.Context, cfg Config, root crypto.Key) ([]string, error) {
	app, err := New(ctx, cfg, root, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		return nil, fmt.Errorf("datactl does not start on the restored data: %w", err)
	}
	defer app.Close()
	var found []string
	say := func(format string, a ...any) { found = append(found, fmt.Sprintf(format, a...)) }

	get := func(path string) (int, []byte) {
		w := httptest.NewRecorder()
		app.Handler().ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodGet, cfg.PublicURL+path, nil))
		return w.Code, w.Body.Bytes()
	}
	if code, _ := get("/readyz"); code != http.StatusNoContent {
		return found, fmt.Errorf("the server is not ready on the restored data: %d", code)
	}
	var in struct {
		Claimed bool `json:"claimed"`
		Held    bool `json:"held"`
	}
	if code, body := get("/api/v1/installation"); code != http.StatusOK || json.Unmarshal(body, &in) != nil {
		return found, fmt.Errorf("the API does not answer on the restored data: %d", code)
	}
	if !in.Held {
		return found, errors.New("the restored installation is not held, so it would act on old knowledge at once")
	}
	say("datactl starts on the restored data, and nothing leaves it until it is released.")

	km, err := keys.New(root)
	if err != nil {
		return found, err
	}
	var tenants, admins, objects, credentials int
	var records int64
	for _, tenant := range app.tenants(ctx) {
		tenants++
		if err := app.db.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
			n, broken, err := audit.Verify(ctx, tx, 1, 0)
			if err != nil {
				return err
			}
			if len(broken) > 0 {
				return fmt.Errorf("an audit trail is broken at record %d: %s", broken[0].Seq, broken[0].Reason)
			}
			records += n
			var o, a int
			if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM objects), (SELECT count(DISTINCT u.id) FROM users u JOIN role_bindings b ON b.principal_id = u.id
				WHERE u.status = 'active' AND u.password_hash IS NOT NULL AND b.role = 'platform_admin')`).Scan(&o, &a); err != nil {
				return err
			}
			objects, admins = objects+o, admins+a
			c, err := openCredentials(ctx, tx, km, tenant)
			credentials += c
			return err
		}); err != nil {
			return found, err
		}
	}
	if in.Claimed && admins == 0 {
		return found, errors.New("no platform administrator can sign in on the restored data")
	}
	say("%d platform administrators can sign in to %d tenants with %d objects in the inventory.", admins, tenants, objects)
	say("All %d stored credentials of sources open with the root key, and all %d audit records are in their place.", credentials, records)
	return found, nil
}

func openCredentials(ctx context.Context, tx db.Tx, km *keys.Manager, tenant ids.UUID) (int, error) {
	rows, err := tx.Query(ctx, "SELECT source_id::text, key, sealed FROM source_secrets WHERE sealed IS NOT NULL")
	if err != nil {
		return 0, err
	}
	type secret struct {
		source, key string
		sealed      []byte
	}
	var all []secret
	for rows.Next() {
		var s secret
		if err := rows.Scan(&s.source, &s.key, &s.sealed); err != nil {
			rows.Close()
			return 0, err
		}
		all = append(all, s)
	}
	if rows.Close(); rows.Err() != nil || len(all) == 0 {
		return 0, rows.Err()
	}
	k, err := km.Data(ctx, tx, tenant, keys.Secrets)
	if err != nil {
		return 0, err
	}
	for _, s := range all {
		id, err := ids.ParseUUID(s.source)
		if err != nil {
			return 0, err
		}
		if _, err := k.Open(s.sealed, scan.SecretBinding(id, s.key)); err != nil {
			return 0, fmt.Errorf("a stored credential of the source %s does not open: %w", ids.Format("src", id), err)
		}
	}
	return len(all), nil
}
