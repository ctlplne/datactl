package server

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/keys"
)

// Files that stand beside the root key while it is replaced. The old key opens
// what it wrapped until a server has wrapped it with the new one. The next key
// is known before it is used, for several servers that share a database and
// cannot all restart at the same moment.
const (
	OldRootKey  = ".old"
	NextRootKey = ".next"
)

// besideRootKey reads the files beside the root key. old is not valid when there
// is none.
func besideRootKey(path string) (old crypto.Key, others []crypto.Key, err error) {
	if path == "" {
		return old, nil, nil
	}
	for _, suffix := range []string{OldRootKey, NextRootKey} {
		k, _, err := RootKey(path+suffix, false)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return old, nil, err
		}
		if suffix == OldRootKey {
			old = k
		}
		others = append(others, k)
	}
	return old, others, nil
}

// adoptRootKey wraps the data keys of every organisation with the present root
// key that the old one wrapped. It can be cut off and repeated, and two servers
// can do it at the same time. A key that cannot open what is there stops the
// start: later it would look like broken credentials everywhere.
func (a *App) adoptRootKey(ctx context.Context, old, root crypto.Key, others []crypto.Key) error {
	replaced := old.Valid() && old.ID() != root.ID()
	known := []string{root.ID()}
	for _, k := range others {
		known = append(known, k.ID())
	}
	var all []ids.UUID
	if err := a.db.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id::text FROM datactl.tenant_list()")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t string
			if err := rows.Scan(&t); err != nil {
				return err
			}
			id, err := ids.ParseUUID(t)
			if err != nil {
				return err
			}
			all = append(all, id)
		}
		return rows.Err()
	}); err != nil {
		return err
	}
	n := 0
	for _, tenant := range all {
		if err := a.db.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
			var strange int
			if err := tx.QueryRow(ctx, "SELECT count(*) FROM tenant_keys WHERE NOT root_key = ANY($1)", known).Scan(&strange); err != nil {
				return err
			}
			if strange > 0 {
				return fmt.Errorf("the root key in %s does not belong to this database: another key wrapped what is stored there. Use the root key of this installation, or put the one from before the last replacement beside it as %s", a.cfg.RootKeyFile, filepath.Base(a.cfg.RootKeyFile)+OldRootKey)
			}
			if !replaced {
				return nil
			}
			m, err := keys.Rewrap(ctx, tx, tenant, old, root)
			if err != nil || m == 0 {
				return err
			}
			n += m
			return audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.System, Action: "root_key.replace", Outcome: audit.Success, Target: audit.Target{Type: "root_key", ID: root.ID()}, Detail: map[string]any{"replaced": old.ID(), "data_keys": m}})
		}); err != nil {
			return err
		}
	}
	if !replaced {
		return nil
	}
	if n > 0 {
		a.log.Warn("the data keys are wrapped with the new root key now", "data_keys", n, "organisations", len(all))
	}
	a.log.Warn("this database does not need the old root key any more; delete its file once no other server uses it", "file", a.cfg.RootKeyFile+OldRootKey)
	return nil
}
