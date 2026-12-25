package audit_test

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/db/dbtest"
	"github.com/ctlplne/datactl/internal/keys"
)

func event(action string) audit.Event {
	return audit.Event{Actor: audit.System, Action: action, Outcome: audit.Success, Detail: map[string]any{"count": 3, "classes": []string{"payment.pan"}}}
}

func TestChainDetectsEveryKindOfTampering(t *testing.T) {
	e := dbtest.New(t)
	ctx := context.Background()
	tenant := e.NewTenant(t, "chain")
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := e.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
				return audit.Append(ctx, tx, tenant, event("test.one"), event("test.two"))
			})
			if err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	verify := func() []audit.Break {
		var problems []audit.Break
		var n int64
		err := e.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) (err error) {
			n, problems, err = audit.Verify(ctx, tx, 1, 0)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			t.Fatal("nothing was checked")
		}
		return problems
	}
	if p := verify(); len(p) != 0 {
		t.Fatalf("an untouched chain reports %v", p)
	}
	// Tamper as the database superuser with triggers disabled: the strongest
	// attacker short of holding the signing key.
	tamper := func(stmts ...string) {
		conn, err := pgx.Connect(ctx, e.OwnerDSN)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close(ctx)
		for _, s := range append([]string{"SET session_replication_role = replica"}, stmts...) {
			if _, err := conn.Exec(ctx, s); err != nil {
				t.Fatalf("%s: %v", s, err)
			}
		}
	}
	tamper("UPDATE datactl.audit_events SET canonical = replace(canonical, 'success', 'denied!') WHERE seq = 3")
	if p := verify(); len(p) != 1 || p[0].Seq != 3 {
		t.Fatalf("a changed record is not reported exactly: %v", p)
	}
	tamper("UPDATE datactl.audit_events SET canonical = replace(canonical, 'denied!', 'success') WHERE seq = 3",
		"DELETE FROM datactl.audit_events WHERE seq = 5")
	if p := verify(); len(p) != 2 || !strings.Contains(p[0].Reason, "missing") {
		t.Fatalf("a missing record is not reported: %v", p)
	}
	// The newest records are the ones that somebody would rather not have.
	// Nothing follows them, so only the head of the chain tells.
	tamper("DELETE FROM datactl.audit_events WHERE seq > 14")
	if p := verify(); len(p) != 3 || !strings.Contains(p[2].Reason, "ends at record 14, but its head is record 16") {
		t.Fatalf("a trail that was cut off is not reported: %v", p)
	}
}

func TestDetailRefusesStructuresAndLongText(t *testing.T) {
	e := dbtest.New(t)
	tenant := e.NewTenant(t, "detail")
	for name, v := range map[string]any{"nested": map[string]any{"a": 1}, "long": strings.Repeat("x", 513), "float": 1.5, "deep": []any{[]any{1}}} {
		err := e.DB.InTenant(context.Background(), tenant, func(ctx context.Context, tx db.Tx) error {
			ev := event("test.bad")
			ev.Detail = map[string]any{name: v}
			return audit.Append(ctx, tx, tenant, ev)
		})
		if err == nil {
			t.Errorf("detail %s was accepted", name)
		}
	}
}

func TestCheckpointCoversHeadOnce(t *testing.T) {
	e := dbtest.New(t)
	ctx := context.Background()
	tenant := e.NewTenant(t, "checkpoint")
	root, _ := crypto.GenerateKey()
	km, err := keys.New(root)
	if err != nil {
		t.Fatal(err)
	}
	sign := func() (cp *audit.Checkpoint) {
		err := e.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) (err error) {
			cp, err = audit.SignCheckpoint(ctx, tx, km, tenant, "ins_test")
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return cp
	}
	if cp := sign(); cp != nil {
		t.Fatal("an empty chain must not be signed")
	}
	if err := e.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error { return audit.Append(ctx, tx, tenant, event("test.one")) }); err != nil {
		t.Fatal(err)
	}
	cp := sign()
	if cp == nil || cp.Seq != 1 {
		t.Fatalf("checkpoint: %+v", cp)
	}
	if sign() != nil {
		t.Fatal("an unchanged chain must not be signed again")
	}
	err = e.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		var statement string
		var sig []byte
		if err := tx.QueryRow(ctx, "SELECT statement, signature FROM audit_checkpoints").Scan(&statement, &sig); err != nil {
			return err
		}
		pubs, err := keys.PublicKeys(ctx, tx, crypto.PurposeAudit)
		if err != nil {
			return err
		}
		if len(pubs) != 1 || pubs[0].ID != cp.KeyID {
			t.Fatalf("public keys: %+v", pubs)
		}
		pub, err := crypto.ParsePublicKey(pubs[0].Public)
		if err != nil {
			return err
		}
		if !pub.Verify([]byte(statement), sig) || pub.Verify([]byte(strings.Replace(statement, `"seq":1`, `"seq":2`, 1)), sig) {
			t.Error("the checkpoint signature does not bind the statement")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRewrapKeepsSecretsReadable(t *testing.T) {
	e := dbtest.New(t)
	ctx := context.Background()
	tenant := e.NewTenant(t, "rewrap")
	oldRoot, _ := crypto.GenerateKey()
	newRoot, _ := crypto.GenerateKey()
	kmOld, err := keys.New(oldRoot)
	if err != nil {
		t.Fatal(err)
	}
	kmNew, err := keys.New(newRoot)
	if err != nil {
		t.Fatal(err)
	}
	var sealed []byte
	in := func(fn func(ctx context.Context, tx db.Tx) error) error { return e.DB.InTenant(ctx, tenant, fn) }
	if err := in(func(ctx context.Context, tx db.Tx) error {
		k, err := kmOld.Data(ctx, tx, tenant, keys.Secrets)
		if err != nil {
			return err
		}
		sealed, err = k.Seal([]byte("db password"), "x")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	open := func(km *keys.Manager) error {
		return in(func(ctx context.Context, tx db.Tx) error {
			k, err := km.Data(ctx, tx, tenant, keys.Secrets)
			if err != nil {
				return err
			}
			got, err := k.Open(sealed, "x")
			if err == nil && string(got) != "db password" {
				t.Errorf("opened %q", got)
			}
			return err
		})
	}
	if err := open(kmNew); err == nil {
		t.Fatal("another root key must not open tenant keys")
	}
	if err := in(func(ctx context.Context, tx db.Tx) error {
		n, err := keys.Rewrap(ctx, tx, tenant, oldRoot, newRoot)
		if err == nil && n != 1 {
			t.Errorf("rewrapped %d keys", n)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	kmNew.Forget(tenant)
	if err := open(kmNew); err != nil {
		t.Fatal(err)
	}
}
