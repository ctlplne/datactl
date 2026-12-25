package keys_test

import (
	"context"
	"sync"
	"testing"

	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/db/dbtest"
	"github.com/ctlplne/datactl/internal/keys"
)

// TestTheFirstUsersOfAKeyAgreeOnIt: several processes may need a key that does
// not exist yet at the same moment. Exactly one key comes out of it, and nobody
// fails.
func TestTheFirstUsersOfAKeyAgreeOnIt(t *testing.T) {
	e := dbtest.New(t)
	tenant := e.NewTenant(t, "halden")
	root, _ := crypto.GenerateKey()
	// The key that protects the others exists already, as in any installation
	// that was used once. Otherwise its creation would put everybody in a line.
	before, err := keys.New(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.DB.InTenant(context.Background(), tenant, func(ctx context.Context, tx db.Tx) error {
		_, err := before.Data(ctx, tx, tenant, keys.Secrets)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	const n = 8
	got, errs := make([]string, n), make([]error, n)
	var ready, done sync.WaitGroup
	ready.Add(n)
	for i := range n {
		done.Go(func() {
			m, err := keys.New(root) // its own, like another process
			if err != nil {
				errs[i] = err
				ready.Done()
				return
			}
			errs[i] = e.DB.InTenant(context.Background(), tenant, func(ctx context.Context, tx db.Tx) error {
				ready.Done()
				ready.Wait()
				s, err := m.Signer(ctx, tx, tenant, crypto.PurposeEvidence)
				if err == nil {
					got[i] = s.Public().ID()
				}
				return err
			})
		})
	}
	done.Wait()
	for i := range n {
		if errs[i] != nil {
			t.Fatalf("user %d of the key: %v", i, errs[i])
		}
		if got[i] != got[0] {
			t.Errorf("two keys came out of it: %s and %s", got[0], got[i])
		}
	}
	if err := e.DB.InTenant(context.Background(), tenant, func(ctx context.Context, tx db.Tx) error {
		list, err := keys.PublicKeys(ctx, tx, "")
		if len(list) != 1 || list[0].ID != got[0] {
			t.Errorf("%d keys are stored: %+v", len(list), list)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestARetiredKeyStaysPublished(t *testing.T) {
	e := dbtest.New(t)
	tenant := e.NewTenant(t, "halden")
	root, _ := crypto.GenerateKey()
	m, err := keys.New(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.DB.InTenant(context.Background(), tenant, func(ctx context.Context, tx db.Tx) error {
		if err := m.Prepare(ctx, tx, tenant); err != nil {
			return err
		}
		old, err := m.Signer(ctx, tx, tenant, crypto.PurposeEvidence)
		if err != nil {
			return err
		}
		now, err := m.RotateSigner(ctx, tx, tenant, crypto.PurposeEvidence)
		if err != nil {
			return err
		}
		list, err := keys.PublicKeys(ctx, tx, crypto.PurposeEvidence)
		if err != nil {
			return err
		}
		if len(list) != 2 || list[0].ID == list[1].ID {
			t.Fatalf("after a rotation: %+v", list)
		}
		for _, k := range list {
			if (k.ID == old.Public().ID()) != (k.RetiredAt != nil) || (k.ID != old.Public().ID() && k.ID != now.Public().ID()) {
				t.Errorf("a key is published wrongly: %+v", k)
			}
		}
		all, err := keys.PublicKeys(ctx, tx, "")
		if len(all) != 5 {
			t.Errorf("a tenant signs for four purposes and one key was rotated, but %d keys are published", len(all))
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
