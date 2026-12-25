package keys_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/db/dbtest"
	"github.com/ctlplne/datactl/internal/ids"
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
		if err := m.Rotate(ctx, tx, tenant, crypto.PurposeEvidence, 0, "every year"); err != nil {
			return err
		}
		now, err := m.Signer(ctx, tx, tenant, crypto.PurposeEvidence)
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

// state lists the keys of a purpose as "state" by public ID, in the order of
// their making.
func states(t *testing.T, e dbtest.Env, tenant ids.UUID, purpose crypto.Purpose) (order []string, state map[string]string) {
	t.Helper()
	state = map[string]string{}
	if err := e.DB.InTenant(context.Background(), tenant, func(ctx context.Context, tx db.Tx) error {
		list, err := keys.PublicKeys(ctx, tx, purpose)
		for _, k := range list {
			order, state[k.ID] = append(order, k.ID), k.State
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return order, state
}

func in(t *testing.T, e dbtest.Env, tenant ids.UUID, fn func(ctx context.Context, tx db.Tx) error) {
	t.Helper()
	if err := e.DB.InTenant(context.Background(), tenant, fn); err != nil {
		t.Fatal(err)
	}
}

// later lets time pass for the signing keys of a purpose.
func later(t *testing.T, e dbtest.Env, purpose crypto.Purpose, d string) {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), e.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	for _, sql := range []string{"SET datactl.maintenance = 'on'", "UPDATE datactl.signing_keys SET created_at = created_at - interval '" + d + "', starts_at = starts_at - interval '" + d + "', retired_at = retired_at - interval '" + d + "' WHERE purpose = '" + string(purpose) + "'"} {
		if _, err := conn.Exec(context.Background(), sql); err != nil {
			t.Fatal(err)
		}
	}
}

// TestANewKeyIsKnownBeforeItSigns: whoever checks signatures gets the new key
// while the old one still signs.
func TestANewKeyIsKnownBeforeItSigns(t *testing.T) {
	e := dbtest.New(t)
	tenant := e.NewTenant(t, "halden")
	root, _ := crypto.GenerateKey()
	const purpose = crypto.PurposeGrant
	signer := func() string { // as a process sees it that has nothing in its memory
		t.Helper()
		m, err := keys.New(root)
		if err != nil {
			t.Fatal(err)
		}
		var id string
		in(t, e, tenant, func(ctx context.Context, tx db.Tx) error {
			s, err := m.Signer(ctx, tx, tenant, purpose)
			if err == nil {
				id = s.Public().ID()
			}
			return err
		})
		return id
	}
	m, err := keys.New(root)
	if err != nil {
		t.Fatal(err)
	}
	first := signer()
	in(t, e, tenant, func(ctx context.Context, tx db.Tx) error {
		return m.Rotate(ctx, tx, tenant, purpose, 2*time.Hour, "every year")
	})
	order, state := states(t, e, tenant, purpose)
	if len(order) != 2 || order[0] != first || state[first] != "active" || state[order[1]] != "next" || signer() != first {
		t.Fatalf("right after the rotation: %v %v, %s signs", order, state, signer())
	}
	second := order[1]
	if err := e.DB.InTenant(context.Background(), tenant, func(ctx context.Context, tx db.Tx) error {
		return m.Rotate(ctx, tx, tenant, purpose, time.Hour, "again")
	}); !errors.Is(err, keys.ErrPending) {
		t.Fatalf("a second rotation before the first one took effect: %v", err)
	}
	later(t, e, purpose, "3 hours")
	if _, state = states(t, e, tenant, purpose); state[first] != "retired" || state[second] != "active" || signer() != second {
		t.Fatalf("after the start: %v, %s signs", state, signer())
	}

	// The next one is stolen before it starts: the present one goes on.
	in(t, e, tenant, func(ctx context.Context, tx db.Tx) error {
		return m.Rotate(ctx, tx, tenant, purpose, 2*time.Hour, "every year")
	})
	order, _ = states(t, e, tenant, purpose)
	third := order[2]
	in(t, e, tenant, func(ctx context.Context, tx db.Tx) error {
		p, _, err := m.Revoke(ctx, tx, tenant, third, "copied by mistake")
		if p != purpose {
			t.Errorf("purpose %q", p)
		}
		return err
	})
	later(t, e, purpose, "3 hours")
	if _, state = states(t, e, tenant, purpose); state[third] != "revoked" || state[second] != "active" || signer() != second {
		t.Fatalf("after the next key was revoked: %v, %s signs", state, signer())
	}

	// The one that signs is stolen while another waits: that one starts now.
	in(t, e, tenant, func(ctx context.Context, tx db.Tx) error {
		return m.Rotate(ctx, tx, tenant, purpose, 2*time.Hour, "every year")
	})
	order, _ = states(t, e, tenant, purpose)
	fourth := order[3]
	in(t, e, tenant, func(ctx context.Context, tx db.Tx) error {
		_, _, err := m.Revoke(ctx, tx, tenant, second, "stolen")
		return err
	})
	if _, state = states(t, e, tenant, purpose); state[second] != "revoked" || state[fourth] != "active" || signer() != fourth {
		t.Fatalf("after the active key was revoked: %v, %s signs", state, signer())
	}
	// And with no other one there, a new one is made at once.
	in(t, e, tenant, func(ctx context.Context, tx db.Tx) error {
		_, _, err := m.Revoke(ctx, tx, tenant, fourth, "stolen too")
		return err
	})
	order, state = states(t, e, tenant, purpose)
	if len(order) != 5 || state[order[4]] != "active" || signer() != order[4] {
		t.Fatalf("after the last key was revoked: %v %v, %s signs", order, state, signer())
	}
	// An old key only loses its trust.
	in(t, e, tenant, func(ctx context.Context, tx db.Tx) error {
		_, _, err := m.Revoke(ctx, tx, tenant, first, "found in a mail")
		return err
	})
	if _, state = states(t, e, tenant, purpose); state[first] != "revoked" || signer() != order[4] {
		t.Errorf("after an old key was revoked: %v", state)
	}
	for _, id := range []string{first, "nothing"} {
		if err := e.DB.InTenant(context.Background(), tenant, func(ctx context.Context, tx db.Tx) error {
			_, _, err := m.Revoke(ctx, tx, tenant, id, "again")
			return err
		}); !errors.Is(err, keys.ErrNoKey) {
			t.Errorf("revoking %s: %v", id, err)
		}
	}
}

// TestARolledBackRotationLeavesNothing: a key that never became public must not
// stay in the memory of a process.
func TestARolledBackRotationLeavesNothing(t *testing.T) {
	e := dbtest.New(t)
	tenant := e.NewTenant(t, "halden")
	root, _ := crypto.GenerateKey()
	m, err := keys.New(root)
	if err != nil {
		t.Fatal(err)
	}
	id := func() (id string) {
		in(t, e, tenant, func(ctx context.Context, tx db.Tx) error {
			s, err := m.Signer(ctx, tx, tenant, crypto.PurposeEvidence)
			if err == nil {
				id = s.Public().ID()
			}
			return err
		})
		return id
	}
	before := id()
	stop := errors.New("stop")
	if err := e.DB.InTenant(context.Background(), tenant, func(ctx context.Context, tx db.Tx) error {
		if err := m.Rotate(ctx, tx, tenant, crypto.PurposeEvidence, 0, "test"); err != nil {
			return err
		}
		if _, err := m.Signer(ctx, tx, tenant, crypto.PurposeEvidence); err != nil { // as the caller does to sign with it
			return err
		}
		return stop
	}); !errors.Is(err, stop) {
		t.Fatal(err)
	}
	m.Forget(tenant)
	if after := id(); after != before {
		t.Errorf("%s signs, which nobody can check; want %s", after, before)
	}
}
