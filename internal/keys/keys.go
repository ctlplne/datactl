// Package keys manages per-tenant data keys and signing keys. Data keys are
// random and stored wrapped by the customer's root key, so a database copy
// alone reveals no secret. Rotating the root key rewraps data keys without
// touching the values they protect.
package keys

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// Data key purposes.
const (
	Secrets = "secrets" // credentials and authenticator secrets
	Lookup  = "lookup"  // keyed hashes for equality tests on sensitive values
	Files   = "files"   // stored attachments and evidence at rest
)

// Manager resolves keys. It caches unwrapped keys in memory only.
type Manager struct {
	root  crypto.Key            // wraps what is created
	other map[string]crypto.Key // open what they wrapped, by ID

	mu      sync.Mutex
	data    map[cacheKey]cached
	signers map[cacheKey]cachedSigner
}

type cacheKey struct {
	tenant  ids.UUID
	purpose string
}

type cached struct {
	key   crypto.Key
	until time.Time
}

type cachedSigner struct {
	key   crypto.SigningKey
	until time.Time
}

const (
	cacheFor = 10 * time.Minute
	// signerFor is how long a process goes on with a signing key that another
	// process may have revoked in the meantime.
	signerFor = 30 * time.Second
)

// New returns a manager for a root key. The others open data keys that they
// wrapped, while a root key is being replaced. Everything new is wrapped by root.
func New(root crypto.Key, others ...crypto.Key) (*Manager, error) {
	if !root.Valid() {
		return nil, errors.New("keys: a root key is required")
	}
	m := &Manager{root: root, other: map[string]crypto.Key{}, data: map[cacheKey]cached{}, signers: map[cacheKey]cachedSigner{}}
	for _, k := range others {
		if k.Valid() && k.ID() != root.ID() {
			m.other[k.ID()] = k
		}
	}
	return m, nil
}

// RootID identifies the root key for health and evidence reports.
func (m *Manager) RootID() string { return m.root.ID() }

func associated(tenant, id ids.UUID, purpose string) string {
	return "tenant-key/" + tenant.String() + "/" + id.String() + "/" + purpose
}

// Data returns the active data key for a purpose and creates it on first use.
func (m *Manager) Data(ctx context.Context, tx db.Tx, tenant ids.UUID, purpose string) (crypto.Key, error) {
	ck := cacheKey{tenant, purpose}
	m.mu.Lock()
	c, ok := m.data[ck]
	m.mu.Unlock()
	if ok && time.Now().Before(c.until) {
		return c.key, nil
	}
	key, err := m.load(ctx, tx, tenant, purpose)
	if db.IsNoRows(err) {
		key, err = m.create(ctx, tx, tenant, purpose)
	}
	if err != nil {
		return crypto.Key{}, err
	}
	m.mu.Lock()
	m.data[ck] = cached{key, time.Now().Add(cacheFor)}
	m.mu.Unlock()
	return key, nil
}

func (m *Manager) load(ctx context.Context, tx db.Tx, tenant ids.UUID, purpose string) (crypto.Key, error) {
	var idText, wrappedBy string
	var wrapped []byte
	err := tx.QueryRow(ctx, "SELECT id::text, wrapped, root_key FROM tenant_keys WHERE purpose = $1 AND retired_at IS NULL", purpose).Scan(&idText, &wrapped, &wrappedBy)
	if err != nil {
		return crypto.Key{}, err
	}
	root := m.root
	if k, ok := m.other[wrappedBy]; ok {
		root = k
	}
	id, err := ids.ParseUUID(idText)
	if err != nil {
		return crypto.Key{}, err
	}
	raw, err := root.Derive("tenant-keys").Open(wrapped, associated(tenant, id, purpose))
	if err != nil {
		return crypto.Key{}, fmt.Errorf("keys: the configured root key cannot open the %s key of this tenant; check that the key file belongs to this installation: %w", purpose, err)
	}
	return crypto.KeyFromBytes(raw)
}

// Opens reports whether a root key opens a wrapped tenant key.
func Opens(root crypto.Key, tenant, id ids.UUID, purpose string, wrapped []byte) error {
	raw, err := root.Derive("tenant-keys").Open(wrapped, associated(tenant, id, purpose))
	if err == nil {
		_, err = crypto.KeyFromBytes(raw)
	}
	return err
}

func (m *Manager) create(ctx context.Context, tx db.Tx, tenant ids.UUID, purpose string) (crypto.Key, error) {
	id := ids.New()
	key, _ := crypto.GenerateKey()
	wrapped, err := m.root.Derive("tenant-keys").Seal(key.Bytes(), associated(tenant, id, purpose))
	if err != nil {
		return crypto.Key{}, err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO tenant_keys (tenant_id, id, purpose, wrapped, root_key) VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT DO NOTHING`, tenant.String(), id.String(), purpose, wrapped, m.root.ID())
	if err != nil {
		return crypto.Key{}, fmt.Errorf("keys: store %s key: %w", purpose, err)
	}
	if tag.RowsAffected() == 0 { // another transaction created it first
		return m.load(ctx, tx, tenant, purpose)
	}
	return key, nil
}

// Signer returns the key that signs for a purpose now and creates it on first
// use. A key that was replaced goes on until the next one starts.
func (m *Manager) Signer(ctx context.Context, tx db.Tx, tenant ids.UUID, purpose crypto.Purpose) (crypto.SigningKey, error) {
	ck := cacheKey{tenant, string(purpose)}
	m.mu.Lock()
	c, ok := m.signers[ck]
	m.mu.Unlock()
	if ok && time.Now().Before(c.until) {
		return c.key, nil
	}
	secrets, err := m.Data(ctx, tx, tenant, Secrets)
	if err != nil {
		return crypto.SigningKey{}, err
	}
	var keyID string
	var sealed []byte
	var next *float64 // seconds until another key takes over
	// The clock, not the begin of this transaction: another one that began later
	// may have made the key.
	active := func() error {
		return tx.QueryRow(ctx, `SELECT key_id, sealed, (SELECT extract(epoch FROM min(n.starts_at) - clock_timestamp())::float8 FROM signing_keys n WHERE n.purpose = $1 AND n.revoked_at IS NULL AND n.starts_at > clock_timestamp())
			FROM signing_keys WHERE purpose = $1 AND revoked_at IS NULL AND starts_at <= clock_timestamp() ORDER BY starts_at DESC, retired_at DESC NULLS FIRST, key_id LIMIT 1`, string(purpose)).Scan(&keyID, &sealed, &next)
	}
	if err = active(); db.IsNoRows(err) {
		s, created, err := m.addSigner(ctx, tx, tenant, purpose, secrets, 0, "")
		if err != nil {
			return crypto.SigningKey{}, err
		}
		if created {
			// Cache only committed keys: the caller's transaction may still roll back.
			return s, nil
		}
		err = active() // another transaction created it first
		if err != nil {
			return crypto.SigningKey{}, err
		}
	} else if err != nil {
		return crypto.SigningKey{}, err
	}
	seed, err := secrets.Open(sealed, "signing-key/"+tenant.String()+"/"+keyID)
	if err != nil {
		return crypto.SigningKey{}, err
	}
	s, err := crypto.SigningKeyFromSeed(purpose, seed)
	if err != nil {
		return crypto.SigningKey{}, err
	}
	keep := signerFor
	if next != nil {
		keep = min(keep, time.Duration(*next*float64(time.Second)))
	}
	m.mu.Lock()
	m.signers[ck] = cachedSigner{s, time.Now().Add(keep)}
	m.mu.Unlock()
	return s, nil
}

// addSigner stores a new signing key that starts after a time. It reports false
// when another key of the purpose is not retired yet.
func (m *Manager) addSigner(ctx context.Context, tx db.Tx, tenant ids.UUID, purpose crypto.Purpose, secrets crypto.Key, after time.Duration, reason string) (crypto.SigningKey, bool, error) {
	s := crypto.NewSigningKey(purpose)
	pub := s.Public()
	sealed, err := secrets.Seal(s.Seed(), "signing-key/"+tenant.String()+"/"+pub.ID())
	if err != nil {
		return crypto.SigningKey{}, false, err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO signing_keys (tenant_id, key_id, purpose, public_key, sealed, starts_at, reason) VALUES ($1,$2,$3,$4,$5, clock_timestamp() + make_interval(secs => $6), $7) ON CONFLICT DO NOTHING`,
		tenant.String(), pub.ID(), string(purpose), pub.Text(), sealed, after.Seconds(), reason)
	if err != nil {
		return crypto.SigningKey{}, false, fmt.Errorf("keys: store signing key: %w", err)
	}
	return s, tag.RowsAffected() == 1, nil
}

// PublicKey describes a verification key with its validity.
type PublicKey struct {
	ID        string     `json:"id"`
	Purpose   string     `json:"purpose"`
	Public    string     `json:"public_key"`
	State     string     `json:"state" enum:"active,next,retired,revoked" doc:"active signs now; next is published and starts later; retired signed until a time, and what it signed stays valid; nothing that a revoked key signed is to be trusted"`
	CreatedAt time.Time  `json:"created_at"`
	StartsAt  time.Time  `json:"starts_at" doc:"It signs from then on"`
	RetiredAt *time.Time `json:"retired_at,omitempty" doc:"It signs until then"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	Reason    string     `json:"reason,omitempty" doc:"Why it was replaced or revoked"`
}

// Prepare creates the signing keys that a tenant does not have yet. Somebody
// who is to check evidence needs the public key before the first evidence
// exists, on another path than the evidence.
func (m *Manager) Prepare(ctx context.Context, tx db.Tx, tenant ids.UUID) error {
	for _, purpose := range []crypto.Purpose{crypto.PurposeAudit, crypto.PurposeBundle, crypto.PurposeEvidence, crypto.PurposeGrant} {
		if _, err := m.Signer(ctx, tx, tenant, purpose); err != nil {
			return err
		}
	}
	return nil
}

// PublicKeys lists every verification key of a purpose, including retired
// ones, because old evidence stays verifiable. Purpose "" lists all.
func PublicKeys(ctx context.Context, tx db.Tx, purpose crypto.Purpose) ([]PublicKey, error) {
	rows, err := tx.Query(ctx, `SELECT key_id, purpose, public_key, CASE WHEN revoked_at IS NOT NULL THEN 'revoked' WHEN starts_at > clock_timestamp() THEN 'next' WHEN retired_at <= clock_timestamp() THEN 'retired' ELSE 'active' END,
		created_at, starts_at, retired_at, revoked_at, reason FROM signing_keys WHERE $1 = '' OR purpose = $1 ORDER BY created_at, key_id`, string(purpose))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PublicKey
	for rows.Next() {
		var k PublicKey
		if err := rows.Scan(&k.ID, &k.Purpose, &k.Public, &k.State, &k.CreatedAt, &k.StartsAt, &k.RetiredAt, &k.RevokedAt, &k.Reason); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// Errors of a rotation.
var (
	ErrPending = errors.New("keys: a new key is published already and has not started yet")
	ErrNoKey   = errors.New("keys: there is no such signing key")
)

// Rotate replaces the signing key of a purpose. The new key is published now and
// signs after a time, so that whoever checks signatures knows it before the
// first one arrives. What the old key signed stays valid.
//
// The caller calls Forget once its transaction has ended.
func (m *Manager) Rotate(ctx context.Context, tx db.Tx, tenant ids.UUID, purpose crypto.Purpose, after time.Duration, reason string) error {
	if _, err := m.Signer(ctx, tx, tenant, purpose); err != nil { // the one that is replaced exists
		return err
	}
	secrets, err := m.Data(ctx, tx, tenant, Secrets)
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, "UPDATE signing_keys SET retired_at = clock_timestamp() + make_interval(secs => $2), reason = $3 WHERE purpose = $1 AND retired_at IS NULL AND starts_at <= clock_timestamp()", string(purpose), after.Seconds(), reason)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrPending
	}
	if _, created, err := m.addSigner(ctx, tx, tenant, purpose, secrets, after, ""); err != nil {
		return err
	} else if !created {
		return ErrPending
	}
	m.Forget(tenant)
	return nil
}

// Revoke ends the trust in a signing key, for example because it was stolen.
// When it was the one that signs, the next one starts at once. It returns the
// purpose of the key and since when the key signed.
//
// The caller calls Forget once its transaction has ended.
func (m *Manager) Revoke(ctx context.Context, tx db.Tx, tenant ids.UUID, keyID, reason string) (purpose crypto.Purpose, since time.Time, err error) {
	var p, state string
	err = tx.QueryRow(ctx, `SELECT purpose, starts_at, CASE WHEN revoked_at IS NOT NULL THEN 'revoked' WHEN starts_at > clock_timestamp() THEN 'next' WHEN retired_at <= clock_timestamp() THEN 'retired' ELSE 'active' END
		FROM signing_keys WHERE key_id = $1 FOR UPDATE`, keyID).Scan(&p, &since, &state)
	if db.IsNoRows(err) || err == nil && state == "revoked" {
		return "", since, ErrNoKey
	}
	if err != nil {
		return "", since, err
	}
	purpose = crypto.Purpose(p)
	secrets, err := m.Data(ctx, tx, tenant, Secrets)
	if err != nil {
		return purpose, since, err
	}
	if _, err := tx.Exec(ctx, "UPDATE signing_keys SET revoked_at = clock_timestamp(), retired_at = LEAST(retired_at, clock_timestamp()), reason = $2 WHERE key_id = $1", keyID, reason); err != nil {
		return purpose, since, err
	}
	switch state {
	case "active":
		tag, err := tx.Exec(ctx, "UPDATE signing_keys SET starts_at = clock_timestamp() WHERE purpose = $1 AND revoked_at IS NULL AND starts_at > clock_timestamp()", p)
		if err != nil {
			return purpose, since, err
		}
		if tag.RowsAffected() == 0 {
			if _, _, err := m.addSigner(ctx, tx, tenant, purpose, secrets, 0, ""); err != nil {
				return purpose, since, err
			}
		}
	case "next": // the present one goes on
		if _, err := tx.Exec(ctx, "UPDATE signing_keys SET retired_at = NULL, reason = '' WHERE purpose = $1 AND revoked_at IS NULL AND retired_at > clock_timestamp()", p); err != nil {
			return purpose, since, err
		}
	}
	m.Forget(tenant)
	return purpose, since, nil
}

// Forget drops cached keys of a tenant, for example after a rollback or when
// the tenant is suspended.
func (m *Manager) Forget(tenant ids.UUID) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k := range m.data {
		if k.tenant == tenant {
			delete(m.data, k)
		}
	}
	for k := range m.signers {
		if k.tenant == tenant {
			delete(m.signers, k)
		}
	}
}

// Rewrap protects the data keys of a tenant that the old root key wrapped with
// the new one. It runs while both keys are available; the old root key can be
// destroyed after every tenant is rewrapped.
func Rewrap(ctx context.Context, tx db.Tx, tenant ids.UUID, oldRoot, newRoot crypto.Key) (int, error) {
	rows, err := tx.Query(ctx, "SELECT id::text, purpose, wrapped, root_key FROM tenant_keys FOR UPDATE")
	if err != nil {
		return 0, err
	}
	type item struct {
		id, purpose, root string
		wrapped           []byte
	}
	var items []item
	for rows.Next() {
		var it item
		if err := rows.Scan(&it.id, &it.purpose, &it.wrapped, &it.root); err != nil {
			rows.Close()
			return 0, err
		}
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	n := 0
	for _, it := range items {
		if it.root != oldRoot.ID() {
			continue
		}
		id, err := ids.ParseUUID(it.id)
		if err != nil {
			return n, err
		}
		raw, err := oldRoot.Derive("tenant-keys").Open(it.wrapped, associated(tenant, id, it.purpose))
		if err != nil {
			return n, err
		}
		wrapped, err := newRoot.Derive("tenant-keys").Seal(raw, associated(tenant, id, it.purpose))
		if err != nil {
			return n, err
		}
		if _, err := tx.Exec(ctx, "UPDATE tenant_keys SET wrapped = $1, root_key = $2 WHERE id = $3", wrapped, newRoot.ID(), it.id); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}
