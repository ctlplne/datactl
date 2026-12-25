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
	root crypto.Key

	mu      sync.Mutex
	data    map[cacheKey]cached
	signers map[cacheKey]crypto.SigningKey
}

type cacheKey struct {
	tenant  ids.UUID
	purpose string
}

type cached struct {
	key   crypto.Key
	until time.Time
}

const cacheFor = 10 * time.Minute

// New returns a manager for a root key.
func New(root crypto.Key) (*Manager, error) {
	if !root.Valid() {
		return nil, errors.New("keys: a root key is required")
	}
	return &Manager{root: root, data: map[cacheKey]cached{}, signers: map[cacheKey]crypto.SigningKey{}}, nil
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
	var idText string
	var wrapped []byte
	err := tx.QueryRow(ctx, "SELECT id::text, wrapped FROM tenant_keys WHERE purpose = $1 AND retired_at IS NULL", purpose).Scan(&idText, &wrapped)
	if err != nil {
		return crypto.Key{}, err
	}
	id, err := ids.ParseUUID(idText)
	if err != nil {
		return crypto.Key{}, err
	}
	raw, err := m.root.Derive("tenant-keys").Open(wrapped, associated(tenant, id, purpose))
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

// Signer returns the active signing key for a purpose and creates it on first
// use.
func (m *Manager) Signer(ctx context.Context, tx db.Tx, tenant ids.UUID, purpose crypto.Purpose) (crypto.SigningKey, error) {
	ck := cacheKey{tenant, string(purpose)}
	m.mu.Lock()
	s, ok := m.signers[ck]
	m.mu.Unlock()
	if ok {
		return s, nil
	}
	secrets, err := m.Data(ctx, tx, tenant, Secrets)
	if err != nil {
		return crypto.SigningKey{}, err
	}
	var keyID string
	var sealed []byte
	active := func() error {
		return tx.QueryRow(ctx, "SELECT key_id, sealed FROM signing_keys WHERE purpose = $1 AND retired_at IS NULL", string(purpose)).Scan(&keyID, &sealed)
	}
	if err = active(); db.IsNoRows(err) {
		s = crypto.NewSigningKey(purpose)
		pub := s.Public()
		sealed, err = secrets.Seal(s.Seed(), "signing-key/"+tenant.String()+"/"+pub.ID())
		if err != nil {
			return crypto.SigningKey{}, err
		}
		tag, err := tx.Exec(ctx, "INSERT INTO signing_keys (tenant_id, key_id, purpose, public_key, sealed) VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING",
			tenant.String(), pub.ID(), string(purpose), pub.Text(), sealed)
		if err != nil {
			return crypto.SigningKey{}, fmt.Errorf("keys: store signing key: %w", err)
		}
		if tag.RowsAffected() == 1 {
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
	s, err = crypto.SigningKeyFromSeed(purpose, seed)
	if err != nil {
		return crypto.SigningKey{}, err
	}
	m.mu.Lock()
	m.signers[ck] = s
	m.mu.Unlock()
	return s, nil
}

// PublicKey describes a verification key with its validity.
type PublicKey struct {
	ID        string     `json:"id"`
	Purpose   string     `json:"purpose"`
	Public    string     `json:"public_key"`
	CreatedAt time.Time  `json:"created_at"`
	RetiredAt *time.Time `json:"retired_at,omitempty"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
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
	rows, err := tx.Query(ctx, `SELECT key_id, purpose, public_key, created_at, retired_at, revoked_at FROM signing_keys
		WHERE $1 = '' OR purpose = $1 ORDER BY created_at, key_id`, string(purpose))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PublicKey
	for rows.Next() {
		var k PublicKey
		if err := rows.Scan(&k.ID, &k.Purpose, &k.Public, &k.CreatedAt, &k.RetiredAt, &k.RevokedAt); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// RotateSigner retires the active signing key and creates a new one. Old
// signatures stay verifiable through PublicKeys.
func (m *Manager) RotateSigner(ctx context.Context, tx db.Tx, tenant ids.UUID, purpose crypto.Purpose) (crypto.SigningKey, error) {
	if _, err := tx.Exec(ctx, "UPDATE signing_keys SET retired_at = now() WHERE purpose = $1 AND retired_at IS NULL", string(purpose)); err != nil {
		return crypto.SigningKey{}, err
	}
	m.Forget(tenant)
	return m.Signer(ctx, tx, tenant, purpose)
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

// Rewrap protects every data key of a tenant with a new root key. It runs while
// both keys are available; the old root key can be destroyed after every
// tenant is rewrapped.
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
		if it.root == newRoot.ID() {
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
