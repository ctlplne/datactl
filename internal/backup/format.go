// Package backup writes, checks and restores backups of a whole installation.
//
// A backup is one file: a sealed stream (internal/crypto) around a zstd stream
// around a tar archive. It holds every table as PostgreSQL COPY text from one
// snapshot, the root key, and a signed manifest at the end. The host that
// writes backups needs only the public part of a recovery key, so it cannot
// read the backups that it wrote. docs/reference/backup-format.md describes the
// format.
package backup

import (
	"errors"
	"time"

	"github.com/ctlplne/datactl/internal/crypto"
)

const (
	schemaHeader   = "datactl.backup-header/v1"
	schemaManifest = "datactl.backup/v1"

	entryManifest  = "manifest.json"
	entrySignature = "manifest.sig"
	entryCatalog   = "catalog.json"
	tablePrefix    = "tables/"
	filePrefix     = "files/"

	partSize    = 8 << 20
	maxManifest = 64 << 20
	maxFile     = 16 << 20
)

// RootKeyFile is the name of the root key inside a backup. Without it, stored
// credentials and signing keys cannot be opened.
const RootKeyFile = "root.key"

// Header is readable without a key. Nothing in it can be relied on before the
// body has been opened, which fails when the header was changed.
type Header struct {
	Schema    string             `json:"schema"`
	ID        string             `json:"id"`
	Instance  string             `json:"instance"`
	CreatedAt time.Time          `json:"created_at"`
	Version   string             `json:"version"`
	Step      int                `json:"schema_step"`
	Keys      []crypto.SealedFor `json:"keys"`
}

// Table is one table of a backup.
type Table struct {
	Name    string   `json:"name"`
	Columns []string `json:"columns"`
	Rows    int64    `json:"rows"`
	Bytes   int64    `json:"bytes"`
	Parts   int      `json:"parts"`
	Digest  string   `json:"digest"`
}

// File is something that is not in the database.
type File struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	Digest string `json:"digest"`
}

// Step is a schema step that the database had.
type Step struct {
	Version  int    `json:"version"`
	Name     string `json:"name"`
	Checksum string `json:"checksum"`
}

// Mark says how far the audit chain of a tenant had come.
type Mark struct {
	Tenant string `json:"tenant"`
	Slug   string `json:"slug"`
	Seq    int64  `json:"audit_seq"`
	Hash   string `json:"audit_hash"`
}

// LeftOut is a table that a backup does not hold, and why.
type LeftOut struct {
	Table string `json:"table"`
	Why   string `json:"why"`
}

// Manifest describes a complete backup. It is signed with a key that follows
// from the root key.
type Manifest struct {
	Schema     string    `json:"schema"`
	ID         string    `json:"id"`
	Instance   string    `json:"instance"`
	CreatedAt  time.Time `json:"created_at"`
	SnapshotAt time.Time `json:"snapshot_at"`
	Version    string    `json:"version"`
	Commit     string    `json:"commit"`
	Postgres   string    `json:"postgres"`
	Steps      []Step    `json:"steps"`
	Tables     []Table   `json:"tables"`
	LeftOut    []LeftOut `json:"left_out"`
	Files      []File    `json:"files"`
	Marks      []Mark    `json:"marks"`
	Signer     string    `json:"signer"`
}

// Rows is the number of rows in all tables.
func (m *Manifest) Rows() int64 {
	var n int64
	for _, t := range m.Tables {
		n += t.Rows
	}
	return n
}

// catalog comes first, so that a restore knows the tables before their rows.
type catalog struct {
	Schema string  `json:"schema"`
	Steps  []Step  `json:"steps"`
	Tables []Table `json:"tables"` // names and columns only
}

// leftOut are tables that would do harm or no good after a restore.
var leftOut = map[string]string{
	"schema_migrations": "the manifest lists the schema steps",
	"sessions":          "everybody signs in again after a restore",
	"auth_throttle":     "counts failed sign-ins of the last minutes",
	"idempotency":       "answers that are kept for a day so that a request can be repeated safely",
	"evidence_chunks":   "built evidence bundles; they can be built again",
	"gateway_bundles":   "signed policy bundles; new ones are made after a restore",
}

// Errors that an operator can act on.
var (
	ErrUnknownSigner = errors.New("the backup is signed by a key that you did not name")
	ErrNotEmpty      = errors.New("this database already holds datactl; a restore never overwrites, so give it an empty database")
	ErrNewer         = errors.New("the backup comes from a newer release of datactl; use that release or a later one")
	ErrIncomplete    = errors.New("the backup is damaged, incomplete or not what it says")
	ErrBlind         = errors.New("this database role does not see every row, so the backup would be incomplete")
)

// SignerOf returns the key that signs the backups of an installation. It
// follows from the root key, so that a host can check at any time which signer
// to expect, and nothing has to be stored.
func SignerOf(root crypto.Key) (crypto.SigningKey, error) {
	return crypto.SigningKeyFromSeed(crypto.PurposeBackup, root.Derive("backup-signer").Bytes())
}
