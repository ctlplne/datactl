package backup

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/klauspost/compress/zstd"

	"github.com/ctlplne/datactl/internal/canon"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/version"
)

// Options say what to back up and where to.
type Options struct {
	Database   string                // address of the backup role, or of the owner
	Root       crypto.Key            // goes into the backup
	RootText   string                // the root key as its file holds it
	Recipients []crypto.RecipientKey // public recovery keys; any of them opens the backup
	Files      map[string]string     // more files: the name in the backup and the path
	Store      Store
	Log        *slog.Logger
	Now        func() time.Time
}

// Result is a backup that was written and stored.
type Result struct {
	Manifest Manifest
	Name     string
	Place    string
	Bytes    int64
	Took     time.Duration
}

func (o *Options) now() time.Time {
	if o.Now != nil {
		return o.Now().UTC().Truncate(time.Microsecond)
	}
	return time.Now().UTC().Truncate(time.Microsecond)
}

// Create writes a backup. All tables come from one snapshot, so the backup is
// consistent while the product works.
func Create(ctx context.Context, o Options) (*Result, error) {
	if len(o.Recipients) == 0 {
		return nil, errors.New("give at least one public recovery key; without one nobody could open the backup")
	}
	signer, err := SignerOf(o.Root)
	if err != nil {
		return nil, err
	}
	conn, err := connect(ctx, o.Database)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	id := ids.New()
	started := o.now()
	run := Run{ID: ids.New(), Kind: "backup", Backup: id, State: "running", StartedAt: started, Place: o.Store.Place()}
	for _, r := range o.Recipients {
		run.Keys = append(run.Keys, r.ID())
	}
	if err := note(ctx, conn, run); err != nil {
		return nil, fmt.Errorf("record the start of the backup: %w", err)
	}
	res, err := o.write(ctx, conn, id, signer)
	run.State, run.FinishedAt = "done", ptr(o.now())
	if err != nil {
		run.State, run.Problem = "failed", err.Error()
	} else {
		res.Took = run.FinishedAt.Sub(started)
		run.SnapshotAt, run.Name, run.Bytes, run.Rows = &res.Manifest.SnapshotAt, res.Name, res.Bytes, res.Manifest.Rows()
		run.Detail = map[string]any{"tables": len(res.Manifest.Tables), "seconds": res.Took.Round(time.Millisecond).Seconds(), "signer": signer.Public().ID()}
	}
	if nerr := note(context.WithoutCancel(ctx), conn, run); nerr != nil && err == nil {
		return res, fmt.Errorf("the backup %s is complete, but its success could not be recorded: %w", res.Name, nerr)
	}
	return res, err
}

func ptr[T any](v T) *T { return &v }

// connect opens one connection for long statements.
func connect(ctx context.Context, dsn string) (*pgx.Conn, error) {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("database address: %w", err)
	}
	for k, v := range map[string]string{"application_name": "datactl backup", "search_path": "pg_catalog, datactl", "timezone": "UTC", "statement_timeout": "0",
		"idle_in_transaction_session_timeout": "0", "datestyle": "ISO, YMD", "intervalstyle": "postgres", "bytea_output": "hex", "extra_float_digits": "3"} {
		cfg.RuntimeParams[k] = v
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect to the database: %w", err)
	}
	return conn, nil
}

func (o *Options) write(ctx context.Context, conn *pgx.Conn, id ids.UUID, signer crypto.SigningKey) (*Result, error) {
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := tx.Exec(ctx, "SET LOCAL datactl.maintenance = 'on'"); err != nil {
		return nil, err
	}
	v := version.Get()
	m := Manifest{Schema: schemaManifest, ID: ids.Format("bkp", id), CreatedAt: o.now(), Version: v.Version, Commit: v.Commit, Signer: signer.Public().Text()}
	var instance string
	if err := tx.QueryRow(ctx, "SELECT i.instance_id::text, now(), current_setting('server_version') FROM datactl.installation i").Scan(&instance, &m.SnapshotAt, &m.Postgres); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrBlind
		}
		return nil, fmt.Errorf("read the installation: %w", err)
	}
	u, err := ids.ParseUUID(instance)
	if err != nil {
		return nil, err
	}
	m.Instance = ids.Format("ins", u)
	tables, err := readCatalog(ctx, tx)
	if err != nil {
		return nil, err
	}
	if err := seesAll(ctx, tx); err != nil {
		return nil, err
	}
	if m.Steps, err = readSteps(ctx, tx); err != nil {
		return nil, err
	}
	for name, why := range leftOut {
		m.LeftOut = append(m.LeftOut, LeftOut{name, why})
	}
	slices.SortFunc(m.LeftOut, func(a, b LeftOut) int { return strings.Compare(a.Table, b.Table) })
	if m.Marks, err = readMarks(ctx, tx); err != nil {
		return nil, err
	}

	name := fileName(m.Instance, m.CreatedAt, m.ID)
	out, err := o.Store.Create(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	defer out.Abort() // does nothing after Commit
	counted := &counter{w: out}
	sealed, err := crypto.NewSealedWriter(counted, o.Recipients, func(keys []crypto.SealedFor) ([]byte, error) {
		return json.Marshal(Header{Schema: schemaHeader, ID: m.ID, Instance: m.Instance, CreatedAt: m.CreatedAt, Version: m.Version, Step: m.Steps[len(m.Steps)-1].Version, Keys: keys})
	})
	if err != nil {
		return nil, err
	}
	packed, err := zstd.NewWriter(sealed, zstd.WithEncoderLevel(zstd.SpeedDefault), zstd.WithEncoderConcurrency(2))
	if err != nil {
		return nil, err
	}
	aw := &archive{t: tar.NewWriter(packed), at: m.CreatedAt}
	if err := aw.json(entryCatalog, catalog{Schema: schemaManifest, Steps: m.Steps, Tables: tables}); err != nil {
		return nil, err
	}
	for _, t := range tables {
		done, err := aw.table(ctx, tx, t)
		if err != nil {
			return nil, fmt.Errorf("table %s: %w", t.Name, err)
		}
		m.Tables = append(m.Tables, done)
		if o.Log != nil && done.Rows > 100_000 {
			o.Log.Info("table is in the backup", "table", t.Name, "rows", done.Rows)
		}
	}
	files := map[string][]byte{RootKeyFile: []byte(strings.TrimSpace(o.RootText) + "\n")}
	for name, path := range o.Files {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if len(b) > maxFile || name == RootKeyFile {
			return nil, fmt.Errorf("the file %s does not belong into a backup", name)
		}
		files[name] = b
	}
	for _, name := range slices.Sorted(mapKeys(files)) {
		b := files[name]
		if err := aw.entry(filePrefix+name, b); err != nil {
			return nil, err
		}
		m.Files = append(m.Files, File{Name: name, Size: int64(len(b)), Digest: crypto.Digest(b)})
	}
	body, err := canon.Marshal(m)
	if err != nil {
		return nil, err
	}
	if err := aw.entry(entryManifest, body); err != nil {
		return nil, err
	}
	if err := aw.entry(entrySignature, signer.Sign(body)); err != nil {
		return nil, err
	}
	if err := errors.Join(aw.t.Close(), packed.Close(), sealed.Close()); err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	if err := out.Commit(); err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	return &Result{Manifest: m, Name: name, Place: o.Store.Place(), Bytes: counted.n}, nil
}

func mapKeys[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// readCatalog lists the tables and their stored columns. Partitions are read
// through their parent, and generated columns are computed again.
func readCatalog(ctx context.Context, tx pgx.Tx) ([]Table, error) {
	rows, err := tx.Query(ctx, `SELECT c.relname::text, array_agg(a.attname::text ORDER BY a.attnum)
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped AND a.attgenerated = ''
		WHERE n.nspname = 'datactl' AND c.relkind IN ('r','p') AND NOT c.relispartition GROUP BY c.relname ORDER BY c.relname`)
	if err != nil {
		return nil, err
	}
	all, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Table, error) {
		var t Table
		err := r.Scan(&t.Name, &t.Columns)
		return t, err
	})
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(all, func(t Table) bool { return leftOut[t.Name] != "" }), nil
}

// seesAll makes sure that row security hides nothing from this role. A policy
// that filters would otherwise give a backup that looks complete.
func seesAll(ctx context.Context, tx pgx.Tx) error {
	rows, err := tx.Query(ctx, `SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace, pg_roles me
		WHERE n.nspname = 'datactl' AND c.relkind IN ('r','p') AND me.rolname = current_user AND c.relrowsecurity AND NOT me.rolsuper AND NOT me.rolbypassrls
		  AND NOT (c.relowner = me.oid AND NOT c.relforcerowsecurity)
		  AND NOT EXISTS (SELECT 1 FROM pg_policy p, unnest(p.polroles) r(oid) WHERE p.polrelid = c.oid AND p.polpermissive AND p.polcmd IN ('r','*') AND (r.oid = 0 OR pg_has_role(me.oid, r.oid, 'USAGE'))
		    AND pg_get_expr(p.polqual, c.oid) IN ('true', '(current_setting(''datactl.maintenance''::text, true) = ''on''::text)'))
		ORDER BY 1`)
	if err != nil {
		return err
	}
	hidden, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	hidden = slices.DeleteFunc(hidden, func(t string) bool { return leftOut[t] != "" })
	if len(hidden) > 0 {
		return fmt.Errorf("%w: %s; connect as datactl_backup or as the owner of the schema", ErrBlind, strings.Join(hidden, ", "))
	}
	return nil
}

func readSteps(ctx context.Context, tx pgx.Tx) ([]Step, error) {
	rows, err := tx.Query(ctx, "SELECT version, name, checksum FROM datactl.schema_migrations ORDER BY version")
	if err != nil {
		return nil, err
	}
	steps, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Step])
	if err == nil && len(steps) == 0 {
		err = errors.New("the database has no datactl schema")
	}
	return steps, err
}

func readMarks(ctx context.Context, tx pgx.Tx) ([]Mark, error) {
	rows, err := tx.Query(ctx, "SELECT t.id::text, t.slug, COALESCE(h.seq, 0), COALESCE(encode(h.hash, 'hex'), '') FROM datactl.tenants t LEFT JOIN datactl.audit_heads h ON h.tenant_id = t.id ORDER BY t.id")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Mark, error) {
		var m Mark
		var id string
		if err := r.Scan(&id, &m.Slug, &m.Seq, &m.Hash); err != nil {
			return m, err
		}
		u, err := ids.ParseUUID(id)
		m.Tenant = ids.Format("ten", u)
		return m, err
	})
}

// archive writes the entries of a backup.
type archive struct {
	t  *tar.Writer
	at time.Time
}

func (a *archive) entry(name string, b []byte) error {
	if err := a.t.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(b)), ModTime: a.at, Format: tar.FormatPAX}); err != nil {
		return err
	}
	_, err := a.t.Write(b)
	return err
}

func (a *archive) json(name string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return a.entry(name, b)
}

// table copies one table in parts that end with a row.
func (a *archive) table(ctx context.Context, tx pgx.Tx, t Table) (Table, error) {
	cols := make([]string, len(t.Columns))
	for i, c := range t.Columns {
		cols[i] = pgx.Identifier{c}.Sanitize()
	}
	order := ""
	if t.Name == "audit_events" {
		order = " ORDER BY tenant_id, seq" // a check follows the chain without a database
	}
	p := &parts{a: a, name: t.Name, h: crypto.NewDigest()}
	tag, err := tx.Conn().PgConn().CopyTo(ctx, p, "COPY (SELECT "+strings.Join(cols, ", ")+" FROM "+pgx.Identifier{"datactl", t.Name}.Sanitize()+order+") TO STDOUT")
	if err == nil {
		err = p.flush(true)
	}
	t.Rows, t.Bytes, t.Parts, t.Digest = tag.RowsAffected(), p.bytes, p.n, crypto.FormatDigest(p.h.Sum(nil))
	return t, err
}

type parts struct {
	a     *archive
	name  string
	buf   []byte
	n     int
	bytes int64
	h     hash.Hash
}

func (p *parts) Write(b []byte) (int, error) {
	p.buf = append(p.buf, b...)
	if len(p.buf) >= partSize {
		return len(b), p.flush(false)
	}
	return len(b), nil
}

// flush writes the complete rows of the buffer. COPY text escapes line breaks
// inside values, so a line break always ends a row.
func (p *parts) flush(all bool) error {
	n := len(p.buf)
	if !all {
		n = bytes.LastIndexByte(p.buf, '\n') + 1
	}
	if n == 0 {
		return nil
	}
	p.n++
	if err := p.a.entry(fmt.Sprintf("%s%s/%06d", tablePrefix, p.name, p.n), p.buf[:n]); err != nil {
		return err
	}
	p.h.Write(p.buf[:n])
	p.bytes += int64(n)
	p.buf = append(p.buf[:0], p.buf[n:]...)
	return nil
}

type counter struct {
	w io.Writer
	n int64
}

func (c *counter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// Run is what became of a backup, a check or a drill. The console shows it.
type Run struct {
	ID         ids.UUID
	Kind       string
	Backup     ids.UUID
	State      string
	StartedAt  time.Time
	FinishedAt *time.Time
	SnapshotAt *time.Time
	Place      string
	Name       string
	Bytes      int64
	Rows       int64
	Keys       []string
	Problem    string
	Detail     map[string]any
}

// Note records a run in the live database.
func Note(ctx context.Context, dsn string, r Run) error {
	conn, err := connect(ctx, dsn)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	return note(ctx, conn, r)
}

func note(ctx context.Context, conn *pgx.Conn, r Run) error {
	if r.Keys == nil {
		r.Keys = []string{}
	}
	if r.Detail == nil {
		r.Detail = map[string]any{}
	}
	host, _ := os.Hostname()
	b, err := json.Marshal(map[string]any{"id": r.ID.String(), "kind": r.Kind, "backup_id": r.Backup.String(), "state": r.State, "started_at": r.StartedAt, "finished_at": r.FinishedAt, "snapshot_at": r.SnapshotAt,
		"place": r.Place, "name": r.Name, "bytes": r.Bytes, "rows": r.Rows, "recovery_keys": r.Keys, "problem": r.Problem, "detail": r.Detail, "host": host})
	if err != nil {
		return err
	}
	_, err = conn.Exec(ctx, "SELECT datactl.backup_note($1::jsonb)", string(b))
	return err
}

func unhex(s string) []byte {
	b, _ := hex.DecodeString(s)
	return b
}
