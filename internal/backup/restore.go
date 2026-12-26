package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// RestoreOptions say what to restore and where to.
type RestoreOptions struct {
	Database   string // the owner of an empty database
	Open       func() (io.ReadCloser, error)
	Key        crypto.RecoveryKey
	Signers    []crypto.PublicKey // whose backups to accept
	AnySigner  bool               // accept a signer that nobody named; the caller has asked
	KeepTokens bool               // leave personal API tokens valid
	Known      map[string]int64   // how far audit checkpoints outside datactl go, by tenant
	Progress   func(string)
	Now        func() time.Time
}

// Restored is what a restore did.
type Restored struct {
	Manifest Manifest
	Files    map[string][]byte // root key and other files; the caller stores them
	Lost     []Lost
	Events   int64
	Took     time.Duration
	Ended    Ended
}

// Lost says what is known about audit records that the backup does not have.
type Lost struct {
	Tenant string `json:"tenant"`
	Slug   string `json:"slug"`
	Last   int64  `json:"last_seq"`            // the last record in the backup
	Known  int64  `json:"known_seq,omitempty"` // the last one that an outside checkpoint proves
}

// Ended counts what a restore ended because the backup cannot know whether it
// was still valid.
type Ended struct {
	Tokens          int64 `json:"api_tokens"`
	Invites         int64 `json:"invitations"`
	Grants          int64 `json:"task_grants"`
	Approvals       int64 `json:"approved_changes"`
	Paused          int64 `json:"paused_changes"`
	Deliveries      int64 `json:"messages"`
	Exports         int64 `json:"evidence_bundles"`
	Credentials     int64 `json:"provisioning_credentials"`
	Offers          int64 `json:"link_offers"`
	PrivacyPackages int64 `json:"privacy_packages,omitempty"`
	// MailDecisions are releases and refusals of held mail that no gateway had
	// confirmed: the mail is held again and needs a new decision.
	MailDecisions int64 `json:"mail_decisions"`
}

// Restore reads a backup twice. The first pass checks all of it, so that
// nothing is written for a damaged or foreign one. The second pass loads it in
// a single transaction into an empty database.
//
// The installation comes back held: it reads and shows, and nothing leaves it
// until an administrator has looked at what the backup cannot know.
func Restore(ctx context.Context, o RestoreOptions) (*Restored, error) {
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	started := now()
	say := func(format string, a ...any) {
		if o.Progress != nil {
			o.Progress(fmt.Sprintf(format, a...))
		}
	}
	say("Checking the whole backup before anything is written.")
	f, err := o.Open()
	if err != nil {
		return nil, err
	}
	checked, err := Check(ctx, f, o.Key, o.Signers)
	_ = f.Close()
	if err != nil {
		return nil, err
	}
	m := checked.Manifest
	if !checked.SignerKnown && !o.AnySigner {
		return nil, fmt.Errorf("%w: %s", ErrUnknownSigner, m.Signer)
	}
	if err := fits(m.Steps); err != nil {
		return nil, err
	}
	say("It is complete: %d rows in %d tables, up to %s.", m.Rows(), len(m.Tables), m.SnapshotAt.UTC().Format(time.RFC3339))
	conn, err := connect(ctx, o.Database)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	var used bool
	if err := conn.QueryRow(ctx, "SELECT to_regnamespace('datactl') IS NOT NULL").Scan(&used); err != nil {
		return nil, err
	}
	if used {
		return nil, ErrNotEmpty
	}
	// The schema that the data comes from, then the data, then the steps since.
	last := m.Steps[len(m.Steps)-1].Version
	say("Creating the schema as it was, step %d.", last)
	if _, err := db.MigrateTo(ctx, o.Database, last, nil); err != nil {
		return nil, err
	}
	out := &Restored{Manifest: m, Files: map[string][]byte{}, Events: checked.Events}
	for _, mark := range m.Marks {
		out.Lost = append(out.Lost, Lost{Tenant: mark.Tenant, Slug: mark.Slug, Last: mark.Seq, Known: max(o.Known[mark.Tenant], 0)})
	}
	if err := o.load(ctx, conn, out, now().UTC(), say); err != nil {
		return nil, fmt.Errorf("%w. Nothing was restored; the database holds only an empty schema, so drop and create it again before the next attempt", err)
	}
	if n, err := db.Migrate(ctx, o.Database, func(s db.Migration) { say("Applying the newer schema step %d, %s.", s.Version, s.Name) }); err != nil {
		return nil, fmt.Errorf("the data is restored, but %d newer schema steps could not all be applied; run datactl migrate: %w", n, err)
	}
	out.Took = now().Sub(started)
	return out, nil
}

// fits compares the steps of a backup with the steps of this release.
func fits(steps []Step) error {
	all, err := db.Migrations()
	if err != nil {
		return err
	}
	if len(steps) > len(all) {
		return ErrNewer
	}
	for i, s := range steps {
		if all[i].Version != s.Version || all[i].Checksum != s.Checksum {
			return fmt.Errorf("the schema step %d of the backup is not the one of this release; restore with the release that wrote it", s.Version)
		}
	}
	return nil
}

func (o *RestoreOptions) load(ctx context.Context, conn *pgx.Conn, out *Restored, now time.Time, say func(string, ...any)) error {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := tx.Exec(ctx, "SET LOCAL datactl.maintenance = 'on'"); err != nil {
		return err
	}
	// References are checked at once, when all rows are there. Row security
	// would refuse a bulk load by the owner. Both come back before the end.
	refs, err := dropReferences(ctx, tx)
	if err != nil {
		return err
	}
	forced, err := unforce(ctx, tx)
	if err != nil {
		return err
	}
	f, err := o.Open()
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	ld := &loader{ctx: ctx, tx: tx, cols: map[string][]string{}, rows: map[string]int64{}}
	defer ld.stop()
	m, err := walk(ctx, f, o.Key, visitor{
		catalog: ld.tables,
		rows:    ld.part,
		file: func(name string, b []byte) error {
			out.Files[name] = b
			return ld.end()
		},
	})
	if err != nil {
		return err
	}
	if m.ID != out.Manifest.ID || !slices.Equal(m.Marks, out.Manifest.Marks) {
		return fmt.Errorf("%w: the file changed between the two passes", ErrIncomplete)
	}
	if err := ld.end(); err != nil {
		return err
	}
	for _, t := range m.Tables {
		if ld.rows[t.Name] != t.Rows {
			return fmt.Errorf("%w: %d rows of %s arrived in the database instead of %d", ErrIncomplete, ld.rows[t.Name], t.Name, t.Rows)
		}
	}
	if err := ld.restoreExports(); err != nil {
		return fmt.Errorf("restore the export queue: %w", err)
	}
	say("All rows are loaded. Checking references and the audit trail.")
	for _, r := range refs {
		if _, err := tx.Exec(ctx, r); err != nil {
			return fmt.Errorf("a reference in the backup leads nowhere: %w", err)
		}
	}
	for _, t := range forced {
		if _, err := tx.Exec(ctx, "ALTER TABLE "+pgx.Identifier{"datactl", t}.Sanitize()+" FORCE ROW LEVEL SECURITY"); err != nil {
			return err
		}
	}
	if err := hold(ctx, tx, out, now, o.KeepTokens); err != nil {
		return err
	}
	for _, mark := range m.Marks {
		tenant, err := ids.Parse("ten", mark.Tenant)
		if err != nil {
			return err
		}
		if err := bind(ctx, tx, tenant); err != nil {
			return err
		}
		if _, broken, err := audit.Verify(ctx, tx, 1, 0); err != nil || len(broken) > 0 {
			return fmt.Errorf("%w: the audit trail of %s does not hold together after the restore: %v %w", ErrIncomplete, mark.Slug, broken, err)
		}
	}
	return tx.Commit(ctx)
}

func bind(ctx context.Context, tx pgx.Tx, tenant ids.UUID) error {
	_, err := tx.Exec(ctx, "SELECT set_config('datactl.tenant_id', $1, true)", tenant.String())
	return err
}

// dropReferences removes the foreign keys and returns the statements that
// create them again.
func dropReferences(ctx context.Context, tx pgx.Tx) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT format('ALTER TABLE datactl.%I ADD CONSTRAINT %I %s', t.relname, c.conname, pg_get_constraintdef(c.oid)), format('ALTER TABLE datactl.%I DROP CONSTRAINT %I', t.relname, c.conname)
		FROM pg_constraint c JOIN pg_class t ON t.oid = c.conrelid JOIN pg_namespace n ON n.oid = t.relnamespace
		WHERE n.nspname = 'datactl' AND c.contype = 'f' AND c.conparentid = 0 ORDER BY t.relname, c.conname`)
	if err != nil {
		return nil, err
	}
	var add, drop []string
	for rows.Next() {
		var a, d string
		if err := rows.Scan(&a, &d); err != nil {
			rows.Close()
			return nil, err
		}
		add, drop = append(add, a), append(drop, d)
	}
	if rows.Close(); rows.Err() != nil {
		return nil, rows.Err()
	}
	for _, d := range drop {
		if _, err := tx.Exec(ctx, d); err != nil {
			return nil, err
		}
	}
	return add, nil
}

func unforce(ctx context.Context, tx pgx.Tx) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'datactl' AND c.relkind IN ('r','p') AND c.relforcerowsecurity ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	for _, t := range tables {
		if _, err := tx.Exec(ctx, "ALTER TABLE "+pgx.Identifier{"datactl", t}.Sanitize()+" NO FORCE ROW LEVEL SECURITY"); err != nil {
			return nil, err
		}
	}
	// The migration created this row for a new installation.
	_, err = tx.Exec(ctx, "DELETE FROM datactl.installation")
	return tables, err
}

// loader streams the rows of one table after the other into the database.
type loader struct {
	ctx  context.Context
	tx   pgx.Tx
	cols map[string][]string
	rows map[string]int64

	table string
	pipe  *io.PipeWriter
	done  chan error

	streams   bool
	lastEvent int64
}

func (l *loader) tables(c catalog) error {
	have, err := readCatalog(l.ctx, l.tx)
	if err != nil {
		return err
	}
	for _, t := range c.Tables {
		i := slices.IndexFunc(have, func(h Table) bool { return h.Name == t.Name })
		if i < 0 {
			return fmt.Errorf("this release has no table %s", t.Name)
		}
		for _, col := range t.Columns {
			if !slices.Contains(have[i].Columns, col) {
				return fmt.Errorf("this release has no column %s in the table %s", col, t.Name)
			}
		}
		l.cols[t.Name] = t.Columns
	}
	return nil
}

func (l *loader) part(table string, b []byte) error {
	if table == "outbox" {
		cols := l.cols[table]
		pick, err := columnsOf(cols, "seq")
		if err != nil {
			return err
		}
		if err := each(b, len(cols), pick, func(v [][]byte) error {
			n, err := strconv.ParseInt(string(v[0]), 10, 64)
			if err != nil || n <= 0 || n == math.MaxInt64 {
				return errors.New("invalid export event number")
			}
			l.lastEvent = max(l.lastEvent, n)
			return nil
		}); err != nil {
			return err
		}
	}
	if table != l.table {
		if err := l.end(); err != nil {
			return err
		}
		cols := make([]string, len(l.cols[table]))
		for i, c := range l.cols[table] {
			cols[i] = pgx.Identifier{c}.Sanitize()
		}
		target := pgx.Identifier{"datactl", table}
		// Even paused streams enqueue new events. Keep routes out of sight
		// while INSERT triggers see historical rows, in any archive order.
		if table == "export_streams" {
			if _, err := l.tx.Exec(l.ctx, "CREATE TEMP TABLE restored_streams (LIKE datactl.export_streams) ON COMMIT DROP"); err != nil {
				return err
			}
			l.streams = true
			target = pgx.Identifier{"pg_temp", "restored_streams"}
		}
		sql := "COPY " + target.Sanitize() + " (" + strings.Join(cols, ", ") + ") FROM STDIN"
		r, w := io.Pipe()
		l.table, l.pipe, l.done = table, w, make(chan error, 1)
		go func(done chan<- error) {
			tag, err := l.tx.Conn().PgConn().CopyFrom(l.ctx, r, sql)
			_ = r.CloseWithError(errors.Join(err, io.ErrClosedPipe))
			l.rows[table] = tag.RowsAffected()
			done <- err
		}(l.done)
	}
	if _, err := l.pipe.Write(b); err != nil {
		if cerr := l.wait(); cerr != nil {
			err = cerr
		}
		return fmt.Errorf("table %s: %w", table, err)
	}
	return nil
}

func (l *loader) restoreExports() error {
	// COPY preserves explicit numbers without advancing the identity. Release
	// puts all kept events in one transaction, so these must stay distinct from
	// the first new event, including the audit of the restore itself.
	if l.lastEvent > 0 {
		if _, err := l.tx.Exec(l.ctx, "ALTER TABLE datactl.outbox ALTER COLUMN seq RESTART WITH "+strconv.FormatInt(l.lastEvent+1, 10)); err != nil {
			return err
		}
	}
	if l.streams {
		// With a pre-19 archive, hold writes new audit events before the
		// remaining migrations run. Only those new rows get fresh IDs.
		if !slices.Contains(l.cols["outbox"], "event_id") {
			if _, err := l.tx.Exec(l.ctx, `ALTER TABLE datactl.outbox ADD COLUMN event_id uuid;
				ALTER TABLE datactl.outbox ALTER COLUMN event_id SET DEFAULT datactl.new_id()`); err != nil {
				return err
			}
		}
		tag, err := l.tx.Exec(l.ctx, "INSERT INTO datactl.export_streams SELECT * FROM pg_temp.restored_streams")
		if err != nil {
			return err
		}
		if tag.RowsAffected() != l.rows["export_streams"] {
			return ErrIncomplete
		}
	}
	return nil
}

// wait returns when the copy that is running has ended, with its error. The
// connection is free again only then.
func (l *loader) wait() error {
	err := <-l.done
	l.pipe = nil
	return err
}

// end finishes the table that is being loaded.
func (l *loader) end() error {
	if l.pipe == nil {
		return nil
	}
	_ = l.pipe.Close()
	if err := l.wait(); err != nil {
		return fmt.Errorf("table %s: %w", l.table, err)
	}
	return nil
}

func (l *loader) stop() {
	if l.pipe != nil {
		_ = l.pipe.CloseWithError(errors.New("the restore stopped"))
		_ = l.wait() // the error above, coming back
	}
}

// sequenceJump is how far the numbers of policy bundles jump after a restore.
// Gateways refuse a bundle that is not newer than the one they have, and the
// ones they have may be newer than anything in the backup.
const sequenceJump = 1_000_000

// hold ends what the backup cannot vouch for and marks the installation, so
// that the server sends nothing out until an administrator releases it.
func hold(ctx context.Context, tx pgx.Tx, out *Restored, now time.Time, keepTokens bool) error {
	cut := out.Manifest.SnapshotAt
	id, err := ids.Parse("bkp", out.Manifest.ID)
	if err != nil {
		return err
	}
	count := func(n *int64, sql string, args ...any) error {
		tag, err := tx.Exec(ctx, sql, args...)
		if n != nil {
			*n = tag.RowsAffected()
		}
		return err
	}
	e := &out.Ended
	var errs []error
	if !keepTokens {
		errs = append(errs, count(&e.Tokens, "UPDATE datactl.api_tokens SET revoked_at = $1 WHERE revoked_at IS NULL AND expires_at > $1", now))
	}
	errs = append(errs,
		count(&e.Invites, "UPDATE datactl.invites SET expires_at = $1 WHERE accepted_at IS NULL AND expires_at > $1", now),
		count(&e.Grants, "UPDATE datactl.task_grants SET revoked_at = $1, revoke_reason = 'The installation was restored from a backup.' WHERE revoked_at IS NULL AND expires_at > $1", now),
		// An approval may have been used or withdrawn since. A change that was
		// under way may be complete; it goes on only when a person says so, and
		// every step asks the provider first.
		count(nil, `INSERT INTO datactl.change_events (tenant_id, id, change_id, at, event, note) SELECT tenant_id, datactl.new_id(), id, $1, CASE state WHEN 'approved' THEN 'expired' ELSE 'paused' END, 'The installation was restored from a backup.'
			FROM datactl.changes WHERE state IN ('approved','executing')`, now),
		count(&e.Approvals, "UPDATE datactl.changes SET state = 'expired', closed_at = $1, outcome = 'The approval ended because the installation was restored from a backup. Propose the change again.' WHERE state = 'approved'", now),
		count(&e.Paused, "UPDATE datactl.changes SET state = 'paused', outcome = 'It was under way when the backup was made. Look at the provider before you continue.' WHERE state = 'executing'"),
		count(&e.Deliveries, "UPDATE datactl.notify_deliveries SET state = 'expired', expired_at = $1, next_attempt_at = NULL, error_code = 'restored', error_text = 'Not sent, because the installation was restored from a backup.' WHERE state = 'queued'", now),
		count(&e.Exports, "UPDATE datactl.evidence_exports SET state = 'expired', chunk_count = 0 WHERE state IN ('queued','building','ready')"),
		count(nil, "UPDATE datactl.jobs SET state = 'queued', lease_owner = NULL, lease_until = NULL, run_at = $1 WHERE state = 'leased'", now),
		count(nil, "UPDATE datactl.jobs SET state = 'cancelled', finished_at = $1 WHERE state = 'queued' AND kind IN ('notify.deliver','evidence.build','change.execute')", now),
		count(nil, "UPDATE datactl.gateway_groups SET sequence = sequence + $1", sequenceJump),
		// The backup was not finished when it looked at this table.
		count(nil, "UPDATE datactl.backup_runs SET state = 'done', finished_at = $1, snapshot_at = $2, row_count = $3 WHERE state = 'running' AND backup_id = $4", out.Manifest.CreatedAt, cut, out.Manifest.Rows(), id.String()),
	)
	// The snapshot's schema is still in use. End every action available
	// at that step before applying migrations for newer kinds of work.
	step := out.Manifest.Steps[len(out.Manifest.Steps)-1].Version
	if step >= 9 {
		errs = append(errs, count(&e.Credentials, "UPDATE datactl.scim_credentials SET revoked_at = $1 WHERE revoked_at IS NULL AND expires_at > $1", now),
			count(&e.Offers, "DELETE FROM datactl.identity_link_offers"))
	}
	if step >= 10 {
		// A gateway may have acted on an old decision after the snapshot.
		errs = append(errs, count(&e.MailDecisions, "UPDATE datactl.mail_holds SET state = 'held', decided_by = NULL, decided_at = NULL, note = '', settled_by = NULL WHERE state IN ('released','refused') AND applied_at IS NULL"))
	}
	if step >= 18 {
		errs = append(errs,
			count(&e.PrivacyPackages, "UPDATE datactl.privacy_packages SET state = 'expired', content = NULL WHERE state = 'ready'"),
			count(nil, "UPDATE datactl.privacy_checks SET state = 'expired', code_hash = NULL, code_expires_at = NULL WHERE state = 'pending'"))
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("end what the backup cannot vouch for: %w", err)
	}
	detail, err := json.Marshal(map[string]any{"backup": out.Manifest.ID, "version": out.Manifest.Version, "written_at": out.Manifest.CreatedAt, "ended": out.Ended, "audit": out.Lost})
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "UPDATE datactl.installation SET held = true, restored_at = $1, restored_from = $2, restore_detail = $3, released_at = NULL", now, cut, detail); err != nil {
		return err
	}
	for _, l := range out.Lost {
		tenant, err := ids.Parse("ten", l.Tenant)
		if err != nil {
			return err
		}
		if err := bind(ctx, tx, tenant); err != nil {
			return err
		}
		d := map[string]any{"backup": out.Manifest.ID, "snapshot_at": cut.UTC().Format(time.RFC3339Nano), "last_seq": l.Last}
		if l.Known > l.Last {
			d["known_seq"] = l.Known
		}
		if err := audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.System, Action: audit.ActionRestore, Outcome: audit.Success, Target: audit.Target{Type: "installation", ID: out.Manifest.Instance}, Detail: d}); err != nil {
			return err
		}
	}
	return nil
}
