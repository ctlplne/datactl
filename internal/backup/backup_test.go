package backup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/db/dbtest"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/keys"
	"github.com/ctlplne/datactl/internal/testpg"
	"github.com/ctlplne/datactl/internal/testpg/fill"
)

type home struct {
	dbtest.Env
	root     crypto.Key
	text     string
	recovery crypto.RecoveryKey
	dir      string
	fill     *fill.Filler
}

func newHome(t *testing.T, rows int) *home {
	t.Helper()
	h := &home{Env: dbtest.New(t), recovery: crypto.NewRecoveryKey(), dir: t.TempDir()}
	h.root, h.text = crypto.GenerateKey()
	h.fill = fill.All(t, h.OwnerDSN, h.DB, h.root, rows, 7)
	return h
}

func (h *home) create(t *testing.T) (*Result, []byte) {
	t.Helper()
	r, err := Create(context.Background(), Options{Database: h.OwnerDSN, Root: h.root, RootText: h.text, Recipients: []crypto.RecipientKey{h.recovery.Recipient()}, Store: Dir{h.dir}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(h.dir, r.Name))
	if err != nil {
		t.Fatal(err)
	}
	return r, b
}

func (h *home) signer(t *testing.T) crypto.PublicKey {
	t.Helper()
	s, err := SignerOf(h.root)
	if err != nil {
		t.Fatal(err)
	}
	return s.Public()
}

func from(b []byte) func() (io.ReadCloser, error) {
	return func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil }
}

// changed are the columns that a restore may set, by table. Everything else has
// to come back exactly.
var changed = map[string][]string{
	"api_tokens": {"revoked_at"}, "invites": {"expires_at"}, "task_grants": {"revoked_at", "revoke_reason"}, "changes": {"state", "closed_at", "outcome"},
	"notify_deliveries": {"state", "expired_at", "next_attempt_at", "error_code", "error_text"}, "evidence_exports": {"state", "chunk_count"},
	"jobs": {"state", "lease_owner", "lease_until", "run_at", "finished_at"}, "gateway_groups": {"sequence"},
	"scim_credentials": {"revoked_at"}, "mail_holds": {"state", "decided_by", "decided_at", "note", "settled_by"},
	"privacy_packages": {"state", "content"}, "privacy_checks": {"state", "code_hash", "code_expires_at"},
	"installation": {"held", "restored_at", "restored_from", "restore_detail", "released_at"},
}

// ended are tables whose rows a restore removes, because the backup cannot know whether they are still wanted.
var ended = map[string]bool{"identity_link_offers": true}

func contents(t *testing.T, dsn string, tables []Table) map[string]string {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	out := map[string]string{}
	for _, tb := range tables {
		cols := slices.DeleteFunc(slices.Clone(tb.Columns), func(c string) bool { return slices.Contains(changed[tb.Name], c) })
		where := ""
		switch tb.Name { // these get new rows
		case "audit_events":
			where = " WHERE action <> 'installation.restore'"
		case "change_events":
			where = " WHERE note <> 'The installation was restored from a backup.'"
		case "audit_heads", "backup_runs":
			continue
		}
		var n int64
		var sum string
		if err := conn.QueryRow(ctx, "SELECT count(*), COALESCE(md5(string_agg(x::text, E'\\n' ORDER BY x::text)), '') FROM (SELECT "+strings.Join(cols, ",")+" FROM datactl."+tb.Name+where+") x").Scan(&n, &sum); err != nil {
			t.Fatalf("%s: %v", tb.Name, err)
		}
		out[tb.Name] = fmt.Sprintf("%d rows %s", n, sum)
	}
	return out
}

// TestRestoreIsExact fills every table with awkward values and compares them
// one by one after a restore into another database.
func TestRestoreIsExact(t *testing.T) {
	h := newHome(t, 12)
	// The archive holds findings and the outstanding events separately.
	// Loading those findings must not emit anything into the restored queue.
	count := 0
	for _, id := range h.fill.Tenants {
		tenant, err := ids.ParseUUID(id)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.DB.InTenant(t.Context(), tenant, func(ctx context.Context, tx db.Tx) error {
			var n int
			if err := tx.QueryRow(ctx, "SELECT count(*) FROM findings").Scan(&n); err != nil {
				return err
			}
			count += n
			_, err := tx.Exec(ctx, `INSERT INTO export_streams (tenant_id, id, name, format, address, classes, pos_xid, state, created_by, created_at, updated_at)
				VALUES ($1, $2, 'paused findings', 'https', 'https://127.0.0.1:1', '{finding}', '0', 'paused', $3, now(), now())`,
				tenant.String(), ids.New().String(), ids.New().String())
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	if count == 0 {
		t.Fatal("restore fixture needs findings to exercise the export trigger")
	}
	before := map[string]string{}
	res, file := h.create(t)
	for k, v := range contents(t, h.OwnerDSN, res.Manifest.Tables) {
		before[k] = v
	}
	if len(res.Manifest.Tables) < 45 || res.Manifest.Rows() < int64(h.fill.Rows)/2 {
		t.Fatalf("%d tables, %d rows", len(res.Manifest.Tables), res.Manifest.Rows())
	}
	for _, secret := range []string{h.text[:20], "tenant-1", "test.event", "users"} {
		if bytes.Contains(file, []byte(secret)) {
			t.Errorf("the file shows %q", secret)
		}
	}
	target := testpg.NewDatabase(t)
	got, err := Restore(context.Background(), RestoreOptions{Database: target, Open: from(file), Key: h.recovery, Signers: []crypto.PublicKey{h.signer(t)}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(got.Files[RootKeyFile])) != h.text {
		t.Error("the root key did not come back")
	}
	after := contents(t, target, res.Manifest.Tables)
	for name, want := range before {
		if ended[name] { // a restore ends these rows altogether
			if !strings.HasPrefix(after[name], "0 rows") {
				t.Errorf("%s: %s, want none", name, after[name])
			}
			continue
		}
		if after[name] != want {
			t.Errorf("%s: %s, want %s", name, after[name], want)
		}
	}
	// The schema is as strict as before: same constraints, same row security.
	shape := func(dsn string) []string {
		conn, err := pgx.Connect(context.Background(), dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close(context.Background())
		list := func(sql string) []string {
			rows, _ := conn.Query(context.Background(), sql)
			out, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				t.Fatal(err)
			}
			return out
		}
		return append(list(`SELECT c.conrelid::regclass::text || ' ' || c.conname || ' ' || pg_get_constraintdef(c.oid) || ' ' || c.convalidated FROM pg_constraint c JOIN pg_namespace n ON n.oid = c.connamespace WHERE n.nspname = 'datactl' ORDER BY 1`),
			list(`SELECT c.relname || ' ' || c.relrowsecurity || ' ' || c.relforcerowsecurity FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'datactl' AND c.relkind IN ('r','p') ORDER BY 1`)...)
	}
	if a, b := shape(h.OwnerDSN), shape(target); !slices.Equal(a, b) || len(a) < 150 {
		t.Errorf("the schema differs after the restore (%d and %d parts)", len(a), len(b))
	}
	// The runtime role works with it, and the root key opens its keys.
	d, err := db.Open(context.Background(), testpg.AsUser(t, target, db.AppRole), db.Options{MaxConns: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	km, _ := keys.New(h.root)
	for _, m := range res.Manifest.Marks {
		tenant, _ := ids.Parse("ten", m.Tenant)
		if err := d.ReadTenant(context.Background(), tenant, func(ctx context.Context, tx db.Tx) error {
			if _, err := km.Data(ctx, tx, tenant, keys.Secrets); err != nil {
				return err
			}
			n, broken, err := audit.Verify(ctx, tx, 1, 0)
			if n != m.Seq+1 || len(broken) > 0 {
				t.Errorf("the audit trail of %s: %d records, %v", m.Slug, n, broken)
			}
			return err
		}); err != nil {
			t.Errorf("tenant %s: %v", m.Slug, err)
		}
	}
	// A backup of the restored installation is as good as the first one.
	h2 := *h
	h2.OwnerDSN, h2.dir = target, t.TempDir()
	if _, again := h2.create(t); again != nil {
		if _, err := Check(context.Background(), bytes.NewReader(again), h.recovery, nil); err != nil {
			t.Errorf("a backup of the restored installation: %v", err)
		}
	}
}

// TestWhatARestoreEnds looks at everything that could act on old knowledge.
func TestWhatARestoreEnds(t *testing.T) {
	h := newHome(t, 25)
	// A reviewer's decision about held mail that no gateway has carried out.
	pre, err := pgx.Connect(context.Background(), h.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{"SET datactl.maintenance = 'on'", `INSERT INTO datactl.mail_holds (tenant_id, id, gateway_id, copy_id, route, message_id, sender, held_at, expires_at, state, decided_by, decided_at)
		SELECT id, gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), 'out-mail', 'msg_x', 'nora@corp.example', now(), now() + interval '1 hour', 'released', gen_random_uuid(), now() FROM datactl.tenants LIMIT 1`} {
		if _, err := pre.Exec(context.Background(), sql); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pre.Exec(t.Context(), `WITH r AS (
   INSERT INTO datactl.privacy_requests (tenant_id,id,number,kind,state,channel,received_at)
    SELECT id, datactl.new_id(), 900001, 'export','completed','staff',now() FROM datactl.tenants LIMIT 1 RETURNING tenant_id,id
  )
  INSERT INTO datactl.privacy_packages (tenant_id,id,request_id,state,content_digest,size_bytes,link_hash,code_hash,expires_at,created_by,created_at)
   SELECT tenant_id,datactl.new_id(),id,'ready','',0,uuid_send(datactl.new_id()),uuid_send(datactl.new_id()),now()+interval '1 hour',datactl.new_id(),now() FROM r`); err != nil {
		t.Fatal(err)
	}
	_ = pre.Close(context.Background())
	res, file := h.create(t)
	target := testpg.NewDatabase(t)
	known := map[string]int64{res.Manifest.Marks[0].Tenant: res.Manifest.Marks[0].Seq + 25}
	got, err := Restore(context.Background(), RestoreOptions{Database: target, Open: from(file), Key: h.recovery, Signers: []crypto.PublicKey{h.signer(t)}, Known: known})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	src, err := pgx.Connect(ctx, h.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close(ctx)
	count := func(c *pgx.Conn, sql string) (n int64) {
		t.Helper()
		if err := c.QueryRow(ctx, "SELECT count(*) FROM datactl."+sql).Scan(&n); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		return n
	}
	// The CLI and restore review consume these counts separately.
	summary, err := json.Marshal(got.Ended)
	if err != nil {
		t.Fatal(err)
	}
	var totals map[string]int64
	if err := json.Unmarshal(summary, &totals); err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		what, active string
		ended        int64
	}{
		{"API tokens", "api_tokens WHERE revoked_at IS NULL AND expires_at > now()", got.Ended.Tokens},
		{"invitations", "invites WHERE accepted_at IS NULL AND expires_at > now()", got.Ended.Invites},
		{"task grants", "task_grants WHERE revoked_at IS NULL AND expires_at > now()", got.Ended.Grants},
		{"approved changes", "changes WHERE state = 'approved'", got.Ended.Approvals},
		{"changes under way", "changes WHERE state = 'executing'", got.Ended.Paused},
		{"messages", "notify_deliveries WHERE state = 'queued'", got.Ended.Deliveries},
		{"privacy packages", "privacy_packages WHERE state = 'ready'", totals["privacy_packages"]},
		{"evidence bundles", "evidence_exports WHERE state IN ('queued','building','ready')", got.Ended.Exports},
		{"decisions about held mail", "mail_holds WHERE state IN ('released','refused') AND applied_at IS NULL", got.Ended.MailDecisions},
	} {
		if n := count(src, x.active); n == 0 || n != x.ended {
			t.Errorf("%s: %d were active, %d ended", x.what, n, x.ended)
		}
		if n := count(conn, x.active); n != 0 {
			t.Errorf("%s: %d are still active", x.what, n)
		}
	}
	if n := count(conn, "sessions"); n != 0 {
		t.Errorf("%d sessions survived", n)
	}
	if n := count(conn, "jobs WHERE state = 'leased' OR state = 'queued' AND kind IN ('notify.deliver','evidence.build','change.execute')"); n != 0 {
		t.Errorf("%d jobs would act at once", n)
	}
	var older int64
	if err := conn.QueryRow(ctx, "SELECT min(sequence) FROM datactl.gateway_groups").Scan(&older); err != nil || older < sequenceJump {
		t.Errorf("gateways would refuse new bundles: %d %v", older, err)
	}
	var held bool
	var cut time.Time
	var detail string
	if err := conn.QueryRow(ctx, "SELECT held, restored_from, restore_detail::text FROM datactl.installation_state()").Scan(&held, &cut, &detail); err != nil {
		t.Fatal(err)
	}
	if !held || !cut.Equal(res.Manifest.SnapshotAt) || !strings.Contains(detail, fmt.Sprintf(`"known_seq": %d`, known[res.Manifest.Marks[0].Tenant])) {
		t.Errorf("held %t since %s: %s", held, cut, detail)
	}
	var event string
	if err := conn.QueryRow(ctx, "SELECT detail::text FROM datactl.audit_events WHERE action = 'installation.restore' AND detail ? 'known_seq'").Scan(&event); err != nil || !strings.Contains(event, res.Manifest.ID) {
		t.Errorf("the audit trail does not say what is missing: %s %v", event, err)
	}
	// With the operator's word tokens stay.
	kept := testpg.NewDatabase(t)
	if _, err := Restore(ctx, RestoreOptions{Database: kept, Open: from(file), Key: h.recovery, AnySigner: true, KeepTokens: true}); err != nil {
		t.Fatal(err)
	}
	k, err := pgx.Connect(ctx, kept)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close(ctx)
	if n := count(k, "api_tokens WHERE revoked_at IS NULL AND expires_at > now()"); n != got.Ended.Tokens {
		t.Errorf("%d tokens stayed instead of %d", n, got.Ended.Tokens)
	}
}

// TestNothingIsWrittenForABadBackup tries damaged, foreign and forged files on
// an empty database, and a good one on a database that is in use.
func TestNothingIsWrittenForABadBackup(t *testing.T) {
	h := newHome(t, 4)
	_, good := h.create(t)
	ctx := context.Background()
	target := testpg.NewDatabase(t)
	conn, err := pgx.Connect(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	// Somebody who can write to the store knows the public recovery key, and
	// makes a backup of an installation of their own.
	other := newHome(t, 4)
	forged := *other
	forged.recovery = h.recovery
	_, foreign := forged.create(t)
	flip := func(i int) []byte { b := slices.Clone(good); b[i] ^= 4; return b }
	signers := []crypto.PublicKey{h.signer(t)}
	for _, x := range []struct {
		name string
		file []byte
		key  crypto.RecoveryKey
		want error
	}{
		{"a forged backup", foreign, h.recovery, ErrUnknownSigner},
		{"another recovery key", good, crypto.NewRecoveryKey(), crypto.ErrNotForThisKey},
		{"a changed byte", flip(len(good) / 2), h.recovery, crypto.ErrDamaged},
		{"a changed header", flip(60), h.recovery, nil},
		{"a file that was cut off", good[:len(good)-1000], h.recovery, crypto.ErrDamaged},
		{"half a file", good[:len(good)/2], h.recovery, crypto.ErrDamaged},
		{"nothing", nil, h.recovery, nil},
	} {
		_, err := Restore(ctx, RestoreOptions{Database: target, Open: from(x.file), Key: x.key, Signers: signers})
		if err == nil || x.want != nil && !errors.Is(err, x.want) {
			t.Errorf("%s: %v", x.name, err)
		}
		var used bool
		if err := conn.QueryRow(ctx, "SELECT to_regnamespace('datactl') IS NOT NULL").Scan(&used); err != nil || used {
			t.Fatalf("%s left something in the database: %v", x.name, err)
		}
	}
	if _, err := Restore(ctx, RestoreOptions{Database: other.OwnerDSN, Open: from(good), Key: h.recovery, Signers: signers}); !errors.Is(err, ErrNotEmpty) {
		t.Errorf("into a database that is in use: %v", err)
	}
	// The second pass reads other bytes than the first one checked.
	reads := 0
	_, err = Restore(ctx, RestoreOptions{Database: target, Key: h.recovery, Signers: signers, Open: func() (io.ReadCloser, error) {
		if reads++; reads == 1 {
			return from(good)()
		}
		return from(flip(len(good) / 2))()
	}})
	if err == nil {
		t.Error("a file that changed after the check was restored")
	}
	var claimed int
	if err := conn.QueryRow(ctx, "SELECT count(*) FROM datactl.tenants").Scan(&claimed); err != nil || claimed != 0 {
		t.Errorf("%d tenants were left behind: %v", claimed, err)
	}
}

// TestOnlyARoleThatSeesEverythingMakesABackup compares the backup role with the
// owner, and refuses a role that would silently miss rows.
func TestOnlyARoleThatSeesEverythingMakesABackup(t *testing.T) {
	h := newHome(t, 5)
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, h.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, "ALTER ROLE datactl_backup LOGIN"); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = conn.Exec(ctx, "ALTER ROLE datactl_backup NOLOGIN") }()
	byOwner, _ := h.create(t)
	opt := Options{Database: testpg.AsUser(t, h.OwnerDSN, "datactl_backup"), Root: h.root, RootText: h.text, Recipients: []crypto.RecipientKey{h.recovery.Recipient()}, Store: Dir{h.dir}}
	byRole, err := Create(ctx, opt)
	if err != nil {
		t.Fatal(err)
	}
	for i, tb := range byRole.Manifest.Tables {
		if o := byOwner.Manifest.Tables[i]; tb.Rows != o.Rows && tb.Name != "backup_runs" {
			t.Errorf("%s: the backup role sees %d rows, the owner %d", tb.Name, tb.Rows, o.Rows)
		}
	}
	if _, err := conn.Exec(ctx, "DROP POLICY backup_read ON datactl.findings"); err != nil {
		t.Fatal(err)
	}
	if _, err := Create(ctx, opt); !errors.Is(err, ErrBlind) || !strings.Contains(err.Error(), "findings") {
		t.Errorf("a table that the role does not see: %v", err)
	}
	opt.Database = h.AppDSN
	if _, err := Create(ctx, opt); err == nil {
		t.Error("the runtime role made a backup")
	}
	left, err := os.ReadDir(h.dir)
	if err != nil || len(left) != 2 {
		t.Errorf("failed backups left files: %v %v", left, err)
	}
	var states []string
	rows, _ := conn.Query(ctx, "SELECT state || ' ' || left(problem, 30) FROM datactl.backup_list(1000) WHERE place = $1 ORDER BY started_at DESC", h.dir)
	if states, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil || len(states) != 3 || !strings.HasPrefix(states[0], "failed this database role") {
		t.Errorf("what the console shows: %q %v", states, err)
	}
}

// TestBackupWhileTheProductWorks writes audit records in several tenants while
// a backup is made. Each trail in it has to be unbroken.
func TestBackupWhileTheProductWorks(t *testing.T) {
	h := newHome(t, 3)
	ctx, stop := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for _, id := range h.fill.Tenants {
		tenant, _ := ids.ParseUUID(id)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; ctx.Err() == nil; i++ {
				_ = h.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
					return audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.System, Action: "test.busy", Outcome: audit.Success, Detail: map[string]any{"n": i}})
				})
			}
		}()
	}
	var last int64
	for range 5 {
		_, b := h.create(t)
		c, err := Check(context.Background(), bytes.NewReader(b), h.recovery, []crypto.PublicKey{h.signer(t)})
		if err != nil {
			t.Fatal(err)
		}
		if !c.SignerKnown || c.Events <= last {
			t.Errorf("%d audit records after %d, signer known %t", c.Events, last, c.SignerKnown)
		}
		last = c.Events
	}
	stop()
	wg.Wait()
}

func TestPrune(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	mine, theirs := "ins_00000000000000000000000001", "ins_00000000000000000000000002"
	put := func(instance string, age time.Duration) string {
		n := fileName(instance, now.Add(-age), ids.Format("bkp", ids.New()))
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		return n
	}
	day := 24 * time.Hour
	var old []string
	for i := range 6 {
		n := put(mine, time.Duration(i*10)*day)
		if i*10 > 30 && i >= atLeast {
			old = append(old, n)
		}
	}
	put(theirs, 400*day)
	for _, n := range []string{"notes.txt", "datactl-backup.dbk", ".datactl-x.partial"} {
		if err := os.WriteFile(filepath.Join(dir, n), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	gone, err := Prune(context.Background(), Dir{dir}, mine, 30*day, now)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(gone)
	slices.Sort(old)
	if !slices.Equal(gone, old) || len(gone) != 2 {
		t.Errorf("deleted %v, want %v", gone, old)
	}
	// A year later nothing new has been written: the last ones stay.
	if gone, err = Prune(context.Background(), Dir{dir}, mine, day, now.Add(365*day)); err != nil || len(gone) != 1 {
		t.Errorf("a year later: %v %v", gone, err)
	}
	left, _ := os.ReadDir(dir)
	if len(left) != atLeast+1+3 {
		t.Errorf("%d files are left", len(left))
	}
	if err := (Dir{dir}).Delete(context.Background(), "notes.txt"); err == nil {
		t.Error("a file that is no backup was deleted")
	}
}

func TestCopyText(t *testing.T) {
	got, err := fields([]byte(`a\tb` + "\t" + `\N` + "\t\t" + `\\N\n\r\b\f\v`))
	want := [][]byte{[]byte("a\tb"), nil, {}, []byte("\\N\n\r\b\f\v")}
	if err != nil || len(got) != 4 || !bytes.Equal(got[0], want[0]) || got[1] != nil || got[2] == nil || !bytes.Equal(got[3], want[3]) {
		t.Errorf("%q %v", got, err)
	}
	for _, bad := range []string{`x\`, `\q`} {
		if _, err := fields([]byte(bad)); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// Exercise the actual pre-identity schema. A restore writes an audit event
// before normal migrations, even when the archived queue is completely empty.
func TestRestoreOfEarlierExportQueue(t *testing.T) {
	ctx := t.Context()
	owner := testpg.NewDatabase(t)
	if _, err := db.MigrateTo(ctx, owner, 18, nil); err != nil {
		t.Fatal(err)
	}
	app, err := db.Open(ctx, testpg.AsUser(t, owner, db.AppRole), db.Options{MaxConns: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	h := &home{Env: dbtest.Env{DB: app, OwnerDSN: owner}, recovery: crypto.NewRecoveryKey(), dir: t.TempDir()}
	h.root, h.text = crypto.GenerateKey()
	kept := h.NewTenant(t, "retained")
	drained := h.NewTenant(t, "drained")
	for _, tenant := range []ids.UUID{kept, drained} {
		if err := app.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO export_streams (tenant_id,id,name,format,address,classes,pos_xid,state,created_by,created_at,updated_at)
      VALUES ($1,$2,'previous','https','https://127.0.0.1:1','{audit}','0','paused',$3,now(),now())`,
				tenant.String(), ids.New().String(), ids.New().String()); err != nil {
				return err
			}
			if err := audit.Append(ctx, tx, tenant, audit.Event{Actor: audit.System, Action: "test.before", Outcome: audit.Success, Target: audit.Target{Type: "installation", ID: "test"}}); err != nil {
				return err
			}
			if tenant == drained {
				_, err := tx.Exec(ctx, "DELETE FROM outbox")
				return err
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	_, archive := h.create(t)
	target := testpg.NewDatabase(t)
	if _, err := Restore(ctx, RestoreOptions{Database: target, Open: from(archive), Key: h.recovery, Signers: []crypto.PublicKey{h.signer(t)}}); err != nil {
		t.Fatal(err)
	}
	restored, err := db.Open(ctx, testpg.AsUser(t, target, db.AppRole), db.Options{MaxConns: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	for tenant, want := range map[ids.UUID]int{kept: 1, drained: 0} {
		if err := restored.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
			var legacy, fresh, total int
			if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE event_id IS NULL AND payload->>'action'='test.before'),
    count(*) FILTER (WHERE event_id IS NOT NULL AND payload->>'action'='installation.restore'), count(*) FROM outbox`).Scan(&legacy, &fresh, &total); err != nil {
				return err
			}
			if legacy != want || fresh != 1 || total != want+1 {
				t.Errorf("queued events before %d, after %d, total %d, wanted %d old and one fresh", legacy, fresh, total, want)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}

// Each snapshot is loaded at its own schema before the current migrations
// run. Exercise both sides of the boundaries where the hold gained work.
func TestRestoreBeforeNewerHoldActions(t *testing.T) {
	for _, step := range []int{8, 9, 10, 17} {
		t.Run(fmt.Sprintf("step-%d", step), func(t *testing.T) {
			ctx := t.Context()
			owner := testpg.NewDatabase(t)
			if _, err := db.MigrateTo(ctx, owner, step, nil); err != nil {
				t.Fatal(err)
			}
			h := &home{Env: dbtest.Env{OwnerDSN: owner}, recovery: crypto.NewRecoveryKey(), dir: t.TempDir()}
			h.root, h.text = crypto.GenerateKey()
			_, archive := h.create(t)
			target := testpg.NewDatabase(t)
			if _, err := Restore(ctx, RestoreOptions{Database: target, Open: from(archive), Key: h.recovery, Signers: []crypto.PublicKey{h.signer(t)}}); err != nil {
				t.Fatal(err)
			}
			if _, pending, err := db.Status(ctx, target); err != nil || len(pending) != 0 {
				t.Fatalf("restored installation has %d steps pending: %v", len(pending), err)
			}
			c, err := pgx.Connect(ctx, target)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close(ctx)
			var held bool
			if err := c.QueryRow(ctx, "SELECT held FROM datactl.installation").Scan(&held); err != nil || !held {
				t.Fatalf("restore did not preserve the hold: %v", err)
			}
		})
	}
}
