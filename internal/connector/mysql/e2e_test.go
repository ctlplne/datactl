//go:build connectors

package mysql

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cls "github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/classify/detect"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/db/dbtest"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/keys"
	"github.com/ctlplne/datactl/internal/netx"
	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/internal/scan"
)

var registerOnce sync.Once

// luhn appends the check digit that makes a card number valid.
func luhn(prefix string) string {
	sum := 0
	for i := len(prefix) - 1; i >= 0; i-- {
		d := int(prefix[i] - '0')
		if (len(prefix)-i)%2 == 1 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return prefix + strconv.Itoa((10-sum%10)%10)
}

// TestTheScanExecutorReadsEachProductEndToEnd runs the connector through the
// real executor: discovery, access facts and content, against a real
// PostgreSQL for the control plane and a real MySQL or MariaDB as the source.
func TestTheScanExecutorReadsEachProductEndToEnd(t *testing.T) {
	registerOnce.Do(Register)
	eachFamily(t, func(t *testing.T, e *env) {
		db := e.db("e2e")
		d := quoteIdent(db)
		e.exec("CREATE TABLE " + d + ".customers (id INT PRIMARY KEY, full_name VARCHAR(60), email VARCHAR(80), card_number VARCHAR(30), note VARCHAR(100))")
		people := []string{"Nora Quill", "Omar Vance", "Priya Lund", "Quentin Marsh", "Rosa Delgado", "Sven Aldous"}
		for i := 1; i <= 60; i++ {
			name := people[i%len(people)]
			// 411111 and 555555 are the issuers of the networks' published test numbers.
			card := luhn(fmt.Sprintf("%s%09d", []string{"411111", "555555"}[i%2], 100000+i*7))
			e.exec(fmt.Sprintf("INSERT INTO %s.customers VALUES (%d, '%s', '%s%d@example.test', '%s', 'regular customer')", d, i, name, strings.ToLower(strings.Fields(name)[0]), i, card))
		}
		e.exec("CREATE TABLE " + d + ".notes (id INT PRIMARY KEY, body VARCHAR(100))")
		e.exec("INSERT INTO " + d + ".notes VALUES (1, 'the quarterly review is on tuesday')")
		scanUser, pw := e.scanUser(db)
		e.grantAccessReads(scanUser)
		other, _ := e.user("reader", "GRANT SELECT ON "+d+".customers TO %u")
		_ = other
		t.Setenv("DATACTL_SECRET_E2E", pw)

		env := dbtest.New(t)
		root, _ := crypto.GenerateKey()
		km, err := keys.New(root)
		if err != nil {
			t.Fatal(err)
		}
		tenant := env.RunsHost(t, env.NewTenant(t, "e2e-"+e.kind()))
		var attempts []netx.Attempt
		var mu sync.Mutex
		var clock atomic.Int64
		clock.Store(time.Now().UTC().Add(-24 * time.Hour).UnixNano())
		x := &scan.Executor{DB: env.DB, Keys: km, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Limits: parse.DefaultLimits(), Parse: parse.Parse, Worker: "test",
			Engine: func(context.Context, ids.UUID) (*cls.Engine, error) {
				return cls.NewEngine(cls.Options{Detectors: detect.Builtin()}), nil
			},
			Observe: func(a netx.Attempt) { mu.Lock(); attempts = append(attempts, a); mu.Unlock() },
			Now:     func() time.Time { return time.Unix(0, clock.Load()).UTC() }}
		source := ids.New()
		settings, _ := json.Marshal(e.settings(scanUser, "databases", db))
		inTx := func(fn func(ctx context.Context, tx db2Tx) error) {
			t.Helper()
			if err := env.DB.InTenant(context.Background(), tenant, fn); err != nil {
				t.Fatal(err)
			}
		}
		inTx(func(ctx context.Context, tx db2Tx) error {
			if _, err := tx.Exec(ctx, "INSERT INTO sources (tenant_id, id, kind, name, status, read_mode, settings) VALUES ($1,$2,$3,'warehouse','active','full',$4)", tenant.String(), source.String(), e.kind(), settings); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, "INSERT INTO source_secrets (tenant_id, source_id, key, sealed, reference) VALUES ($1,$2,'password',NULL,'env:DATACTL_SECRET_E2E')", tenant.String(), source.String())
			return err
		})
		run := func(kind string) (string, scan.Counts) {
			t.Helper()
			clock.Add(int64(time.Hour))
			id := ids.New()
			inTx(func(ctx context.Context, tx db2Tx) error {
				_, err := tx.Exec(ctx, "INSERT INTO scans (tenant_id, id, source_id, kind, trigger) VALUES ($1,$2,$3,$4,'manual')", tenant.String(), id.String(), source.String(), kind)
				return err
			})
			payload, _ := json.Marshal(scan.Payload{Scan: ids.Format("scn", id)})
			if _, err := x.Handle(context.Background(), &jobs.Job{Tenant: tenant, ID: ids.New(), Payload: payload, Attempt: 5, Max: 5}); err != nil {
				t.Logf("scan ended with: %v", err)
			}
			var status string
			var raw []byte
			inTx(func(ctx context.Context, tx db2Tx) error {
				return tx.QueryRow(ctx, "SELECT status, counts FROM scans WHERE id = $1", id.String()).Scan(&status, &raw)
			})
			var c scan.Counts
			if err := json.Unmarshal(raw, &c); err != nil {
				t.Fatal(err)
			}
			return status, c
		}
		status, c := run("full")
		if status != "succeeded" || c.Listed < 3 || c.New < 3 || c.Inspected["complete"] < 2 && c.Inspected["sampled"] < 1 || c.FindingsAdded < 1 || !c.AccessSupported || c.Principals < 3 || c.Grants < 3 || c.RowsRead < 61 {
			t.Fatalf("%s: %+v", status, c)
		}
		var state, tier string
		var open int
		inTx(func(ctx context.Context, tx db2Tx) error {
			return tx.QueryRow(ctx, `SELECT o.content_state, COALESCE(o.max_tier,''), (SELECT count(*) FROM findings f WHERE f.object_id = o.id AND f.status = 'open')
				FROM objects o WHERE o.path = $1`, db+"/customers").Scan(&state, &tier, &open)
		})
		if state != "complete" || open == 0 {
			t.Errorf("customers: state %s tier %q open findings %d", state, tier, open)
		}
		var notes string
		inTx(func(ctx context.Context, tx db2Tx) error {
			return tx.QueryRow(ctx, `SELECT o.content_state FROM objects o WHERE o.path = $1`, db+"/notes").Scan(&notes)
		})
		if notes != "complete" {
			t.Errorf("notes: %s", notes)
		}
		// Who can reach customers: the access facts landed in the inventory, from the
		// table's own grants and from the grants on its database.
		var holders int
		inTx(func(ctx context.Context, tx db2Tx) error {
			return tx.QueryRow(ctx, `SELECT count(DISTINCT p.provider_id) FROM grants g JOIN principals p ON p.id = g.principal_id JOIN objects o ON o.id = g.object_id
				WHERE o.path IN ($1, $2) AND g.effect = 'allow' AND 'read' = ANY(g.actions)`, db+"/customers", db).Scan(&holders)
		})
		if holders < 2 {
			t.Errorf("%d principals can read customers according to the inventory", holders)
		}
		// Every connection the worker made went to the configured server and nowhere else.
		mu.Lock()
		for _, a := range attempts {
			if !a.Allowed || a.Address != e.f.srv.Addr() {
				t.Errorf("unexpected connection attempt: %+v", a)
			}
		}
		n := len(attempts)
		mu.Unlock()
		if n == 0 {
			t.Error("no connection attempt was observed")
		}
		// An unchanged source is not read again.
		if status, c = run("full"); status != "succeeded" || c.Changed != 0 || c.New != 0 || c.Inspected["complete"] != 0 && c.Inspected["sampled"] != 0 {
			t.Errorf("second scan: %s %+v", status, c)
		}
		// A column added to the table changes its revision and it is read again.
		e.exec("ALTER TABLE " + d + ".notes ADD COLUMN author VARCHAR(30)")
		if status, c = run("full"); status != "succeeded" || c.Changed != 1 {
			t.Errorf("after ALTER TABLE: %s %+v", status, c)
		}
		// A source whose account lost access is reported as such and keeps its inventory.
		e.exec("ALTER USER '" + scanUser + "'@'%' ACCOUNT LOCK")
		status, _ = run("full")
		var alert string
		var live int
		inTx(func(ctx context.Context, tx db2Tx) error {
			return tx.QueryRow(ctx, `SELECT (SELECT alert FROM sources WHERE id = $1), (SELECT count(*) FROM objects WHERE removed_at IS NULL)`, source.String()).Scan(&alert, &live)
		})
		if status != "failed" || alert != "access_lost" || live < 3 {
			t.Errorf("a locked account: status %s alert %q live objects %d", status, alert, live)
		}
		_ = connector.StatePresent
	})
}

type db2Tx = db.Tx
