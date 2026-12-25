//go:build connectors

package mongodb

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

	"go.mongodb.org/mongo-driver/v2/bson"

	cls "github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/classify/detect"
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

type dbTx = db.Tx

// TestTheScanExecutorReadsMongoDBEndToEnd runs the connector through the real
// executor: discovery, access facts and content, with a real PostgreSQL for
// the control plane and a real MongoDB as the source.
func TestTheScanExecutorReadsMongoDBEndToEnd(t *testing.T) {
	Register()
	e := newEnv(t)
	app := e.db("e2e")
	people := []string{"Nora Quill", "Omar Vance", "Priya Lund", "Quentin Marsh", "Rosa Delgado", "Sven Aldous"}
	var docs []any
	for i := 1; i <= 60; i++ {
		name := people[i%len(people)]
		// 411111 and 555555 are the issuers of the networks' published test numbers.
		card := luhn(fmt.Sprintf("%s%09d", []string{"411111", "555555"}[i%2], 100000+i*7))
		email := fmt.Sprintf("%s%d@example.test", strings.ToLower(strings.Fields(name)[0]), i)
		customer := bson.D{{Key: "full_name", Value: name}, {Key: "contacts", Value: bson.A{bson.D{{Key: "email", Value: email}}}}}
		docs = append(docs, bson.D{{Key: "_id", Value: int32(i)}, {Key: "customer", Value: customer},
			{Key: "payment", Value: bson.D{{Key: "card_number", Value: card}}}, {Key: "note", Value: "regular customer"}})
	}
	e.insert(app, "customers", docs...)
	e.insert(app, "notes", bson.D{{Key: "_id", Value: 1}, {Key: "body", Value: "the quarterly review is on tuesday"}})
	user, pw := e.scanUser(app)
	reader, _ := e.user("admin", e.prefix+"_reader", bson.A{bson.D{{Key: "role", Value: "read"}, {Key: "db", Value: app}}})
	_ = reader
	t.Setenv("DATACTL_SECRET_E2E", pw)

	env := dbtest.New(t)
	root, _ := crypto.GenerateKey()
	km, err := keys.New(root)
	if err != nil {
		t.Fatal(err)
	}
	tenant := env.RunsHost(t, env.NewTenant(t, "e2e-mongodb"))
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
	settings, _ := json.Marshal(e.settings(user, "databases", app))
	inTx := func(fn func(ctx context.Context, tx dbTx) error) {
		t.Helper()
		if err := env.DB.InTenant(context.Background(), tenant, fn); err != nil {
			t.Fatal(err)
		}
	}
	inTx(func(ctx context.Context, tx dbTx) error {
		if _, err := tx.Exec(ctx, "INSERT INTO sources (tenant_id, id, kind, name, status, read_mode, settings) VALUES ($1,$2,$3,'documents','active','full',$4)", tenant.String(), source.String(), Kind, settings); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "INSERT INTO source_secrets (tenant_id, source_id, key, sealed, reference) VALUES ($1,$2,'password',NULL,'env:DATACTL_SECRET_E2E')", tenant.String(), source.String())
		return err
	})
	run := func(kind string) (string, scan.Counts) {
		t.Helper()
		clock.Add(int64(time.Hour))
		id := ids.New()
		inTx(func(ctx context.Context, tx dbTx) error {
			_, err := tx.Exec(ctx, "INSERT INTO scans (tenant_id, id, source_id, kind, trigger) VALUES ($1,$2,$3,$4,'manual')", tenant.String(), id.String(), source.String(), kind)
			return err
		})
		payload, _ := json.Marshal(scan.Payload{Scan: ids.Format("scn", id)})
		if _, err := x.Handle(context.Background(), &jobs.Job{Tenant: tenant, ID: ids.New(), Payload: payload, Attempt: 5, Max: 5}); err != nil {
			t.Logf("scan ended with: %v", err)
		}
		var status string
		var raw []byte
		inTx(func(ctx context.Context, tx dbTx) error {
			return tx.QueryRow(ctx, "SELECT status, counts FROM scans WHERE id = $1", id.String()).Scan(&status, &raw)
		})
		var c scan.Counts
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatal(err)
		}
		return status, c
	}
	status, c := run("full")
	if status != "succeeded" || c.Listed < 3 || c.New < 3 || c.Inspected["complete"] < 2 || c.FindingsAdded < 1 || !c.AccessSupported || c.Principals < 3 || c.Grants < 3 || c.RowsRead < 61 {
		t.Fatalf("%s: %+v", status, c)
	}
	var state, tier string
	var open int
	inTx(func(ctx context.Context, tx dbTx) error {
		return tx.QueryRow(ctx, `SELECT o.content_state, COALESCE(o.max_tier,''), (SELECT count(*) FROM findings f WHERE f.object_id = o.id AND f.status = 'open')
			FROM objects o WHERE o.path = $1`, app+"/customers").Scan(&state, &tier, &open)
	})
	if state != "complete" || open == 0 {
		t.Errorf("customers: state %s tier %q open findings %d", state, tier, open)
	}
	// The card number sits at a nested path; the finding names the path, never the value.
	var paths string
	inTx(func(ctx context.Context, tx dbTx) error {
		return tx.QueryRow(ctx, `SELECT COALESCE(string_agg(DISTINCT f.field, ','), '') FROM findings f JOIN objects o ON o.id = f.object_id WHERE o.path = $1`, app+"/customers").Scan(&paths)
	})
	t.Logf("finding paths: %s", paths)
	if !strings.Contains(paths, "payment.card_number") {
		t.Errorf("the card number was not found at its path; finding paths: %q", paths)
	}
	var holders int
	inTx(func(ctx context.Context, tx dbTx) error {
		return tx.QueryRow(ctx, `SELECT count(DISTINCT p.provider_id) FROM grants g JOIN principals p ON p.id = g.principal_id JOIN objects o ON o.id = g.object_id
			WHERE o.path IN ($1, $2) AND g.effect = 'allow' AND 'read' = ANY(g.actions)`, app+"/customers", app).Scan(&holders)
	})
	if holders < 2 {
		t.Errorf("%d principals can read customers according to the inventory", holders)
	}
	mu.Lock()
	for _, a := range attempts {
		if !a.Allowed || !strings.HasSuffix(a.Address, fmt.Sprint(port(t, e.srv.Addr()))) {
			t.Errorf("unexpected connection attempt: %+v", a)
		}
	}
	n := len(attempts)
	mu.Unlock()
	if n == 0 {
		t.Error("no connection attempt was observed")
	}
	// An unchanged source is not read again.
	if status, c = run("full"); status != "succeeded" || c.Changed != 0 || c.New != 0 || c.Inspected["complete"] != 0 {
		t.Errorf("second scan: %s %+v", status, c)
	}
	// A document added to one collection changes its revision and only its.
	e.insert(app, "notes", bson.D{{Key: "_id", Value: 2}, {Key: "body", Value: "another note"}})
	if status, c = run("full"); status != "succeeded" || c.Changed != 1 {
		t.Errorf("after an insert: %s %+v", status, c)
	}
}
