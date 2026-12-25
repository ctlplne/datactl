package gatewayctl_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/db/dbtest"
	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/gatewayctl"
	"github.com/ctlplne/datactl/internal/ids"
)

// TestABatchOfRecordsIsStoredByOneStatement pins that the control plane does
// not make one round trip to the database for every record that a gateway
// sends, and that every record still arrives with its facts.
func TestABatchOfRecordsIsStoredByOneStatement(t *testing.T) {
	e := dbtest.New(t)
	tenant := e.NewTenant(t, "records")
	ctx := context.Background()
	owner, err := pgx.Connect(ctx, e.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = owner.Close(ctx) }()
	// Counts the statements that insert decisions, whatever they insert.
	if _, err := owner.Exec(ctx, `CREATE SEQUENCE public.inserts;
		GRANT USAGE ON SEQUENCE public.inserts TO datactl_app;
		CREATE FUNCTION public.count_insert() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN PERFORM nextval(''public.inserts''); RETURN NULL; END';
		CREATE TRIGGER count_insert AFTER INSERT ON datactl.decisions FOR EACH STATEMENT EXECUTE FUNCTION public.count_insert()`); err != nil {
		t.Fatal(err)
	}
	service := &gatewayctl.Service{DB: e.DB}
	gateway := &authn.Principal{Tenant: tenant, ID: ids.New()}
	at := time.Date(2026, 3, 1, 12, 0, 0, 123456789, time.UTC)
	if _, err := owner.Exec(ctx, "INSERT INTO datactl.service_identities (tenant_id, id, kind, name) VALUES ($1, $2, 'gateway', 'edge')", tenant.String(), gateway.ID.String()); err != nil {
		t.Fatal(err)
	}
	batch := gatewayctl.Batch{Copy: ids.Format("cpy", ids.New())}
	const n = 200
	for i := 1; i <= n; i++ {
		batch.Records = append(batch.Records, gatewayctl.Record{Seq: int64(i), Digest: fmt.Sprintf("d%d", i), At: at.Add(time.Duration(i) * time.Second),
			Request: decision.Request{ID: fmt.Sprintf("req%d", i), Channel: decision.ChannelAPI, Action: decision.ActionModelSubmit, Subject: decision.Subject{ID: "agent"},
				Content: &decision.Content{Classes: []decision.ClassSummary{{Class: "personal.email", Tier: "internal"}, {Class: "payment.pan", Tier: "restricted"}}}},
			Decision: decision.Decision{ID: fmt.Sprintf("dcn%d", i), Outcome: decision.Deny, Reasons: []decision.Reason{{RuleID: "rule", Code: "code"}}, Observed: []decision.Observed{{Outcome: decision.Deny}}},
		})
	}
	for range 2 { // sent again after a lost answer
		out, err := service.StoreRecords(ctx, gateway, batch)
		if err != nil || out.Through != n {
			t.Fatal(out, err)
		}
	}
	var statements, stored int
	var first string
	if err := owner.QueryRow(ctx, "SELECT last_value FROM public.inserts").Scan(&statements); err != nil {
		t.Fatal(err)
	}
	if statements != 1 {
		t.Errorf("%d statements inserted %d records", statements, n)
	}
	if err := e.DB.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		if err := tx.QueryRow(ctx, "SELECT count(DISTINCT record_seq) FROM decisions").Scan(&stored); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT concat_ws(' ', to_char(at AT TIME ZONE 'UTC', 'HH24:MI:SS.US'), record_seq, action, outcome, subject_id, rule_id, code, classes::text, max_tier, observed::text, record->>'digest')
			FROM decisions WHERE record_seq = 1`).Scan(&first)
	}); err != nil {
		t.Fatal(err)
	}
	if want := "12:00:01.123456 1 model.submit deny agent rule code {personal.email,payment.pan} restricted {deny} d1"; stored != n || first != want {
		t.Errorf("%d records; the first is %q, want %q", stored, first, want)
	}
}
