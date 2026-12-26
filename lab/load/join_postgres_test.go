package load

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/canon"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db/dbtest"
	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/gatewayctl"
	"github.com/ctlplne/datactl/internal/ids"
)

// dbtest.New creates an isolated testpg database and applies the product's
// migrations. Exercise the actual batch writer and the harness's read path.
func TestLoadPersistedOperationReceipts(t *testing.T) {
	e := dbtest.New(t)
	tenant := e.NewTenant(t, "load-records")
	ctx := t.Context()
	owner, err := pgxpool.New(ctx, e.OwnerDSN)
	if err != nil {
		t.Fatal("opening the isolated database failed")
	}
	defer owner.Close()
	gateway := &authn.Principal{Tenant: tenant, ID: ids.New()}
	if _, err = owner.Exec(ctx, `INSERT INTO datactl.service_identities (tenant_id,id,kind,name) VALUES ($1,$2,'gateway','lab-receiver')`, tenant.String(), gateway.ID.String()); err != nil {
		t.Fatal(err)
	}
	service := &gatewayctl.Service{DB: e.DB}
	start := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	const phase = "gateway.alone"
	for i, name := range []string{"joined", "crossed", "copy", "request", "wrong release", "digest case", "upstream", "interrupted", "denied", "observe", "wrong response size", "missing operation", "excess record"} {
		t.Run(name, func(t *testing.T) {
			// Older rows are intentionally retained to exercise the phase boundary.
			at := start.Add(time.Duration(i) * time.Minute)
			sent, rows := joinedExchanges(at)
			switch name {
			case "joined":
				rows[2].Decision.Outcome = decision.AllowWithObligations
			case "crossed":
				rows[2].Request.Operation, rows[3].Request.Operation = rows[3].Request.Operation, rows[2].Request.Operation
			case "request":
				rows[3].Decision.RequestID = rows[2].Request.ID
			case "wrong release":
				rows[3].Release.Digest = rows[0].Release.Digest
			case "digest case":
				rows[3].Release.Digest = strings.ToUpper(rows[3].Release.Digest)
			case "upstream":
				rows[3].Release.Upstream = http.StatusNoContent
			case "interrupted":
				rows[2].Release.Status = "interrupted"
			case "denied":
				rows[2].Decision.Outcome = decision.Deny
			case "observe":
				rows[2].Decision.Mode = decision.ModeObserve
			case "wrong response size":
				rows[2].Release.Bytes++
			case "missing operation":
				rows[3].Request.Operation = ""
			case "excess record":
				rows = append(rows, rows[3])
				rows[4].Seq = 5
			}
			prev := crypto.Digest(nil)
			for j := range rows {
				r := &rows[j]
				r.Request.Tenant = ids.Format("ten", tenant)
				r.Request.Context.Time = r.At
				raw, err := json.Marshal(r.Request)
				if err != nil {
					t.Fatal("encoding the measured request failed")
				}
				r.Decision.RequestDigest = crypto.Digest(raw)
				r.Prev, r.Digest = prev, ""
				doc, err := canon.Marshal(*r)
				if err != nil {
					t.Fatal("encoding the measured record failed")
				}
				r.Digest = crypto.Digest(doc)
				prev = r.Digest
			}
			put := func(records []gatewayctl.Record) {
				t.Helper()
				b := gatewayctl.Batch{Copy: ids.Format("cpy", ids.New()), Records: records}
				// A lost acknowledgement and the resulting retry must not
				// create a new operation or hide a broken original pairing.
				for range 2 {
					ack, err := service.StoreRecords(ctx, gateway, b)
					if err != nil {
						t.Fatal(err)
					}
					if ack.Through != records[len(records)-1].Seq {
						t.Fatal("wrong record watermark")
					}
				}
			}
			if name == "copy" {
				put(rows[:3])
				put(rows[3:])
			} else {
				put(rows)
			}
			s := &site{owner: owner, res: &Result{}}
			if err := s.checkRecords(ctx, phase, sent, at, drainObservation{elapsed: time.Second, complete: true}); err != nil {
				t.Fatal(err)
			}
			valid := name == "joined"
			if len(s.res.Checks) != 1 || s.res.Checks[0].ID != phase+".records" || s.res.Checks[0].Pass != valid {
				t.Fatalf("unexpected persisted operation result, want verified=%t", valid)
			}
			if !valid {
				if len(s.res.Metrics) != 0 {
					t.Error("reported completed deliveries for an unverified pair")
				}
				return
			}
			if s.res.value(phase+".records_verified") != 4 || s.res.value(phase+".operations_verified") != 2 || s.res.value(phase+".records_complete_seconds") != 1 {
				t.Error("the persisted receiver counts or drain interval were lost")
			}
			// A string is not the numeric HTTP status emitted by Release.
			// Project a changed copy in a read-only query. Keep the rows intact.
			var accepted bool
			err = owner.QueryRow(ctx, `SELECT release_accepted FROM (`+releaseProjection+` FROM (
				SELECT action,tenant_id,gateway_id,copy_id,subject_id,record_seq,channel,mode,outcome,
					jsonb_set(record,'{release,upstream_status}','"200"'::jsonb) AS record
				FROM datactl.decisions WHERE at >= $1 AND record_seq=1) altered) checked`, at).Scan(&accepted)
			if err != nil || accepted {
				t.Error("a string status was not distinguished from a numeric HTTP result")
			}
		})
	}
}
