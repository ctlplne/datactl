package api

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/keys"
)

func (a *API) registerAudit() {
	type listIn struct {
		Limit
		After      string    `query:"after" maxLength:"20" doc:"Sequence number of the last record of the previous page"`
		Action     string    `query:"action" maxLength:"100" doc:"Exact action, or a prefix that ends with a dot"`
		Actor      string    `query:"actor" maxLength:"60"`
		TargetType string    `query:"target_type" maxLength:"60"`
		TargetID   string    `query:"target_id" maxLength:"60"`
		Outcome    string    `query:"outcome" enum:"success,denied,failed,pending,"`
		RequestID  string    `query:"request_id" maxLength:"60"`
		From       time.Time `query:"from"`
		To         time.Time `query:"to"`
	}
	Register(a, Op{ID: "list-audit-events", Method: http.MethodGet, Path: "/api/v1/audit/events", Tag: "Audit", Permission: authz.AuditRead, Summary: "Search audit records, newest first"},
		func(ctx context.Context, p *authn.Principal, in *listIn) (*struct{ Body Page[audit.Record] }, error) {
			f := audit.Filter{Action: in.Action, ActorID: in.Actor, TargetType: in.TargetType, TargetID: in.TargetID, Outcome: in.Outcome,
				RequestID: in.RequestID, From: in.From, To: in.To, Limit: in.Limit.Limit + 1}
			if in.After != "" {
				n, err := strconv.ParseInt(in.After, 10, 64)
				if err != nil {
					return nil, Fail(http.StatusBadRequest, "invalid_request", "The page cursor is not valid.")
				}
				f.BeforeSeq = n
			}
			var recs []audit.Record
			err := a.deps.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
				recs, err = audit.List(ctx, tx, f)
				return err
			})
			if err != nil {
				return nil, err
			}
			return &struct{ Body Page[audit.Record] }{PageOf(recs, in.Limit.Limit, func(r audit.Record) string { return strconv.FormatInt(r.Seq, 10) })}, nil
		})
	type verifyOut struct {
		Checked  int64         `json:"checked"`
		Intact   bool          `json:"intact"`
		Problems []audit.Break `json:"problems"`
		Limits   string        `json:"limits"`
	}
	Register(a, Op{ID: "verify-audit-chain", Method: http.MethodGet, Path: "/api/v1/audit/verify", Tag: "Audit", Permission: authz.AuditRead,
		Summary: "Recompute the hash chain of the stored audit log"},
		func(ctx context.Context, p *authn.Principal, _ *empty) (*struct{ Body verifyOut }, error) {
			var out verifyOut
			err := a.deps.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
				out.Checked, out.Problems, err = audit.Verify(ctx, tx, 1, 0)
				return err
			})
			if err != nil {
				return nil, err
			}
			out.Intact = len(out.Problems) == 0
			if out.Problems == nil {
				out.Problems = []audit.Break{}
			}
			out.Limits = "An intact chain shows that stored records are unchanged since they were written. It cannot show that an action was never recorded. Compare signed checkpoints kept outside this server for stronger assurance."
			return &struct{ Body verifyOut }{out}, nil
		})
	changed := func(ctx context.Context, p *authn.Principal, action, target, reason string, detail map[string]any, change func(ctx context.Context, tx db.Tx) (crypto.Purpose, *time.Time, error)) (*struct{ Body Page[keys.PublicKey] }, error) {
		// What this process remembers must not outlive the change, nor a change
		// that was rolled back.
		defer a.deps.Keys.Forget(p.Tenant)
		var ks []keys.PublicKey
		err := a.deps.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
			purpose, since, err := change(ctx, tx)
			if err != nil {
				return err
			}
			detail["purpose"], detail["reason"] = string(purpose), reason
			if target == "" {
				target = string(purpose)
			}
			if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: action, Outcome: audit.Success, Target: audit.Target{Type: "signing_key", ID: target}, Detail: detail}); err != nil {
				return err
			}
			if a.deps.KeysChanged != nil {
				if err := a.deps.KeysChanged(ctx, tx, p.Tenant, purpose, since); err != nil {
					return err
				}
			}
			ks, err = keys.PublicKeys(ctx, tx, purpose)
			return err
		})
		if err != nil {
			return nil, err
		}
		return &struct{ Body Page[keys.PublicKey] }{PageOf(ks, 1000, func(keys.PublicKey) string { return "" })}, nil
	}
	type rotateIn struct {
		Body struct {
			Purpose string `json:"purpose" enum:"audit-checkpoint,evidence-manifest,policy-bundle,task-grant"`
			Hours   int    `json:"starts_in_hours" minimum:"0" maximum:"720" doc:"How long the new key is only published before it signs. Gateways learn it in this time, so it is at least 1 for policy-bundle and task-grant. Give auditors and gateways with fixed keys the new key before it starts"`
			Reason  string `json:"reason" minLength:"3" maxLength:"500"`
		}
	}
	Register(a, Op{ID: "rotate-signing-key", Method: http.MethodPost, Path: "/api/v1/audit/keys/rotate", Tag: "Audit", Permission: authz.SettingsManage, StepUp: true,
		Summary: "Replace a signing key", Description: "Publishes a new key that starts to sign later. What the old key signed stays valid. Returns the keys of the purpose."},
		func(ctx context.Context, p *authn.Principal, in *rotateIn) (*struct{ Body Page[keys.PublicKey] }, error) {
			purpose := crypto.Purpose(in.Body.Purpose)
			if in.Body.Hours < 1 && (purpose == crypto.PurposeBundle || purpose == crypto.PurposeGrant) {
				return nil, Fail(http.StatusUnprocessableEntity, "invalid_request", "Gateways need time to learn a new key: let it start in 1 hour or later.")
			}
			return changed(ctx, p, "signing_key.rotate", "", in.Body.Reason, map[string]any{"starts_in_hours": in.Body.Hours}, func(ctx context.Context, tx db.Tx) (crypto.Purpose, *time.Time, error) {
				return purpose, nil, a.deps.Keys.Rotate(ctx, tx, p.Tenant, purpose, time.Duration(in.Body.Hours)*time.Hour, in.Body.Reason)
			})
		})
	type revokeIn struct {
		ID   string `path:"id" maxLength:"100"`
		Body struct {
			Reason string `json:"reason" minLength:"3" maxLength:"500"`
		}
	}
	Register(a, Op{ID: "revoke-signing-key", Method: http.MethodPost, Path: "/api/v1/audit/keys/{id}/revoke", Tag: "Audit", Permission: authz.SettingsManage, StepUp: true,
		Summary: "Revoke a signing key that somebody else may have", Description: "Nothing that the key signed is to be trusted any more: evidence and checkpoints from it have to be made again, gateways get new policy, and tasks that it signed end. When it was the active key, the next one starts at once. Returns the keys of the purpose."},
		func(ctx context.Context, p *authn.Principal, in *revokeIn) (*struct{ Body Page[keys.PublicKey] }, error) {
			return changed(ctx, p, "signing_key.revoke", in.ID, in.Body.Reason, map[string]any{}, func(ctx context.Context, tx db.Tx) (crypto.Purpose, *time.Time, error) {
				purpose, since, err := a.deps.Keys.Revoke(ctx, tx, p.Tenant, in.ID, in.Body.Reason)
				return purpose, &since, err
			})
		})
	Register(a, Op{ID: "list-signing-keys", Method: http.MethodGet, Path: "/api/v1/audit/keys", Tag: "Audit", Permission: authz.AuditRead,
		Summary: "List public signing keys, including retired ones", Description: "Give these to an auditor through a separate channel, so that evidence can be verified without trusting this server."},
		func(ctx context.Context, p *authn.Principal, _ *empty) (*struct{ Body Page[keys.PublicKey] }, error) {
			var ks []keys.PublicKey
			err := a.deps.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
				if err := a.deps.Keys.Prepare(ctx, tx, p.Tenant); err != nil {
					return err
				}
				ks, err = keys.PublicKeys(ctx, tx, "")
				return err
			})
			if err != nil {
				return nil, err
			}
			return &struct{ Body Page[keys.PublicKey] }{PageOf(ks, 1000, func(keys.PublicKey) string { return "" })}, nil
		})
}
