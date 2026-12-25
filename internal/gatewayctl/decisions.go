package gatewayctl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/taxonomy"
)

// Record is what a gateway stores about one operation: the request facts, the
// decision and what was actually released. It holds no content.
type Record struct {
	Seq      int64             `json:"seq"`  // position in the gateway's own chain
	Prev     string            `json:"prev"` // digest of the previous record
	Digest   string            `json:"digest"`
	At       time.Time         `json:"at"`
	Request  decision.Request  `json:"request"`
	Decision decision.Decision `json:"decision"`
	Release  Release           `json:"release"`
}

// Release states what left the gateway after the decision.
type Release struct {
	Status    string   `json:"status"` // forwarded, transformed, withheld, interrupted or unknown
	Digest    string   `json:"digest,omitempty"`
	Bytes     int64    `json:"bytes"`
	Removed   []string `json:"removed,omitempty"`  // field names removed by minimisation
	Redacted  int      `json:"redacted,omitempty"` // values replaced
	Upstream  int      `json:"upstream_status,omitempty"`
	LatencyMS int64    `json:"latency_ms"` // time added by the gateway
	Note      string   `json:"note,omitempty"`
}

// Batch is an upload of records in order.
type Batch struct {
	Copy    string   `json:"copy" maxLength:"40" doc:"The copy of the gateway that numbered the records"`
	Records []Record `json:"records" maxItems:"500"`
}

// Accepted tells a gateway how far its records are stored.
type Accepted struct {
	Through int64 `json:"through" doc:"The gateway may delete records up to this sequence"`
}

// ErrOtherRecords means that a copy of a gateway sent other records under
// numbers that are taken: its state directory was copied, and two processes
// count from the same place. The copy that hears this takes a new identity.
var ErrOtherRecords = errors.New("gatewayctl: other records are stored under these numbers")

// StoreRecords saves decision records once. A gap in the sequence is kept as a
// visible fact; it is never filled silently.
func (s *Service) StoreRecords(ctx context.Context, p *authn.Principal, b Batch) (*Accepted, error) {
	copyID, err := ids.Parse("cpy", b.Copy)
	if err != nil {
		return nil, err
	}
	out := &Accepted{}
	err = s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		var last int64
		if _, err := tx.Exec(ctx, "INSERT INTO gateway_copies (tenant_id, gateway_id, id) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING", p.Tenant.String(), p.ID.String(), copyID.String()); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, "SELECT last_record FROM gateway_copies WHERE gateway_id = $1 AND id = $2 FOR UPDATE", p.ID.String(), copyID.String()).Scan(&last); err != nil {
			return err
		}
		gap, compared := false, false
		var rows []decisionRow
		for _, r := range b.Records {
			if r.Seq <= last {
				// Sent before. One comparison is enough: the records are a chain.
				if !compared {
					compared = true
					var known string
					err := tx.QueryRow(ctx, "SELECT record->>'digest' FROM decisions WHERE gateway_id = $1 AND copy_id = $2 AND record_seq = $3", p.ID.String(), copyID.String(), r.Seq).Scan(&known)
					if err != nil && !db.IsNoRows(err) {
						return err
					}
					if err == nil && known != r.Digest {
						return ErrOtherRecords
					}
				}
				continue
			}
			if r.Seq != last+1 {
				gap = true
			}
			row, err := rowOf(r)
			if err != nil {
				return err
			}
			rows = append(rows, row)
			last = r.Seq
		}
		if err := storeRecords(ctx, tx, p.Tenant, p.ID, copyID, rows); err != nil {
			return err
		}
		out.Through = last
		_, err := tx.Exec(ctx, "UPDATE gateway_copies SET last_record = $1, record_gap = record_gap OR $2 WHERE gateway_id = $3 AND id = $4", last, gap, p.ID.String(), copyID.String())
		return err
	})
	return out, err
}

// decisionRow is one record as it goes into the table.
type decisionRow struct {
	ID          string          `json:"id"`
	At          time.Time       `json:"at"`
	Seq         int64           `json:"record_seq"`
	Channel     string          `json:"channel"`
	Action      string          `json:"action"`
	Outcome     string          `json:"outcome"`
	Mode        string          `json:"mode"`
	SubjectID   string          `json:"subject_id"`
	OnBehalfOf  string          `json:"on_behalf_of"`
	GrantID     string          `json:"grant_id"`
	Purpose     string          `json:"purpose"`
	Destination string          `json:"destination_id"`
	RuleID      string          `json:"rule_id"`
	Code        string          `json:"code"`
	Classes     []string        `json:"classes"`
	Tier        string          `json:"max_tier"`
	PolicySet   string          `json:"policy_set"`
	Revision    int64           `json:"policy_revision"`
	Sequence    int64           `json:"bundle_sequence"`
	Observed    []string        `json:"observed"`
	Record      json.RawMessage `json:"record"`
}

func rowOf(r Record) (decisionRow, error) {
	doc, err := json.Marshal(r)
	if err != nil {
		return decisionRow{}, err
	}
	if len(doc) > 256<<10 {
		return decisionRow{}, fmt.Errorf("%w: record %d is too large", ErrInvalid, r.Seq)
	}
	req, d := r.Request, r.Decision
	// The database keeps microseconds and would round what has more.
	row := decisionRow{ID: ids.New().String(), At: r.At.UTC().Truncate(time.Microsecond), Seq: r.Seq, Channel: string(req.Channel), Action: string(req.Action), Outcome: string(d.Outcome), Mode: string(d.Mode),
		SubjectID: req.Subject.ID, Purpose: req.Purpose, Destination: req.Destination.ID, Classes: []string{}, PolicySet: d.Policy.Set, Revision: d.Policy.Revision, Sequence: d.Policy.Sequence,
		Observed: []string{}, Record: doc}
	if req.Content != nil {
		tier := taxonomy.Tier("")
		for _, c := range req.Content.Classes {
			row.Classes = append(row.Classes, c.Class)
			tier = taxonomy.MaxTier(tier, taxonomy.Tier(c.Tier))
		}
		row.Tier = string(tier)
	}
	if len(d.Reasons) > 0 {
		row.RuleID, row.Code = d.Reasons[0].RuleID, d.Reasons[0].Code
	}
	for _, o := range d.Observed {
		row.Observed = append(row.Observed, string(o.Outcome))
	}
	if req.Delegation != nil {
		row.OnBehalfOf, row.GrantID = req.Delegation.OnBehalfOf, req.Delegation.GrantID
	}
	return row, nil
}

// storeRecords writes a batch with one statement. A gateway sends hundreds of
// records at a time, and a round trip for each would set the pace at which they
// arrive.
func storeRecords(ctx context.Context, tx db.Tx, tenant, gateway, copyID ids.UUID, rows []decisionRow) error {
	if len(rows) == 0 {
		return nil
	}
	doc, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO decisions (tenant_id, id, at, gateway_id, copy_id, record_seq, channel, action, outcome, mode, subject_id, on_behalf_of, grant_id, purpose, destination_id, rule_id, code, classes, max_tier, policy_set, policy_revision, bundle_sequence, observed, record)
		SELECT $1, i.id, i.at, $2, $3, i.record_seq, i.channel, i.action, i.outcome, i.mode, i.subject_id, i.on_behalf_of, i.grant_id, i.purpose, i.destination_id, i.rule_id, i.code, i.classes, i.max_tier, i.policy_set, i.policy_revision, i.bundle_sequence, i.observed, i.record
		FROM jsonb_to_recordset($4::jsonb) AS i(id uuid, at timestamptz, record_seq bigint, channel text, action text, outcome text, mode text, subject_id text, on_behalf_of text, grant_id text, purpose text, destination_id text,
			rule_id text, code text, classes text[], max_tier text, policy_set text, policy_revision bigint, bundle_sequence bigint, observed text[], record jsonb)
		ON CONFLICT DO NOTHING`, tenant.String(), gateway.String(), copyID.String(), doc)
	return err
}

// DecisionSummary is one row of the decision log.
type DecisionSummary struct {
	ID            string          `json:"id"`
	At            time.Time       `json:"at"`
	Gateway       string          `json:"gateway"`
	Channel       string          `json:"channel"`
	Action        string          `json:"action"`
	Outcome       string          `json:"outcome"`
	Mode          string          `json:"mode"`
	SubjectID     string          `json:"subject_id"`
	SubjectName   string          `json:"subject_name"`
	OnBehalfOf    string          `json:"on_behalf_of,omitempty"`
	Purpose       string          `json:"purpose,omitempty"`
	Destination   string          `json:"destination"`
	DestinationID string          `json:"destination_id,omitempty"`
	RuleID        string          `json:"rule_id,omitempty"`
	Code          string          `json:"code"`
	Classes       []string        `json:"classes"`
	Tier          string          `json:"tier"`
	Observed      []string        `json:"observed"`
	Policy        string          `json:"policy" doc:"The id of the policy document that was in force on the gateway"`
	PolicyRev     int64           `json:"policy_revision" doc:"The revision that decided"`
	Record        json.RawMessage `json:"record,omitempty" doc:"Full facts and explanation; only for a single decision"`
}

// DecisionFilter selects records.
type DecisionFilter struct {
	Outcome     string
	Subject     string
	Destination string
	Class       string
	Channel     string
	From, To    time.Time
	Before      time.Time
	BeforeID    string
	One         string
	Limit       int
}

func (s *Service) listDecisions(ctx context.Context, tx db.Tx, f DecisionFilter) ([]DecisionSummary, error) {
	rec := "NULL::jsonb"
	if f.One != "" {
		rec = "d.record"
	}
	var before *time.Time
	if !f.Before.IsZero() {
		before = &f.Before
	}
	var from, to *time.Time
	if !f.From.IsZero() {
		from = &f.From
	}
	if !f.To.IsZero() {
		to = &f.To
	}
	rows, err := tx.Query(ctx, `SELECT d.id::text, d.at, COALESCE(g.name,''), d.channel, d.action, d.outcome, d.mode, d.subject_id, COALESCE(a.name, d.subject_id), d.on_behalf_of, d.purpose,
		COALESCE(t.name, d.record->'request'->'destination'->>'kind', ''), d.destination_id, d.rule_id, d.code, d.classes, d.max_tier, d.observed, d.policy_set, d.policy_revision, `+rec+`
		FROM decisions d LEFT JOIN service_identities g ON g.id = d.gateway_id
		LEFT JOIN service_identities a ON a.id = datactl.id_from_text(d.subject_id)
		LEFT JOIN destinations t ON t.id = datactl.id_from_text(d.destination_id)
		WHERE ($1 = '' OR d.outcome = $1) AND ($2 = '' OR d.subject_id = $2) AND ($3 = '' OR d.destination_id = $3) AND ($4 = '' OR $4 = ANY(d.classes)) AND ($5 = '' OR d.channel = $5)
		  AND ($6::timestamptz IS NULL OR d.at >= $6) AND ($7::timestamptz IS NULL OR d.at < $7) AND ($8::timestamptz IS NULL OR (d.at, d.id) < ($8, $9::uuid)) AND ($10 = '' OR d.id::text = $10)
		ORDER BY d.at DESC, d.id DESC LIMIT $11`, f.Outcome, f.Subject, f.Destination, f.Class, f.Channel, from, to, before, nullable(f.BeforeID), f.One, f.Limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DecisionSummary{}
	for rows.Next() {
		var d DecisionSummary
		var id string
		var record []byte
		if err := rows.Scan(&id, &d.At, &d.Gateway, &d.Channel, &d.Action, &d.Outcome, &d.Mode, &d.SubjectID, &d.SubjectName, &d.OnBehalfOf, &d.Purpose, &d.Destination, &d.DestinationID, &d.RuleID, &d.Code, &d.Classes, &d.Tier, &d.Observed, &d.Policy, &d.PolicyRev, &record); err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return nil, err
		}
		d.ID, d.Record = ids.Format("dec", u), record
		out = append(out, d)
	}
	return out, rows.Err()
}

func nullable(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
