// Package audit records what happened in an append-only, hash-chained log per
// tenant. Every event is canonical JSON that contains the hash of the event
// before it, so a changed, missing or reordered record is detectable without
// trusting the database. See docs/architecture/decisions/0006-evidence.md.
package audit

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ctlplne/datactl/internal/canon"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/keys"
)

// Schemas of the exported records. The offline verifier implements them
// independently from docs/reference/evidence-format.md.
const (
	EventSchema      = "datactl.audit/v1"
	CheckpointSchema = "datactl.checkpoint/v1"
)

// Outcome of an audited action.
type Outcome string

const (
	Success Outcome = "success"
	Denied  Outcome = "denied"
	Failed  Outcome = "failed"
	Pending Outcome = "pending"
)

// Actor is who acted. IDs are opaque references; names are resolved when shown
// so that a person can be erased without breaking the chain.
type Actor struct {
	Type string `json:"type"` // user, service, agent or system
	ID   string `json:"id"`
}

// System is the actor for scheduled and automatic work.
var System = Actor{Type: "system", ID: "datactl"}

// Target is what was acted on.
type Target struct {
	Type string `json:"type,omitempty"`
	ID   string `json:"id,omitempty"`
}

// Event is one record before it is chained.
type Event struct {
	Actor      Actor
	OnBehalfOf string
	Action     string // dotted lower case, for example "source.create"
	Target     Target
	Outcome    Outcome
	Reason     string // stable code
	RequestID  string
	// Detail holds safe facts: IDs, counts, classes, codes and names of
	// settings. Values must be scalars or lists of scalars of at most 512
	// bytes. Never put matched content, credentials or personal data here.
	Detail map[string]any
}

// Record is a stored event.
type Record struct {
	Seq        int64           `json:"seq"`
	ID         string          `json:"id"`
	At         time.Time       `json:"at"`
	Actor      Actor           `json:"actor"`
	OnBehalfOf string          `json:"on_behalf_of,omitempty"`
	Action     string          `json:"action"`
	Target     Target          `json:"target"`
	Outcome    Outcome         `json:"outcome"`
	Reason     string          `json:"reason,omitempty"`
	RequestID  string          `json:"request_id,omitempty"`
	Detail     json.RawMessage `json:"detail"`
	Canonical  string          `json:"-"`
	Hash       string          `json:"hash"`
}

// body is the canonical form that is hashed.
type body struct {
	Schema     string         `json:"schema"`
	Tenant     string         `json:"tenant"`
	Seq        int64          `json:"seq"`
	ID         string         `json:"id"`
	At         string         `json:"at"`
	Actor      Actor          `json:"actor"`
	OnBehalfOf string         `json:"on_behalf_of,omitempty"`
	Action     string         `json:"action"`
	Target     Target         `json:"target"`
	Outcome    Outcome        `json:"outcome"`
	Reason     string         `json:"reason,omitempty"`
	RequestID  string         `json:"request_id,omitempty"`
	Detail     map[string]any `json:"detail"`
	Prev       string         `json:"prev"`
}

var genesis = make([]byte, 32)

// Append adds events to the tenant's chain inside the caller's transaction, so
// a change and its record commit together or not at all.
func Append(ctx context.Context, tx db.Tx, tenant ids.UUID, events ...Event) error {
	if len(events) == 0 {
		return nil
	}
	for _, e := range events {
		if err := check(e); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, "INSERT INTO audit_heads (tenant_id, seq, hash) VALUES ($1, 0, $2) ON CONFLICT DO NOTHING", tenant.String(), genesis); err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	var seq int64
	var prev []byte
	// The row lock orders concurrent writers of one tenant. The tenant is named
	// although row security already limits the server to it: a restore works as
	// the owner, who sees all of them.
	if err := tx.QueryRow(ctx, "SELECT seq, hash FROM audit_heads WHERE tenant_id = $1 FOR UPDATE", tenant.String()).Scan(&seq, &prev); err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	for _, e := range events {
		seq++
		id := ids.New()
		if e.Detail == nil {
			e.Detail = map[string]any{}
		}
		b := body{Schema: EventSchema, Tenant: ids.Format("ten", tenant), Seq: seq, ID: ids.Format("aud", id),
			At: now.Format("2006-01-02T15:04:05.000000Z"), Actor: e.Actor, OnBehalfOf: e.OnBehalfOf, Action: e.Action,
			Target: e.Target, Outcome: e.Outcome, Reason: e.Reason, RequestID: e.RequestID, Detail: e.Detail, Prev: hex.EncodeToString(prev)}
		canonical, err := canon.Marshal(b)
		if err != nil {
			return fmt.Errorf("audit: %w", err)
		}
		hash := crypto.HashBytes(canonical)
		detail, err := json.Marshal(e.Detail)
		if err != nil {
			return fmt.Errorf("audit: %w", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO audit_events (tenant_id, seq, id, at, actor_type, actor_id, on_behalf_of, action,
			target_type, target_id, outcome, reason, request_id, detail, canonical, prev_hash, hash)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`,
			tenant.String(), seq, id.String(), now, e.Actor.Type, e.Actor.ID, e.OnBehalfOf, e.Action, e.Target.Type, e.Target.ID,
			string(e.Outcome), e.Reason, e.RequestID, detail, string(canonical), prev, hash); err != nil {
			return fmt.Errorf("audit: %w", err)
		}
		prev = hash
	}
	if _, err := tx.Exec(ctx, "UPDATE audit_heads SET seq = $1, hash = $2 WHERE tenant_id = $3", seq, prev, tenant.String()); err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	return nil
}

func check(e Event) error {
	if e.Actor.Type == "" || e.Actor.ID == "" || !strings.Contains(e.Action, ".") {
		return fmt.Errorf("audit: event %q needs an actor and a dotted action", e.Action)
	}
	switch e.Outcome {
	case Success, Denied, Failed, Pending:
	default:
		return fmt.Errorf("audit: event %q has outcome %q", e.Action, e.Outcome)
	}
	if len(e.Detail) > 40 {
		return fmt.Errorf("audit: event %q has too many details", e.Action)
	}
	for k, v := range e.Detail {
		if err := checkValue(v, true); err != nil {
			return fmt.Errorf("audit: event %q detail %q: %w", e.Action, k, err)
		}
	}
	return nil
}

func checkValue(v any, list bool) error {
	switch t := v.(type) {
	case nil, bool, int, int32, int64:
		return nil
	case string:
		if len(t) > 512 || !utf8.ValidString(t) {
			return errors.New("text must be valid UTF-8 of at most 512 bytes")
		}
		return nil
	case []string:
		if len(t) > 100 {
			return errors.New("list is too long")
		}
		for _, s := range t {
			if err := checkValue(s, false); err != nil {
				return err
			}
		}
		return nil
	case []any:
		if !list || len(t) > 100 {
			return errors.New("nested or long lists are not allowed")
		}
		for _, x := range t {
			if err := checkValue(x, false); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("type %T is not allowed", v)
	}
}

// Break describes one break in a chain.
type Break struct {
	Seq    int64  `json:"seq"`
	Reason string `json:"reason"`
}

// Verify walks the chain of the transaction's tenant and reports every break.
// With no end it also checks that the chain goes as far as its head says. An
// empty result means the stored records are unchanged since they were written;
// it says nothing about events that were never recorded.
func Verify(ctx context.Context, tx db.Tx, from, to int64) (checked int64, problems []Break, err error) {
	rows, err := tx.Query(ctx, `SELECT seq, canonical, prev_hash, hash FROM audit_events WHERE tenant_id = current_tenant() AND seq >= $1 AND ($2 = 0 OR seq <= $2) ORDER BY seq`, from, to)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	expect := from
	var last []byte
	for rows.Next() {
		var seq int64
		var canonical string
		var prev, hash []byte
		if err := rows.Scan(&seq, &canonical, &prev, &hash); err != nil {
			return checked, problems, err
		}
		checked++
		if seq != expect {
			problems = append(problems, Break{Seq: expect, Reason: fmt.Sprintf("records %d to %d are missing", expect, seq-1)})
		}
		expect = seq + 1
		if !crypto.EqualHash(crypto.HashBytes([]byte(canonical)), hash) {
			problems = append(problems, Break{Seq: seq, Reason: "content does not match its hash"})
		}
		if last != nil && !crypto.EqualHash(last, prev) {
			problems = append(problems, Break{Seq: seq, Reason: "record does not follow the previous record"})
		}
		if seq == 1 && !crypto.EqualHash(prev, genesis) {
			problems = append(problems, Break{Seq: seq, Reason: "first record does not start the chain"})
		}
		last = hash
	}
	rows.Close()
	if err := rows.Err(); err != nil || to != 0 {
		return checked, problems, err
	}
	var head int64
	var hash []byte
	err = tx.QueryRow(ctx, "SELECT seq, hash FROM audit_heads WHERE tenant_id = current_tenant()").Scan(&head, &hash)
	switch {
	case db.IsNoRows(err) && checked == 0:
		return checked, problems, nil
	case err != nil && !db.IsNoRows(err):
		return checked, problems, err
	case head != expect-1:
		problems = append(problems, Break{Seq: expect, Reason: fmt.Sprintf("the trail ends at record %d, but its head is record %d", expect-1, head)})
	case last != nil && !crypto.EqualHash(last, hash):
		problems = append(problems, Break{Seq: head, Reason: "the last record is not the head of the trail"})
	}
	return checked, problems, nil
}

// Checkpoint is a signed statement about the head of a chain.
type Checkpoint struct {
	Schema   string `json:"schema"`
	Tenant   string `json:"tenant"`
	Seq      int64  `json:"seq"`
	Hash     string `json:"hash"`
	At       string `json:"at"`
	KeyID    string `json:"key_id"`
	Instance string `json:"instance"`
}

// ReadCheckpoint reads a checkpoint file: the statement, and the signature on
// the next line. It does not check the signature, which needs the key.
func ReadCheckpoint(b []byte) (*Checkpoint, error) {
	statement, _, _ := strings.Cut(string(b), "\n")
	var cp Checkpoint
	if err := json.Unmarshal([]byte(statement), &cp); err != nil || cp.Schema != CheckpointSchema || cp.Seq <= 0 {
		return nil, errors.New("audit: not a checkpoint")
	}
	return &cp, nil
}

// SignCheckpoint signs the current head when it has advanced since the last
// checkpoint. It returns nil when there is nothing new.
func SignCheckpoint(ctx context.Context, tx db.Tx, km *keys.Manager, tenant ids.UUID, instance string) (*Checkpoint, error) {
	var seq, last int64
	var hash []byte
	err := tx.QueryRow(ctx, `SELECT h.seq, h.hash, COALESCE((SELECT max(c.seq) FROM audit_checkpoints c WHERE c.tenant_id = h.tenant_id), 0) FROM audit_heads h WHERE h.tenant_id = $1 FOR UPDATE OF h`, tenant.String()).Scan(&seq, &hash, &last)
	if db.IsNoRows(err) || err == nil && seq <= last {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	signer, err := km.Signer(ctx, tx, tenant, crypto.PurposeAudit)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	cp := &Checkpoint{Schema: CheckpointSchema, Tenant: ids.Format("ten", tenant), Seq: seq, Hash: hex.EncodeToString(hash),
		At: now.Format("2006-01-02T15:04:05.000000Z"), KeyID: signer.Public().ID(), Instance: instance}
	statement, err := canon.Marshal(cp)
	if err != nil {
		return nil, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO audit_checkpoints (tenant_id, seq, hash, at, key_id, signature, statement) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		tenant.String(), seq, hash, now, cp.KeyID, signer.Sign(statement), string(statement))
	if err != nil {
		return nil, fmt.Errorf("audit: store checkpoint: %w", err)
	}
	return cp, nil
}

// Filter selects records for a listing.
type Filter struct {
	Action     string // exact or prefix ending in "."
	ActorID    string
	TargetType string
	TargetID   string
	Outcome    string
	RequestID  string
	From, To   time.Time
	BeforeSeq  int64 // cursor; zero starts at the newest
	Limit      int
}

// List returns records newest first.
func List(ctx context.Context, tx db.Tx, f Filter) ([]Record, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	prefix := ""
	exact := f.Action
	if strings.HasSuffix(f.Action, ".") {
		prefix, exact = f.Action, ""
	}
	rows, err := tx.Query(ctx, `
		SELECT seq, id::text, at, actor_type, actor_id, on_behalf_of, action, target_type, target_id, outcome, reason, request_id, detail, canonical, encode(hash, 'hex')
		FROM audit_events
		WHERE ($1 = '' OR action = $1) AND ($2 = '' OR starts_with(action, $2)) AND ($3 = '' OR actor_id = $3)
		  AND ($4 = '' OR target_type = $4) AND ($5 = '' OR target_id = $5) AND ($6 = '' OR outcome = $6)
		  AND ($7 = '' OR request_id = $7)
		  AND ($8::timestamptz IS NULL OR at >= $8) AND ($9::timestamptz IS NULL OR at < $9)
		  AND ($10 = 0 OR seq < $10)
		ORDER BY seq DESC LIMIT $11`,
		exact, prefix, f.ActorID, f.TargetType, f.TargetID, f.Outcome, f.RequestID, nullTime(f.From), nullTime(f.To), f.BeforeSeq, f.Limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Record
	for rows.Next() {
		var r Record
		var idText string
		if err := rows.Scan(&r.Seq, &idText, &r.At, &r.Actor.Type, &r.Actor.ID, &r.OnBehalfOf, &r.Action, &r.Target.Type, &r.Target.ID,
			&r.Outcome, &r.Reason, &r.RequestID, &r.Detail, &r.Canonical, &r.Hash); err != nil {
			return nil, err
		}
		id, err := ids.ParseUUID(idText)
		if err != nil {
			return nil, err
		}
		r.ID = ids.Format("aud", id)
		out = append(out, r)
	}
	return out, rows.Err()
}

func nullTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// ActionRestore is the record that a restore writes on top of the last record
// of the backup.
const ActionRestore = "installation.restore"

// RestoreGap turns the record of a restore into the gap that evidence and
// exports declare: what happened between the backup and the restore is not in
// the trail. It returns nil for every other record.
func RestoreGap(canonical string) map[string]any {
	if !strings.Contains(canonical, ActionRestore) {
		return nil
	}
	var ev struct {
		Action string `json:"action"`
		Seq    int64  `json:"seq"`
		At     string `json:"at"`
		Detail struct {
			SnapshotAt string `json:"snapshot_at"`
			KnownSeq   int64  `json:"known_seq"`
		} `json:"detail"`
	}
	if json.Unmarshal([]byte(canonical), &ev) != nil || ev.Action != ActionRestore {
		return nil
	}
	out := map[string]any{"code": "audit.restored", "seq": ev.Seq, "restored_at": ev.At, "snapshot_at": ev.Detail.SnapshotAt,
		"detail": fmt.Sprintf("The installation was restored from a backup at %s. Whatever happened between the backup (%s) and then was lost with the old installation and is not in the trail.", ev.At, ev.Detail.SnapshotAt)}
	if ev.Detail.KnownSeq > 0 {
		out["known_seq"] = ev.Detail.KnownSeq
	}
	return out
}
