package privacy

// Identity checks are recorded steps. datactl stores no document and no number
// from one; it records who looked at what kind of proof, or that somebody
// answered with a code from a contact that a source already had.

import (
	"context"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

const (
	codeLife     = 24 * time.Hour
	codeAttempts = 5
	codeLetters  = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
)

// newCode is a short code that can be read aloud.
func newCode(n int) string {
	raw := crypto.HashBytes([]byte(crypto.NewToken("pvc")))
	var b strings.Builder
	for i := range n {
		b.WriteByte(codeLetters[int(raw[i])%len(codeLetters)])
	}
	return b.String()
}

func cleanCode(c string) string {
	return strings.ToUpper(strings.Join(strings.FieldsFunc(c, func(r rune) bool { return r == ' ' || r == '-' }), ""))
}

// Check is one recorded step of proportionate identification.
type Check struct {
	ID            string     `json:"id"`
	Method        string     `json:"method" enum:"contact_code,document_seen,representative"`
	State         string     `json:"state" enum:"pending,passed,failed,expired"`
	Detail        string     `json:"detail,omitempty" doc:"The kind of document or proof, or how the code went out"`
	Record        string     `json:"record_id,omitempty" doc:"The record whose contact address the code went to"`
	By            string     `json:"checked_by"`
	CreatedAt     time.Time  `json:"created_at"`
	DecidedAt     *time.Time `json:"decided_at,omitempty"`
	CodeExpiresAt *time.Time `json:"code_expires_at,omitempty"`
}

// NewCheck records a step.
type NewCheck struct {
	Method   string `json:"method" enum:"contact_code,document_seen,representative"`
	Document string `json:"document,omitempty" enum:"identity_card,passport,driving_licence,other," doc:"For document_seen: what you saw. Do not copy or keep it"`
	Proof    string `json:"proof,omitempty" enum:"power_of_attorney,legal_guardian,written_mandate,other," doc:"For representative: what shows that they may act"`
	Record   string `json:"record_id,omitempty" maxLength:"40" doc:"For contact_code: a record that certainly is the person's; the code goes to the address in it"`
	Delivery string `json:"delivery,omitempty" enum:"by_hand," doc:"For contact_code: you are shown the address and the code once and send it yourself"`
}

// Checked is the answer to a new check. A code and an address appear here once.
type Checked struct {
	Check   Check  `json:"check"`
	Code    string `json:"code,omitempty"`
	Address string `json:"address,omitempty"`
}

func checks(ctx context.Context, tx db.Tx, request ids.UUID) ([]Check, error) {
	rows, err := tx.Query(ctx, `SELECT c.id::text, c.method, c.state, c.detail, COALESCE(c.record_id::text,''), COALESCE((SELECT display_name FROM users u WHERE u.id = c.checked_by),''),
		c.created_at, c.decided_at, c.code_expires_at FROM privacy_checks c WHERE c.request_id = $1 ORDER BY c.id`, request.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Check{}
	for rows.Next() {
		var x Check
		var id, record string
		if err := rows.Scan(&id, &x.Method, &x.State, &x.Detail, &record, &x.By, &x.CreatedAt, &x.DecidedAt, &x.CodeExpiresAt); err != nil {
			return nil, err
		}
		if x.ID, err = public("pvk", id); err != nil {
			return nil, err
		}
		if x.Record, err = public("prr", record); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// AddCheck records an identity check, or starts one with a code.
func (s *Service) AddCheck(ctx context.Context, p *authn.Principal, id ids.UUID, in NewCheck) (*Checked, error) {
	detail, state := "", "passed"
	var record ids.UUID
	out := &Checked{}
	switch in.Method {
	case "document_seen":
		if err := oneOf("document", in.Document, "identity_card", "passport", "driving_licence", "other"); err != nil {
			return nil, err
		}
		detail = in.Document
	case "representative":
		if err := oneOf("proof", in.Proof, "power_of_attorney", "legal_guardian", "written_mandate", "other"); err != nil {
			return nil, err
		}
		detail = in.Proof
	case "contact_code":
		if err := oneOf("delivery", in.Delivery, "by_hand"); err != nil {
			return nil, err
		}
		var err error
		if record, err = ids.Parse("prr", in.Record); err != nil {
			return nil, err
		}
		if out.Address, err = s.contactOnRecord(ctx, p.Tenant, id, record); err != nil {
			return nil, err
		}
		detail, state, out.Code = in.Delivery, "pending", newCode(8)
	default:
		return nil, invalid("method must be contact_code, document_seen or representative")
	}
	check := ids.New()
	now := s.now()
	err := s.change(ctx, p, id, func(ctx context.Context, tx db.Tx, k sealer, r *row) error {
		if err := r.in(working...); err != nil {
			return err
		}
		var hash []byte
		var expires, decided *time.Time
		if state == "pending" {
			t := now.Add(codeLife)
			hash, expires = k.hash("code", out.Code), &t
		} else {
			decided = &now
		}
		var rec *string
		if !record.IsNil() {
			t := record.String()
			rec = &t
		}
		if _, err := tx.Exec(ctx, `INSERT INTO privacy_checks (tenant_id, id, request_id, method, state, detail, record_id, code_hash, code_expires_at, checked_by, created_at, decided_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, p.Tenant.String(), check.String(), id.String(), in.Method, state, detail, rec, hash, expires, p.ID.String(), now, decided); err != nil {
			return err
		}
		if err := worked(ctx, tx, p, id); err != nil {
			return err
		}
		all, err := checks(ctx, tx, id)
		if err != nil {
			return err
		}
		out.Check = all[len(all)-1]
		return s.note(ctx, tx, p, k, id, "identity_check", "", map[string]any{"method": in.Method, "state": state, "detail": detail})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// contactOnRecord reads the address or number from a record that certainly is
// the person's. An address that only the requester named proves nothing, and
// one from somebody else's record would let them answer for this person.
func (s *Service) contactOnRecord(ctx context.Context, tenant, request, record ids.UUID) (string, error) {
	var rec Record
	var prof profile
	err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		all, err := loadRecords(ctx, tx, s.now(), request, record)
		if err != nil {
			return err
		}
		if len(all) == 0 {
			return ErrNotFound
		}
		rec = all[0]
		k, err := s.keysOf(ctx, tx, tenant)
		if err != nil {
			return err
		}
		prof, err = s.profileOf(ctx, tx, k, request)
		return err
	})
	if err != nil {
		return "", err
	}
	if rec.State != "matched" && rec.State != "confirmed" {
		return "", ErrUndecided
	}
	units, err := s.unitsOf(ctx, tenant, prof, []Record{rec})
	if err != nil {
		return "", err
	}
	u, ok := units.units[rec.id]
	if !ok {
		return "", invalid("the record could not be read from its source")
	}
	phone := ""
	for _, f := range u.fields {
		switch role(f.Name) {
		case "email":
			if a := mailIn.FindString(f.Value); a != "" {
				return a, nil
			}
		case "phone":
			phone = strings.TrimSpace(f.Value)
		}
	}
	if phone != "" {
		return phone, nil
	}
	return "", invalid("that record holds no address that the code could go to")
}

// ConfirmCheck takes the code that the person quoted.
func (s *Service) ConfirmCheck(ctx context.Context, p *authn.Principal, id, check ids.UUID, code string) (*Request, error) {
	right := false
	err := s.change(ctx, p, id, func(ctx context.Context, tx db.Tx, k sealer, r *row) error {
		right = false
		if err := r.in(working...); err != nil {
			return err
		}
		var state string
		var hash []byte
		var expires *time.Time
		var attempts int
		err := tx.QueryRow(ctx, "SELECT state, code_hash, code_expires_at, code_attempts FROM privacy_checks WHERE id = $1 AND request_id = $2 FOR UPDATE", check.String(), id.String()).
			Scan(&state, &hash, &expires, &attempts)
		if db.IsNoRows(err) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if state != "pending" {
			return ErrState
		}
		state = "pending"
		switch {
		case expires == nil || !expires.After(s.now()):
			state = "expired"
		case crypto.EqualHash(hash, k.hash("code", cleanCode(code))):
			state, right = "passed", true
		case attempts+1 >= codeAttempts:
			state = "failed"
		}
		if _, err := tx.Exec(ctx, `UPDATE privacy_checks SET state = $1, code_attempts = code_attempts + 1, decided_at = CASE WHEN $1 = 'pending' THEN NULL ELSE $2::timestamptz END,
			code_hash = CASE WHEN $1 = 'pending' THEN code_hash END, code_expires_at = CASE WHEN $1 = 'pending' THEN code_expires_at END WHERE id = $3`, state, s.now(), check.String()); err != nil {
			return err
		}
		return s.note(ctx, tx, p, k, id, "identity_code", "", map[string]any{"state": state})
	})
	if err != nil {
		return nil, err
	}
	if !right {
		return nil, ErrCode
	}
	return s.Get(ctx, p, id)
}
