package privacy

import (
	"context"
	"slices"
	"time"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
)

// Settings are the choices of the organisation. Terms and notices are theirs;
// datactl gives no legal advice.
type Settings struct {
	TimeZone        string   `json:"time_zone" maxLength:"64" doc:"Deadlines are counted in this zone and stored in UTC"`
	Holidays        []string `json:"holidays" maxItems:"400" nullable:"false" doc:"Dates that are no business days"`
	KeepDays        int      `json:"keep_days" minimum:"0" maximum:"3660" doc:"What requesters told you is deleted this long after a request ended"`
	WatchDays       int      `json:"watch_days" minimum:"0" maximum:"3660" doc:"How long after a deletion datactl looks for the data to come back"`
	DownloadHours   int      `json:"download_hours" minimum:"1" maximum:"720"`
	RequireIdentity bool     `json:"require_identity" doc:"A request cannot be submitted for approval before an identity check passed"`
	IntakeEnabled   bool     `json:"intake_enabled" doc:"The public form accepts requests"`
	IntakeNotice    string   `json:"intake_notice" maxLength:"4000" doc:"Shown above the public form"`
	IntakePath      string   `json:"intake_path,omitempty" readOnly:"true" doc:"Address of the public form below the server address"`
}

func defaults() Settings {
	return Settings{TimeZone: "UTC", Holidays: []string{}, KeepDays: 30, WatchDays: 180, DownloadHours: 72, RequireIdentity: true}
}

const formPath = "/public/privacy/request/"

func loadSettings(ctx context.Context, tx db.Tx) (Settings, string, error) {
	out, key := defaults(), ""
	err := tx.QueryRow(ctx, `SELECT time_zone, holidays, keep_days, watch_days, download_hours, require_identity, intake_enabled, intake_key, intake_notice FROM privacy_settings`).
		Scan(&out.TimeZone, &out.Holidays, &out.KeepDays, &out.WatchDays, &out.DownloadHours, &out.RequireIdentity, &out.IntakeEnabled, &key, &out.IntakeNotice)
	if db.IsNoRows(err) {
		err = nil
	}
	if out.Holidays == nil {
		out.Holidays = []string{}
	}
	if key != "" {
		out.IntakePath = formPath + key
	}
	return out, key, err
}

// Settings returns the settings of the organisation.
func (s *Service) Settings(ctx context.Context, p *authn.Principal) (*Settings, error) {
	var out Settings
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
		out, _, err = loadSettings(ctx, tx)
		return err
	})
	return &out, err
}

// SetSettings stores the settings.
func (s *Service) SetSettings(ctx context.Context, p *authn.Principal, in Settings) (*Settings, error) {
	if _, err := time.LoadLocation(in.TimeZone); err != nil || in.TimeZone == "" || in.TimeZone == "Local" {
		return nil, invalid("time_zone must be a name such as Europe/Berlin")
	}
	for _, d := range in.Holidays {
		if _, err := time.Parse(time.DateOnly, d); err != nil {
			return nil, invalid("holidays are dates such as 2027-01-01")
		}
	}
	if in.DownloadHours < 1 || in.KeepDays < 0 || in.WatchDays < 0 {
		return nil, invalid("the times must not be negative, and a download needs at least one hour")
	}
	slices.Sort(in.Holidays)
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		_, key, err := loadSettings(ctx, tx)
		if err != nil {
			return err
		}
		if in.IntakeEnabled && key == "" {
			key = crypto.SubToken(crypto.NewToken("prf"), "privacy-intake")[:22]
		}
		if _, err := tx.Exec(ctx, `INSERT INTO privacy_settings (tenant_id, time_zone, holidays, keep_days, watch_days, download_hours, require_identity, intake_enabled, intake_key, intake_notice, updated_by, updated_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
			ON CONFLICT (tenant_id) DO UPDATE SET time_zone = $2, holidays = $3, keep_days = $4, watch_days = $5, download_hours = $6, require_identity = $7, intake_enabled = $8, intake_key = $9, intake_notice = $10, updated_by = $11, updated_at = $12`,
			p.Tenant.String(), in.TimeZone, in.Holidays, in.KeepDays, in.WatchDays, in.DownloadHours, in.RequireIdentity, in.IntakeEnabled, key, in.IntakeNotice, p.ID.String(), s.now()); err != nil {
			return err
		}
		return s.record(ctx, tx, p, "privacy.settings.set", "privacy_settings", "settings",
			map[string]any{"keep_days": in.KeepDays, "watch_days": in.WatchDays, "download_hours": in.DownloadHours, "require_identity": in.RequireIdentity, "intake_enabled": in.IntakeEnabled})
	})
	if err != nil {
		return nil, err
	}
	return s.Settings(ctx, p)
}

// Rules lists the deadline rules.
func (s *Service) Rules(ctx context.Context, p *authn.Principal) ([]Rule, error) {
	out := []Rule{}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, "SELECT kind, amount, unit, extension_amount FROM privacy_rules ORDER BY kind")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r Rule
			if err := rows.Scan(&r.Kind, &r.Amount, &r.Unit, &r.Extension); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// SetRule sets the term for one kind of request. It applies to requests that
// come in afterwards.
func (s *Service) SetRule(ctx context.Context, p *authn.Principal, r Rule) ([]Rule, error) {
	if err := oneOf("kind", r.Kind, Kinds...); err != nil {
		return nil, err
	}
	if err := oneOf("unit", r.Unit, "days", "business_days"); err != nil {
		return nil, err
	}
	if r.Amount < 1 || r.Extension < 0 {
		return nil, invalid("a term needs at least one day")
	}
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO privacy_rules (tenant_id, kind, amount, unit, extension_amount, updated_by, updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7)
			ON CONFLICT (tenant_id, kind) DO UPDATE SET amount = $3, unit = $4, extension_amount = $5, updated_by = $6, updated_at = $7`,
			p.Tenant.String(), r.Kind, r.Amount, r.Unit, r.Extension, p.ID.String(), s.now()); err != nil {
			return err
		}
		return s.record(ctx, tx, p, "privacy.rule.set", "privacy_rule", r.Kind, map[string]any{"amount": r.Amount, "unit": r.Unit, "extension": r.Extension})
	})
	if err != nil {
		return nil, err
	}
	return s.Rules(ctx, p)
}
