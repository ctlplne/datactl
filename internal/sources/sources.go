// Package sources manages the systems datactl reads: their configuration,
// credentials, scope, load budget, checks and scans.
package sources

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/inventory"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/keys"
	"github.com/ctlplne/datactl/internal/netx"
	"github.com/ctlplne/datactl/internal/reader"
	"github.com/ctlplne/datactl/internal/scan"
	"github.com/ctlplne/datactl/internal/secretref"
)

// Errors mapped to API answers.
var (
	ErrNotFound = errors.New("sources: the source does not exist or is outside your scope")
	ErrInvalid  = errors.New("sources: invalid configuration")
	ErrConflict = errors.New("sources: conflict")
	ErrVersion  = errors.New("sources: someone else changed this source; reload and try again")
	ErrBusy     = errors.New("sources: a scan of this source is already running")
	// ErrCredential protects stored credentials: whoever may change a source
	// could otherwise send its password to a server of their own.
	ErrCredential = errors.New("sources: the credentials are needed again")
)

// Service implements source management.
type Service struct {
	DB   *db.DB
	Keys *keys.Manager
	Exec *scan.Executor
	// Secrets is where references to secrets outside datactl may lead.
	Secrets secretref.Place
	// Now allows tests to control time.
	Now func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now().UTC()
}

// Alert is a condition on a source that needs a person.
type Alert struct {
	Code   string `json:"code" doc:"access_lost, mass_disappearance, scan_failed or empty"`
	Detail string `json:"detail"`
}

// Source is a configured system. Secret values are never returned; SecretKeys
// lists which are set and how they are stored.
type Source struct {
	ID           string                 `json:"id"`
	Kind         string                 `json:"kind"`
	Name         string                 `json:"name"`
	Description  string                 `json:"description"`
	SiteID       string                 `json:"site_id,omitempty"`
	Environment  string                 `json:"environment"`
	Status       string                 `json:"status"`
	Settings     map[string]string      `json:"settings"`
	Secrets      []SecretState          `json:"secrets"`
	Scope        connector.Scope        `json:"scope"`
	Budget       connector.BudgetSpec   `json:"budget"`
	ReadMode     string                 `json:"read_mode"`
	Schedule     string                 `json:"schedule"`
	QuietHours   []QuietWindow          `json:"quiet_hours"`
	Alert        *Alert                 `json:"alert,omitempty"`
	Check        *connector.CheckReport `json:"check,omitempty"`
	CheckOK      *bool                  `json:"check_ok,omitempty"`
	CheckedAt    *time.Time             `json:"checked_at,omitempty"`
	DiscoveredAt *time.Time             `json:"discovered_at,omitempty" doc:"Last complete listing"`
	ChangesAt    *time.Time             `json:"changes_at,omitempty" doc:"The provider's feed of changes was read up to this time; only for sources that have one"`
	ContentAt    *time.Time             `json:"content_at,omitempty" doc:"Last content inspection"`
	AccessAt     *time.Time             `json:"access_at,omitempty" doc:"Last permission collection"`
	ActiveScan   *Scan                  `json:"active_scan,omitempty"`
	Counts       *ObjectCounts          `json:"counts,omitempty"`
	Version      int                    `json:"version"`
	CreatedAt    time.Time              `json:"created_at"`
	UpdatedAt    time.Time              `json:"updated_at"`
}

// SecretState says whether a secret is set and where it lives.
type SecretState struct {
	Key       string    `json:"key"`
	Storage   string    `json:"storage" enum:"sealed,reference"`
	Reference string    `json:"reference,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

// QuietWindow is a daily time during which scheduled scans do not start.
type QuietWindow struct {
	Days     []int  `json:"days" doc:"0 is Sunday"`
	Start    string `json:"start" pattern:"^([01][0-9]|2[0-3]):[0-5][0-9]$"`
	End      string `json:"end" pattern:"^([01][0-9]|2[0-3]):[0-5][0-9]$"`
	TimeZone string `json:"time_zone"`
}

// ObjectCounts summarises coverage of a source.
type ObjectCounts struct {
	Objects     int64            `json:"objects"`
	Content     map[string]int64 `json:"content" doc:"Objects with content by inspection state"`
	Tiers       map[string]int64 `json:"tiers" doc:"Objects by most sensitive finding"`
	Missing     int64            `json:"missing"`
	Stale       int64            `json:"stale" doc:"Inspected before the object last changed or by an older classifier"`
	Unstewarded int64            `json:"unowned" doc:"Restricted objects without an accepted owner"`
}

// Input is a create or update request.
type Input struct {
	Kind        string               `json:"kind"`
	Name        string               `json:"name"`
	Description string               `json:"description"`
	SiteID      string               `json:"site_id"`
	Environment string               `json:"environment"`
	Settings    map[string]string    `json:"settings"`
	Secrets     map[string]string    `json:"secrets"` // plain value, or env:DATACTL_SECRET_NAME or file:/path to keep it outside datactl
	Scope       connector.Scope      `json:"scope"`
	Budget      connector.BudgetSpec `json:"budget"`
	ReadMode    string               `json:"read_mode"`
	Schedule    string               `json:"schedule"`
	QuietHours  []QuietWindow        `json:"quiet_hours"`
	Version     int                  `json:"version"`
}

func (in *Input) normalise() error {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 200 || strings.ContainsAny(in.Name, "\x00\r\n") {
		return fmt.Errorf("%w: name must have 1 to 200 characters on one line", ErrInvalid)
	}
	if in.Environment == "" {
		in.Environment = "unknown"
	}
	if in.ReadMode == "" {
		in.ReadMode = "sample"
	}
	if in.Schedule == "" {
		in.Schedule = "daily"
	}
	if in.Settings == nil {
		in.Settings = map[string]string{}
	}
	if in.QuietHours == nil {
		in.QuietHours = []QuietWindow{}
	}
	for _, q := range in.QuietHours {
		if _, err := time.LoadLocation(q.TimeZone); err != nil || q.TimeZone == "Local" || q.TimeZone == "" {
			return fmt.Errorf("%w: unknown time zone %q in quiet hours", ErrInvalid, q.TimeZone)
		}
		for _, d := range q.Days {
			if d < 0 || d > 6 {
				return fmt.Errorf("%w: quiet hour days are 0 (Sunday) to 6", ErrInvalid)
			}
		}
	}
	if in.Budget.MaxConcurrency < 0 || in.Budget.MaxConcurrency > 64 || in.Budget.RequestsPerSecond < 0 || in.Budget.BytesPerSecond < 0 {
		return fmt.Errorf("%w: budget values must be positive and concurrency at most 64", ErrInvalid)
	}
	return nil
}

// validate checks settings against the connector descriptor and proves that
// the declared endpoints are resolvable from them.
func validate(in *Input) (connector.Descriptor, error) {
	c, ok := connector.Lookup(in.Kind)
	if !ok {
		return connector.Descriptor{}, fmt.Errorf("%w: no connector of kind %q", ErrInvalid, in.Kind)
	}
	d := c.Descriptor()
	for _, set := range d.Settings {
		v := in.Settings[set.Key]
		if set.Secret {
			if v != "" {
				return d, fmt.Errorf("%w: %s is a secret; send it in secrets", ErrInvalid, set.Key)
			}
			continue
		}
		if set.Required && strings.TrimSpace(v) == "" && set.Default == "" {
			return d, fmt.Errorf("%w: %s is required", ErrInvalid, set.Title)
		}
		if v != "" && len(set.Options) > 0 && !slices.Contains(set.Options, v) {
			return d, fmt.Errorf("%w: %s must be one of %s", ErrInvalid, set.Title, strings.Join(set.Options, ", "))
		}
	}
	for k := range in.Settings {
		if !slices.ContainsFunc(d.Settings, func(s connector.Setting) bool { return s.Key == k }) {
			return d, fmt.Errorf("%w: %s has no setting %q", ErrInvalid, d.Title, k)
		}
	}
	for k, v := range in.Secrets {
		if !slices.ContainsFunc(d.Settings, func(s connector.Setting) bool { return s.Key == k && s.Secret }) {
			return d, fmt.Errorf("%w: %s has no secret %q", ErrInvalid, d.Title, k)
		}
		if (strings.HasPrefix(v, "env:") || strings.HasPrefix(v, "file:")) && !secretref.Valid(v) {
			return d, fmt.Errorf("%w: the reference for %s is not valid", ErrInvalid, k)
		}
	}
	if _, err := c.Endpoints(connector.Config{Settings: in.Settings}); err != nil {
		return d, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return d, nil
}

// references checks the secrets that are named instead of given. The operator
// of the host keeps them for datactl, so only an administrator of the
// organisation can use one, and only from the places set aside.
// Where workers read the source, their operator keeps the secrets, and each of
// their hosts checks the place itself.
func (s *Service) references(ctx context.Context, tx db.Tx, p *authn.Principal, by reads, secrets map[string]string) error {
	place, err := s.Secrets.ForTenant(ctx, tx)
	if err != nil {
		return err
	}
	for key, v := range secrets {
		if !secretref.Valid(v) {
			continue
		}
		if !p.Access.Can(authz.SettingsManage) {
			return fmt.Errorf("%w: only an administrator can name a secret that is kept on the host; type the %s instead", authn.ErrForbidden, key)
		}
		if by.away {
			continue
		}
		if err := place.Check(v); err != nil {
			return fmt.Errorf("%w: %s: %w", ErrInvalid, key, err)
		}
	}
	return nil
}

// reads says who reads the sources of a site.
type reads struct {
	site   ids.UUID
	away   bool // workers of the site, not this server
	opaque bool // and they keep names there
}

func readsOf(ctx context.Context, tx db.Tx, site string) (r reads, err error) {
	if site == "" {
		return r, nil
	}
	if r.site, err = ids.Parse("sit", site); err != nil {
		return r, err
	}
	err = tx.QueryRow(ctx, "SELECT read_by = 'workers', detail = 'opaque_names' FROM sites WHERE id = $1", r.site.String()).Scan(&r.away, &r.opaque)
	if db.IsNoRows(err) {
		return r, fmt.Errorf("%w: the site does not exist", ErrInvalid)
	}
	return r, err
}

// same reports whether the same machines read the sources of both.
func (r reads) same(o reads) bool { return r.away == o.away && (!r.away || r.site == o.site) }

// takes refuses a kind of source whose permissions cannot be told without its
// names at a site that keeps names.
func (r reads) takes(c connector.Connector) error {
	if d := c.Descriptor(); r.opaque && !reader.Sealable[d.Kind] {
		return fmt.Errorf("%w: names stay at this site, and who can reach data in %s cannot be told without them; choose another site", ErrInvalid, d.Title)
	}
	return nil
}

// lent checks what the settings use of the host. Only an administrator of the
// organisation can let a source sign in with a file of the host or as the host
// itself, or send either to another address than before.
func (s *Service) lent(ctx context.Context, tx db.Tx, p *authn.Principal, c connector.Connector, by reads, old, now map[string]string) error {
	d := c.Descriptor()
	uses := d.HostUses(now)
	if len(uses) == 0 {
		return nil
	}
	place, err := s.Secrets.ForTenant(ctx, tx)
	if err != nil {
		return err
	}
	if !by.away { // a worker asks the operator of its own host
		if err := reader.Lent(place, d, now); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalid, err)
		}
	}
	var before []connector.HostUse
	if old != nil {
		if _, elsewhere := moved(c, old, now); !elsewhere {
			before = d.HostUses(old)
		}
	}
	for _, u := range uses {
		signsIn := u.Kind == connector.HostCredential || u.Kind == connector.HostIdentity
		if signsIn && !slices.Contains(before, u) && !p.Access.Can(authz.SettingsManage) {
			return fmt.Errorf("%w: only an administrator can let a source sign in with what the server holds (%s)", authn.ErrForbidden, u.Title)
		}
	}
	return nil
}

// moved tells which setting would show the stored credentials to another
// server, or to the same one with less protection.
func moved(c connector.Connector, old, now map[string]string) (string, bool) {
	before, err1 := c.Endpoints(connector.Config{Settings: old})
	after, err2 := c.Endpoints(connector.Config{Settings: now})
	if err1 != nil || err2 != nil {
		return "the address", true
	}
	for _, r := range after {
		if !slices.ContainsFunc(before, func(o netx.Rule) bool { return o.Host == r.Host && o.Port == r.Port }) {
			return "the address", true
		}
	}
	d := c.Descriptor()
	for _, set := range d.Settings {
		if set.Binds && (connector.Config{Settings: old}).Setting(d, set.Key) != (connector.Config{Settings: now}).Setting(d, set.Key) {
			return "the setting " + set.Title, true
		}
	}
	return "", false
}

// Create stores a new source as a draft.
func (s *Service) Create(ctx context.Context, p *authn.Principal, in Input) (*Source, error) {
	if err := in.normalise(); err != nil {
		return nil, err
	}
	d, err := validate(&in)
	if err != nil {
		return nil, err
	}
	var site ids.UUID
	if in.SiteID != "" {
		if site, err = ids.Parse("sit", in.SiteID); err != nil {
			return nil, err
		}
	}
	if !p.Access.Can(authz.SourcesManage) && !p.Access.CanOn(authz.SourcesManage, ids.Nil, site) {
		return nil, fmt.Errorf("%w: your role covers only some sites; choose one of them", ErrInvalid)
	}
	id := ids.New()
	var out *Source
	err = s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		by, err := readsOf(ctx, tx, in.SiteID)
		if err != nil {
			return err
		}
		if err := s.references(ctx, tx, p, by, in.Secrets); err != nil {
			return err
		}
		c, _ := connector.Lookup(in.Kind)
		if err := by.takes(c); err != nil {
			return err
		}
		if err := s.lent(ctx, tx, p, c, by, nil, in.Settings); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO sources (tenant_id, id, kind, name, description, site_id, environment, settings, scope, budget, read_mode, schedule, quiet_hours, created_by)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`, p.Tenant.String(), id.String(), in.Kind, in.Name, in.Description, nilText(site), in.Environment,
			mustJSON(in.Settings), mustJSON(in.Scope), mustJSON(in.Budget), in.ReadMode, in.Schedule, mustJSON(in.QuietHours), p.ID.String()); err != nil {
			if c, dup := db.IsUnique(err); dup && strings.Contains(c, "name") {
				return fmt.Errorf("%w: a source named %q already exists", ErrConflict, in.Name)
			}
			return err
		}
		if err := s.putSecrets(ctx, tx, p.Tenant, id, in.Secrets); err != nil {
			return err
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "source.create", Outcome: audit.Success,
			Target: audit.Target{Type: "source", ID: ids.Format("src", id)}, Detail: map[string]any{"kind": d.Kind, "name": in.Name, "read_mode": in.ReadMode, "environment": in.Environment}}); err != nil {
			return err
		}
		out, err = s.get(ctx, tx, id, false)
		return err
	})
	return out, err
}

func (s *Service) putSecrets(ctx context.Context, tx db.Tx, tenant, source ids.UUID, secrets map[string]string) error {
	if len(secrets) == 0 {
		return nil
	}
	k, err := s.Keys.Data(ctx, tx, tenant, keys.Secrets)
	if err != nil {
		return err
	}
	for key, v := range secrets {
		if v == "" {
			if _, err := tx.Exec(ctx, "DELETE FROM source_secrets WHERE source_id = $1 AND key = $2", source.String(), key); err != nil {
				return err
			}
			continue
		}
		var sealed []byte
		var ref *string
		if secretref.Valid(v) {
			ref = &v
		} else if sealed, err = k.Seal([]byte(v), scan.SecretBinding(source, key)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO source_secrets (tenant_id, source_id, key, sealed, reference) VALUES ($1,$2,$3,$4,$5)
			ON CONFLICT (tenant_id, source_id, key) DO UPDATE SET sealed = EXCLUDED.sealed, reference = EXCLUDED.reference, updated_at = now()`,
			tenant.String(), source.String(), key, sealed, ref); err != nil {
			return err
		}
	}
	return nil
}

// Update replaces the configuration of a source. A secret that is not
// mentioned stays as it is; an empty value removes it.
func (s *Service) Update(ctx context.Context, p *authn.Principal, id ids.UUID, in Input) (*Source, error) {
	if err := in.normalise(); err != nil {
		return nil, err
	}
	var out *Source
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		cur, err := s.scoped(ctx, tx, p, id, authz.SourcesManage)
		if err != nil {
			return err
		}
		if cur.Status == "retired" {
			return fmt.Errorf("%w: the source is retired", ErrConflict)
		}
		if in.Kind != "" && in.Kind != cur.Kind {
			return fmt.Errorf("%w: the kind of a source cannot change; add a new source", ErrInvalid)
		}
		in.Kind = cur.Kind
		if _, err := validate(&in); err != nil {
			return err
		}
		if in.Version != cur.Version {
			return ErrVersion
		}
		was, err := readsOf(ctx, tx, cur.SiteID)
		if err != nil {
			return err
		}
		by, err := readsOf(ctx, tx, in.SiteID)
		if err != nil {
			return err
		}
		if in.SiteID != cur.SiteID && !p.Access.Can(authz.SourcesManage) && !p.Access.CanOn(authz.SourcesManage, ids.Nil, by.site) {
			return fmt.Errorf("%w: your role does not cover the other site", ErrInvalid)
		}
		if was.opaque != by.opaque && cur.DiscoveredAt != nil {
			return fmt.Errorf("%w: names stay at one of the two sites, so every object would come back as another one; add the source again at the other site", ErrConflict)
		}
		if err := s.references(ctx, tx, p, by, in.Secrets); err != nil {
			return err
		}
		c, _ := connector.Lookup(cur.Kind)
		if err := by.takes(c); err != nil {
			return err
		}
		if err := s.lent(ctx, tx, p, c, by, cur.Settings, in.Settings); err != nil {
			return err
		}
		what, yes := moved(c, cur.Settings, in.Settings)
		if !was.same(by) {
			what, yes = "who reads the source", true
		}
		if yes {
			for _, st := range cur.Secrets {
				if _, given := in.Secrets[st.Key]; !given {
					return fmt.Errorf("%w: %s changed, so enter %s again; a stored credential is never sent to a place it was not given for", ErrCredential, what, st.Key)
				}
			}
		}
		// A new identity or address means the old check no longer proves
		// anything, and a different scope means the old listing is not complete:
		// a feed of changes would never mention what was left out before.
		tag, err := tx.Exec(ctx, `UPDATE sources SET name = $1, description = $2, environment = $3, settings = $4, scope = $5, budget = $6, read_mode = $7, schedule = $8, quiet_hours = $9,
			check_report = CASE WHEN settings = $4::jsonb AND $13 THEN check_report END, check_ok = CASE WHEN settings = $4::jsonb AND $13 THEN check_ok END, site_id = $12,
			delta_cursor = CASE WHEN settings = $4::jsonb AND scope = $5::jsonb THEN delta_cursor ELSE '' END,
			version = version + 1, updated_at = now() WHERE id = $10 AND version = $11`,
			in.Name, in.Description, in.Environment, mustJSON(in.Settings), mustJSON(in.Scope), mustJSON(in.Budget), in.ReadMode, in.Schedule, mustJSON(in.QuietHours), id.String(), in.Version, nilText(by.site), was.same(by))
		if err != nil {
			if _, dup := db.IsUnique(err); dup {
				return fmt.Errorf("%w: a source named %q already exists", ErrConflict, in.Name)
			}
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrVersion
		}
		if err := s.putSecrets(ctx, tx, p.Tenant, id, in.Secrets); err != nil {
			return err
		}
		var changed []string
		for k := range in.Secrets {
			changed = append(changed, k)
		}
		slices.Sort(changed)
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "source.update", Outcome: audit.Success,
			Target: audit.Target{Type: "source", ID: ids.Format("src", id)}, Detail: map[string]any{"version": in.Version + 1, "secrets_changed": changed, "read_mode": in.ReadMode, "site": in.SiteID}}); err != nil {
			return err
		}
		out, err = s.get(ctx, tx, id, false)
		return err
	})
	return out, err
}

// SetStatus activates, pauses or retires a source. Retiring stops scans,
// deletes its credentials and keeps its history.
func (s *Service) SetStatus(ctx context.Context, p *authn.Principal, id ids.UUID, status, reason string) (*Source, error) {
	var out *Source
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		cur, err := s.scoped(ctx, tx, p, id, authz.SourcesManage)
		if err != nil {
			return err
		}
		if cur.Status == "retired" {
			return fmt.Errorf("%w: a retired source stays retired; add it again to scan it", ErrConflict)
		}
		if status == "active" && (cur.CheckOK == nil || !*cur.CheckOK) {
			return fmt.Errorf("%w: run a successful check before activating the source", ErrConflict)
		}
		if _, err := tx.Exec(ctx, "UPDATE sources SET status = $1, updated_at = now(), retired_at = CASE WHEN $1 = 'retired' THEN now() END WHERE id = $2", status, id.String()); err != nil {
			return err
		}
		if status != "active" {
			if _, err := tx.Exec(ctx, "UPDATE scans SET status = 'cancelled', finished_at = now(), error_code = 'source_'||$1 WHERE source_id = $2 AND status IN ('queued','running')", status, id.String()); err != nil {
				return err
			}
		}
		if status == "retired" {
			if _, err := tx.Exec(ctx, "DELETE FROM source_secrets WHERE source_id = $1", id.String()); err != nil {
				return err
			}
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "source.status", Outcome: audit.Success, Reason: clip(reason, 200),
			Target: audit.Target{Type: "source", ID: ids.Format("src", id)}, Detail: map[string]any{"from": cur.Status, "to": status}}); err != nil {
			return err
		}
		out, err = s.get(ctx, tx, id, true)
		return err
	})
	return out, err
}

// scoped loads a source when the caller has the permission on it.
func (s *Service) scoped(ctx context.Context, tx db.Tx, p *authn.Principal, id ids.UUID, perm authz.Permission) (*Source, error) {
	src, err := s.get(ctx, tx, id, false)
	if err != nil {
		return nil, err
	}
	var site ids.UUID
	if src.SiteID != "" {
		if site, err = ids.Parse("sit", src.SiteID); err != nil {
			return nil, err
		}
	}
	if !p.Access.CanOn(perm, id, site) {
		return nil, ErrNotFound
	}
	return src, nil
}

// Get returns one source with coverage counts.
func (s *Service) Get(ctx context.Context, p *authn.Principal, id ids.UUID) (*Source, error) {
	var out *Source
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
		if _, err = s.scoped(ctx, tx, p, id, authz.SourcesRead); err != nil {
			return err
		}
		out, err = s.get(ctx, tx, id, true)
		return err
	})
	return out, err
}

const sourceColumns = `s.id::text, s.kind, s.name, s.description, COALESCE(s.site_id::text,''), s.environment, s.status, s.settings, s.scope, s.budget, s.read_mode, s.schedule, s.quiet_hours,
	s.alert, s.alert_detail, s.check_report, s.check_ok, s.checked_at, s.discovered_at, s.changes_at, s.content_at, s.access_at, s.version, s.created_at, s.updated_at`

func scanSource(row interface{ Scan(...any) error }) (*Source, error) {
	var o Source
	var id, site, alert, detail string
	var settings, scope, budget, quiet, check []byte
	if err := row.Scan(&id, &o.Kind, &o.Name, &o.Description, &site, &o.Environment, &o.Status, &settings, &scope, &budget, &o.ReadMode, &o.Schedule, &quiet,
		&alert, &detail, &check, &o.CheckOK, &o.CheckedAt, &o.DiscoveredAt, &o.ChangesAt, &o.ContentAt, &o.AccessAt, &o.Version, &o.CreatedAt, &o.UpdatedAt); err != nil {
		return nil, err
	}
	u, err := ids.ParseUUID(id)
	if err != nil {
		return nil, err
	}
	o.ID = ids.Format("src", u)
	if site != "" {
		if u, err = ids.ParseUUID(site); err != nil {
			return nil, err
		}
		o.SiteID = ids.Format("sit", u)
	}
	for _, d := range []struct {
		raw []byte
		out any
	}{{settings, &o.Settings}, {scope, &o.Scope}, {budget, &o.Budget}, {quiet, &o.QuietHours}} {
		if err := json.Unmarshal(d.raw, d.out); err != nil {
			return nil, err
		}
	}
	if len(check) > 0 {
		if err := json.Unmarshal(check, &o.Check); err != nil {
			return nil, err
		}
	}
	if alert != "" {
		o.Alert = &Alert{Code: alert, Detail: detail}
	}
	o.Secrets = []SecretState{}
	return &o, nil
}

func (s *Service) get(ctx context.Context, tx db.Tx, id ids.UUID, detail bool) (*Source, error) {
	src, err := scanSource(tx.QueryRow(ctx, "SELECT "+sourceColumns+" FROM sources s WHERE s.id = $1", id.String()))
	if db.IsNoRows(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, "SELECT key, sealed IS NOT NULL, COALESCE(reference,''), updated_at FROM source_secrets WHERE source_id = $1 ORDER BY key", id.String())
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var st SecretState
		var sealed bool
		if err := rows.Scan(&st.Key, &sealed, &st.Reference, &st.UpdatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		st.Storage = "reference"
		if sealed {
			st.Storage = "sealed"
		}
		src.Secrets = append(src.Secrets, st)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if !detail {
		return src, nil
	}
	counts, err := countObjects(ctx, tx, []string{id.String()})
	if err != nil {
		return nil, err
	}
	src.Counts = counts[id.String()]
	scans, err := listScans(ctx, tx, id, "", 1, "AND status IN ('queued','running')")
	if err != nil {
		return nil, err
	}
	if len(scans) == 1 {
		src.ActiveScan = &scans[0]
	}
	return src, nil
}

func countObjects(ctx context.Context, tx db.Tx, sources []string) (map[string]*ObjectCounts, error) {
	out := map[string]*ObjectCounts{}
	for _, s := range sources {
		out[s] = &ObjectCounts{Content: map[string]int64{}, Tiers: map[string]int64{}}
	}
	rows, err := tx.Query(ctx, `
		SELECT o.source_id::text, o.content_state, o.max_tier, o.missing_since IS NOT NULL,
		       COALESCE(o.content_at IS NOT NULL AND (o.content_revision <> o.revision OR o.source_modified > o.content_at), false),
		       o.max_tier = 'restricted' AND `+inventory.Unowned("o")+`,
		       count(*)
		FROM objects o WHERE o.source_id = ANY($1::uuid[]) AND o.removed_at IS NULL GROUP BY 1,2,3,4,5,6`, sources)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var src, content, tier string
		var missing, stale, unowned bool
		var n int64
		if err := rows.Scan(&src, &content, &tier, &missing, &stale, &unowned, &n); err != nil {
			return nil, err
		}
		c := out[src]
		c.Objects += n
		if content != "not_applicable" {
			c.Content[content] += n
		}
		if tier != "" {
			c.Tiers[tier] += n
		}
		if missing {
			c.Missing += n
		}
		if stale {
			c.Stale += n
		}
		if unowned {
			c.Unstewarded += n
		}
	}
	return out, rows.Err()
}

// ListFilter selects sources.
type ListFilter struct {
	Query  string
	Kind   string
	Status string
	After  ids.UUID
	Limit  int
}

// List returns sources the caller may see, newest first.
func (s *Service) List(ctx context.Context, p *authn.Principal, f ListFilter) ([]Source, error) {
	all, srcs, sites := p.Access.Filter(authz.SourcesRead)
	var out []Source
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+sourceColumns+` FROM sources s
			WHERE ($1 OR s.id = ANY($2::uuid[]) OR s.site_id = ANY($3::uuid[]))
			  AND ($4 = '' OR lower(s.name) LIKE '%' || lower($4) || '%') AND ($5 = '' OR s.kind = $5) AND ($6 = '' OR s.status = $6) AND ($6 <> '' OR s.status <> 'retired')
			  AND ($7::uuid IS NULL OR s.id < $7) ORDER BY s.id DESC LIMIT $8`, all, srcs, sites, escapeLike(f.Query), f.Kind, f.Status, nilText(f.After), f.Limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		var raw []string
		for rows.Next() {
			src, err := scanSource(rows)
			if err != nil {
				return err
			}
			u, err := ids.Parse("src", src.ID)
			if err != nil {
				return err
			}
			raw = append(raw, u.String())
			out = append(out, *src)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		counts, err := countObjects(ctx, tx, raw)
		if err != nil {
			return err
		}
		for i := range out {
			out[i].Counts = counts[raw[i]]
		}
		return nil
	})
	return out, err
}

// CheckResult is the outcome of a preflight check.
type CheckResult struct {
	OK          bool                   `json:"ok" doc:"The connection works and a test read succeeded"`
	Limited     bool                   `json:"limited" doc:"Something in the source cannot be read; the report names it under missing"`
	Report      *connector.CheckReport `json:"report,omitempty"`
	Estimate    *connector.Estimate    `json:"estimate,omitempty"`
	Error       *Alert                 `json:"error,omitempty"`
	Permissions []connector.Permission `json:"permissions" doc:"Least privileges this connector needs, with the exact grants"`
	DataFlow    DataFlow               `json:"data_flow"`
}

// DataFlow states what a scan reads and what leaves the source.
type DataFlow struct {
	Reads    []string `json:"reads"`
	Keeps    []string `json:"keeps"`
	Never    []string `json:"never"`
	Location string   `json:"location"`
}

func dataFlow(mode string, d connector.Descriptor) DataFlow {
	f := DataFlow{
		Keeps:    []string{"object names, sizes, revisions and permissions", "data classes with counts, confidence and safe explanations", "a keyed fingerprint of each fully read file for duplicate detection"},
		Never:    []string{"matched values", "file or row content", "credentials"},
		Location: "The worker reads and classifies the content on its own host. Only the items under keeps are sent to the datactl server.",
	}
	switch mode {
	case "metadata":
		f.Reads = []string{"catalog metadata and permissions only; no content"}
	case "full":
		f.Reads = []string{"catalog metadata and permissions", "every row and file in scope"}
	default:
		f.Reads = []string{"catalog metadata and permissions", "a sample of up to 1,000 rows per table and 8 MiB per file"}
	}
	if !d.Supports("sample") && !d.Supports("full_read") {
		f.Reads = f.Reads[:1]
	}
	return f
}

// Check connects with the stored configuration and records the result. It does
// not change the source system.
func (s *Service) Check(ctx context.Context, p *authn.Principal, id ids.UUID) (*CheckResult, error) {
	var src scan.Source
	var mode string
	if err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		cur, err := s.scoped(ctx, tx, p, id, authz.SourcesManage)
		if err != nil {
			return err
		}
		mode = cur.ReadMode
		src.ID = id
		return scan.LoadSource(ctx, tx, &src)
	}); err != nil {
		return nil, err
	}
	c, ok := connector.Lookup(src.Kind)
	if !ok {
		return nil, fmt.Errorf("%w: no connector of kind %q", ErrInvalid, src.Kind)
	}
	d := c.Descriptor()
	res := &CheckResult{Permissions: d.Permissions, DataFlow: dataFlow(mode, d)}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	report, est, err := s.probe(ctx, p.Tenant, src)
	if err != nil {
		var coded *jobs.Coded
		code, text := "source_error", err.Error()
		if errors.As(err, &coded) {
			code, text = coded.Code, coded.Text
		}
		res.Error = &Alert{Code: code, Detail: clip(text, 300)}
	} else {
		res.Report, res.Estimate = report, est
		res.OK = report.Reachable && report.ReadProof != ""
		res.Limited = res.OK && len(report.Missing) > 0
	}
	err = s.DB.InTenant(context.WithoutCancel(ctx), p.Tenant, func(ctx context.Context, tx db.Tx) error {
		var doc []byte
		if res.Report != nil {
			doc = mustJSON(res.Report)
		}
		if _, err := tx.Exec(ctx, "UPDATE sources SET check_report = $1, check_ok = $2, checked_at = $3 WHERE id = $4", doc, res.OK, s.now(), id.String()); err != nil {
			return err
		}
		outcome := audit.Success
		reason := ""
		if !res.OK {
			outcome = audit.Failed
			if res.Error != nil {
				reason = res.Error.Code
			} else {
				reason = "missing_privileges"
			}
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "source.check", Outcome: outcome, Reason: reason, Target: audit.Target{Type: "source", ID: ids.Format("src", id)}})
	})
	return res, err
}

func (s *Service) probe(ctx context.Context, tenant ids.UUID, src scan.Source) (*connector.CheckReport, *connector.Estimate, error) {
	sess, err := s.Exec.Connect(ctx, tenant, src)
	if err != nil {
		return nil, nil, err
	}
	defer sess.Close()
	rep, err := sess.Check(ctx)
	if err != nil {
		return nil, nil, err
	}
	est, err := sess.Estimate(ctx, src.Scope)
	if err != nil {
		return &rep, nil, nil
	}
	return &rep, &est, nil
}

// ConfirmRemoval accepts a mass disappearance that a person verified.
func (s *Service) ConfirmRemoval(ctx context.Context, p *authn.Principal, id ids.UUID, reason string) (int64, error) {
	var n int64
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		cur, err := s.scoped(ctx, tx, p, id, authz.SourcesManage)
		if err != nil {
			return err
		}
		if cur.Alert == nil || cur.Alert.Code != "mass_disappearance" || cur.DiscoveredAt == nil {
			return fmt.Errorf("%w: this source has no removal to confirm", ErrConflict)
		}
		if n, err = inventory.ConfirmRemoval(ctx, tx, id, *cur.DiscoveredAt); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE sources SET alert = '', alert_detail = '' WHERE id = $1", id.String()); err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "source.confirm_removal", Outcome: audit.Success, Reason: clip(reason, 200),
			Target: audit.Target{Type: "source", ID: ids.Format("src", id)}, Detail: map[string]any{"objects": n}})
	})
	return n, err
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic("sources: " + err.Error()) // only plain structs and maps reach this
	}
	return b
}

func nilText(u ids.UUID) *string {
	if u.IsNil() {
		return nil
	}
	t := u.String()
	return &t
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}
