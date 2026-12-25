package notify

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/keys"
	"github.com/ctlplne/datactl/internal/secretref"
)

// Kinds of channels.
const (
	KindSMTP      = "smtp"
	KindWebhook   = "webhook"
	KindSlack     = "slack"
	KindTeams     = "teams"
	KindPagerDuty = "pagerduty"
)

// DefaultPagerDutyEndpoint is the Events API v2 address. A channel can name
// another one, for example a stand-in in a lab.
const DefaultPagerDutyEndpoint = "https://events.pagerduty.com/v2/enqueue"

// Settings are the parts of a channel that are not secret. Which ones apply
// depends on the kind.
type Settings struct {
	Host           string   `json:"host,omitempty" maxLength:"253" doc:"smtp: the mail server"`
	Port           int      `json:"port,omitempty" minimum:"0" maximum:"65535" doc:"smtp: 465 for tls, 587 for starttls, 25 for none when zero"`
	Security       string   `json:"security,omitempty" enum:"tls,starttls,none," doc:"smtp: tls is implicit TLS, starttls is required, none needs allow_cleartext"`
	Username       string   `json:"username,omitempty" maxLength:"256" doc:"smtp: the account; its password is a secret"`
	From           string   `json:"from,omitempty" maxLength:"254" doc:"smtp: the sender address"`
	FromName       string   `json:"from_name,omitempty" maxLength:"100"`
	To             []string `json:"to,omitempty" maxItems:"20" doc:"smtp, shared channel: the addresses of the team"`
	Hello          string   `json:"hello,omitempty" maxLength:"253" doc:"smtp: the name datactl gives in EHLO"`
	CAPEM          string   `json:"ca_pem,omitempty" maxLength:"65536" doc:"A certificate authority to trust instead of the system's"`
	URL            string   `json:"url,omitempty" maxLength:"2000" doc:"webhook: the address; pagerduty: the Events API address"`
	AllowPrivate   bool     `json:"allow_private,omitempty" doc:"Allow a destination that resolves to a loopback, private or link-local address"`
	AllowCleartext bool     `json:"allow_cleartext,omitempty" doc:"Allow http or an unencrypted mail connection. Never with a password"`
}

// SecretState says whether a secret is set and where it lives.
type SecretState struct {
	Key       string    `json:"key"`
	Set       bool      `json:"set"`
	Reference string    `json:"reference,omitempty" doc:"env:DATACTL_SECRET_NAME or file:/path when the secret is kept outside datactl"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Channel is a place that messages can be sent to.
type Channel struct {
	ID                  string        `json:"id"`
	Kind                string        `json:"kind" enum:"smtp,webhook,slack,teams,pagerduty"`
	Name                string        `json:"name"`
	Scope               string        `json:"scope" enum:"personal,shared" doc:"personal: addresses belong to people. shared: a team room, which never counts as having told a person"`
	Enabled             bool          `json:"enabled"`
	Settings            Settings      `json:"settings"`
	Target              string        `json:"target" doc:"Host and port that datactl connects to"`
	Secrets             []SecretState `json:"secrets"`
	Status              string        `json:"status" enum:"untested,ok,degraded,failing,disabled"`
	ConsecutiveFailures int           `json:"consecutive_failures"`
	LastSuccessAt       *time.Time    `json:"last_success_at,omitempty"`
	LastFailureAt       *time.Time    `json:"last_failure_at,omitempty"`
	LastErrorCode       string        `json:"last_error_code,omitempty"`
	LastError           string        `json:"last_error,omitempty"`
	PreviousSecretUntil *time.Time    `json:"previous_secret_until,omitempty" doc:"The signing secret before the last rotation still works until then"`
	Version             int           `json:"version"`
	CreatedAt           time.Time     `json:"created_at"`
	UpdatedAt           time.Time     `json:"updated_at"`
}

const channelColumns = `id::text, kind, name, scope, enabled, settings, target, version, previous_until, consecutive_failures, last_success_at, last_failure_at, last_error_code, last_error, created_at, updated_at`

func scanChannel(r interface{ Scan(...any) error }) (Channel, error) {
	var c Channel
	var id string
	var settings []byte
	if err := r.Scan(&id, &c.Kind, &c.Name, &c.Scope, &c.Enabled, &settings, &c.Target, &c.Version, &c.PreviousSecretUntil, &c.ConsecutiveFailures, &c.LastSuccessAt, &c.LastFailureAt,
		&c.LastErrorCode, &c.LastError, &c.CreatedAt, &c.UpdatedAt); err != nil {
		return c, err
	}
	u, err := ids.ParseUUID(id)
	if err != nil {
		return c, err
	}
	c.ID = ids.Format("ntc", u)
	if err := json.Unmarshal(settings, &c.Settings); err != nil {
		return c, fmt.Errorf("channel settings: %w", err)
	}
	c.Secrets = []SecretState{}
	switch {
	case !c.Enabled:
		c.Status = "disabled"
	case c.ConsecutiveFailures >= 3:
		c.Status = "failing"
	case c.LastFailureAt != nil && (c.LastSuccessAt == nil || c.LastFailureAt.After(*c.LastSuccessAt)):
		c.Status = "degraded"
	case c.LastSuccessAt == nil:
		c.Status = "untested"
	default:
		c.Status = "ok"
	}
	return c, nil
}

func (s *Service) loadChannel(ctx context.Context, tx db.Tx, id ids.UUID) (Channel, error) {
	c, err := scanChannel(tx.QueryRow(ctx, "SELECT "+channelColumns+" FROM notify_channels WHERE id = $1 AND deleted_at IS NULL", id.String()))
	if db.IsNoRows(err) {
		return c, ErrNotFound
	}
	if err != nil {
		return c, err
	}
	return c, s.loadSecretStates(ctx, tx, id, &c)
}

func (s *Service) loadSecretStates(ctx context.Context, tx db.Tx, id ids.UUID, c *Channel) error {
	rows, err := tx.Query(ctx, "SELECT key, sealed IS NOT NULL, COALESCE(reference,''), updated_at FROM notify_channel_secrets WHERE channel_id = $1 ORDER BY key", id.String())
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var x SecretState
		var sealed bool
		if err := rows.Scan(&x.Key, &sealed, &x.Reference, &x.UpdatedAt); err != nil {
			return err
		}
		x.Set = true
		c.Secrets = append(c.Secrets, x)
	}
	return rows.Err()
}

func secretAAD(tenant, channel ids.UUID, key string) string {
	return "notify-secret/" + tenant.String() + "/" + channel.String() + "/" + key
}

// putSecret seals or references one secret. An empty value removes it.
func (s *Service) putSecret(ctx context.Context, tx db.Tx, tenant, channel ids.UUID, key, value string) error {
	if value == "" {
		_, err := tx.Exec(ctx, "DELETE FROM notify_channel_secrets WHERE channel_id = $1 AND key = $2", channel.String(), key)
		return err
	}
	var sealed []byte
	var ref *string
	if secretref.Valid(value) {
		ref = &value
	} else {
		k, err := s.Keys.Data(ctx, tx, tenant, keys.Secrets)
		if err != nil {
			return err
		}
		if sealed, err = k.Seal([]byte(value), secretAAD(tenant, channel, key)); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `INSERT INTO notify_channel_secrets (tenant_id, channel_id, key, sealed, reference) VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (tenant_id, channel_id, key) DO UPDATE SET sealed = EXCLUDED.sealed, reference = EXCLUDED.reference, updated_at = now()`,
		tenant.String(), channel.String(), key, sealed, ref)
	return err
}

// secret reads one secret value. The bool is false when it is not set.
func (s *Service) secret(ctx context.Context, tx db.Tx, tenant, channel ids.UUID, key string) (string, bool, error) {
	var sealed []byte
	var ref *string
	err := tx.QueryRow(ctx, "SELECT sealed, reference FROM notify_channel_secrets WHERE channel_id = $1 AND key = $2", channel.String(), key).Scan(&sealed, &ref)
	if db.IsNoRows(err) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if ref != nil {
		place, err := s.Secrets.ForTenant(ctx, tx)
		if err != nil {
			return "", false, err
		}
		v, err := place.Resolve(*ref)
		if err != nil {
			return "", false, fmt.Errorf("the %s of channel %s: %w", key, ids.Format("ntc", channel), err)
		}
		return v, true, nil
	}
	k, err := s.Keys.Data(ctx, tx, tenant, keys.Secrets)
	if err != nil {
		return "", false, err
	}
	b, err := k.Open(sealed, secretAAD(tenant, channel, key))
	if err != nil {
		return "", false, fmt.Errorf("the %s of channel %s cannot be opened", key, ids.Format("ntc", channel))
	}
	return string(b), true, nil
}

// requiredSecrets lists the secrets a kind cannot work without.
func requiredSecrets(kind string) []string {
	switch kind {
	case KindWebhook:
		return []string{"signing"}
	case KindSlack, KindTeams:
		return []string{"url"}
	case KindPagerDuty:
		return []string{"routing_key"}
	}
	return nil
}

func allowedSecrets(kind string) []string {
	if kind == KindSMTP {
		return []string{"password"}
	}
	return requiredSecrets(kind)
}

var addrBad = strings.NewReplacer("<", "\x00", ">", "\x00", "(", "\x00", ")", "\x00", ",", "\x00", ";", "\x00", ":", "\x00", "\\", "\x00", "\"", "\x00", "[", "\x00", "]", "\x00")

// validAddress accepts a plain ASCII mailbox. Anything that could carry a
// header, a second recipient or a display name is refused.
func validAddress(a string) (string, error) {
	a = strings.TrimSpace(a)
	local, domain, ok := strings.Cut(a, "@")
	if !ok || local == "" || domain == "" || strings.Contains(domain, "@") || len(a) > 254 || len(local) > 64 {
		return "", fmt.Errorf("%w: %q is not a mail address", ErrInvalid, truncate(a, 40))
	}
	for _, r := range a {
		if r <= ' ' || r >= 0x7f || addrBad.Replace(string(r)) != string(r) {
			return "", fmt.Errorf("%w: the mail address has characters that are not allowed; write it in plain ASCII", ErrInvalid)
		}
	}
	if !validHost(domain) || strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") || strings.Contains(local, "..") {
		return "", fmt.Errorf("%w: the mail address is malformed", ErrInvalid)
	}
	return local + "@" + strings.ToLower(domain), nil
}

// validHandle checks an address on a personal webhook, such as a phone number
// or the name of a device. Only its receiver knows what it means.
func validHandle(a string) (string, error) {
	a = strings.TrimSpace(a)
	if n := utf8.RuneCountInString(a); n < 3 || n > 200 || clean(a, false) != a {
		return "", fmt.Errorf("%w: the address needs 3 to 200 characters on one line", ErrInvalid)
	}
	return a, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return clean(s, false)
	}
	return clean(s[:n], false) + "…"
}

func validHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
		return true
	}
	for _, label := range strings.Split(strings.TrimSuffix(h, "."), ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

// parseURL checks an endpoint and returns its host and port.
func parseURL(raw string, allowCleartext bool) (string, int, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || clean(raw, false) != raw {
		return "", 0, fmt.Errorf("%w: the address is not a valid URL without credentials", ErrInvalid)
	}
	port := 443
	switch u.Scheme {
	case "https":
	case "http":
		if !allowCleartext {
			return "", 0, fmt.Errorf("%w: the address uses http; use https or allow cleartext for this channel explicitly", ErrInvalid)
		}
		port = 80
	default:
		return "", 0, fmt.Errorf("%w: the address must start with https://", ErrInvalid)
	}
	if p := u.Port(); p != "" {
		if port, err = strconv.Atoi(p); err != nil || port < 1 || port > 65535 {
			return "", 0, fmt.Errorf("%w: the port is not valid", ErrInvalid)
		}
	}
	if !validHost(u.Hostname()) {
		return "", 0, fmt.Errorf("%w: the host name is not valid", ErrInvalid)
	}
	return u.Hostname(), port, nil
}

// prepared is a validated channel configuration.
type prepared struct {
	settings Settings
	target   string
	secrets  map[string]string
}

// prepare validates settings and secrets for a kind and works out the
// destination. have lists the secrets that are already stored.
func prepare(kind, scope string, in Settings, secrets map[string]string, have []string, resolve func(string) (string, error)) (prepared, error) {
	p := prepared{settings: in, secrets: map[string]string{}}
	for k, v := range secrets {
		if !slices.Contains(allowedSecrets(kind), k) {
			return p, fmt.Errorf("%w: a %s channel has no secret %q", ErrInvalid, kind, k)
		}
		if strings.HasPrefix(v, "env:") || strings.HasPrefix(v, "file:") {
			if !secretref.Valid(v) {
				return p, fmt.Errorf("%w: %s is not a valid secret reference", ErrInvalid, k)
			}
		}
		if len(v) > 4096 || clean(v, false) != v {
			return p, fmt.Errorf("%w: the secret %s is not valid", ErrInvalid, k)
		}
		p.secrets[k] = v
	}
	hasSecret := func(k string) bool {
		v, given := secrets[k]
		return given && v != "" || !given && slices.Contains(have, k)
	}
	for _, k := range requiredSecrets(kind) {
		_, given := secrets[k]
		generated := kind == KindWebhook && k == "signing" && have == nil && !given // a new webhook channel gets a generated signing secret
		if !hasSecret(k) && !generated {
			return p, fmt.Errorf("%w: a %s channel needs the secret %s", ErrInvalid, kind, k)
		}
	}
	if in.CAPEM != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(in.CAPEM)) {
			return p, fmt.Errorf("%w: ca_pem holds no certificate", ErrInvalid)
		}
	}
	switch kind {
	case KindSMTP:
		if !validHost(in.Host) {
			return p, fmt.Errorf("%w: the mail server name is not valid", ErrInvalid)
		}
		if p.settings.Security == "" {
			p.settings.Security = "starttls"
		}
		if p.settings.Port == 0 {
			p.settings.Port = map[string]int{"tls": 465, "starttls": 587, "none": 25}[p.settings.Security]
		}
		if p.settings.Security == "none" {
			if !in.AllowCleartext {
				return p, fmt.Errorf("%w: an unencrypted mail connection needs allow_cleartext", ErrInvalid)
			}
			if in.Username != "" || hasSecret("password") {
				return p, fmt.Errorf("%w: a password is never sent over an unencrypted connection", ErrInvalid)
			}
		}
		if (in.Username == "") != !hasSecret("password") {
			return p, fmt.Errorf("%w: give both a username and a password, or neither", ErrInvalid)
		}
		if clean(in.Username, false) != in.Username || clean(in.FromName, false) != in.FromName || clean(in.Hello, false) != in.Hello {
			return p, fmt.Errorf("%w: names must not contain control characters", ErrInvalid)
		}
		if in.Hello != "" && !validHost(in.Hello) {
			return p, fmt.Errorf("%w: hello must be a host name", ErrInvalid)
		}
		var err error
		if p.settings.From, err = validAddress(in.From); err != nil {
			return p, err
		}
		p.settings.To = nil
		if scope == "shared" {
			if len(in.To) == 0 {
				return p, fmt.Errorf("%w: a shared mail channel needs at least one address", ErrInvalid)
			}
			for _, a := range in.To {
				v, err := validAddress(a)
				if err != nil {
					return p, err
				}
				if !slices.Contains(p.settings.To, v) {
					p.settings.To = append(p.settings.To, v)
				}
			}
		} else if len(in.To) > 0 {
			return p, fmt.Errorf("%w: a personal channel takes its addresses from people", ErrInvalid)
		}
		p.settings.URL = ""
		p.target = net.JoinHostPort(in.Host, strconv.Itoa(p.settings.Port))
	case KindWebhook:
		host, port, err := parseURL(in.URL, in.AllowCleartext)
		if err != nil {
			return p, err
		}
		p.target = net.JoinHostPort(host, strconv.Itoa(port))
	case KindPagerDuty:
		if p.settings.URL == "" {
			p.settings.URL = DefaultPagerDutyEndpoint
		}
		host, port, err := parseURL(p.settings.URL, in.AllowCleartext)
		if err != nil {
			return p, err
		}
		p.target = net.JoinHostPort(host, strconv.Itoa(port))
	case KindSlack, KindTeams:
		raw, given := secrets["url"]
		if !given || raw == "" {
			return p, nil // unchanged; the caller keeps the old target
		}
		if resolve != nil && secretref.Valid(raw) {
			var err error
			if raw, err = resolve(raw); err != nil {
				return p, fmt.Errorf("%w: %w", ErrInvalid, err)
			}
		}
		host, port, err := parseURL(raw, in.AllowCleartext)
		if err != nil {
			return p, err
		}
		p.target = net.JoinHostPort(host, strconv.Itoa(port))
		p.settings.URL = ""
	}
	return p, nil
}

// ChannelInput creates a channel.
type ChannelInput struct {
	Kind     string            `json:"kind" enum:"smtp,webhook,slack,teams,pagerduty"`
	Name     string            `json:"name" minLength:"1" maxLength:"120"`
	Scope    string            `json:"scope" enum:"personal,shared" doc:"Mail and webhook channels can be personal. A personal webhook gets the address of the person, for example a phone number for a text message gateway"`
	Settings Settings          `json:"settings"`
	Secrets  map[string]string `json:"secrets,omitempty" doc:"Secrets by name, as plain values or env:DATACTL_SECRET_NAME / file:/path references. smtp: password. webhook: signing (generated when left out). slack and teams: url. pagerduty: routing_key"`
}

// Created is the answer to creating a channel.
type Created struct {
	Channel         Channel `json:"channel"`
	GeneratedSecret string  `json:"generated_secret,omitempty" doc:"The signing secret that datactl made for a webhook. It is shown once"`
}

func normaliseName(n string) (string, error) {
	n = clean(n, false)
	if n == "" || len(n) > 120 {
		return "", fmt.Errorf("%w: the name needs 1 to 120 characters", ErrInvalid)
	}
	return n, nil
}

// references checks secrets that are named instead of given and returns how to
// read them. The operator of the host keeps them for datactl, so only an
// administrator of the organisation can use one.
func (s *Service) references(ctx context.Context, tx db.Tx, p *authn.Principal, secrets map[string]string) (func(string) (string, error), error) {
	place, err := s.Secrets.ForTenant(ctx, tx)
	if err != nil {
		return nil, err
	}
	for k, v := range secrets {
		if !secretref.Valid(v) {
			continue
		}
		if !p.Access.Can(authz.SettingsManage) {
			return nil, fmt.Errorf("%w: only an administrator can name a secret that is kept on the host; type the %s instead", authn.ErrForbidden, k)
		}
		if err := place.Check(v); err != nil {
			return nil, fmt.Errorf("%w: %s: %w", ErrInvalid, k, err)
		}
	}
	return place.Resolve, nil
}

// exposed tells which stored secret the new settings would send somewhere it
// was not given for. A signing secret never leaves, and the address of a chat
// channel is itself the secret.
func exposed(kind string, old Settings, oldTarget string, now prepared) string {
	key := map[string]string{KindSMTP: "password", KindPagerDuty: "routing_key"}[kind]
	if key == "" || now.target == oldTarget && now.settings.URL == old.URL && now.settings.Security == old.Security && now.settings.AllowCleartext == old.AllowCleartext && now.settings.CAPEM == old.CAPEM {
		return ""
	}
	return key
}

// CreateChannel adds a channel. It does not test it.
func (s *Service) CreateChannel(ctx context.Context, p *authn.Principal, in ChannelInput) (*Created, error) {
	name, err := normaliseName(in.Name)
	if err != nil {
		return nil, err
	}
	if !slices.Contains([]string{KindSMTP, KindWebhook, KindSlack, KindTeams, KindPagerDuty}, in.Kind) {
		return nil, fmt.Errorf("%w: unknown kind", ErrInvalid)
	}
	if in.Scope != "personal" && in.Scope != "shared" || in.Scope == "personal" && in.Kind != KindSMTP && in.Kind != KindWebhook {
		return nil, fmt.Errorf("%w: scope is personal or shared, and only mail and webhook channels can be personal", ErrInvalid)
	}
	var pre prepared
	if err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		resolve, err := s.references(ctx, tx, p, in.Secrets)
		if err != nil {
			return err
		}
		pre, err = prepare(in.Kind, in.Scope, in.Settings, in.Secrets, nil, resolve)
		return err
	}); err != nil {
		return nil, err
	}
	out := &Created{}
	id := ids.New()
	err = s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		out.GeneratedSecret = ""
		raw, _ := json.Marshal(pre.settings)
		if _, err := tx.Exec(ctx, `INSERT INTO notify_channels (tenant_id, id, kind, name, scope, settings, target, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
			p.Tenant.String(), id.String(), in.Kind, name, in.Scope, raw, pre.target, p.ID.String()); err != nil {
			if _, dup := db.IsUnique(err); dup {
				return fmt.Errorf("%w: a channel named %q already exists", ErrConflict, name)
			}
			return err
		}
		for k, v := range pre.secrets {
			if err := s.putSecret(ctx, tx, p.Tenant, id, k, v); err != nil {
				return err
			}
		}
		if in.Kind == KindWebhook && pre.secrets["signing"] == "" {
			out.GeneratedSecret = crypto.NewToken("whk")
			if err := s.putSecret(ctx, tx, p.Tenant, id, "signing", out.GeneratedSecret); err != nil {
				return err
			}
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "notify.channel.create", Outcome: audit.Success, Target: audit.Target{Type: "notify_channel", ID: ids.Format("ntc", id)},
			Detail: map[string]any{"kind": in.Kind, "scope": in.Scope, "target": pre.target}}); err != nil {
			return err
		}
		c, err := s.loadChannel(ctx, tx, id)
		out.Channel = c
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ListChannels lists the channels of a tenant.
func (s *Service) ListChannels(ctx context.Context, p *authn.Principal) ([]Channel, error) {
	out := []Channel{}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+channelColumns+" FROM notify_channels WHERE deleted_at IS NULL ORDER BY lower(name) LIMIT 500")
		if err != nil {
			return err
		}
		var list []Channel
		for rows.Next() {
			c, err := scanChannel(rows)
			if err != nil {
				rows.Close()
				return err
			}
			list = append(list, c)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, c := range list {
			id, _ := ids.Parse("ntc", c.ID)
			if err := s.loadSecretStates(ctx, tx, id, &c); err != nil {
				return err
			}
			out = append(out, c)
		}
		return nil
	})
	return out, err
}

// GetChannel returns one channel.
func (s *Service) GetChannel(ctx context.Context, p *authn.Principal, id ids.UUID) (*Channel, error) {
	var out Channel
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
		out, err = s.loadChannel(ctx, tx, id)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// ChannelPatch changes what does not change the destination.
type ChannelPatch struct {
	Name    *string `json:"name,omitempty" maxLength:"120"`
	Enabled *bool   `json:"enabled,omitempty" doc:"A disabled channel fails new messages at once, so that nobody believes they were sent"`
}

// UpdateChannel renames, enables or disables a channel.
func (s *Service) UpdateChannel(ctx context.Context, p *authn.Principal, id ids.UUID, in ChannelPatch) (*Channel, error) {
	var out Channel
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		cur, err := s.loadChannel(ctx, tx, id)
		if err != nil {
			return err
		}
		name, enabled := cur.Name, cur.Enabled
		if in.Name != nil {
			if name, err = normaliseName(*in.Name); err != nil {
				return err
			}
		}
		if in.Enabled != nil {
			enabled = *in.Enabled
		}
		if _, err := tx.Exec(ctx, "UPDATE notify_channels SET name = $1, enabled = $2, version = version + 1, updated_at = now() WHERE id = $3", name, enabled, id.String()); err != nil {
			if _, dup := db.IsUnique(err); dup {
				return fmt.Errorf("%w: a channel named %q already exists", ErrConflict, name)
			}
			return err
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "notify.channel.update", Outcome: audit.Success, Target: audit.Target{Type: "notify_channel", ID: ids.Format("ntc", id)},
			Detail: map[string]any{"enabled": enabled}}); err != nil {
			return err
		}
		out, err = s.loadChannel(ctx, tx, id)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// Retarget replaces the destination settings and any secret that is named.
// Secrets that are not mentioned stay; an empty value removes one.
type Retarget struct {
	Settings Settings          `json:"settings"`
	Secrets  map[string]string `json:"secrets,omitempty"`
}

// RetargetChannel changes where a channel connects to, or its credentials.
func (s *Service) RetargetChannel(ctx context.Context, p *authn.Principal, id ids.UUID, in Retarget) (*Channel, error) {
	var out Channel
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		cur, err := s.loadChannel(ctx, tx, id)
		if err != nil {
			return err
		}
		var have []string
		for _, x := range cur.Secrets {
			have = append(have, x.Key)
		}
		resolve, err := s.references(ctx, tx, p, in.Secrets)
		if err != nil {
			return err
		}
		pre, err := prepare(cur.Kind, cur.Scope, in.Settings, in.Secrets, have, resolve)
		if err != nil {
			return err
		}
		if pre.target == "" {
			pre.target = cur.Target
		}
		if key := exposed(cur.Kind, cur.Settings, cur.Target, pre); key != "" && slices.Contains(have, key) {
			if _, given := in.Secrets[key]; !given {
				return fmt.Errorf("%w: the destination or its protection changed, so enter the %s again; a stored credential is never sent to a place it was not given for", ErrCredential, key)
			}
		}
		raw, _ := json.Marshal(pre.settings)
		var changed []string
		if v, ok := pre.secrets["signing"]; ok && v != "" {
			return fmt.Errorf("%w: rotate the signing secret instead; the old one then keeps working for a while", ErrInvalid)
		}
		for k, v := range pre.secrets {
			if err := s.putSecret(ctx, tx, p.Tenant, id, k, v); err != nil {
				return err
			}
			changed = append(changed, k)
		}
		slices.Sort(changed)
		if _, err := tx.Exec(ctx, `UPDATE notify_channels SET settings = $1, target = $2, version = version + 1, updated_at = now(), consecutive_failures = 0 WHERE id = $3`, raw, pre.target, id.String()); err != nil {
			return err
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "notify.channel.retarget", Outcome: audit.Success, Target: audit.Target{Type: "notify_channel", ID: ids.Format("ntc", id)},
			Detail: map[string]any{"target": pre.target, "secrets_changed": changed}}); err != nil {
			return err
		}
		out, err = s.loadChannel(ctx, tx, id)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// Rotated is the answer to a rotation.
type Rotated struct {
	Channel Channel   `json:"channel"`
	Secret  string    `json:"secret,omitempty" doc:"The new signing secret, when datactl made it. It is shown once"`
	Until   time.Time `json:"previous_secret_until" doc:"The old secret still signs and verifies until then"`
}

// RotateSecret makes a new signing secret for a webhook channel. Messages are
// signed with both secrets until the overlap ends, so that a receiver can
// switch without losing a message.
func (s *Service) RotateSecret(ctx context.Context, p *authn.Principal, id ids.UUID, given string) (*Rotated, error) {
	out := &Rotated{}
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		cur, err := s.loadChannel(ctx, tx, id)
		if err != nil {
			return err
		}
		if cur.Kind != KindWebhook {
			return fmt.Errorf("%w: only webhook channels sign their messages", ErrInvalid)
		}
		if given != "" && (len(given) < 16 || len(given) > 4096 || clean(given, false) != given) {
			return fmt.Errorf("%w: a signing secret needs at least 16 characters", ErrInvalid)
		}
		old, ok, err := s.secret(ctx, tx, p.Tenant, id, "signing")
		if err != nil {
			return err
		}
		if given == "" {
			given = crypto.NewToken("whk")
			out.Secret = given
		}
		if ok {
			if err := s.putSecret(ctx, tx, p.Tenant, id, "signing_previous", old); err != nil {
				return err
			}
		}
		if err := s.putSecret(ctx, tx, p.Tenant, id, "signing", given); err != nil {
			return err
		}
		out.Until = s.now().Add(s.overlap())
		if _, err := tx.Exec(ctx, "UPDATE notify_channels SET previous_until = $1, version = version + 1, updated_at = now() WHERE id = $2", out.Until, id.String()); err != nil {
			return err
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "notify.channel.rotate", Outcome: audit.Success, Target: audit.Target{Type: "notify_channel", ID: ids.Format("ntc", id)},
			Detail: map[string]any{"overlap_hours": int(s.overlap().Hours())}}); err != nil {
			return err
		}
		out.Channel, err = s.loadChannel(ctx, tx, id)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// DeleteChannel removes a channel. Messages that were still waiting fail with
// a clear reason; history stays.
func (s *Service) DeleteChannel(ctx context.Context, p *authn.Principal, id ids.UUID) error {
	return s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if _, err := s.loadChannel(ctx, tx, id); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `UPDATE notify_deliveries SET state = 'failed', failed_at = now(), next_attempt_at = NULL, pending = NULL, error_code = 'channel_deleted', error_text = 'the channel was deleted'
			WHERE channel_id = $1 AND state = 'queued' RETURNING id::text`, id.String())
		if err != nil {
			return err
		}
		var failed []ids.UUID
		for rows.Next() {
			var t string
			if err := rows.Scan(&t); err != nil {
				rows.Close()
				return err
			}
			u, err := ids.ParseUUID(t)
			if err != nil {
				rows.Close()
				return err
			}
			failed = append(failed, u)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM notify_channel_secrets WHERE channel_id = $1", id.String()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM notify_contacts WHERE channel_id = $1", id.String()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE notify_channels SET deleted_at = now(), enabled = false, updated_at = now() WHERE id = $1", id.String()); err != nil {
			return err
		}
		for _, f := range failed {
			if err := s.result(ctx, tx, p.Tenant, f); err != nil {
				return err
			}
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "notify.channel.delete", Outcome: audit.Success, Target: audit.Target{Type: "notify_channel", ID: ids.Format("ntc", id)}})
	})
}

// noteSuccess and noteFailure keep the health of a channel current.
func (s *Service) noteSuccess(ctx context.Context, tx db.Tx, channel ids.UUID) error {
	_, err := tx.Exec(ctx, "UPDATE notify_channels SET consecutive_failures = 0, last_success_at = $2 WHERE id = $1", channel.String(), s.now())
	return err
}

// noteRefused records that a message reached nobody because every recipient was refused. It is not the server's fault, so
// it does not count towards "failing", but the channel shows it as degraded with the reason until a message gets through.
func (s *Service) noteRefused(ctx context.Context, tx db.Tx, channel ids.UUID, code, text string) error {
	_, err := tx.Exec(ctx, `UPDATE notify_channels SET last_failure_at = $2, last_error_code = $3, last_error = $4 WHERE id = $1`, channel.String(), s.now(), code, clip(text, 300))
	return err
}

func (s *Service) noteFailure(ctx context.Context, tx db.Tx, channel ids.UUID, code, text string) error {
	_, err := tx.Exec(ctx, `UPDATE notify_channels SET consecutive_failures = consecutive_failures + 1, last_failure_at = $2, last_error_code = $3, last_error = $4 WHERE id = $1`,
		channel.String(), s.now(), code, text)
	return err
}

// ChannelHealth is what other parts of the product show about a channel.
type ChannelHealth struct {
	Channel        string     `json:"channel_id"`
	Name           string     `json:"name"`
	Kind           string     `json:"kind"`
	Status         string     `json:"status" enum:"untested,ok,degraded,failing,disabled"`
	FailedLastHour int        `json:"failed_last_hour" doc:"Deliveries that failed for good in the last hour"`
	Retrying       int        `json:"retrying" doc:"Deliveries that failed an attempt and wait for the next one"`
	Waiting        int        `json:"waiting" doc:"Deliveries that have not been tried yet"`
	LastSuccessAt  *time.Time `json:"last_success_at,omitempty"`
	LastFailureAt  *time.Time `json:"last_failure_at,omitempty"`
	LastError      string     `json:"last_error,omitempty"`
	Summary        string     `json:"summary" doc:"One sentence for a banner, for example: 3 deliveries failed in the last hour on channel Ops mail"`
}

// Health summarises every channel. Channels that work and have nothing to
// report have an empty problem sentence.
func (s *Service) Health(ctx context.Context, tx db.Tx) ([]ChannelHealth, error) {
	rows, err := tx.Query(ctx, `SELECT `+channelColumns+`,
		(SELECT count(*) FROM notify_deliveries d WHERE d.channel_id = c.id AND d.state = 'failed' AND d.failed_at > $1),
		(SELECT count(*) FROM notify_deliveries d WHERE d.channel_id = c.id AND d.state = 'queued' AND d.attempts > 0),
		(SELECT count(*) FROM notify_deliveries d WHERE d.channel_id = c.id AND d.state = 'queued' AND d.attempts = 0)
		FROM notify_channels c WHERE c.deleted_at IS NULL ORDER BY lower(c.name) LIMIT 500`, s.now().Add(-time.Hour))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ChannelHealth{}
	for rows.Next() {
		var c Channel
		var id, settings = "", []byte(nil)
		var h ChannelHealth
		if err := rows.Scan(&id, &c.Kind, &c.Name, &c.Scope, &c.Enabled, &settings, &c.Target, &c.Version, &c.PreviousSecretUntil, &c.ConsecutiveFailures, &c.LastSuccessAt, &c.LastFailureAt,
			&c.LastErrorCode, &c.LastError, &c.CreatedAt, &c.UpdatedAt, &h.FailedLastHour, &h.Retrying, &h.Waiting); err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return nil, err
		}
		h.Channel, h.Name, h.Kind = ids.Format("ntc", u), c.Name, c.Kind
		h.LastSuccessAt, h.LastFailureAt, h.LastError = c.LastSuccessAt, c.LastFailureAt, c.LastError
		switch {
		case !c.Enabled:
			h.Status = "disabled"
		case c.ConsecutiveFailures >= 3:
			h.Status = "failing"
		case c.LastFailureAt != nil && (c.LastSuccessAt == nil || c.LastFailureAt.After(*c.LastSuccessAt)):
			h.Status = "degraded"
		case c.LastSuccessAt == nil:
			h.Status = "untested"
		default:
			h.Status = "ok"
		}
		switch {
		case h.Status == "disabled":
			h.Summary = fmt.Sprintf("Channel %s is disabled; messages to it fail at once", c.Name)
		case h.FailedLastHour > 0:
			h.Summary = fmt.Sprintf("%d %s failed in the last hour on channel %s", h.FailedLastHour, plural(h.FailedLastHour, "delivery", "deliveries"), c.Name)
		case h.Status == "failing" || h.Status == "degraded":
			h.Summary = fmt.Sprintf("Channel %s has trouble: %s", c.Name, c.LastError)
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// Problems returns one sentence for each channel that needs attention.
func (s *Service) Problems(ctx context.Context, tx db.Tx) ([]string, error) {
	hs, err := s.Health(ctx, tx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, h := range hs {
		if h.Summary != "" {
			out = append(out, h.Summary)
		}
	}
	return out, nil
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
