// Package export sends events to other systems: a SIEM, a log collector or
// anything that takes batches over HTTPS or syslog over TLS. The database
// writes each event in the transaction of the change that it tells of, and only
// while a stream wants it. A stream takes events in order, moves its place only
// after the receiver took them, and so sends each at least once. Nothing that
// writes an event ever waits for a receiver. What no stream has passed is kept
// for a bounded time and a bounded number; what is lost beyond that is counted
// and shown. Events hold identifiers, codes and counts. Names of files and
// people are added only when an administrator turns them on.
package export

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/keys"
	"github.com/ctlplne/datactl/internal/netx"
	"github.com/ctlplne/datactl/internal/secretref"
)

// Errors mapped to API answers.
var (
	ErrChanged  = errors.New("export: the stream changed, reload it before saving")
	ErrInvalid  = errors.New("export: invalid stream")
	ErrNotFound = errors.New("export: no such stream")
	ErrDenied   = errors.New("export: you may not do this")
)

func init() {
	api.MapError(ErrChanged, http.StatusConflict, "stream_changed")
	api.MapError(ErrInvalid, http.StatusBadRequest, "invalid_request")
	api.MapError(ErrNotFound, http.StatusNotFound, "not_found")
	api.MapError(ErrDenied, http.StatusForbidden, "forbidden")
}

// Classes of events.
var Classes = []string{"audit", "decision", "case", "change", "finding"}

// Service sends events.
type Service struct {
	DB      *db.DB
	Keys    *keys.Manager
	Log     *slog.Logger
	Now     func() time.Time
	Secrets secretref.Place
	Observe netx.Observer
	// Instance names this installation in events.
	Instance string
	// Retention is how long delivered events stay for a replay (7 days), MaxAge
	// how long undelivered ones stay (30 days) and MaxEvents how many events one
	// organisation keeps (500,000). Zero means the default.
	Retention, MaxAge time.Duration
	MaxEvents         int
	// Batch is the number of events of one request; 200 when zero.
	Batch int
	// Timeout bounds one request; 30 seconds when zero.
	Timeout time.Duration
}

const (
	defaultRetention = 7 * 24 * time.Hour
	defaultMaxAge    = 30 * 24 * time.Hour
	defaultMaxEvents = 500_000
	defaultBatch     = 200
	defaultTimeout   = 30 * time.Second
	mostStreams      = 10
	longestBackoff   = 5 * time.Minute
)

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC().Truncate(time.Microsecond)
	}
	return time.Now().UTC().Truncate(time.Microsecond)
}

func or[T comparable](v, d T) T {
	var zero T
	if v == zero {
		return d
	}
	return v
}

// Settings are what a format needs beyond the address.
type Settings struct {
	Index      string `json:"index,omitempty" maxLength:"100" doc:"Splunk index; empty means the default of the token"`
	Sourcetype string `json:"sourcetype,omitempty" maxLength:"100" doc:"Splunk source type; datactl:<class> when empty"`
	EntraID    string `json:"entra_tenant_id,omitempty" maxLength:"100" doc:"Sentinel: the directory of the application"`
	ClientID   string `json:"client_id,omitempty" maxLength:"100" doc:"Sentinel: the application that may send"`
	RuleID     string `json:"rule_id,omitempty" maxLength:"100" doc:"Sentinel: immutable ID of the data collection rule"`
	Stream     string `json:"stream_name,omitempty" maxLength:"200" doc:"Sentinel: the stream of the rule, such as Custom-Datactl_CL"`
	TokenURL   string `json:"token_url,omitempty" maxLength:"500" doc:"Sentinel: where to get a token, for sovereign clouds"`
}

// Input creates or changes a stream.
type Input struct {
	IfUpdatedAt *time.Time `json:"if_updated_at,omitempty" doc:"On update, require the configuration revision returned as updated_at. A stale edit returns 409 stream_changed."`
	Name        string     `json:"name" minLength:"1" maxLength:"200"`
	Format      string     `json:"format" enum:"https,splunk_hec,sentinel,syslog"`
	Address     string     `json:"address" maxLength:"500" doc:"An https address, or host:port for syslog"`
	Settings    Settings   `json:"settings,omitempty"`
	Classes     []string   `json:"classes" minItems:"1" maxItems:"5" nullable:"false"`
	OCSF        bool       `json:"ocsf,omitempty" doc:"Send each event as an OCSF object"`
	Names       bool       `json:"include_names,omitempty" doc:"Add names of files, sources and agents"`
	People      bool       `json:"include_people,omitempty" doc:"Add the names of people"`
	CAPEM       string     `json:"ca_pem,omitempty" maxLength:"20000" doc:"An authority that signed the receiver's certificate, besides the public ones"`
	Token       string     `json:"token,omitempty" maxLength:"4000" doc:"Bearer token, Splunk token or client secret; kept sealed and never shown"`
	TokenRef    string     `json:"token_ref,omitempty" maxLength:"500" doc:"Instead of token: env:NAME or file:/path"`
	Paused      bool       `json:"paused,omitempty"`
}

// Stream is one destination and how far it got.
type Stream struct {
	UpdatedAt   time.Time  `json:"updated_at" doc:"Revision of the configuration. Copy unchanged to if_updated_at when updating the stream."`
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Format      string     `json:"format"`
	Address     string     `json:"address"`
	Settings    Settings   `json:"settings"`
	Classes     []string   `json:"classes"`
	OCSF        bool       `json:"ocsf"`
	Names       bool       `json:"include_names"`
	People      bool       `json:"include_people"`
	CAPEM       string     `json:"ca_pem,omitempty"`
	HasToken    bool       `json:"has_token"`
	Paused      bool       `json:"paused"`
	Delivered   int64      `json:"delivered"`
	Waiting     int64      `json:"waiting" doc:"Events not yet taken by the receiver"`
	LagSeconds  int64      `json:"lag_seconds" doc:"Age of the oldest waiting event; 0 when none waits"`
	Dropped     int64      `json:"dropped" doc:"Events removed by the bound before the receiver took them"`
	DroppedAt   *time.Time `json:"dropped_at,omitempty"`
	LastSuccess *time.Time `json:"last_success_at,omitempty"`
	LastError   string     `json:"last_error,omitempty" doc:"A code, never a reply of the receiver"`
	Attempts    int        `json:"failed_attempts"`
	NextAttempt *time.Time `json:"next_attempt_at,omitempty"`
}

func secretAAD(tenant, stream ids.UUID) string {
	return "export-stream/" + tenant.String() + "/" + stream.String()
}

// check validates what an administrator asked for.
func (s *Service) check(in *Input, place secretref.Place) error {
	if len(in.Classes) == 0 || slices.ContainsFunc(in.Classes, func(c string) bool { return !slices.Contains(Classes, c) }) {
		return fmt.Errorf("%w: choose classes of %s", ErrInvalid, strings.Join(Classes, ", "))
	}
	slices.Sort(in.Classes)
	in.Classes = slices.Compact(in.Classes)
	if in.Token != "" && in.TokenRef != "" {
		return fmt.Errorf("%w: give a token or a reference, not both", ErrInvalid)
	}
	if in.TokenRef != "" {
		if err := place.Check(in.TokenRef); err != nil {
			return fmt.Errorf("%w: the reference to the token is not allowed here", ErrInvalid)
		}
	}
	if in.CAPEM != "" {
		if _, err := netx.RootsWith([]byte(in.CAPEM)); err != nil {
			return fmt.Errorf("%w: ca_pem holds no certificate", ErrInvalid)
		}
	}
	if in.Format == "syslog" {
		host, port, err := net.SplitHostPort(in.Address)
		if n, perr := strconv.Atoi(port); err != nil || host == "" || perr != nil || n < 1 || n > 65535 {
			return fmt.Errorf("%w: a syslog address is host:port", ErrInvalid)
		}
		return nil
	}
	https := func(v string) bool {
		u, err := url.Parse(v)
		return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Fragment == ""
	}
	if !https(in.Address) {
		return fmt.Errorf("%w: the address starts with https://", ErrInvalid)
	}
	if in.Format == "sentinel" {
		x := in.Settings
		if x.EntraID == "" || x.ClientID == "" || x.RuleID == "" || x.Stream == "" || x.TokenURL != "" && !https(x.TokenURL) {
			return fmt.Errorf("%w: Sentinel needs entra_tenant_id, client_id, rule_id and stream_name", ErrInvalid)
		}
	}
	return nil
}

func manage(p *authn.Principal) error {
	if !p.Access.Can(authz.ExportManage) {
		return ErrDenied
	}
	return nil
}

func target(id ids.UUID) audit.Target {
	return audit.Target{Type: "export_stream", ID: ids.Format("exs", id)}
}

func (s *Service) store(ctx context.Context, p *authn.Principal, id ids.UUID, in Input, create bool) (*Stream, error) {
	if err := manage(p); err != nil {
		return nil, err
	}
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		place, err := s.Secrets.ForTenant(ctx, tx)
		if err != nil {
			return err
		}
		if err := s.check(&in, place); err != nil {
			return err
		}
		var sealed []byte
		if in.Token != "" {
			k, err := s.Keys.Data(ctx, tx, p.Tenant, keys.Secrets)
			if err != nil {
				return err
			}
			if sealed, err = k.Seal([]byte(in.Token), secretAAD(p.Tenant, id)); err != nil {
				return err
			}
		}
		settings, err := json.Marshal(in.Settings)
		if err != nil {
			return err
		}
		state := "active"
		if in.Paused {
			state = "paused"
		}
		now := s.now()
		action := "export.stream.update"
		if create {
			if in.IfUpdatedAt != nil {
				return fmt.Errorf("%w: if_updated_at only applies to updates", ErrInvalid)
			}
			action = "export.stream.create"
			var n int
			if err := tx.QueryRow(ctx, "SELECT count(*) FROM export_streams").Scan(&n); err != nil {
				return err
			}
			if n >= mostStreams {
				return fmt.Errorf("%w: at most %d streams", ErrInvalid, mostStreams)
			}
			// A new stream starts with what is written from now on.
			_, err = tx.Exec(ctx, `INSERT INTO export_streams (tenant_id, id, name, format, address, settings, classes, ocsf, include_names, include_people, ca_pem, secret, secret_ref, state, pos_xid, created_by, created_at, updated_at)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14, pg_snapshot_xmin(pg_current_snapshot()), $15,$16,$16)`,
				p.Tenant.String(), id.String(), strings.TrimSpace(in.Name), in.Format, in.Address, settings, in.Classes, in.OCSF, in.Names, in.People, in.CAPEM, sealed, in.TokenRef, state, p.ID.String(), now)
		} else {
			// Check and advance the revision under the same row lock. Delivery
			// progress does not change it. Even a slow or frozen host clock
			// must produce a new revision at PostgreSQL's microsecond precision.
			if in.IfUpdatedAt != nil {
				var current time.Time
				err := tx.QueryRow(ctx, "SELECT updated_at FROM export_streams WHERE id = $1 FOR UPDATE", id.String()).Scan(&current)
				if db.IsNoRows(err) {
					return ErrNotFound
				}
				if err != nil {
					return err
				}
				if !current.Equal(*in.IfUpdatedAt) {
					return ErrChanged
				}
			}
			// Bind both credential forms to the same receiver and trust settings.
			// Compare with the row being updated so a concurrent edit cannot
			// move a credential after a separate check.
			const unchangedDestinationWithoutReplacement = `$12::bytea IS NULL AND $13::text = ''
				AND format = $3 AND address = $4 AND settings = $5::jsonb AND ca_pem = $10`
			var tag interface{ RowsAffected() int64 }
			tag, err = tx.Exec(ctx, `UPDATE export_streams SET name = $2, format = $3,
				secret = CASE WHEN `+unchangedDestinationWithoutReplacement+` THEN secret ELSE $12 END,
				secret_ref = CASE WHEN `+unchangedDestinationWithoutReplacement+` THEN secret_ref ELSE $13 END,
				address = $4, settings = $5, classes = $6, ocsf = $7, include_names = $8, include_people = $9, ca_pem = $10, state = $11, updated_at = greatest($14::timestamptz, updated_at + interval '1 microsecond'),
				attempts = 0, next_attempt_at = NULL, last_error = '' WHERE id = $1`,
				id.String(), strings.TrimSpace(in.Name), in.Format, in.Address, settings, in.Classes, in.OCSF, in.Names, in.People, in.CAPEM, state, sealed, in.TokenRef, now)
			if err == nil && tag.RowsAffected() == 0 {
				return ErrNotFound
			}
		}
		if err != nil {
			if _, dup := db.IsUnique(err); dup {
				return fmt.Errorf("%w: a stream of this name exists", ErrInvalid)
			}
			return err
		}
		host := in.Address
		if u, err := url.Parse(in.Address); err == nil && u.Host != "" {
			host = u.Host
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: action, Outcome: audit.Success, Target: target(id),
			Detail: map[string]any{"format": in.Format, "destination": host, "classes": in.Classes, "include_names": in.Names, "include_people": in.People, "paused": in.Paused}})
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, p, id)
}

// Create adds a stream.
func (s *Service) Create(ctx context.Context, p *authn.Principal, in Input) (*Stream, error) {
	return s.store(ctx, p, ids.New(), in, true)
}

// Update changes a stream. It keeps its place.
func (s *Service) Update(ctx context.Context, p *authn.Principal, id ids.UUID, in Input) (*Stream, error) {
	return s.store(ctx, p, id, in, false)
}

// Delete removes a stream. What only it waited for is removed with the next
// cleaning.
func (s *Service) Delete(ctx context.Context, p *authn.Principal, id ids.UUID) error {
	if err := manage(p); err != nil {
		return err
	}
	return s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM export_streams WHERE id = $1", id.String())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "export.stream.delete", Outcome: audit.Success, Target: target(id)})
	})
}

// Replay sends again what was written from a time on, as far as it is still
// kept.
func (s *Service) Replay(ctx context.Context, p *authn.Principal, id ids.UUID, from time.Time) (*Stream, error) {
	if err := manage(p); err != nil {
		return nil, err
	}
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE export_streams x SET pos_xid = f.xid, pos_seq = f.seq - 1, attempts = 0, next_attempt_at = NULL, lease_owner = NULL, lease_until = NULL
			FROM (SELECT xid, seq FROM outbox WHERE at >= $2 ORDER BY xid, seq LIMIT 1) f WHERE x.id = $1 AND (f.xid, f.seq - 1) < (x.pos_xid, x.pos_seq)`, id.String(), from.UTC())
		if err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM export_streams WHERE id = $1)", id.String()).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrNotFound
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "export.stream.replay", Outcome: audit.Success, Target: target(id),
			Detail: map[string]any{"from": from.UTC().Format(time.RFC3339), "moved": tag.RowsAffected() == 1}})
	})
	if err != nil {
		return nil, err
	}
	return s.Get(ctx, p, id)
}

// pending counts the events after a stream's place, up to a bound.
const streamColumns = `x.id::text, x.updated_at, x.name, x.format, x.address, x.settings, x.classes, x.ocsf, x.include_names, x.include_people, x.ca_pem, x.secret IS NOT NULL OR x.secret_ref <> '', x.state = 'paused',
	x.delivered, x.dropped, x.dropped_at, x.last_success_at, x.last_error, x.attempts, x.next_attempt_at,
	(SELECT count(*) FROM (SELECT 1 FROM outbox o WHERE o.class = ANY(x.classes) AND (o.xid, o.seq) > (x.pos_xid, x.pos_seq) LIMIT 100000) c),
	(SELECT min(o.at) FROM outbox o WHERE o.class = ANY(x.classes) AND (o.xid, o.seq) > (x.pos_xid, x.pos_seq))`

func (s *Service) scanStream(r interface{ Scan(...any) error }) (*Stream, error) {
	x := &Stream{}
	var id string
	var settings []byte
	var oldest *time.Time
	if err := r.Scan(&id, &x.UpdatedAt, &x.Name, &x.Format, &x.Address, &settings, &x.Classes, &x.OCSF, &x.Names, &x.People, &x.CAPEM, &x.HasToken, &x.Paused, &x.Delivered, &x.Dropped, &x.DroppedAt,
		&x.LastSuccess, &x.LastError, &x.Attempts, &x.NextAttempt, &x.Waiting, &oldest); err != nil {
		return nil, err
	}
	u, err := ids.ParseUUID(id)
	if err != nil {
		return nil, err
	}
	x.ID = ids.Format("exs", u)
	x.UpdatedAt = x.UpdatedAt.UTC()
	if oldest != nil {
		x.LagSeconds = max(0, int64(s.now().Sub(*oldest).Seconds()))
	}
	return x, json.Unmarshal(settings, &x.Settings)
}

func mayRead(p *authn.Principal) error {
	if !p.Access.Can(authz.ExportManage) && !p.Access.Can(authz.AuditRead) {
		return ErrDenied
	}
	return nil
}

// List returns the streams.
func (s *Service) List(ctx context.Context, p *authn.Principal) ([]Stream, error) {
	if err := mayRead(p); err != nil {
		return nil, err
	}
	out := []Stream{}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+streamColumns+" FROM export_streams x ORDER BY x.name")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			x, err := s.scanStream(rows)
			if err != nil {
				return err
			}
			out = append(out, *x)
		}
		return rows.Err()
	})
	return out, err
}

// Get returns one stream.
func (s *Service) Get(ctx context.Context, p *authn.Principal, id ids.UUID) (*Stream, error) {
	if err := mayRead(p); err != nil {
		return nil, err
	}
	var out *Stream
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
		out, err = s.scanStream(tx.QueryRow(ctx, "SELECT "+streamColumns+" FROM export_streams x WHERE x.id = $1", id.String()))
		if db.IsNoRows(err) {
			return ErrNotFound
		}
		return err
	})
	return out, err
}

// Restored is called when an installation comes back from a backup: the
// transaction numbers of the old database mean nothing in the new one. Waiting
// events get new numbers and every stream takes them again, from the start of
// what is kept.
func (s *Service) Restored(ctx context.Context, tx db.Tx) error {
	if _, err := tx.Exec(ctx, "UPDATE outbox SET xid = pg_current_xact_id()"); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, "UPDATE export_streams SET pos_xid = '0', pos_seq = 0, lease_owner = NULL, lease_until = NULL")
	return err
}
