package activity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/cases"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/keys"
)

// Feed is where the activity of a source is read from and how far it is known.
type Feed struct {
	ID           string       `json:"id"`
	Source       string       `json:"source_id"`
	Kind         string       `json:"kind"`
	Name         string       `json:"name"`
	Settings     FeedSettings `json:"settings"`
	Sender       string       `json:"sender_id,omitempty" doc:"The integration that may send to a push feed"`
	Enabled      bool         `json:"enabled"`
	State        string       `json:"state" enum:"never,ok,quiet,blind" doc:"never: nothing yet. quiet: readable and silent for too long. blind: cannot be read."`
	Code         string       `json:"code,omitempty"`
	Detail       string       `json:"detail,omitempty"`
	KnownFrom    *time.Time   `json:"known_from,omitempty" doc:"Evidence begins here"`
	KnownThrough *time.Time   `json:"known_through,omitempty" doc:"Newest record seen; nothing is known after it"`
	CheckedAt    *time.Time   `json:"checked_at,omitempty"`
	ReadAt       *time.Time   `json:"read_at,omitempty" doc:"Last time it could be read"`
	Events       int64        `json:"events"`
	Late         int64        `json:"late"`
	Skewed       int64        `json:"skewed"`
	Unreadable   int64        `json:"unreadable"`
	Expired      int64        `json:"expired" doc:"Records older than the retention, which were not stored"`
	Limits       string       `json:"limits"`
	Secret       string       `json:"secret,omitempty" doc:"Signing secret of a push feed, shown once when it is made"`
}

// Gap is a stretch of time without, or with weak, evidence.
type Gap struct {
	ID     string    `json:"id"`
	Reason string    `json:"reason"`
	Lost   bool      `json:"lost" doc:"Events may be missing from the timeline"`
	From   time.Time `json:"from"`
	To     time.Time `json:"to"`
	Count  int64     `json:"count"`
	Detail string    `json:"detail"`
}

// FeedInput makes or changes a feed.
type FeedInput struct {
	Kind     string       `json:"kind" maxLength:"40"`
	Name     string       `json:"name" minLength:"1" maxLength:"200"`
	Settings FeedSettings `json:"settings,omitempty"`
	Sender   string       `json:"sender_id,omitempty" maxLength:"40" doc:"For push feeds: the integration that may send"`
	Enabled  *bool        `json:"enabled,omitempty"`
}

const feedColumns = `f.id::text, f.source_id::text, f.kind, f.name, f.settings, COALESCE(f.service_id::text,''), f.enabled, f.state, f.state_code, f.state_detail, f.known_from, f.known_through, f.checked_at, f.ok_at, f.events, f.late, f.skewed, f.unreadable, f.expired`

func scanFeed(row interface{ Scan(...any) error }) (Feed, error) {
	var f Feed
	var id, source, sender string
	var settings []byte
	if err := row.Scan(&id, &source, &f.Kind, &f.Name, &settings, &sender, &f.Enabled, &f.State, &f.Code, &f.Detail, &f.KnownFrom, &f.KnownThrough, &f.CheckedAt, &f.ReadAt, &f.Events, &f.Late, &f.Skewed, &f.Unreadable, &f.Expired); err != nil {
		return f, err
	}
	for _, x := range []struct {
		to           *string
		prefix, from string
	}{{&f.ID, "afd", id}, {&f.Source, "src", source}, {&f.Sender, "svc", sender}} {
		if x.from == "" {
			continue
		}
		u, err := ids.ParseUUID(x.from)
		if err != nil {
			return f, err
		}
		*x.to = ids.Format(x.prefix, u)
	}
	f.Limits = kinds[f.Kind].limits
	return f, json.Unmarshal(settings, &f.Settings)
}

// Feeds lists the feeds of a source with what each knows.
func (s *Service) Feeds(ctx context.Context, p *authn.Principal, source ids.UUID) ([]Feed, error) {
	out := []Feed{}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		out = out[:0]
		if err := allowed(ctx, tx, p, authz.SourcesRead, source); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT "+feedColumns+" FROM activity_feeds f WHERE f.source_id = $1 ORDER BY f.name LIMIT 200", source.String())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			f, err := scanFeed(rows)
			if err != nil {
				return err
			}
			out = append(out, f)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Service) feedOf(ctx context.Context, tx db.Tx, p *authn.Principal, perm authz.Permission, id ids.UUID) (Feed, ids.UUID, error) {
	f, err := scanFeed(tx.QueryRow(ctx, "SELECT "+feedColumns+" FROM activity_feeds f WHERE f.id = $1", id.String()))
	if db.IsNoRows(err) {
		return f, ids.Nil, ErrNotFound
	}
	if err != nil {
		return f, ids.Nil, err
	}
	source, err := ids.Parse("src", f.Source)
	if err != nil {
		return f, ids.Nil, err
	}
	return f, source, allowed(ctx, tx, p, perm, source)
}

// Gaps lists the stretches without evidence of a feed, newest first.
func (s *Service) Gaps(ctx context.Context, p *authn.Principal, id ids.UUID) ([]Gap, error) {
	out := []Gap{}
	err := s.DB.ReadTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		out = out[:0]
		if _, _, err := s.feedOf(ctx, tx, p, authz.SourcesRead, id); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT id::text, reason, lost, from_at, to_at, count, detail FROM activity_gaps WHERE feed_id = $1 ORDER BY from_at DESC, id DESC LIMIT 200", id.String())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var g Gap
			var gid string
			if err := rows.Scan(&gid, &g.Reason, &g.Lost, &g.From, &g.To, &g.Count, &g.Detail); err != nil {
				return err
			}
			u, err := ids.ParseUUID(gid)
			if err != nil {
				return err
			}
			g.ID = ids.Format("agp", u)
			out = append(out, g)
		}
		return rows.Err()
	})
	return out, err
}

// check validates an input against the source and against what the host lends.
func (s *Service) check(ctx context.Context, tx db.Tx, source ids.UUID, in *FeedInput) (ids.UUID, error) {
	k, ok := kinds[in.Kind]
	if !ok {
		return ids.Nil, fmt.Errorf("%w: unknown kind of feed", ErrInvalid)
	}
	var kind, status string
	if err := tx.QueryRow(ctx, "SELECT kind, status FROM sources WHERE id = $1", source.String()).Scan(&kind, &status); err != nil {
		if db.IsNoRows(err) {
			return ids.Nil, ErrNotFound
		}
		return ids.Nil, err
	}
	if k.source != "" && k.source != kind {
		return ids.Nil, fmt.Errorf("%w: this kind of feed belongs to a %s source", ErrInvalid, k.source)
	}
	if status == "retired" {
		return ids.Nil, fmt.Errorf("%w: the source is retired", ErrInvalid)
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return ids.Nil, fmt.Errorf("%w: give the feed a name", ErrInvalid)
	}
	if err := in.Settings.check(k); err != nil {
		return ids.Nil, err
	}
	if k.origin == fromFolder {
		place, err := s.Exec.Secrets.ForTenant(ctx, tx)
		if err != nil {
			return ids.Nil, err
		}
		if err := place.Folder(in.Settings.Folder); err != nil {
			return ids.Nil, fmt.Errorf("%w: %w", ErrInvalid, err)
		}
	}
	if k.origin != fromPush {
		return ids.Nil, nil
	}
	sender, err := ids.Parse("svc", in.Sender)
	if err != nil {
		return ids.Nil, fmt.Errorf("%w: a push feed needs the integration that may send to it", ErrInvalid)
	}
	var n int
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM service_identities WHERE id = $1 AND kind = 'integration' AND status = 'active'", sender.String()).Scan(&n); err != nil {
		return ids.Nil, err
	}
	if n == 0 {
		return ids.Nil, fmt.Errorf("%w: the sender has to be an active integration", ErrInvalid)
	}
	return sender, nil
}

func secretBinding(feed ids.UUID) string { return "activity-feed/" + feed.String() }

// CreateFeed adds a feed to a source.
func (s *Service) CreateFeed(ctx context.Context, p *authn.Principal, source ids.UUID, in FeedInput) (*Feed, error) {
	id := ids.New()
	var secret string
	var out Feed
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if err := allowed(ctx, tx, p, authz.SourcesManage, source); err != nil {
			return err
		}
		sender, err := s.check(ctx, tx, source, &in)
		if err != nil {
			return err
		}
		var sealed []byte
		secret = ""
		if kinds[in.Kind].origin == fromPush {
			secret = crypto.NewToken("feed")
			k, err := s.Keys.Data(ctx, tx, p.Tenant, keys.Secrets)
			if err != nil {
				return err
			}
			if sealed, err = k.Seal([]byte(secret), secretBinding(id)); err != nil {
				return err
			}
		}
		raw, err := json.Marshal(in.Settings)
		if err != nil {
			return err
		}
		now := s.now()
		enabled := in.Enabled == nil || *in.Enabled
		if _, err := tx.Exec(ctx, `INSERT INTO activity_feeds (tenant_id, id, source_id, kind, name, settings, sealed, service_id, enabled, created_by, created_at, updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$11)`,
			p.Tenant.String(), id.String(), source.String(), in.Kind, in.Name, raw, sealed, nilText(sender), enabled, p.ID.String(), now); err != nil {
			if _, dup := db.IsUnique(err); dup {
				return fmt.Errorf("%w: the source has a feed with this name", ErrInvalid)
			}
			return err
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "activity_feed.create", Outcome: audit.Success, Target: audit.Target{Type: "activity_feed", ID: ids.Format("afd", id)},
			Detail: map[string]any{"kind": in.Kind, "source": ids.Format("src", source), "folder": in.Settings.Folder, "bucket": in.Settings.Bucket}}); err != nil {
			return err
		}
		if enabled {
			if err := EnqueueCollect(ctx, tx, p.Tenant, id); err != nil {
				return err
			}
		}
		out, _, err = s.feedOf(ctx, tx, p, authz.SourcesManage, id)
		return err
	})
	if err != nil {
		return nil, err
	}
	out.Secret = secret
	return &out, nil
}

// UpdateFeed changes the settings of a feed, or turns it on or off. The kind
// does not change. Changing where it reads forgets the positions.
func (s *Service) UpdateFeed(ctx context.Context, p *authn.Principal, id ids.UUID, in FeedInput) (*Feed, error) {
	var out Feed
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		old, source, err := s.feedOf(ctx, tx, p, authz.SourcesManage, id)
		if err != nil {
			return err
		}
		in.Kind = old.Kind
		if in.Sender == "" {
			in.Sender = old.Sender
		}
		sender, err := s.check(ctx, tx, source, &in)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(in.Settings)
		if err != nil {
			return err
		}
		enabled := old.Enabled
		if in.Enabled != nil {
			enabled = *in.Enabled
		}
		if _, err := tx.Exec(ctx, "UPDATE activity_feeds SET name = $2, settings = $3, service_id = $4, enabled = $5, updated_at = $6 WHERE id = $1", id.String(), in.Name, raw, nilText(sender), enabled, s.now()); err != nil {
			return err
		}
		if in.Settings.Folder != old.Settings.Folder || in.Settings.Bucket != old.Settings.Bucket || in.Settings.Prefix != old.Settings.Prefix || in.Settings.Pattern != old.Settings.Pattern {
			if _, err := tx.Exec(ctx, "DELETE FROM activity_positions WHERE feed_id = $1", id.String()); err != nil {
				return err
			}
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "activity_feed.update", Outcome: audit.Success, Target: audit.Target{Type: "activity_feed", ID: ids.Format("afd", id)},
			Detail: map[string]any{"enabled": enabled, "folder": in.Settings.Folder, "bucket": in.Settings.Bucket}}); err != nil {
			return err
		}
		if err := cases.Enqueue(ctx, tx, p.Tenant, source, false); err != nil {
			return err
		}
		out, _, err = s.feedOf(ctx, tx, p, authz.SourcesManage, id)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteFeed removes a feed and its positions. The activity it collected stays.
func (s *Service) DeleteFeed(ctx context.Context, p *authn.Principal, id ids.UUID) error {
	return s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		old, source, err := s.feedOf(ctx, tx, p, authz.SourcesManage, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM activity_feeds WHERE id = $1", id.String()); err != nil {
			return err
		}
		if err := cases.Enqueue(ctx, tx, p.Tenant, source, false); err != nil {
			return err
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "activity_feed.delete", Outcome: audit.Success, Target: audit.Target{Type: "activity_feed", ID: ids.Format("afd", id)}, Detail: map[string]any{"kind": old.Kind}})
	})
}

// CollectNow asks for a feed to be read.
func (s *Service) CollectNow(ctx context.Context, p *authn.Principal, id ids.UUID) error {
	return s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if _, _, err := s.feedOf(ctx, tx, p, authz.SourcesScan, id); err != nil {
			return err
		}
		return EnqueueCollect(ctx, tx, p.Tenant, id)
	})
}

// Push limits.
const (
	maxPushBytes  = 4 << 20
	maxPushEvents = 5000
	signatureAge  = 5 * time.Minute
)

// Pushed says what a push was worth.
type Pushed struct {
	Stored     int           `json:"stored"`
	Duplicates int           `json:"duplicates" doc:"Events that were stored before"`
	Unresolved int           `json:"unresolved" doc:"Stored events whose actor the inventory does not know"`
	Expired    int           `json:"expired"`
	Rejected   []RejectedOne `json:"rejected" doc:"Events that were not stored, by their position"`
}

// RejectedOne names one event that could not be used. It never quotes it.
type RejectedOne struct {
	Index   int           `json:"index"`
	Problem RecordProblem `json:"problem"`
}

// Push stores events that an integration sends, signed with the secret of the
// feed. Sending the same event again stores nothing.
func (s *Service) Push(ctx context.Context, p *authn.Principal, id ids.UUID, signature string, body []byte) (*Pushed, error) {
	if len(body) > maxPushBytes {
		return nil, fmt.Errorf("%w: a push holds at most 4 MiB", ErrInvalid)
	}
	out := &Pushed{Rejected: []RejectedOne{}}
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		*out = Pushed{Rejected: []RejectedOne{}}
		f, err := loadFeed(ctx, tx, id)
		if err != nil {
			return err
		}
		var sender string
		var sealed []byte
		if err := tx.QueryRow(ctx, "SELECT COALESCE(service_id::text,''), sealed FROM activity_feeds WHERE id = $1", id.String()).Scan(&sender, &sealed); err != nil {
			return err
		}
		if f.kind().origin != fromPush || sender != p.ID.String() {
			return ErrNotFound
		}
		if !f.enabled || f.sourceStatus == "retired" {
			return fmt.Errorf("%w: the feed is turned off", ErrInvalid)
		}
		k, err := s.Keys.Data(ctx, tx, p.Tenant, keys.Secrets)
		if err != nil {
			return err
		}
		secret, err := k.Open(sealed, secretBinding(id))
		if err != nil {
			return err
		}
		now := s.now()
		if crypto.VerifyWebhookSignature(secret, signature, body, now, signatureAge) != nil {
			return ErrSignature
		}
		if !shallow(body) {
			return fmt.Errorf("%w: the document nests too deeply", ErrInvalid)
		}
		var doc struct {
			Through time.Time         `json:"through"`
			Events  []json.RawMessage `json:"events"`
		}
		if json.Unmarshal(body, &doc) != nil {
			return fmt.Errorf("%w: send a JSON object with events", ErrInvalid)
		}
		if len(doc.Events) > maxPushEvents {
			return fmt.Errorf("%w: a push holds at most %d events", ErrInvalid, maxPushEvents)
		}
		set, err := loadSettings(ctx, tx)
		if err != nil {
			return err
		}
		r := &run{s: s, tenant: p.Tenant, feed: f, start: now, cutoff: now.AddDate(0, 0, -set.RetentionDays)}
		var b batch
		parse := f.Settings.parser(f.Kind)
		valid := 0
		for i, raw := range doc.Events {
			pr, err := parse(raw)
			var prob RecordProblem
			switch {
			case len(raw) > MaxRecord:
				prob = ProblemTooLarge
			case err != nil && !errors.As(err, &prob):
				prob = ProblemMalformed
			}
			if prob != "" {
				out.Rejected = append(out.Rejected, RejectedOne{i, prob})
				b.unreadable++
				continue
			}
			if !r.accept(&b, pr) {
				out.Rejected = append(out.Rejected, RejectedOne{i, ProblemMalformed})
				continue
			}
			valid++
		}
		// The sender may say how far it has sent everything.
		if t := doc.Through; !t.IsZero() && !t.After(now.Add(maxSkew)) {
			if b.last.Before(t) {
				b.last = t
			}
			// A sender cannot claim evidence for long ago without an event.
			if b.first.IsZero() && now.Sub(t) < 24*time.Hour {
				b.first = t
			}
		}
		if err := lockSource(ctx, tx, f.source); err != nil {
			return err
		}
		out.Expired = b.expired
		st := &storing{feed: f, events: b.events}
		if err := s.store(ctx, tx, p.Tenant, st); err != nil {
			return err
		}
		out.Stored, out.Unresolved, out.Duplicates = st.stored, st.unresolved, valid-out.Expired-st.stored
		if b.unreadable > 0 {
			if err := saveGap(ctx, tx, p.Tenant, f.id, gap{reason: "unreadable", lost: true, from: now, to: now, detail: "Events that were sent could not be read and were not stored.", count: int64(b.unreadable)}, now); err != nil {
				return err
			}
		}
		if err := advance(ctx, tx, f.id, &b, st.stored, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE activity_feeds SET state = 'ok', state_code = '', state_detail = '', checked_at = $2, ok_at = $2 WHERE id = $1 AND known_through IS NOT NULL", id.String(), now); err != nil {
			return err
		}
		if st.stored > 0 {
			if err := enqueueDetect(ctx, tx, p.Tenant, f.source); err != nil {
				return err
			}
		}
		return cases.Enqueue(ctx, tx, p.Tenant, f.source, false)
	})
	if errors.Is(err, ErrSignature) {
		s.audit(ctx, p, "activity.push_refused", id)
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Service) audit(ctx context.Context, p *authn.Principal, action string, feed ids.UUID) {
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: action, Outcome: audit.Denied, Reason: "bad_signature", Target: audit.Target{Type: "activity_feed", ID: ids.Format("afd", feed)}})
	})
	if err != nil && s.Log != nil {
		s.Log.WarnContext(ctx, "audit failed", "error", err)
	}
}
