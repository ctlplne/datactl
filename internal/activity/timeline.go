package activity

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// Query asks the timeline. Set at most one of Object, Principal and Identity.
type Query struct {
	Object, Principal, Identity, Source ids.UUID
	Actor                               string // an actor that the inventory does not know
	Action, Outcome                     string
	From, To                            time.Time
	Cursor                              string
	Limit                               int
	// Gateway answers only with what left through the gateway.
	Gateway bool
}

// Entry is one event of the timeline.
type Entry struct {
	ID          string            `json:"id"`
	Origin      string            `json:"origin" enum:"source,gateway"`
	At          time.Time         `json:"at" doc:"Time at the source"`
	ReceivedAt  time.Time         `json:"received_at"`
	Source      string            `json:"source_id,omitempty"`
	Principal   string            `json:"principal_id,omitempty"`
	ActorName   string            `json:"actor"`
	Resolved    bool              `json:"actor_resolved" doc:"Whether the actor is an identity that datactl knows"`
	Object      string            `json:"object_id,omitempty"`
	ObjectName  string            `json:"object,omitempty" doc:"Path of the object, or how the source named it when the inventory does not have it"`
	Action      string            `json:"action"`
	Outcome     string            `json:"outcome"`
	Native      string            `json:"native,omitempty"`
	Client      string            `json:"client,omitempty"`
	Address     string            `json:"address,omitempty"`
	Volume      *int64            `json:"volume,omitempty"`
	Unit        string            `json:"unit,omitempty"`
	Transferred bool              `json:"transferred" doc:"Data is known to have left"`
	Reference   string            `json:"reference,omitempty" doc:"Reference of the provider, or the decision of the gateway"`
	Destination string            `json:"destination,omitempty"`
	Attributes  map[string]string `json:"attributes,omitempty"`
}

// Answer is a page of the timeline with what it cannot say.
type Answer struct {
	Items    []Entry     `json:"items"`
	Next     string      `json:"next,omitempty" doc:"Pass as after to get the next page"`
	From     time.Time   `json:"from"`
	To       time.Time   `json:"to"`
	Coverage []*Coverage `json:"coverage"`
	Notes    []string    `json:"notes"`
}

type cursorAt struct {
	At time.Time
	ID string
}

func encodeCursor(c cursorAt) string {
	return base64.RawURLEncoding.EncodeToString([]byte(c.At.UTC().Format(time.RFC3339Nano) + "|" + c.ID))
}

func decodeCursor(s string) (*cursorAt, error) {
	if s == "" {
		return nil, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	at, id, ok := strings.Cut(string(b), "|")
	if err != nil || !ok {
		return nil, fmt.Errorf("%w: the cursor is not one that this API gave", ErrInvalid)
	}
	t, err := time.Parse(time.RFC3339Nano, at)
	if err != nil {
		return nil, fmt.Errorf("%w: the cursor is not one that this API gave", ErrInvalid)
	}
	u, err := ids.ParseUUID(id)
	if err != nil {
		return nil, fmt.Errorf("%w: the cursor is not one that this API gave", ErrInvalid)
	}
	return &cursorAt{t, u.String()}, nil
}

// maxWindow bounds one question.
const maxWindow = 400 * 24 * time.Hour

type scope struct {
	all            bool
	sources, sites []string
}

// Timeline answers who did what, when, and how much of the window has no
// evidence. Looking is recorded.
func (s *Service) Timeline(ctx context.Context, p *authn.Principal, q Query) (*Answer, error) {
	if q.To.IsZero() {
		q.To = s.now()
	}
	if q.From.IsZero() {
		q.From = q.To.AddDate(0, 0, -30)
	}
	if !q.From.Before(q.To) || q.To.Sub(q.From) > maxWindow {
		return nil, fmt.Errorf("%w: ask for a window of at most 400 days that starts before it ends", ErrInvalid)
	}
	if q.Limit <= 0 || q.Limit > 500 {
		q.Limit = 50
	}
	named := 0
	for _, id := range []ids.UUID{q.Object, q.Principal, q.Identity} {
		if !id.IsNil() {
			named++
		}
	}
	if named > 1 {
		return nil, fmt.Errorf("%w: ask about one object, one account or one identity", ErrInvalid)
	}
	after, err := decodeCursor(q.Cursor)
	if err != nil {
		return nil, err
	}
	out := &Answer{Items: []Entry{}, From: q.From, To: q.To, Coverage: []*Coverage{}, Notes: []string{}}
	err = s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		out.Items, out.Coverage, out.Notes, out.Next = []Entry{}, []*Coverage{}, []string{}, ""
		var sc scope
		sc.all, sc.sources, sc.sites = p.Access.Filter(authz.ActivityRead)
		sources, subjects, err := s.subjects(ctx, tx, p, q)
		if err != nil {
			return err
		}
		var entries []Entry
		if !q.Gateway {
			if entries, err = atSources(ctx, tx, sc, q, after); err != nil {
				return err
			}
		}
		// Decisions of gateways belong to the whole organisation.
		if p.Access.Can(authz.ActivityRead) || p.Access.Can(authz.DecisionsRead) {
			decided, err := atGateways(ctx, tx, q, subjects, after)
			if err != nil {
				return err
			}
			entries = append(entries, decided...)
		} else {
			out.Notes = append(out.Notes, "What passed the gateways is not shown: your permission is limited to some sources.")
		}
		slices.SortFunc(entries, func(a, b Entry) int {
			if c := b.At.Compare(a.At); c != 0 {
				return c
			}
			ua, _ := ids.Parse(a.ID[:3], a.ID)
			ub, _ := ids.Parse(b.ID[:3], b.ID)
			return bytes.Compare(ub[:], ua[:])
		})
		if len(entries) > q.Limit {
			entries = entries[:q.Limit]
			last := entries[q.Limit-1]
			u, err := ids.Parse(last.ID[:3], last.ID)
			if err != nil {
				return err
			}
			out.Next = encodeCursor(cursorAt{last.At, u.String()})
		}
		out.Items = append(out.Items, entries...)
		set, err := loadSettings(ctx, tx)
		if err != nil {
			return err
		}
		if !q.Gateway {
			for _, source := range sources {
				c, err := coverage(ctx, tx, source, q.From, q.To, s.now().AddDate(0, 0, -set.RetentionDays))
				if err != nil {
					return err
				}
				out.Coverage = append(out.Coverage, c)
			}
			if len(sources) == 0 {
				out.Notes = append(out.Notes, "No source is watched for this question, so no events here says nothing.")
			}
		}
		detail := map[string]any{"from": q.From.UTC().Format(time.RFC3339), "to": q.To.UTC().Format(time.RFC3339), "returned": len(out.Items)}
		for name, v := range map[string]string{"object": format("obj", q.Object), "principal": format("prn", q.Principal), "identity": format("idn", q.Identity), "source": format("src", q.Source)} {
			if v != "" {
				detail[name] = v
			}
		}
		return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "activity.read", Outcome: audit.Success, Target: audit.Target{Type: "activity"}, Detail: detail})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func format(prefix string, u ids.UUID) string {
	if u.IsNil() {
		return ""
	}
	return ids.Format(prefix, u)
}

// gatewaySubjects are the identifiers under which the asked identity appears at
// gateways.
type gatewaySubjects struct {
	ids  []string
	none bool // the question names somebody who never appears at a gateway
}

// subjects checks that the caller may see what is asked about and finds the
// sources whose coverage belongs to the answer.
func (s *Service) subjects(ctx context.Context, tx db.Tx, p *authn.Principal, q Query) ([]ids.UUID, gatewaySubjects, error) {
	var sub gatewaySubjects
	var sources []string
	one := func(query string, arg ids.UUID) (ids.UUID, error) {
		var source string
		if err := tx.QueryRow(ctx, query, arg.String()).Scan(&source); err != nil {
			if db.IsNoRows(err) {
				return ids.Nil, ErrNotFound
			}
			return ids.Nil, err
		}
		u, err := ids.ParseUUID(source)
		if err != nil {
			return ids.Nil, err
		}
		return u, allowed(ctx, tx, p, authz.ActivityRead, u)
	}
	ofIdentity := func(identity ids.UUID) error {
		var user, service string
		err := tx.QueryRow(ctx, "SELECT COALESCE(user_id::text,''), COALESCE(service_id::text,'') FROM identities WHERE id = $1", identity.String()).Scan(&user, &service)
		if db.IsNoRows(err) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		for prefix, v := range map[string]string{"usr": user, "svc": service} {
			if v == "" {
				continue
			}
			u, err := ids.ParseUUID(v)
			if err != nil {
				return err
			}
			sub.ids = append(sub.ids, ids.Format(prefix, u))
		}
		return nil
	}
	switch {
	case !q.Object.IsNil():
		source, err := one("SELECT source_id::text FROM objects WHERE id = $1", q.Object)
		return []ids.UUID{source}, sub, err
	case !q.Principal.IsNil():
		source, err := one("SELECT source_id::text FROM principals WHERE id = $1", q.Principal)
		if err != nil {
			return nil, sub, err
		}
		var identity string
		if err := tx.QueryRow(ctx, "SELECT COALESCE(identity_id::text,'') FROM principals WHERE id = $1", q.Principal.String()).Scan(&identity); err != nil {
			return nil, sub, err
		}
		if identity != "" {
			u, err := ids.ParseUUID(identity)
			if err != nil {
				return nil, sub, err
			}
			if err := ofIdentity(u); err != nil {
				return nil, sub, err
			}
		}
		sub.none = len(sub.ids) == 0
		return []ids.UUID{source}, sub, nil
	case !q.Identity.IsNil():
		if err := ofIdentity(q.Identity); err != nil {
			return nil, sub, err
		}
		sub.none = len(sub.ids) == 0
	case !q.Source.IsNil():
		if err := allowed(ctx, tx, p, authz.ActivityRead, q.Source); err != nil {
			return nil, sub, err
		}
		return []ids.UUID{q.Source}, sub, nil
	}
	all, only, sites := p.Access.Filter(authz.ActivityRead)
	query := "SELECT s.id::text FROM sources s WHERE s.status <> 'retired' AND ($1 OR s.id = ANY($2::uuid[]) OR s.site_id = ANY($3::uuid[]))"
	args := []any{all, only, sites}
	if !q.Identity.IsNil() {
		query += " AND EXISTS (SELECT 1 FROM principals p WHERE p.source_id = s.id AND p.identity_id = $4)"
		args = append(args, q.Identity.String())
	}
	rows, err := tx.Query(ctx, query+" ORDER BY s.name LIMIT 100", args...)
	if err != nil {
		return nil, sub, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, sub, err
		}
		sources = append(sources, id)
	}
	var out []ids.UUID
	for _, id := range sources {
		u, err := ids.ParseUUID(id)
		if err != nil {
			return nil, sub, err
		}
		out = append(out, u)
	}
	return out, sub, rows.Err()
}

// atSources reads the stored activity.
func atSources(ctx context.Context, tx db.Tx, sc scope, q Query, after *cursorAt) ([]Entry, error) {
	args := []any{q.From, q.To}
	where := "a.at >= $1 AND a.at < $2"
	and := func(cond string, v any) {
		args = append(args, v)
		where += " AND " + strings.ReplaceAll(cond, "?", fmt.Sprintf("$%d", len(args)))
	}
	if !sc.all {
		args = append(args, sc.sources, sc.sites)
		where += fmt.Sprintf(" AND (a.source_id = ANY($%d::uuid[]) OR a.source_id IN (SELECT id FROM sources WHERE site_id = ANY($%d::uuid[])))", len(args)-1, len(args))
	}
	if !q.Object.IsNil() {
		and("a.object_id = ?", q.Object.String())
	}
	if !q.Principal.IsNil() {
		and("a.principal_id = ?", q.Principal.String())
	}
	if !q.Source.IsNil() {
		and("a.source_id = ?", q.Source.String())
	}
	if q.Actor != "" {
		and("a.principal_id IS NULL AND a.principal_ref = ?", q.Actor)
	}
	if q.Action != "" {
		and("a.action = ?", q.Action)
	}
	if q.Outcome != "" {
		and("a.outcome = ?", q.Outcome)
	}
	if after != nil {
		args = append(args, after.At, after.ID)
		// The first condition lets partitions and indexes be skipped.
		where += fmt.Sprintf(" AND a.at <= $%d AND (a.at, a.id) < ($%d, $%d::uuid)", len(args)-1, len(args)-1, len(args))
	}
	args = append(args, q.Limit+1)
	newest := fmt.Sprintf(" ORDER BY a.at DESC, a.id DESC LIMIT $%d", len(args))
	page := "SELECT * FROM activity a WHERE " + where + newest
	if !q.Identity.IsNil() {
		// The newest of each account of the identity, then the newest of those.
		// Asked as one condition, the database may walk all activity instead.
		args = append(args, q.Identity.String())
		page = fmt.Sprintf("SELECT a.* FROM principals who CROSS JOIN LATERAL (SELECT * FROM activity a WHERE a.principal_id = who.id AND %s%s) a WHERE who.identity_id = $%d%s", where, newest, len(args), newest)
	}
	// Names are joined to the page only, not to every row that is sorted.
	rows, err := tx.Query(ctx, `SELECT a.id::text, a.at, a.received_at, a.source_id::text, COALESCE(a.principal_id::text,''), COALESCE(p.name, a.principal_ref), a.principal_id IS NOT NULL, COALESCE(a.object_id::text,''), COALESCE(o.path, a.object_ref),
			a.action, a.outcome, a.native, a.client, a.address, a.volume, a.volume_unit, a.transferred, a.event_ref, a.attributes
		FROM (`+page+`) a
		LEFT JOIN principals p ON p.id = a.principal_id LEFT JOIN objects o ON o.id = a.object_id ORDER BY a.at DESC, a.id DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		e := Entry{Origin: "source"}
		var id, source, principal, object string
		var attrs []byte
		if err := rows.Scan(&id, &e.At, &e.ReceivedAt, &source, &principal, &e.ActorName, &e.Resolved, &object, &e.ObjectName, &e.Action, &e.Outcome, &e.Native, &e.Client, &e.Address, &e.Volume, &e.Unit, &e.Transferred, &e.Reference, &attrs); err != nil {
			return nil, err
		}
		for _, x := range []struct {
			to           *string
			prefix, from string
		}{{&e.ID, "act", id}, {&e.Source, "src", source}, {&e.Principal, "prn", principal}, {&e.Object, "obj", object}} {
			if x.from == "" {
				continue
			}
			u, err := ids.ParseUUID(x.from)
			if err != nil {
				return nil, err
			}
			*x.to = ids.Format(x.prefix, u)
		}
		if err := json.Unmarshal(attrs, &e.Attributes); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// atGateways reads the decisions that belong to the question. They are not
// copied into the activity.
func atGateways(ctx context.Context, tx db.Tx, q Query, sub gatewaySubjects, after *cursorAt) ([]Entry, error) {
	if sub.none || q.Actor != "" && !strings.HasPrefix(q.Actor, "svc_") && !strings.HasPrefix(q.Actor, "usr_") {
		return nil, nil
	}
	args := []any{q.From, q.To}
	where := "d.at >= $1 AND d.at < $2"
	and := func(cond string, v any) {
		args = append(args, v)
		where += " AND " + strings.ReplaceAll(cond, "?", fmt.Sprintf("$%d", len(args)))
	}
	resource := func(key, value string) error {
		b, err := json.Marshal([]map[string]string{{key: value}})
		and("(d.record->'request'->'resources') @> ?::jsonb", string(b))
		return err
	}
	switch {
	case !q.Object.IsNil():
		if err := resource("ref", ids.Format("obj", q.Object)); err != nil {
			return nil, err
		}
	case len(sub.ids) > 0:
		and("(d.subject_id = ANY(?) OR d.on_behalf_of = ANY(?))", sub.ids)
	case !q.Source.IsNil():
		if err := resource("source", ids.Format("src", q.Source)); err != nil {
			return nil, err
		}
	}
	if q.Actor != "" {
		and("d.subject_id = ?", q.Actor)
	}
	if q.Action != "" {
		and("d.action = ?", q.Action)
	}
	if q.Gateway {
		where += " AND d.record->'release'->>'status' IN ('forwarded','transformed','interrupted','unknown')"
	}
	switch q.Outcome {
	case OutcomeDenied:
		where += " AND d.outcome = 'deny'"
	case OutcomeSuccess:
		where += " AND d.outcome <> 'deny'"
	case OutcomeUnknown:
		return nil, nil
	}
	if after != nil {
		args = append(args, after.At, after.ID)
		where += fmt.Sprintf(" AND d.at <= $%d AND (d.at, d.id) < ($%d, $%d::uuid)", len(args)-1, len(args)-1, len(args))
	}
	args = append(args, q.Limit+1)
	rows, err := tx.Query(ctx, `SELECT d.id::text, d.at, d.received_at, d.subject_id, COALESCE(s.name, d.subject_id), d.action, d.outcome, d.mode, d.channel, COALESCE(t.name, d.record->'request'->'destination'->>'kind', ''),
			COALESCE(d.record->'release'->>'status',''), COALESCE((d.record->'release'->>'bytes')::bigint, 0), COALESCE(d.record->'request'->'resources'->0->>'ref','')
		FROM (SELECT * FROM decisions d WHERE `+where+fmt.Sprintf(" ORDER BY d.at DESC, d.id DESC LIMIT $%d) d", len(args))+`
		LEFT JOIN service_identities s ON s.id = datactl.id_from_text(d.subject_id) LEFT JOIN destinations t ON t.id = datactl.id_from_text(d.destination_id)
		ORDER BY d.at DESC, d.id DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		e := Entry{Origin: "gateway"}
		var id, subject, outcome, mode, channel, status, resource string
		var bytes_ int64
		if err := rows.Scan(&id, &e.At, &e.ReceivedAt, &subject, &e.ActorName, &e.Action, &outcome, &mode, &channel, &e.Destination, &status, &bytes_, &resource); err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return nil, err
		}
		e.ID, e.Reference, e.Resolved, e.ObjectName = ids.Format("dec", u), ids.Format("dec", u), strings.HasPrefix(subject, "svc_") || strings.HasPrefix(subject, "usr_"), resource
		e.Outcome, e.Native = OutcomeSuccess, channel+" "+outcome
		// Only what was released has left; a decision that was only observed or
		// coached did not stop anything.
		released := status == "forwarded" || status == "transformed" || status == "interrupted"
		if outcome == "deny" && mode == "enforce" {
			e.Outcome = OutcomeDenied
		}
		if status == "unknown" {
			e.Outcome = OutcomeUnknown
		}
		if released {
			e.Transferred = true
			e.Volume, e.Unit = &bytes_, UnitBytes
		}
		e.Attributes = map[string]string{"decision": outcome, "mode": mode, "release": status}
		out = append(out, e)
	}
	return out, rows.Err()
}
