package activity

import (
	"context"
	"encoding/json"
	"time"

	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

var strength = map[string]int{ActionList: 1, ActionRead: 2, ActionWrite: 3, ActionAdmin: 4, ActionShare: 5, ActionDelete: 6}

// merged removes events of one batch that have the same key, keeping the one
// that says most about what was done.
func merged(events []Event) []Event {
	at := map[string]int{}
	out := events[:0]
	for _, e := range events {
		i, seen := at[e.Key]
		if !seen {
			at[e.Key] = len(out)
			out = append(out, e)
			continue
		}
		if strength[e.Action] > strength[out[i].Action] {
			e.Volume, e.Unit = max(e.Volume, out[i].Volume), firstOf(e.Unit, out[i].Unit)
			out[i] = e
		}
	}
	return out
}

// storing is one batch of events of a feed.
type storing struct {
	feed       *feed
	events     []Event
	quiet      bool // builds baselines only
	stored     int
	unresolved int
}

// store resolves and writes a batch once. Events that are already there are
// skipped, whoever stored them.
func (s *Service) store(ctx context.Context, tx db.Tx, tenant ids.UUID, b *storing) error {
	for i := range b.events {
		b.events[i].sanitize()
	}
	events := merged(b.events)
	if len(events) == 0 {
		return nil
	}
	f := b.feed
	r, err := newResolver(ctx, tx, f.source, f.sourceKind, events)
	if err != nil {
		return err
	}
	now := s.now()
	n := len(events)
	var (
		idList, principals, prefs, objects, orefs, actions_, outcomes_, natives, clients, addresses, erefs, units, attrs = make([]string, n), make([]*string, n), make([]string, n), make([]*string, n), make([]string, n), make([]string, n), make([]string, n), make([]string, n), make([]string, n), make([]string, n), make([]string, n), make([]string, n), make([]string, n)
		ats                                                                                                              = make([]time.Time, n)
		volumes                                                                                                          = make([]*int64, n)
		transfers                                                                                                        = make([]bool, n)
		keyList                                                                                                          = make([][]byte, n)
	)
	// Keys of imports are chosen by the sender, so they count within one feed.
	scope := ""
	if f.kind().origin == fromPush || f.Kind == FeedImportDatactl || f.Kind == FeedImportOCSF {
		scope = f.id.String()
	}
	for i, e := range events {
		p, o := r.who(e.Who), r.what(e.What)
		var a map[string]string
		prefs[i], orefs[i], a = refs(e, p, o)
		if p != nil {
			principals[i] = nilText(p.id)
		} else {
			b.unresolved++
		}
		if o != nil {
			objects[i] = nilText(o.id)
		}
		if e.At.After(now.Add(maxSkew)) {
			a["clock"] = "ahead"
		}
		raw, err := json.Marshal(a)
		if err != nil {
			return err
		}
		idList[i], ats[i] = ids.New().String(), e.At.Truncate(time.Microsecond)
		keyList[i] = crypto.HashBytes([]byte(scope + "\x00" + e.Key))
		actions_[i], outcomes_[i], natives[i], clients[i], addresses[i], erefs[i], units[i], attrs[i] = e.Action, e.Outcome, clip(e.Native, 60), e.Client, e.Address, e.Ref, e.Unit, string(raw)
		if e.Unit != "" {
			v := e.Volume
			volumes[i] = &v
		}
		transfers[i] = e.Transfer
	}
	same := " AND a.at = x.at"
	if scope != "" {
		// A sender that repeats an event with another time still repeats it.
		same = ""
	}
	tag, err := tx.Exec(ctx, `WITH x AS (
			SELECT * FROM unnest($4::uuid[], $5::timestamptz[], $6::uuid[], $7::text[], $8::uuid[], $9::text[], $10::text[], $11::text[], $12::text[], $13::text[], $14::bigint[], $15::text[], $16::text[], $17::bytea[], $18::text[], $19::boolean[], $20::text[])
				AS t(id, at, principal_id, principal_ref, object_id, object_ref, action, outcome, native, client, volume, unit, address, key, ref, transferred, attributes)),
		added AS (
			INSERT INTO activity (tenant_id, id, source_id, at, received_at, principal_id, principal_ref, object_id, object_ref, action, outcome, native, client, volume, volume_unit, address, feed_id, event_key, event_ref, transferred, attributes)
			SELECT $1, id, $2, at, $3, principal_id, principal_ref, object_id, object_ref, action, outcome, native, client, volume, unit, address, $21, key, ref, transferred, attributes::jsonb FROM x
			WHERE NOT EXISTS (SELECT 1 FROM activity a WHERE a.source_id = $2 AND a.event_key = x.key`+same+`)
			ON CONFLICT DO NOTHING RETURNING id, at)
		INSERT INTO activity_pending (tenant_id, source_id, at, id, quiet) SELECT $1, $2, at, id, $22 FROM added`,
		tenant.String(), f.source.String(), now, idList, ats, principals, prefs, objects, orefs, actions_, outcomes_, natives, clients, volumes, units, addresses, keyList, erefs, transfers, attrs, f.id.String(), b.quiet)
	if err != nil {
		return err
	}
	b.stored += int(tag.RowsAffected())
	return nil
}
