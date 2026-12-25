package gatewayctl

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/bundle"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

func decode(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }

// Group is a set of gateways that run the same policy in the same mode.
type Group struct {
	Name       string    `json:"name"`
	Mode       string    `json:"mode" enum:"enforce,coach,observe"`
	OnStale    string    `json:"on_stale" enum:"deny,continue"`
	StaleAfter int64     `json:"stale_after_seconds"`
	PolicyID   string    `json:"policy_id,omitempty"`
	PolicyName string    `json:"policy_name,omitempty"`
	Revision   *int64    `json:"revision,omitempty"`
	Sequence   int64     `json:"sequence" doc:"Current bundle sequence"`
	UpdatedAt  time.Time `json:"updated_at"`
	Gateways   []Gateway `json:"gateways"`
}

// Gateway is one enforcement point and what it reports.
type Gateway struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Group       string          `json:"group"`
	Sequence    int64           `json:"sequence" doc:"Bundle the gateway enforces"`
	Current     bool            `json:"current" doc:"The gateway runs the newest bundle of its group"`
	AppliedAt   *time.Time      `json:"applied_at,omitempty"`
	HeartbeatAt *time.Time      `json:"heartbeat_at,omitempty"`
	Protection  string          `json:"protection" doc:"active, degraded, stale, offline or never_connected"`
	Why         string          `json:"why"`
	Version     string          `json:"version"`
	Address     string          `json:"address"`
	Report      json.RawMessage `json:"report"`
	RecordGap   bool            `json:"record_gap" doc:"Decision records are missing from this gateway"`
	Copies      []Copy          `json:"copies" doc:"The processes that run as this gateway, for example the replicas in a cluster, and those that disappeared in the last day. The members above summarise them: the oldest bundle and the latest report"`
}

// Copy is one process of a gateway with a state directory of its own.
type Copy struct {
	ID          string     `json:"id"`
	Sequence    int64      `json:"sequence"`
	Current     bool       `json:"current"`
	AppliedAt   *time.Time `json:"applied_at,omitempty"`
	FirstSeenAt time.Time  `json:"first_seen_at"`
	HeartbeatAt time.Time  `json:"heartbeat_at"`
	Version     string     `json:"version"`
	Address     string     `json:"address"`
	RecordGap   bool       `json:"record_gap"`
	Waiting     int64      `json:"waiting" doc:"Decision records that it had not sent yet at its last report"`
	Gone        bool       `json:"gone,omitempty" doc:"It fell silent without ending in order"`

	report json.RawMessage
}

// Rollout is one change of what a group enforces.
type Rollout struct {
	ID        string    `json:"id"`
	Group     string    `json:"group"`
	PolicyID  string    `json:"policy_id"`
	Revision  int64     `json:"revision"`
	Mode      string    `json:"mode"`
	Kind      string    `json:"kind"`
	Reason    string    `json:"reason"`
	StartedBy string    `json:"started_by"`
	StartedAt time.Time `json:"started_at"`
}

// DeployInput changes what a group enforces.
type DeployInput struct {
	PolicyID string `json:"policy_id" maxLength:"40"`
	Revision int64  `json:"revision" minimum:"1"`
	Mode     string `json:"mode" enum:"enforce,coach,observe"`
	Reason   string `json:"reason" minLength:"3" maxLength:"500"`
	Rollback bool   `json:"rollback" doc:"Return to a revision that this group ran before"`
}

// Deploy puts an approved revision on a group. The bundle sequence always
// rises, so a rollback is a new bundle with older content and an old bundle
// can never be replayed to a gateway.
func (s *Service) Deploy(ctx context.Context, p *authn.Principal, group string, in DeployInput) (*Group, error) {
	set, err := ids.Parse("pol", in.PolicyID)
	if err != nil {
		return nil, err
	}
	var out *Group
	err = s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if err := ensureGroup(ctx, tx, p.Tenant, group); err != nil {
			return err
		}
		var status string
		if err := tx.QueryRow(ctx, "SELECT status FROM policy_revisions WHERE set_id = $1 AND revision = $2", set.String(), in.Revision).Scan(&status); err != nil {
			if db.IsNoRows(err) {
				return ErrNotFound
			}
			return err
		}
		if status != "approved" {
			return fmt.Errorf("%w: only an approved revision can be deployed; this one is %s", ErrConflict, status)
		}
		var curSet *string
		var curRev *int64
		var curMode string
		if err := tx.QueryRow(ctx, "SELECT set_id::text, revision, mode FROM gateway_groups WHERE name = $1 FOR UPDATE", group).Scan(&curSet, &curRev, &curMode); err != nil {
			return err
		}
		same := curSet != nil && *curSet == set.String() && curRev != nil && *curRev == in.Revision
		if same && curMode == in.Mode {
			return fmt.Errorf("%w: the group already runs this revision in this mode", ErrConflict)
		}
		kind := "deploy"
		switch {
		case same:
			kind = "mode"
		case in.Rollback:
			kind = "rollback"
			var before bool
			if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM policy_rollouts WHERE group_name = $1 AND set_id = $2 AND revision = $3)", group, set.String(), in.Revision).Scan(&before); err != nil {
				return err
			}
			if !before {
				return fmt.Errorf("%w: this group never ran revision %d", ErrConflict, in.Revision)
			}
		}
		if _, err := tx.Exec(ctx, "UPDATE gateway_groups SET set_id = $1, revision = $2, mode = $3, updated_by = $4, updated_at = now() WHERE name = $5", set.String(), in.Revision, in.Mode, p.ID.String(), group); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO policy_rollouts (tenant_id, id, group_name, set_id, revision, mode, kind, reason, started_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
			p.Tenant.String(), ids.New().String(), group, set.String(), in.Revision, in.Mode, kind, in.Reason, p.ID.String()); err != nil {
			return err
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "policy.deploy", Outcome: audit.Success, Target: audit.Target{Type: "gateway_group", ID: group},
			Detail: map[string]any{"policy": in.PolicyID, "revision": in.Revision, "mode": in.Mode, "kind": kind, "previous_mode": curMode}}); err != nil {
			return err
		}
		if err := s.rebuild(ctx, tx, p.Tenant, group, "policy."+kind); err != nil {
			return err
		}
		gs, err := listGroups(ctx, tx, group)
		if err == nil && len(gs) == 1 {
			out = &gs[0]
		}
		return err
	})
	return out, err
}

// GroupInput says how the gateways of a group behave when they are cut off.
type GroupInput struct {
	OnStale    string `json:"on_stale" enum:"deny,continue" doc:"What happens to requests when the policy of a gateway is older than the limit"`
	StaleAfter int64  `json:"stale_after_seconds" minimum:"300" maximum:"2592000" doc:"How old the policy of a gateway may get"`
}

// maxGroups bounds the work of one change: every group gets a bundle of its own.
const maxGroups = 200

// SetGroup creates a group of gateways, or changes how its members behave when
// they are cut off from the control plane.
func (s *Service) SetGroup(ctx context.Context, p *authn.Principal, group string, in GroupInput) (*Group, error) {
	var out *Group
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		tag, err := tx.Exec(ctx, "INSERT INTO gateway_groups (tenant_id, name) SELECT $1, $2 WHERE (SELECT count(*) FROM gateway_groups) < $3 ON CONFLICT DO NOTHING", p.Tenant.String(), group, maxGroups)
		if err != nil {
			return err
		}
		created := tag.RowsAffected() == 1
		if tag, err = tx.Exec(ctx, "UPDATE gateway_groups SET on_stale = $1, stale_after = make_interval(secs => $2::double precision), updated_by = $3, updated_at = now() WHERE name = $4", in.OnStale, in.StaleAfter, p.ID.String(), group); err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return fmt.Errorf("%w: there are %d groups already; use one of them", ErrConflict, maxGroups)
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "gateway_group.set", Outcome: audit.Success, Target: audit.Target{Type: "gateway_group", ID: group},
			Detail: map[string]any{"created": created, "on_stale": in.OnStale, "stale_after_seconds": in.StaleAfter}}); err != nil {
			return err
		}
		if err := s.rebuild(ctx, tx, p.Tenant, group, "group.set"); err != nil {
			return err
		}
		gs, err := listGroups(ctx, tx, group)
		if err == nil && len(gs) == 1 {
			out = &gs[0]
		}
		return err
	})
	return out, err
}

// MoveGateway puts a gateway into another group, so that it follows the policy
// of that group from its next look on. A few gateways in a group of their own
// try a policy before the others get it.
func (s *Service) MoveGateway(ctx context.Context, p *authn.Principal, gateway ids.UUID, group, reason string) (*Group, error) {
	var out *Group
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		var kind, old string
		err := tx.QueryRow(ctx, "SELECT s.kind, COALESCE(m.group_name, 'default') FROM service_identities s LEFT JOIN gateway_group_members m ON m.gateway_id = s.id WHERE s.id = $1 AND s.status <> 'revoked' FOR UPDATE OF s", gateway.String()).Scan(&kind, &old)
		if db.IsNoRows(err) || err == nil && kind != "gateway" {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if old == group {
			return fmt.Errorf("%w: the gateway is in this group already", ErrConflict)
		}
		// Both groups stay as they are while this looks at them. A gateway takes
		// only a bundle with a higher number than the one it has, and every
		// group counts for itself.
		rows, err := tx.Query(ctx, "SELECT name, set_id IS NOT NULL, sequence FROM gateway_groups WHERE name IN ($1, $2) ORDER BY name FOR UPDATE", old, group)
		if err != nil {
			return err
		}
		known, ready, floor := false, false, int64(0)
		for rows.Next() {
			var name string
			var policy bool
			var seq int64
			if err := rows.Scan(&name, &policy, &seq); err != nil {
				rows.Close()
				return err
			}
			if name == group {
				known, ready = true, policy
			}
			floor = max(floor, seq)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		switch {
		case !known:
			return ErrNotFound
		case !ready:
			return fmt.Errorf("%w: this group has no policy yet, and a gateway without one refuses everything; deploy one to the group first", ErrConflict)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO gateway_group_members (tenant_id, gateway_id, group_name) VALUES ($1,$2,$3) ON CONFLICT (tenant_id, gateway_id) DO UPDATE SET group_name = EXCLUDED.group_name", p.Tenant.String(), gateway.String(), group); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE gateway_groups SET sequence = GREATEST(sequence, $1, (SELECT COALESCE(max(sequence), 0) FROM gateway_copies WHERE gateway_id = $2)) WHERE name = $3", floor, gateway.String(), group); err != nil {
			return err
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "gateway.move", Outcome: audit.Success, Reason: reason, Target: audit.Target{Type: "gateway", ID: ids.Format("svc", gateway)},
			Detail: map[string]any{"from": old, "to": group}}); err != nil {
			return err
		}
		if err := s.rebuild(ctx, tx, p.Tenant, group, "gateway.move"); err != nil {
			return err
		}
		// The gateway waits for news of its old group.
		if _, err := tx.Exec(ctx, "SELECT pg_notify('datactl_bundle', $1)", p.Tenant.String()+"/"+old); err != nil {
			return err
		}
		gs, err := listGroups(ctx, tx, group)
		if err == nil && len(gs) == 1 {
			out = &gs[0]
		}
		return err
	})
	return out, err
}

// offlineAfter is how long without a heartbeat before a gateway counts as
// offline.
const offlineAfter = 90 * time.Second

func listGroups(ctx context.Context, tx db.Tx, one string) ([]Group, error) {
	rows, err := tx.Query(ctx, `SELECT g.name, g.mode, g.on_stale, extract(epoch FROM g.stale_after)::bigint, COALESCE(g.set_id::text,''), COALESCE(p.name,''), g.revision, g.sequence, g.updated_at
		FROM gateway_groups g LEFT JOIN policy_sets p ON p.id = g.set_id WHERE ($1 = '' OR g.name = $1) ORDER BY g.name LIMIT 1000`, one)
	if err != nil {
		return nil, err
	}
	out := []Group{}
	for rows.Next() {
		g := Group{Gateways: []Gateway{}}
		var set string
		if err := rows.Scan(&g.Name, &g.Mode, &g.OnStale, &g.StaleAfter, &set, &g.PolicyName, &g.Revision, &g.Sequence, &g.UpdatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		if set != "" {
			u, err := ids.ParseUUID(set)
			if err != nil {
				rows.Close()
				return nil, err
			}
			g.PolicyID = ids.Format("pol", u)
		}
		out = append(out, g)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	copies, err := listCopies(ctx, tx)
	if err != nil {
		return nil, err
	}
	rows, err = tx.Query(ctx, `SELECT s.id::text, s.name, s.status, COALESCE(m.group_name, 'default')
		FROM service_identities s LEFT JOIN gateway_group_members m ON m.gateway_id = s.id
		WHERE s.kind = 'gateway' AND s.status <> 'revoked' ORDER BY s.name LIMIT 10000`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := time.Now()
	for rows.Next() {
		var g Gateway
		var id, status string
		if err := rows.Scan(&id, &g.Name, &status, &g.Group); err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return nil, err
		}
		g.ID = ids.Format("svc", u)
		for i := range out {
			if out[i].Name != g.Group {
				continue
			}
			g.summarise(copies[id], out[i], now)
			g.Protection, g.Why = protection(g, out[i], status, now)
			out[i].Gateways = append(out[i].Gateways, g)
		}
	}
	return out, rows.Err()
}

// goneFor is how long a copy that fell silent is shown.
const goneFor = 24 * time.Hour

// listCopies returns the copies of every gateway that run or disappeared. Those
// that ended in order are of no interest, except the last one of a gateway that
// is switched off.
func listCopies(ctx context.Context, tx db.Tx) (map[string][]Copy, error) {
	rows, err := tx.Query(ctx, `SELECT gateway_id::text, id::text, sequence, applied_at, first_seen_at, heartbeat_at, version, address, report, record_gap, waiting FROM gateway_copies c
		WHERE stopped_at IS NULL OR NOT EXISTS (SELECT 1 FROM gateway_copies n WHERE n.gateway_id = c.gateway_id AND (n.stopped_at IS NULL OR n.heartbeat_at > c.heartbeat_at))
		ORDER BY gateway_id, heartbeat_at DESC LIMIT 20000`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]Copy{}
	for rows.Next() {
		var c Copy
		var gateway, id string
		if err := rows.Scan(&gateway, &id, &c.Sequence, &c.AppliedAt, &c.FirstSeenAt, &c.HeartbeatAt, &c.Version, &c.Address, &c.report, &c.RecordGap, &c.Waiting); err != nil {
			return nil, err
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return nil, err
		}
		c.ID = ids.Format("cpy", u)
		out[gateway] = append(out[gateway], c)
	}
	return out, rows.Err()
}

// silentFor is how long a copy may be silent before that goes into the trail.
const silentFor = time.Hour

// Tidy records copies that disappeared without ending in order and forgets
// copies that nobody needs to see any more. Their decisions stay.
func (s *Service) Tidy(ctx context.Context, tenant ids.UUID) (int, error) {
	n := 0
	err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		n = 0
		rows, err := tx.Query(ctx, "UPDATE gateway_copies SET lost_at = now() WHERE stopped_at IS NULL AND lost_at IS NULL AND heartbeat_at < now() - make_interval(secs => $1) RETURNING gateway_id::text, id::text, heartbeat_at, waiting, last_record, (SELECT count(*) FROM mail_holds m WHERE m.gateway_id = gateway_copies.gateway_id AND m.copy_id = gateway_copies.id AND m.state = 'held')", silentFor.Seconds())
		if err != nil {
			return err
		}
		var lost []audit.Event
		for rows.Next() {
			var gateway, id string
			var at time.Time
			var waiting, last, held int64
			if err := rows.Scan(&gateway, &id, &at, &waiting, &last, &held); err != nil {
				rows.Close()
				return err
			}
			g, err1 := ids.ParseUUID(gateway)
			c, err2 := ids.ParseUUID(id)
			if err := errors.Join(err1, err2); err != nil {
				rows.Close()
				return err
			}
			lost = append(lost, audit.Event{Actor: audit.System, Action: "gateway.copy_silent", Outcome: audit.Failed, Target: audit.Target{Type: "gateway", ID: ids.Format("svc", g)},
				Detail: map[string]any{"copy": ids.Format("cpy", c), "last_report": at.UTC().Format(time.RFC3339), "records_waiting": waiting, "last_record": last, "held_mail": held}})
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, e := range lost {
			if err := audit.Append(ctx, tx, tenant, e); err != nil {
				return err
			}
			n++
		}
		// The newest copy of a gateway stays, so that it is never shown as one
		// that has not connected yet.
		_, err = tx.Exec(ctx, `DELETE FROM gateway_copies c WHERE (c.stopped_at < now() - interval '30 days' OR c.lost_at < now() - interval '90 days')
			AND EXISTS (SELECT 1 FROM gateway_copies n WHERE n.gateway_id = c.gateway_id AND n.heartbeat_at > c.heartbeat_at)`)
		if err != nil {
			return err
		}
		// Held mail is kept with addresses of people, so not for ever: a while
		// after it was decided, or ran out.
		keep := s.MailRetention
		if keep <= 0 {
			keep = DefaultMailRetention
		}
		_, err = tx.Exec(ctx, "DELETE FROM mail_holds WHERE COALESCE(decided_at, expires_at) < now() - make_interval(secs => $1)", keep.Seconds())
		return err
	})
	return n, err
}

// summarise fills in what the copies of a gateway say together. The newest
// report comes first in the list.
func (g *Gateway) summarise(copies []Copy, gr Group, now time.Time) {
	g.Copies, g.Report = []Copy{}, json.RawMessage("{}")
	for i, c := range copies {
		silent := now.Sub(c.HeartbeatAt)
		c.Current, c.Gone = c.Sequence == gr.Sequence, silent > offlineAfter && i > 0
		if i == 0 {
			g.HeartbeatAt, g.AppliedAt, g.Version, g.Address, g.Report, g.Sequence, g.Current = &c.HeartbeatAt, c.AppliedAt, c.Version, c.Address, c.report, c.Sequence, c.Current
		}
		if i > 0 && silent > goneFor && c.Waiting == 0 {
			continue
		}
		if !c.Gone {
			g.Sequence, g.Current = min(g.Sequence, c.Sequence), g.Current && c.Current
		}
		g.RecordGap = g.RecordGap || c.RecordGap
		g.Copies = append(g.Copies, c)
	}
}

func protection(g Gateway, gr Group, status string, now time.Time) (string, string) {
	behind, live, held := 0, 0, int64(0)
	for _, c := range g.Copies {
		if c.Gone {
			held += c.Waiting
			continue
		}
		live++
		if !c.Current {
			behind++
		}
	}
	switch {
	case g.HeartbeatAt == nil:
		return "never_connected", "This gateway has not reported yet."
	case status == "suspended":
		return "offline", "An administrator suspended this gateway."
	case now.Sub(*g.HeartbeatAt) > offlineAfter:
		return "offline", "No report since " + g.HeartbeatAt.UTC().Format(time.RFC3339) + ". The gateway keeps its last bundle and applies its stale rule."
	case gr.Revision == nil:
		return "degraded", "No policy is deployed to this group, so the gateway refuses every request."
	case behind > 0 && live > 1:
		return "degraded", fmt.Sprintf("%d of %d copies of this gateway have not applied the newest bundle yet.", behind, live)
	case !g.Current:
		return "degraded", "The gateway has not applied the newest bundle yet."
	case held > 0:
		return "degraded", fmt.Sprintf("A copy of this gateway fell silent before it had sent %d decision records. They arrive when it starts again with the same state directory.", held)
	case g.RecordGap:
		return "degraded", "Some decision records of this gateway are missing."
	case gr.Mode == "observe":
		return "degraded", "The group observes and does not prevent."
	}
	return "active", "The gateway enforces the current policy."
}

// SignedBundle returns the newest bundle of the gateway's group when it is
// newer than after.
func (s *Service) SignedBundle(ctx context.Context, tenant, gateway ids.UUID, after int64) (*bundle.Signed, string, error) {
	var out *bundle.Signed
	group := "default"
	err := s.DB.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		out = nil
		if err := tx.QueryRow(ctx, "SELECT COALESCE((SELECT group_name FROM gateway_group_members WHERE gateway_id = $1), 'default')", gateway.String()).Scan(&group); err != nil {
			return err
		}
		if err := ensureGroup(ctx, tx, tenant, group); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM gateway_bundles WHERE group_name = $1", group).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			if err := s.rebuild(ctx, tx, tenant, group, "first.contact"); err != nil {
				return err
			}
		}
		var sig []byte
		b := &bundle.Signed{}
		err := tx.QueryRow(ctx, "SELECT payload, key_id, signature FROM gateway_bundles WHERE group_name = $1 AND sequence > $2 ORDER BY sequence DESC LIMIT 1", group, after).Scan(&b.Payload, &b.KeyID, &sig)
		if db.IsNoRows(err) {
			return nil
		}
		if err != nil {
			return err
		}
		b.Signature = base64.StdEncoding.EncodeToString(sig)
		out = b
		return nil
	})
	return out, group, err
}
