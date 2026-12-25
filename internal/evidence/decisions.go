package evidence

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/ctlplne/datactl/internal/canon"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
)

// decisionsSection writes gateway decisions as safe facts. A decision record at
// the gateway holds more, for example the explanation; the bundle keeps the
// columns that identify who asked for what, what was decided and under which
// policy, and a digest of the stated purpose instead of its text.
func (r *run) decisionsSection(ctx context.Context, tx db.Tx) error {
	e, err := r.z.create("decisions.jsonl", schemaDecision)
	if err != nil {
		return err
	}
	defer e.finish()
	rec := &Records{e: e}
	v := r.req.Visibility
	if r.scope.Kind != "range" {
		return nil // a set of changes has no gateway decisions
	}
	if !v.allDecisions() && len(v.DecisionSites) == 0 {
		r.gap("section.denied", "The requester may not read gateway decisions, so none are included.", map[string]any{"section": "decisions"})
		return nil
	}
	limit := r.Limits.Decisions
	rows, err := tx.Query(ctx, `SELECT d.id::text, d.at, COALESCE(d.gateway_id::text,''), d.channel, d.action, d.outcome, d.mode, d.subject_id, d.on_behalf_of, d.grant_id, d.purpose,
		d.destination_id, d.rule_id, d.code, d.classes, d.max_tier, d.policy_set, d.policy_revision, d.bundle_sequence, d.observed, COALESCE(d.record #>> '{decision,policy,digest}','')
		FROM decisions d LEFT JOIN service_identities g ON g.id = d.gateway_id
		WHERE d.at >= COALESCE($1::timestamptz, '-infinity') AND d.at < $2 AND ($3 OR g.site_id = ANY($4::uuid[]))
		ORDER BY d.at, d.id LIMIT $5`, r.scope.From, r.scope.To, v.allDecisions(), v.DecisionSites, limit+1)
	if err != nil {
		return err
	}
	defer rows.Close()
	n := 0
	cut := false
	for rows.Next() {
		var id, gateway, channel, action, outcome, mode, subject, behalf, grant, purpose, destination, rule, code, tier, set, policyDigest string
		var at time.Time
		var classes, observed []string
		var revision, sequence int64
		if err := rows.Scan(&id, &at, &gateway, &channel, &action, &outcome, &mode, &subject, &behalf, &grant, &purpose, &destination, &rule, &code,
			&classes, &tier, &set, &revision, &sequence, &observed, &policyDigest); err != nil {
			return err
		}
		if n++; n > limit {
			r.gap("decisions.truncated", fmt.Sprintf("Only the first %d decisions are included.", limit), map[string]any{"limit": limit})
			cut = true
			break
		}
		u, err := ids.ParseUUID(id)
		if err != nil {
			return err
		}
		d := map[string]any{"schema": schemaDecision, "id": ids.Format("dec", u), "at": timeText(at), "channel": channel, "action": action, "outcome": outcome, "mode": mode,
			"subject": subject, "classes": nz(classes), "observed": nz(observed), "bundle_sequence": sequence}
		if g, err := ids.ParseUUID(gateway); err == nil {
			d["gateway"] = ids.Format("svc", g)
		}
		for k, val := range map[string]string{"on_behalf_of": behalf, "grant": grant, "destination": destination, "rule": rule, "code": code, "tier": tier, "policy_set": set, "policy_digest": policyDigest} {
			if val != "" {
				d[k] = val
			}
		}
		if purpose != "" {
			d["purpose_digest"] = crypto.Digest([]byte(purpose))
		}
		if set != "" {
			d["policy_revision"] = revision
			r.policies[set+"/"+strconv.FormatInt(revision, 10)] = true
		}
		r.mention(behalf)
		if err := rec.Add(d); err != nil {
			if errors.Is(err, ErrLimit) {
				r.gap("decisions.truncated", fmt.Sprintf("Only the first %d decisions are included.", rec.Count()), map[string]any{"limit": rec.Count()})
				cut = true
				break
			}
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if !v.allDecisions() && !cut {
		var total int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM decisions WHERE at >= COALESCE($1::timestamptz, '-infinity') AND at < $2", r.scope.From, r.scope.To).Scan(&total); err != nil {
			return err
		}
		if hidden := total - int(rec.Count()); hidden > 0 {
			r.gap("decisions.outside_scope", fmt.Sprintf("%d decisions in the range belong to gateways outside what the requester may see and are left out.", hidden), map[string]any{"count": hidden})
		}
	}
	return nil
}

// policySection writes the policy revisions that decisions in the bundle were
// made under, and the revisions that went into force during the range.
func (r *run) policySection(ctx context.Context, tx db.Tx) error {
	if r.scope.Kind == "range" && r.req.Visibility.All {
		rows, err := tx.Query(ctx, `SELECT DISTINCT s.slug, o.revision FROM policy_rollouts o JOIN policy_sets s ON s.id = o.set_id
			WHERE o.started_at >= COALESCE($1::timestamptz, '-infinity') AND o.started_at < $2`, r.scope.From, r.scope.To)
		if err != nil {
			return err
		}
		for rows.Next() {
			var slug string
			var rev int64
			if err := rows.Scan(&slug, &rev); err != nil {
				rows.Close()
				return err
			}
			r.policies[slug+"/"+strconv.FormatInt(rev, 10)] = true
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
	}
	wanted := make([]string, 0, len(r.policies))
	for k := range r.policies {
		wanted = append(wanted, k)
	}
	sort.Strings(wanted)
	count := 0
	for _, w := range wanted {
		slug, rev := splitRef(w)
		var canonical, digest, status string
		err := tx.QueryRow(ctx, `SELECT v.canonical, v.digest, v.status FROM policy_revisions v JOIN policy_sets s ON s.id = v.set_id WHERE s.slug = $1 AND v.revision = $2`, slug, rev).Scan(&canonical, &digest, &status)
		if db.IsNoRows(err) {
			continue // a decision may name a policy that is not stored as a revision
		}
		if err != nil {
			return err
		}
		if count >= r.Limits.Policies {
			r.gap("policies.truncated", fmt.Sprintf("Only the first %d policy revisions are included.", r.Limits.Policies), map[string]any{"limit": r.Limits.Policies})
			break
		}
		body, err := canon.Marshal(map[string]any{"schema": schemaPolicy, "set": slug, "revision": rev, "canonical": canonical, "digest": digest, "status": status})
		if err != nil {
			return err
		}
		if err := r.z.whole(fmt.Sprintf("policies/%s-r%d.json", slug, rev), schemaPolicy, 1, body); err != nil {
			return err
		}
		count++
	}
	return nil
}

func splitRef(s string) (string, int64) {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == '/' {
			n, _ := strconv.ParseInt(s[i+1:], 10, 64)
			return s[:i], n
		}
	}
	return s, 0
}
