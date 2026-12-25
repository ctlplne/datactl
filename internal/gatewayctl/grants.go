package gatewayctl

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/decision"
	"github.com/ctlplne/datactl/internal/ids"
)

// maxGrant is the longest life of a task, as the API allows it.
const maxGrant = 24 * time.Hour

// GrantTokenType is the type of a signed task grant.
const GrantTokenType = "datactl-grant+jwt" //nolint:gosec // a media type, not a credential

// GrantClaims is the signed content of a task grant. Gateways verify it
// offline and check revocation in their bundle.
type GrantClaims struct {
	Issuer       string            `json:"iss"` // tenant ID
	ID           string            `json:"jti"`
	Subject      string            `json:"sub"`     // agent service ID
	Audience     string            `json:"aud"`     // datactl-gateway
	OnBehalfOf   string            `json:"act_for"` // person who delegated
	Purpose      string            `json:"purpose"`
	ResourceType string            `json:"res_type"`
	ResourceID   string            `json:"res_id"`
	CaseRef      string            `json:"case,omitempty"`
	Actions      []decision.Action `json:"actions"`
	Destinations []string          `json:"destinations"`
	IssuedAt     int64             `json:"iat"`
	ExpiresAt    int64             `json:"exp"`
}

// GatewayAudience is the audience of task grants.
const GatewayAudience = "datactl-gateway"

// Grant is a task grant as shown to people. The token appears only when the
// grant is issued.
type Grant struct {
	ID           string     `json:"id"`
	AgentID      string     `json:"agent_id"`
	AgentName    string     `json:"agent_name"`
	OnBehalfOf   string     `json:"on_behalf_of"`
	PersonName   string     `json:"person_name"`
	Purpose      string     `json:"purpose"`
	ResourceType string     `json:"resource_type"`
	ResourceID   string     `json:"resource_id"`
	CaseRef      string     `json:"case_ref,omitempty"`
	Actions      []string   `json:"actions"`
	Destinations []string   `json:"destinations"`
	Status       string     `json:"status" enum:"active,expired,revoked"`
	IssuedAt     time.Time  `json:"issued_at"`
	ExpiresAt    time.Time  `json:"expires_at"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
	RevokeReason string     `json:"revoke_reason,omitempty"`
}

// GrantInput asks for authority for one task.
type GrantInput struct {
	AgentID      string   `json:"agent_id" maxLength:"40"`
	OnBehalfOf   string   `json:"on_behalf_of,omitempty" maxLength:"40" doc:"Defaults to you. Issuing for another person needs the agents.manage permission."`
	Purpose      string   `json:"purpose" maxLength:"100"`
	ResourceType string   `json:"resource_type" minLength:"1" maxLength:"60"`
	ResourceID   string   `json:"resource_id" minLength:"1" maxLength:"200"`
	CaseRef      string   `json:"case_ref" maxLength:"100" doc:"Ticket or case that justifies the task"`
	Actions      []string `json:"actions" minItems:"1" maxItems:"20"`
	Destinations []string `json:"destinations" minItems:"1" maxItems:"20"`
	Minutes      int      `json:"minutes" minimum:"1" maximum:"1440"`
}

// IssueGrant creates a grant and returns its token. A grant can never exceed
// the approved purpose of the agent.
func (s *Service) IssueGrant(ctx context.Context, p *authn.Principal, in GrantInput) (*Grant, string, error) {
	agent, err := ids.Parse("svc", in.AgentID)
	if err != nil {
		return nil, "", err
	}
	person := p.ID
	if in.OnBehalfOf != "" {
		if person, err = ids.Parse("usr", in.OnBehalfOf); err != nil {
			return nil, "", err
		}
	}
	var acts []decision.Action
	for _, a := range in.Actions {
		if !slices.Contains(decision.Actions(), decision.Action(a)) {
			return nil, "", fmt.Errorf("%w: unknown action %q", ErrInvalid, a)
		}
		acts = append(acts, decision.Action(a))
	}
	id := ids.New()
	now := time.Now().UTC().Truncate(time.Second)
	exp := now.Add(time.Duration(in.Minutes) * time.Minute)
	var out *Grant
	var token string
	err = s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		as, err := listAgents(ctx, tx, agent.String())
		if err != nil {
			return err
		}
		if len(as) == 0 || as[0].Status != "active" {
			return fmt.Errorf("%w: the agent is not registered or not active", ErrInvalid)
		}
		if in.Purpose == "" {
			in.Purpose = as[0].Purpose
		}
		if in.Purpose != as[0].Purpose {
			return fmt.Errorf("%w: this agent is approved for %q, not for %q", ErrInvalid, as[0].Purpose, in.Purpose)
		}
		dst := make([]string, 0, len(in.Destinations))
		for _, d := range in.Destinations {
			u, err := ids.Parse("dst", d)
			if err != nil {
				return err
			}
			var ok bool
			if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM destinations WHERE id = $1 AND retired_at IS NULL)", u.String()).Scan(&ok); err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("%w: destination %s does not exist", ErrInvalid, d)
			}
			dst = append(dst, u.String())
		}
		if _, err := tx.Exec(ctx, `INSERT INTO task_grants (tenant_id, id, agent_id, on_behalf_of, purpose, resource_type, resource_id, case_ref, actions, destinations, issued_by, issued_at, expires_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`, p.Tenant.String(), id.String(), agent.String(), person.String(), in.Purpose, in.ResourceType, in.ResourceID, in.CaseRef, in.Actions, dst, p.ID.String(), now, exp); err != nil {
			return err
		}
		signer, err := s.Keys.Signer(ctx, tx, p.Tenant, crypto.PurposeGrant)
		if err != nil {
			return err
		}
		token, err = signer.SignToken(GrantTokenType, GrantClaims{Issuer: ids.Format("ten", p.Tenant), ID: ids.Format("gnt", id), Subject: in.AgentID, Audience: GatewayAudience, OnBehalfOf: ids.Format("usr", person),
			Purpose: in.Purpose, ResourceType: in.ResourceType, ResourceID: in.ResourceID, CaseRef: in.CaseRef, Actions: acts, Destinations: in.Destinations, IssuedAt: now.Unix(), ExpiresAt: exp.Unix()})
		if err != nil {
			return err
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), OnBehalfOf: ids.Format("usr", person), Action: "grant.issue", Outcome: audit.Success, Target: audit.Target{Type: "grant", ID: ids.Format("gnt", id)},
			Detail: map[string]any{"agent": in.AgentID, "purpose": in.Purpose, "resource_type": in.ResourceType, "actions": in.Actions, "destinations": in.Destinations, "minutes": in.Minutes, "case_ref": in.CaseRef}}); err != nil {
			return err
		}
		// Every bundle carries the key for grants. A key that was replaced a
		// moment ago still has to reach the gateways.
		var known bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM gateway_bundles WHERE payload LIKE '%' || $1 || '%')", signer.Public().Text()).Scan(&known); err != nil {
			return err
		}
		if !known {
			if err := s.rebuildAll(ctx, tx, p.Tenant, "grant.key"); err != nil {
				return err
			}
		}
		gs, err := listGrants(ctx, tx, id.String(), "", 1)
		if err == nil && len(gs) == 1 {
			out = &gs[0]
		}
		return err
	})
	return out, token, err
}

// RevokeGrant ends a grant. Gateways learn it with their next bundle, which
// they receive as soon as this transaction commits.
func (s *Service) RevokeGrant(ctx context.Context, p *authn.Principal, id ids.UUID, reason string) (*Grant, error) {
	var out *Grant
	err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE task_grants SET revoked_at = now(), revoked_by = $1, revoke_reason = $2 WHERE id = $3 AND revoked_at IS NULL AND expires_at > now()", p.ID.String(), reason, id.String())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return fmt.Errorf("%w: the grant is not active", ErrConflict)
		}
		if err := audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "grant.revoke", Outcome: audit.Success, Target: audit.Target{Type: "grant", ID: ids.Format("gnt", id)}}); err != nil {
			return err
		}
		if err := s.rebuildAll(ctx, tx, p.Tenant, "grant.revoke"); err != nil {
			return err
		}
		gs, err := listGrants(ctx, tx, id.String(), "", 1)
		if err == nil && len(gs) == 1 {
			out = &gs[0]
		}
		return err
	})
	return out, err
}

// PersonGone ends the tasks that somebody delegated, or that were delegated in
// their name, when that person may not sign in any more. An agent must not go
// on working for somebody who was suspended or left.
func (s *Service) PersonGone(ctx context.Context, tx db.Tx, tenant, user ids.UUID, departed bool) (map[string]any, error) {
	why := "The person was suspended."
	if departed {
		why = "The person left."
	}
	tag, err := tx.Exec(ctx, "UPDATE task_grants SET revoked_at = now(), revoke_reason = $2 WHERE (on_behalf_of = $1 OR issued_by = $1) AND revoked_at IS NULL AND expires_at > now()", user.String(), why)
	if err != nil || tag.RowsAffected() == 0 {
		return nil, err
	}
	return map[string]any{"grants_revoked": tag.RowsAffected()}, s.rebuildAll(ctx, tx, tenant, "grant.revoke")
}

func listGrants(ctx context.Context, tx db.Tx, one, agent string, limit int) ([]Grant, error) {
	rows, err := tx.Query(ctx, `SELECT g.id::text, g.agent_id::text, s.name, g.on_behalf_of::text, u.display_name, g.purpose, g.resource_type, g.resource_id, g.case_ref, g.actions,
		ARRAY(SELECT x::text FROM unnest(g.destinations) x), g.issued_at, g.expires_at, g.revoked_at, g.revoke_reason, now()
		FROM task_grants g JOIN service_identities s ON s.id = g.agent_id JOIN users u ON u.id = g.on_behalf_of
		WHERE ($1 = '' OR g.id::text = $1) AND ($2 = '' OR g.agent_id::text = $2) ORDER BY g.id DESC LIMIT $3`, one, agent, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Grant{}
	for rows.Next() {
		var g Grant
		var id, ag, person string
		var dst []string
		var now time.Time
		if err := rows.Scan(&id, &ag, &g.AgentName, &person, &g.PersonName, &g.Purpose, &g.ResourceType, &g.ResourceID, &g.CaseRef, &g.Actions, &dst, &g.IssuedAt, &g.ExpiresAt, &g.RevokedAt, &g.RevokeReason, &now); err != nil {
			return nil, err
		}
		for _, x := range []struct {
			prefix, raw string
			out         *string
		}{{"gnt", id, &g.ID}, {"svc", ag, &g.AgentID}, {"usr", person, &g.OnBehalfOf}} {
			u, err := ids.ParseUUID(x.raw)
			if err != nil {
				return nil, err
			}
			*x.out = ids.Format(x.prefix, u)
		}
		for _, d := range dst {
			u, err := ids.ParseUUID(d)
			if err != nil {
				return nil, err
			}
			g.Destinations = append(g.Destinations, ids.Format("dst", u))
		}
		switch {
		case g.RevokedAt != nil:
			g.Status = "revoked"
		case !g.ExpiresAt.After(now):
			g.Status = "expired"
		default:
			g.Status = "active"
		}
		out = append(out, g)
	}
	return out, rows.Err()
}
