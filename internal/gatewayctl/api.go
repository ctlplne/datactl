package gatewayctl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/authz"
	"github.com/ctlplne/datactl/internal/bundle"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/keys"
)

type body[T any] struct{ Body T }

func page[T any](rows []T) *body[api.Page[T]] {
	return &body[api.Page[T]]{api.PageOf(rows, 1<<30, func(T) string { return "" })}
}

// Register adds the enforcement operations to the API.
func (s *Service) Register(a *api.API) {
	s.registerRegistry(a)
	s.registerRollout(a)
	s.registerGateway(a)
	s.registerMail(a)
}

func (s *Service) read(ctx context.Context, p *authn.Principal, fn func(ctx context.Context, tx db.Tx) error) error {
	return s.DB.ReadTenant(ctx, p.Tenant, fn)
}

func (s *Service) registerRegistry(a *api.API) {
	const tag = "Destinations and agents"
	api.Register(a, api.Op{ID: "list-destinations", Method: http.MethodGet, Path: "/api/v1/destinations", Tag: tag, Permission: authz.PoliciesRead, Summary: "List registered destinations"},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*body[api.Page[Destination]], error) {
			var out []Destination
			err := s.read(ctx, p, func(ctx context.Context, tx db.Tx) (err error) { out, err = listDestinations(ctx, tx, ""); return err })
			return page(out), err
		})
	api.Register(a, api.Op{ID: "create-destination", Method: http.MethodPost, Path: "/api/v1/destinations", Tag: tag, Permission: authz.SettingsManage, Status: http.StatusCreated, Summary: "Register a destination"},
		func(ctx context.Context, p *authn.Principal, in *struct{ Body DestinationInput }) (*body[Destination], error) {
			d, err := s.SaveDestination(ctx, p, ids.Nil, in.Body)
			if err != nil {
				return nil, err
			}
			return &body[Destination]{*d}, nil
		})
	type updateDst struct {
		api.PathID
		Body DestinationInput
	}
	api.Register(a, api.Op{ID: "update-destination", Method: http.MethodPut, Path: "/api/v1/destinations/{id}", Tag: tag, Permission: authz.SettingsManage, StepUp: true, Summary: "Change a destination"},
		func(ctx context.Context, p *authn.Principal, in *updateDst) (*body[Destination], error) {
			id, err := ids.Parse("dst", in.ID)
			if err != nil {
				return nil, err
			}
			d, err := s.SaveDestination(ctx, p, id, in.Body)
			if err != nil {
				return nil, err
			}
			return &body[Destination]{*d}, nil
		})
	api.Register(a, api.Op{ID: "list-routes", Method: http.MethodGet, Path: "/api/v1/gateway-routes", Tag: tag, Permission: authz.PoliciesRead, Summary: "List gateway routes"},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*body[api.Page[Route]], error) {
			var out []Route
			err := s.read(ctx, p, func(ctx context.Context, tx db.Tx) (err error) { out, err = listRoutes(ctx, tx, ""); return err })
			return page(out), err
		})
	api.Register(a, api.Op{ID: "create-route", Method: http.MethodPost, Path: "/api/v1/gateway-routes", Tag: tag, Permission: authz.SettingsManage, Status: http.StatusCreated, Summary: "Add a gateway route to an upstream"},
		func(ctx context.Context, p *authn.Principal, in *struct{ Body RouteInput }) (*body[Route], error) {
			r, err := s.SaveRoute(ctx, p, ids.Nil, in.Body)
			if err != nil {
				return nil, err
			}
			return &body[Route]{*r}, nil
		})
	type updateRoute struct {
		api.PathID
		Body RouteInput
	}
	api.Register(a, api.Op{ID: "update-route", Method: http.MethodPut, Path: "/api/v1/gateway-routes/{id}", Tag: tag, Permission: authz.SettingsManage, StepUp: true, Summary: "Change a gateway route"},
		func(ctx context.Context, p *authn.Principal, in *updateRoute) (*body[Route], error) {
			id, err := ids.Parse("rte", in.ID)
			if err != nil {
				return nil, err
			}
			r, err := s.SaveRoute(ctx, p, id, in.Body)
			if err != nil {
				return nil, err
			}
			return &body[Route]{*r}, nil
		})
	api.Register(a, api.Op{ID: "list-agents", Method: http.MethodGet, Path: "/api/v1/agents", Tag: tag, Permission: authz.AgentsRead, Summary: "List registered agents and applications"},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*body[api.Page[Agent]], error) {
			var out []Agent
			err := s.read(ctx, p, func(ctx context.Context, tx db.Tx) (err error) { out, err = listAgents(ctx, tx, ""); return err })
			return page(out), err
		})
	type createdAgent struct {
		Agent
		Token string `json:"token" doc:"Shown only once"`
	}
	api.Register(a, api.Op{ID: "register-agent", Secret: true, Method: http.MethodPost, Path: "/api/v1/agents", Tag: tag, Permission: authz.AgentsManage, Status: http.StatusCreated, Summary: "Register an agent or application and receive its token"},
		func(ctx context.Context, p *authn.Principal, in *struct{ Body AgentInput }) (*body[createdAgent], error) {
			ag, token, err := s.CreateAgent(ctx, p, a.Deps().Authn, in.Body)
			if err != nil {
				return nil, err
			}
			return &body[createdAgent]{createdAgent{*ag, token}}, nil
		})
	type updateAgent struct {
		api.PathID
		Body struct {
			Purpose     string   `json:"purpose" maxLength:"100"`
			Description string   `json:"description" maxLength:"1000"`
			Routes      []string `json:"routes" maxItems:"200"`
		}
	}
	api.Register(a, api.Op{ID: "update-agent", Method: http.MethodPut, Path: "/api/v1/agents/{id}", Tag: tag, Permission: authz.AgentsManage, Summary: "Change the approved purpose and routes of an agent"},
		func(ctx context.Context, p *authn.Principal, in *updateAgent) (*body[Agent], error) {
			id, err := ids.Parse("svc", in.ID)
			if err != nil {
				return nil, err
			}
			ag, err := s.UpdateAgent(ctx, p, id, in.Body.Purpose, in.Body.Description, in.Body.Routes)
			if err != nil {
				return nil, err
			}
			return &body[Agent]{*ag}, nil
		})
	type grantsIn struct {
		Agent string `query:"agent" maxLength:"40"`
	}
	api.Register(a, api.Op{ID: "list-grants", Method: http.MethodGet, Path: "/api/v1/grants", Tag: tag, Permission: authz.AgentsRead, Summary: "List task grants"},
		func(ctx context.Context, p *authn.Principal, in *grantsIn) (*body[api.Page[Grant]], error) {
			ag, err := optional("svc", in.Agent)
			if err != nil {
				return nil, err
			}
			var out []Grant
			err = s.read(ctx, p, func(ctx context.Context, tx db.Tx) (err error) {
				out, err = listGrants(ctx, tx, "", ag, 500)
				return err
			})
			return page(out), err
		})
	type issued struct {
		Grant
		Token string `json:"token" doc:"The agent sends this as Datactl-Grant. Shown only once."`
	}
	api.Register(a, api.Op{ID: "issue-grant", Secret: true, Method: http.MethodPost, Path: "/api/v1/grants", Tag: tag, Permission: authz.GrantsIssue, Status: http.StatusCreated,
		Summary: "Give an agent authority for one task", Description: "The grant names the person, purpose, resource, actions, destinations and end time. It cannot exceed the agent's approved purpose."},
		func(ctx context.Context, p *authn.Principal, in *struct{ Body GrantInput }) (*body[issued], error) {
			if in.Body.OnBehalfOf != "" && in.Body.OnBehalfOf != ids.Format("usr", p.ID) && !p.Access.Can(authz.AgentsManage) {
				return nil, api.Fail(http.StatusForbidden, "forbidden", "You can issue grants for yourself. Issuing for another person needs agents.manage.")
			}
			g, token, err := s.IssueGrant(ctx, p, in.Body)
			if err != nil {
				return nil, err
			}
			return &body[issued]{issued{*g, token}}, nil
		})
	type revokeIn struct {
		api.PathID
		Body struct {
			Reason string `json:"reason" minLength:"3" maxLength:"200"`
		}
	}
	api.Register(a, api.Op{ID: "revoke-grant", Method: http.MethodPost, Path: "/api/v1/grants/{id}/revoke", Tag: tag, Permission: authz.GrantsIssue, Summary: "End a task grant now"},
		func(ctx context.Context, p *authn.Principal, in *revokeIn) (*body[Grant], error) {
			id, err := ids.Parse("gnt", in.ID)
			if err != nil {
				return nil, err
			}
			g, err := s.RevokeGrant(ctx, p, id, in.Body.Reason)
			if err != nil {
				return nil, err
			}
			return &body[Grant]{*g}, nil
		})
}

func optional(prefix, v string) (string, error) {
	if v == "" {
		return "", nil
	}
	u, err := ids.Parse(prefix, v)
	return u.String(), err
}

func (s *Service) registerRollout(a *api.API) {
	const tag = "Enforcement"
	api.Register(a, api.Op{ID: "list-gateway-groups", Method: http.MethodGet, Path: "/api/v1/gateway-groups", Tag: tag, Permission: authz.PoliciesRead, Summary: "Show what each group enforces and which gateways follow"},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*body[api.Page[Group]], error) {
			var out []Group
			err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) (err error) {
				if err := ensureGroup(ctx, tx, p.Tenant, "default"); err != nil {
					return err
				}
				out, err = listGroups(ctx, tx, "")
				return err
			})
			return page(out), err
		})
	type groupIn struct {
		GroupName string `path:"name" pattern:"^[a-z0-9][a-z0-9-]{0,62}$"`
		Body      GroupInput
	}
	api.Register(a, api.Op{ID: "set-gateway-group", Method: http.MethodPut, Path: "/api/v1/gateway-groups/{name}", Tag: tag, Permission: authz.PoliciesDeploy, StepUp: true,
		Summary: "Create a group of gateways, or change how its members behave when they are cut off"},
		func(ctx context.Context, p *authn.Principal, in *groupIn) (*body[Group], error) {
			g, err := s.SetGroup(ctx, p, in.GroupName, in.Body)
			if err != nil {
				return nil, err
			}
			return &body[Group]{*g}, nil
		})
	type moveIn struct {
		ID   string `path:"id" maxLength:"40"`
		Body struct {
			Group  string `json:"group" pattern:"^[a-z0-9][a-z0-9-]{0,62}$"`
			Reason string `json:"reason" minLength:"3" maxLength:"500"`
		}
	}
	api.Register(a, api.Op{ID: "move-gateway", Method: http.MethodPut, Path: "/api/v1/gateways/{id}/group", Tag: tag, Permission: authz.PoliciesDeploy, StepUp: true,
		Summary: "Put a gateway into another group", Description: "It follows the policy of that group from its next look on, usually within a second."},
		func(ctx context.Context, p *authn.Principal, in *moveIn) (*body[Group], error) {
			id, err := ids.Parse("svc", in.ID)
			if err != nil {
				return nil, err
			}
			g, err := s.MoveGateway(ctx, p, id, in.Body.Group, in.Body.Reason)
			if err != nil {
				return nil, err
			}
			return &body[Group]{*g}, nil
		})
	type deployIn struct {
		GroupName string `path:"name" pattern:"^[a-z0-9][a-z0-9-]{0,62}$"`
		Body      DeployInput
	}
	api.Register(a, api.Op{ID: "deploy-policy", Method: http.MethodPost, Path: "/api/v1/gateway-groups/{name}/deploy", Tag: tag, Permission: authz.PoliciesDeploy, StepUp: true,
		Summary: "Deploy an approved revision to a group, change its mode or roll back"},
		func(ctx context.Context, p *authn.Principal, in *deployIn) (*body[Group], error) {
			g, err := s.Deploy(ctx, p, in.GroupName, in.Body)
			if err != nil {
				return nil, err
			}
			return &body[Group]{*g}, nil
		})
	api.Register(a, api.Op{ID: "list-rollouts", Method: http.MethodGet, Path: "/api/v1/policy-rollouts", Tag: tag, Permission: authz.PoliciesRead, Summary: "List policy rollouts, newest first"},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*body[api.Page[Rollout]], error) {
			var out []Rollout
			err := s.read(ctx, p, func(ctx context.Context, tx db.Tx) error {
				rows, err := tx.Query(ctx, "SELECT id::text, group_name, set_id::text, revision, mode, kind, reason, started_by::text, started_at FROM policy_rollouts ORDER BY id DESC LIMIT 500")
				if err != nil {
					return err
				}
				defer rows.Close()
				for rows.Next() {
					var r Rollout
					var id, set, by string
					if err := rows.Scan(&id, &r.Group, &set, &r.Revision, &r.Mode, &r.Kind, &r.Reason, &by, &r.StartedAt); err != nil {
						return err
					}
					for _, x := range []struct {
						prefix, raw string
						out         *string
					}{{"rol", id, &r.ID}, {"pol", set, &r.PolicyID}, {"usr", by, &r.StartedBy}} {
						u, err := ids.ParseUUID(x.raw)
						if err != nil {
							return err
						}
						*x.out = ids.Format(x.prefix, u)
					}
					out = append(out, r)
				}
				return rows.Err()
			})
			return page(out), err
		})
	type decisionsIn struct {
		api.Limit
		After       string    `query:"after" maxLength:"80" doc:"Cursor from the previous page"`
		Outcome     string    `query:"outcome" maxLength:"40"`
		Subject     string    `query:"subject" maxLength:"60"`
		Destination string    `query:"destination" maxLength:"60"`
		Class       string    `query:"class" maxLength:"96"`
		Channel     string    `query:"channel" maxLength:"40"`
		From        time.Time `query:"from"`
		To          time.Time `query:"to"`
	}
	api.Register(a, api.Op{ID: "list-decisions", Method: http.MethodGet, Path: "/api/v1/decisions", Tag: tag, Permission: authz.DecisionsRead, Summary: "Search enforcement decisions, newest first"},
		func(ctx context.Context, p *authn.Principal, in *decisionsIn) (*body[api.Page[DecisionSummary]], error) {
			f := DecisionFilter{Outcome: in.Outcome, Subject: in.Subject, Destination: in.Destination, Class: in.Class, Channel: in.Channel, From: in.From, To: in.To, Limit: in.Limit.Limit + 1}
			if in.After != "" {
				ts, id, ok := strings.Cut(in.After, "~")
				t, err := time.Parse(time.RFC3339Nano, ts)
				u, err2 := ids.Parse("dec", id)
				if !ok || err != nil || err2 != nil {
					return nil, api.Fail(http.StatusBadRequest, "invalid_request", "The page cursor is not valid.")
				}
				f.Before, f.BeforeID = t, u.String()
			}
			var out []DecisionSummary
			err := s.read(ctx, p, func(ctx context.Context, tx db.Tx) (err error) { out, err = s.listDecisions(ctx, tx, f); return err })
			if err != nil {
				return nil, err
			}
			return &body[api.Page[DecisionSummary]]{api.PageOf(out, in.Limit.Limit, func(d DecisionSummary) string { return d.At.UTC().Format(time.RFC3339Nano) + "~" + d.ID })}, nil
		})
	api.Register(a, api.Op{ID: "get-decision", Method: http.MethodGet, Path: "/api/v1/decisions/{id}", Tag: tag, Permission: authz.DecisionsRead, Summary: "Show the facts, rule and release of one decision"},
		func(ctx context.Context, p *authn.Principal, in *api.PathID) (*body[DecisionSummary], error) {
			id, err := ids.Parse("dec", in.ID)
			if err != nil {
				return nil, err
			}
			var out []DecisionSummary
			err = s.read(ctx, p, func(ctx context.Context, tx db.Tx) (err error) {
				out, err = s.listDecisions(ctx, tx, DecisionFilter{One: id.String(), Limit: 1})
				return err
			})
			if err != nil {
				return nil, err
			}
			if len(out) == 0 {
				return nil, ErrNotFound
			}
			return &body[DecisionSummary]{out[0]}, nil
		})
}

// Heartbeat is a gateway's periodic report.
type Heartbeat struct {
	Copy       string          `json:"copy" maxLength:"40" doc:"The copy of the gateway that reports"`
	Stopping   bool            `json:"stopping,omitempty" doc:"The copy ends in order after this report"`
	Sequence   int64           `json:"sequence"`
	Version    string          `json:"version" maxLength:"100"`
	Address    string          `json:"address" maxLength:"300"`
	Report     json.RawMessage `json:"report"`
	SpoolDepth int64           `json:"spool_depth"`
}

func (s *Service) registerGateway(a *api.API) {
	const tag = "Gateway"
	services := []string{"gateway"}
	type keysOut struct {
		Tenant string   `json:"tenant"`
		Keys   []string `json:"bundle_keys" doc:"Pin these on first contact, or install them out of band"`
	}
	api.Register(a, api.Op{ID: "gateway-trust", Method: http.MethodGet, Path: "/api/v1/gateway/trust", Tag: tag, Services: services, WhileHeld: true, Summary: "Keys that sign bundles for this tenant"},
		func(ctx context.Context, p *authn.Principal, _ *struct{}) (*body[keysOut], error) {
			out := keysOut{Tenant: ids.Format("ten", p.Tenant), Keys: []string{}}
			err := s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
				if _, err := s.Keys.Signer(ctx, tx, p.Tenant, crypto.PurposeBundle); err != nil {
					return err
				}
				ks, err := keys.PublicKeys(ctx, tx, crypto.PurposeBundle)
				if err != nil {
					return err
				}
				for _, k := range ks {
					if usable(k, bundle.Lifetime) {
						out.Keys = append(out.Keys, k.Public)
					}
				}
				return nil
			})
			return &body[keysOut]{out}, err
		})
	type bundleIn struct {
		After int64 `query:"after" minimum:"0"`
		Wait  int   `query:"wait" minimum:"0" maximum:"30" doc:"Seconds to wait for a newer bundle"`
	}
	type bundleOut struct {
		Status int
		Body   *bundle.Signed
	}
	api.Register(a, api.Op{ID: "gateway-bundle", Method: http.MethodGet, Path: "/api/v1/gateway/bundle", Tag: tag, Services: services,
		Summary: "Fetch the newest signed bundle", Description: "Answers 204 when nothing newer appears within the wait."},
		func(ctx context.Context, p *authn.Principal, in *bundleIn) (*bundleOut, error) {
			deadline := time.Now().Add(time.Duration(in.Wait) * time.Second)
			for {
				// Subscribe before reading, so a change between the read and
				// the wait is not missed.
				var wake <-chan struct{}
				cancel := func() {}
				if s.Bus != nil && in.Wait > 0 {
					wake, cancel = s.Bus.Subscribe(p.Tenant.String() + "/" + groupOf(ctx, s, p))
				}
				b, _, err := s.SignedBundle(ctx, p.Tenant, p.ID, in.After)
				if err != nil || b != nil {
					cancel()
					if err != nil {
						return nil, err
					}
					return &bundleOut{Status: http.StatusOK, Body: b}, nil
				}
				left := time.Until(deadline)
				if left <= 0 {
					cancel()
					return &bundleOut{Status: http.StatusNoContent}, nil
				}
				select {
				case <-ctx.Done():
					cancel()
					return nil, ctx.Err()
				case <-wake:
				case <-time.After(min(left, 5*time.Second)):
				}
				cancel()
			}
		})
	api.Register(a, api.Op{ID: "gateway-records", Method: http.MethodPost, Path: "/api/v1/gateway/records", Tag: tag, Services: services, WhileHeld: true, MaxBody: 32 << 20, Summary: "Upload decision records in order"},
		func(ctx context.Context, p *authn.Principal, in *struct{ Body Batch }) (*body[Accepted], error) {
			out, err := s.StoreRecords(ctx, p, in.Body)
			if errors.Is(err, ErrOtherRecords) {
				// It goes on under a new identity. Somebody should know that the
				// directory of an enforcement point exists twice.
				err = errors.Join(err, s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
					return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "gateway.state_copied", Outcome: audit.Failed,
						Target: audit.Target{Type: "gateway", ID: ids.Format("svc", p.ID)}, Detail: map[string]any{"copy": in.Body.Copy}})
				}))
			}
			if err != nil {
				return nil, err
			}
			return &body[Accepted]{*out}, nil
		})
	api.Register(a, api.Op{ID: "gateway-heartbeat", Method: http.MethodPost, Path: "/api/v1/gateway/heartbeat", Tag: tag, Services: services, WhileHeld: true, Status: http.StatusNoContent, Summary: "Report the applied bundle and health"},
		func(ctx context.Context, p *authn.Principal, in *struct{ Body Heartbeat }) (*struct{}, error) {
			h := in.Body
			copyID, err := ids.Parse("cpy", h.Copy)
			if err != nil {
				return nil, err
			}
			report := h.Report
			if len(report) == 0 || len(report) > 64<<10 {
				report = json.RawMessage("{}")
			}
			return nil, s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
				var prev int64
				err := tx.QueryRow(ctx, "SELECT sequence FROM gateway_copies WHERE gateway_id = $1 AND id = $2 FOR UPDATE", p.ID.String(), copyID.String()).Scan(&prev)
				if err != nil && !db.IsNoRows(err) {
					return err
				}
				// A copy that still holds records did not end in order, whatever it says.
				if _, err := tx.Exec(ctx, `INSERT INTO gateway_copies AS c (tenant_id, gateway_id, id, group_name, sequence, applied_at, version, address, report, waiting, heartbeat_at, stopped_at)
					VALUES ($1,$2,$3,$4,$5,now(),$6,$7,$8,$9::bigint,now(),CASE WHEN $10::boolean AND $9::bigint = 0 THEN now() END)
					ON CONFLICT (tenant_id, gateway_id, id) DO UPDATE SET group_name = EXCLUDED.group_name, applied_at = CASE WHEN c.sequence <> EXCLUDED.sequence OR c.applied_at IS NULL THEN now() ELSE c.applied_at END,
						sequence = EXCLUDED.sequence, version = EXCLUDED.version, address = EXCLUDED.address, report = EXCLUDED.report, waiting = EXCLUDED.waiting, heartbeat_at = now(), stopped_at = EXCLUDED.stopped_at, lost_at = NULL`,
					p.Tenant.String(), p.ID.String(), copyID.String(), groupOf(ctx, s, p), h.Sequence, h.Version, h.Address, report, max(h.SpoolDepth, 0), h.Stopping); err != nil {
					return err
				}
				if h.Sequence < prev {
					// A gateway never goes backwards on its own. Record it: it
					// can mean a restored host or someone tampering.
					return audit.Append(ctx, tx, p.Tenant, audit.Event{Actor: p.Actor(), Action: "gateway.sequence_regressed", Outcome: audit.Failed,
						Target: audit.Target{Type: "gateway", ID: ids.Format("svc", p.ID)}, Detail: map[string]any{"from": prev, "to": h.Sequence}})
				}
				return nil
			})
		})
}

func groupOf(ctx context.Context, s *Service, p *authn.Principal) string {
	group := "default"
	_ = s.read(ctx, p, func(ctx context.Context, tx db.Tx) error {
		return tx.QueryRow(ctx, "SELECT COALESCE((SELECT group_name FROM gateway_group_members WHERE gateway_id = $1), 'default')", p.ID.String()).Scan(&group)
	})
	return group
}

// CreateGateway enrols a gateway into a group.
func (s *Service) CreateGateway(ctx context.Context, p *authn.Principal, auth *authn.Service, name, group string) (*authn.ServiceIdentity, string, error) {
	svc, token, err := auth.CreateService(ctx, p, authn.ServiceInput{Kind: "gateway", Name: name})
	if err != nil {
		return nil, "", err
	}
	id, err := ids.Parse("svc", svc.ID)
	if err != nil {
		return nil, "", err
	}
	err = s.DB.InTenant(ctx, p.Tenant, func(ctx context.Context, tx db.Tx) error {
		if err := ensureGroup(ctx, tx, p.Tenant, group); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "INSERT INTO gateway_group_members (tenant_id, gateway_id, group_name) VALUES ($1,$2,$3)", p.Tenant.String(), id.String(), group)
		return err
	})
	if err != nil {
		return nil, "", fmt.Errorf("enrol gateway: %w", err)
	}
	return svc, token, nil
}
