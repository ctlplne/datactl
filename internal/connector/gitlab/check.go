package gitlab

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

// Check proves what the settings need with reads that change nothing, and names
// the scopes of the token that go beyond reading.
func (s *session) Check(ctx context.Context) (connector.CheckReport, error) {
	r := connector.CheckReport{Product: "GitLab REST API", Properties: map[string]string{}}
	var token struct {
		User    int64     `json:"user_id"`
		Scopes  *[]string `json:"scopes"`
		Expires *string   `json:"expires_at"`
	}
	if err := s.get(ctx, "/personal_access_tokens/self", &token); err != nil {
		return r, err
	}
	if token.User == 0 || token.Scopes == nil {
		return r, fmt.Errorf("%w (token)", errShape)
	}
	r.Identity = "token of user " + pid(token.User)
	for _, need := range []string{"read_api", "read_repository"} {
		if !slices.Contains(*token.Scopes, need) && !slices.Contains(*token.Scopes, "api") {
			r.Missing = append(r.Missing, "the token lacks the scope "+need)
		}
	}
	for _, scope := range *token.Scopes {
		if scope != "read_api" && scope != "read_repository" {
			r.Excess = append(r.Excess, "scope "+scope)
		}
	}
	if token.Expires != nil && *token.Expires != "" {
		r.Warnings = append(r.Warnings, "the token expires on "+*token.Expires)
	}
	var g group
	err := s.get(ctx, groupPath(s.set.group), &g)
	if errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrNotFound) {
		r.Missing = append(r.Missing, "read the group: not found or not visible to the token")
		return r, nil
	}
	if err != nil {
		return r, err
	}
	r.Reachable = true
	proofs := []string{"read the group"}
	try := func(what, need string, err error) error {
		switch {
		case err == nil || errors.Is(err, errEnough):
			proofs = append(proofs, what)
		case errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrNotFound):
			r.Missing = append(r.Missing, what+": refused. It needs "+need+".")
		default:
			return err
		}
		return nil
	}
	one := func(path string) error {
		return list(ctx, s, path, url.Values{}, func(struct{}) error { return errEnough })
	}
	var first int64
	err = list(ctx, s, "/groups/"+pid(g.ID)+"/projects", url.Values{"include_subgroups": {"true"}, "with_shared": {"false"}}, func(p struct {
		ID int64 `json:"id"`
	}) error {
		first = p.ID
		return errEnough
	})
	if err := try("list projects", "read_api", err); err != nil {
		return r, err
	}
	if err := try("list members", "read_api and membership of the group", one("/groups/"+pid(g.ID)+"/members")); err != nil {
		return r, err
	}
	if first != 0 {
		base := "/projects/" + pid(first)
		for _, x := range [][3]string{{"list files", "read_repository", base + "/repository/tree"}, {"list project members", "read_api", base + "/members"},
			{"list deploy keys", "the role Maintainer", base + "/deploy_keys"}, {"list deploy tokens", "the role Maintainer", base + "/deploy_tokens"},
			{"list access tokens", "the role Maintainer", base + "/access_tokens"}, {"list uploads", "the role Maintainer", base + "/uploads"}} {
			if err := try(x[0], x[1], one(x[2])); err != nil {
				return r, err
			}
		}
		if s.set.activity {
			if err := try("read audit events", "Premium or Ultimate and the role Owner", one(base+"/audit_events")); err != nil {
				return r, err
			}
		}
	}
	if s.set.changeUser != "" {
		c := &changer{s: newSession(s.cfg, s.set, "change_token"), scan: s}
		defer func() { _ = c.s.Close() }()
		if _, err := c.Identity(ctx); err != nil {
			r.Missing = append(r.Missing, "changes: the token for changes does not belong to change_user, or that is the account that scans")
		}
	}
	r.ReadProof = "read: " + strings.Join(proofs, ", ")
	return r, nil
}

// Leaving lists how to take away what was set up for datactl, from the settings
// alone.
func (*conn) Leaving(cfg connector.Config, _ string) []connector.LeavingStep {
	var out []connector.LeavingStep
	if cfg.Setting(descriptor, "change_user") != "" {
		out = append(out, connector.LeavingStep{Title: "Revoke the token for changes and take the Owner role away", Where: "The group's access tokens and members",
			Note: "Do this first: it can end memberships and change visibility."})
	}
	return append(out, connector.LeavingStep{Title: "Revoke the access token that datactl used", Where: "The group's Settings, Access tokens (or the service account's tokens)",
		Note: "If the service account exists only for datactl, delete it."})
}
