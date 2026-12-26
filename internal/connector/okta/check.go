package okta

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

// Check proves what the settings need with reads that change nothing.
func (s *session) Check(ctx context.Context) (connector.CheckReport, error) {
	r := connector.CheckReport{Product: "Okta Management API", Properties: map[string]string{}}
	if _, err := s.authorization(ctx); err != nil {
		return r, err
	}
	r.Identity = "application " + s.cred.clientID
	if s.cred.clientID == "" {
		r.Identity = "API token"
		r.Warnings = append(r.Warnings, "an API token acts with everything its administrator may do and ends with them; a service application with read scopes is the better way")
	}
	r.Warnings = append(r.Warnings, "rights beyond the need are not looked for; give the application only read scopes and a read-only administrator role")
	var proofs []string
	probes := [][3]string{{"list people", "okta.users.read", "/api/v1/users?limit=1"}, {"list groups", "okta.groups.read", "/api/v1/groups?limit=1"},
		{"list group rules", "okta.groups.read", "/api/v1/groups/rules?limit=1"}, {"list applications", "okta.apps.read", "/api/v1/apps?limit=1"},
		{"list API tokens", "okta.apiTokens.read", "/api/v1/api-tokens"}, {"list administrators", "okta.roles.read", "/api/v1/iam/assignees/users?limit=1"}}
	probes = append(probes, [3]string{"list deactivated people", "okta.users.read", "/api/v1/users?limit=1&filter=" + url.QueryEscape(deactivated)})
	if s.set.activity {
		probes = append(probes, [3]string{"read the system log", "okta.logs.read", "/api/v1/logs?limit=1"})
	}
	for _, p := range probes {
		var into any
		err := s.get(ctx, p[2], &into)
		switch {
		case err == nil:
			proofs = append(proofs, p[0])
			r.Reachable = true
		case refused(err) || errors.Is(err, errRejected):
			r.Missing = append(r.Missing, fmt.Sprintf("%s: refused. It needs the scope %s and an administrator role that allows it.", p[0], p[1]))
		default:
			return r, err
		}
	}
	if s.set.changeUser != "" {
		c := &changer{s: newSession(s.cfg, s.set, changing(s.set)), scan: s}
		defer func() { _ = c.s.Close() }()
		if _, err := c.Identity(ctx); err != nil {
			r.Missing = append(r.Missing, "changes: the credential for changes does not sign in as change_user, or that is the account that scans")
		}
	}
	r.ReadProof = "read: " + strings.Join(proofs, ", ")
	return r, nil
}
