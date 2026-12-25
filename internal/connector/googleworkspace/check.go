package googleworkspace

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

// writeScopes are asked for only to learn whether delegation grants them. The
// token is thrown away unused.
var writeScopes = []string{scopeDriveWrite, "https://mail.google.com/"}

type probe struct {
	operation, scope string
	read             func(ctx context.Context) error
}

// Check proves each right with a harmless read and names the scope that is
// missing for each operation.
func (s *session) Check(ctx context.Context) (connector.CheckReport, error) {
	rep := connector.CheckReport{Product: "Google Workspace", Properties: map[string]string{"customer": s.set.customer, "credential_mode": s.set.mode}}
	rep.Identity = s.identity(ctx)
	admin := func(base, path, scope string, q url.Values) func(context.Context) error {
		return func(ctx context.Context) error {
			return s.getJSON(ctx, "Check", s.adminCall(base, path, scope, q), nil)
		}
	}
	one := url.Values{"customer": {s.set.customer}, "maxResults": {"1"}}
	probes := []probe{
		{"discover", scopeUsers, admin(apiBases.admin, "/admin/directory/v1/users", scopeUsers, one)},
		{"permissions", scopeGroups, admin(apiBases.admin, "/admin/directory/v1/groups", scopeGroups, one)},
		{"permissions", scopeDomains, admin(apiBases.admin, "/admin/directory/v1/customer/"+url.PathEscape(s.set.customer)+"/domains", scopeDomains, nil)},
	}
	var group string
	probes = append(probes, probe{"permissions", scopeMembers, func(ctx context.Context) error {
		var page struct {
			Groups []dirGroup `json:"groups"`
		}
		if err := s.getJSON(ctx, "Check", s.adminCall(apiBases.admin, "/admin/directory/v1/groups", scopeGroups, one), &page); err == nil && len(page.Groups) > 0 {
			group = page.Groups[0].Email
			_, err := s.groupMembers(ctx, group)
			return err
		}
		_, err := s.token(ctx, s.set.admin, scopeMembers, forAdmin)
		return err
	}})
	if s.set.sharedDrives {
		probes = append(probes, probe{"discover", scopeDriveRead, admin(apiBases.drive, "/drive/v3/drives", scopeDriveRead, url.Values{"pageSize": {"1"}, "useDomainAdminAccess": {"true"}})})
	}
	if s.set.labels {
		probes = append(probes, probe{"labels", scopeLabels, func(ctx context.Context) error { _, err := s.labelNames(ctx); return err }})
	}
	var proofs []string
	run := func(p probe) error {
		err := p.read(ctx)
		switch {
		case err == nil:
			proofs = append(proofs, p.operation+": "+p.scope[strings.LastIndexByte(p.scope, '/')+1:])
			rep.Reachable = true
		case errors.Is(err, ErrDelegation):
			rep.Missing = append(rep.Missing, p.operation+": delegate the scope "+p.scope)
		case errors.Is(err, connector.ErrDenied):
			rep.Missing = append(rep.Missing, p.operation+": "+p.scope+" is delegated, but the person acted for may not do this (an administrator role is missing or the API is not enabled)")
		default:
			return err
		}
		return nil
	}
	for _, p := range probes {
		if err := run(p); err != nil {
			return rep, err
		}
	}
	// Rights of people in scope, proved on the first of them.
	users, err := s.scopeUsersList(ctx)
	switch {
	case errors.Is(err, ErrDelegation), errors.Is(err, connector.ErrDenied):
		rep.Warnings = append(rep.Warnings, "the people in scope could not be determined without the directory")
	case err != nil:
		return rep, err
	case len(users) == 0:
		rep.Missing = append(rep.Missing, "discover: the scope holds no person who can be acted for")
	default:
		u := users[0]
		rep.Properties["people_in_scope"] = fmt.Sprint(len(users))
		if dir, derr := s.directoryUsers(ctx); derr == nil {
			if n := len(s.unreadable(dir)); n > 0 {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("%d named accounts cannot be read (suspended, archived or unknown). While they are in scope, the permissions of what is theirs stay as they were last known and are shown as unconfirmed; list them in exclude_users to accept that", n))
			}
		}
		person := func(base, path, scope string, q url.Values) func(context.Context) error {
			return func(ctx context.Context) error {
				return s.getJSON(ctx, "Check", call{base: base, path: path, query: q, subject: u, scope: scope, why: forPerson}, nil)
			}
		}
		var mine []probe
		if s.set.myDrive || s.set.sharedDrives {
			mine = append(mine, probe{"discover", s.driveScope(), person(apiBases.drive, "/drive/v3/files", s.driveScope(), url.Values{"pageSize": {"1"}, "fields": {"files(id)"}})})
		}
		if s.set.content {
			mine = append(mine, probe{"sample", scopeDriveRead, person(apiBases.drive, "/drive/v3/about", scopeDriveRead, url.Values{"fields": {"user(emailAddress)"}})})
		}
		if s.set.mail != MailOff {
			mine = append(mine, probe{"discover", s.mailScope(), person(apiBases.gmail, "/gmail/v1/users/"+url.PathEscape(u)+"/profile", s.mailScope(), nil)})
		}
		for _, p := range mine {
			if err := run(p); err != nil {
				return rep, err
			}
		}
	}
	for _, scope := range writeScopes {
		if _, err := s.fetchToken(ctx, s.set.admin, scope); err == nil {
			rep.Excess = append(rep.Excess, "domain-wide delegation also grants the write scope "+scope+" to the scanning service account; remove it in the Admin console")
		}
	}
	if s.set.mode == ModeFederation {
		rep.Warnings = append(rep.Warnings, "the federated identity can sign for the service account and with it for every person of the domain; guard the platform token like a key")
	}
	rep.ReadProof = strings.Join(proofs, "; ")
	return rep, nil
}

// identity names the service account and whom it acts for.
func (s *session) identity(ctx context.Context) string {
	name := "service account (unknown)"
	if s.set.mode == ModeFederation {
		name = "service account " + s.set.fed.email + " (through workload identity federation)"
	} else if k, err := s.serviceKey(ctx); err == nil {
		name = "service account " + k.ClientEmail
		if k.ClientID != "" {
			name += " (client " + k.ClientID + ")"
		}
	}
	return name + " acting for " + s.set.admin + " and the people in scope"
}
