package slack

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
)

type probe struct {
	report *connector.CheckReport
	proofs []string
}

// try records one harmless read, or which scope it needs.
func (p *probe) try(what, scope string, err error) (bool, error) {
	switch {
	case err == nil:
		p.proofs = append(p.proofs, what)
		return true, nil
	case errors.Is(err, ErrPlan):
		p.report.Warnings = append(p.report.Warnings, what+": the workspace's plan does not offer it")
	case errors.Is(err, connector.ErrDenied):
		p.report.Missing = append(p.report.Missing, fmt.Sprintf("%s: refused. It needs the scope %s; add it to the app and install it again.", what, scope))
	case errors.Is(err, connector.ErrNotFound):
		p.report.Warnings = append(p.report.Warnings, what+": not found, so it could not be proven")
	default:
		return false, err
	}
	return false, nil
}

// Check proves each scope that the settings need with a read that changes
// nothing.
func (s *session) Check(ctx context.Context) (connector.CheckReport, error) {
	r := connector.CheckReport{Product: "Slack Web API", Properties: map[string]string{}}
	who, err := s.identify(ctx)
	if err != nil {
		return r, err
	}
	r.Reachable = true
	r.Identity = "member " + who.User + " in workspace " + who.Team
	r.Properties["workspace"] = who.Team
	p := &probe{report: &r}
	if who.Bot != "" {
		r.Identity = "bot " + who.Bot + " (member " + who.User + ") in workspace " + who.Team
		r.Warnings = append(r.Warnings, "a bot token reads messages and files only of channels the app was added to; a user token reads every public channel")
	}
	if s.set.enterprise && who.Enterprise == "" {
		r.Missing = append(r.Missing, "enterprise: the token does not belong to an Enterprise Grid organisation")
		return r, nil
	}
	all, err := s.workspaces(ctx)
	if ok, err := p.try("list workspaces", "admin.teams:read", err); err != nil || !ok || len(all) == 0 {
		return r, err
	}
	ws := all[0]
	var a struct{}
	one := func(method string, tier time.Duration, extra url.Values) error {
		return s.get(ctx, method, tier, s.teamParams(ws.ID, extra), &a)
	}
	if _, err := p.try("name the workspace", "team:read", one("team.info", tier3, url.Values{})); err != nil {
		return r, err
	}
	if _, err := p.try("list people", "users:read", one("users.list", tier2, url.Values{"limit": {"1"}})); err != nil {
		return r, err
	}
	if _, err := p.try("list user groups", "usergroups:read", one("usergroups.list", tier2, url.Values{})); err != nil {
		return r, err
	}
	kinds := [][3]string{{"public_channel", "public channels", "channels"}, {"private_channel", "private channels", "groups"}}
	if s.set.direct {
		kinds = append(kinds, [3]string{"im", "direct messages", "im"}, [3]string{"mpim", "group messages", "mpim"})
	}
	for _, k := range kinds {
		var page struct {
			Channels []channel `json:"channels"`
		}
		err := s.get(ctx, "conversations.list", tier2, s.teamParams(ws.ID, url.Values{"types": {k[0]}, "limit": {"100"}}), &page)
		ok, err := p.try("list "+k[1], k[2]+":read", err)
		if err != nil {
			return r, err
		}
		if !ok || len(page.Channels) == 0 {
			continue
		}
		c := page.Channels[0].ID
		if _, err := p.try("list members of "+k[1], k[2]+":read", s.get(ctx, "conversations.members", tier4, url.Values{"channel": {c}, "limit": {"1"}}, &a)); err != nil {
			return r, err
		}
		if s.set.messages {
			err := s.get(ctx, "conversations.history", tier3, url.Values{"channel": {c}, "limit": {"1"}}, &a)
			if _, err := p.try("read messages of "+k[1], k[2]+":history, with the account in the channel", err); err != nil {
				return r, err
			}
		}
	}
	if s.set.files {
		if _, err := p.try("list files", "files:read", one("files.list", tier3, url.Values{"count": {"1"}})); err != nil {
			return r, err
		}
	}
	if s.set.enterprise {
		err := s.call(ctx, request{method: "admin.conversations.search", verb: "POST", tier: tier2, params: url.Values{"team_ids": {ws.ID}, "limit": {"1"}}}, &a, true)
		if _, err := p.try("list every channel of the organisation", "admin.conversations:read", err); err != nil {
			return r, err
		}
		var apps struct{}
		err = s.get(ctx, "admin.apps.approved.list", tier2, url.Values{"enterprise_id": {who.Enterprise}, "limit": {"1"}}, &apps)
		if _, err := p.try("list approved apps", "admin.apps:read", err); err != nil {
			return r, err
		}
	} else {
		r.Warnings = append(r.Warnings, "without Enterprise Grid, private channels that the token's account is not in are not seen at all")
	}
	if s.set.activity {
		_, err := s.auditPage(ctx, url.Values{"limit": {"1"}})
		if _, err := p.try("read the audit log", "auditlogs:read, on a user token of an Organisation Owner", err); err != nil {
			return r, err
		}
	}
	r.Warnings = append(r.Warnings, "scopes beyond the need are not looked for; compare the app's scope list with the operator page")
	s.checkChanger(ctx, p, who)
	r.ReadProof = "read: " + strings.Join(p.proofs, ", ")
	return r, nil
}

// checkChanger signs in with the token for changes, if one is configured.
func (s *session) checkChanger(ctx context.Context, p *probe, scanner identity) {
	if s.set.changeUser == "" {
		return
	}
	c := newSession(s.cfg, s.set, "change_token")
	defer func() { _ = c.Close() }()
	who, err := c.identify(ctx)
	switch {
	case err != nil:
		p.report.Missing = append(p.report.Missing, "changes: the token for changes does not sign in")
	case who.User != s.set.changeUser:
		p.report.Missing = append(p.report.Missing, "changes: the token for changes belongs to "+who.User+", not to change_user")
	case who.User == scanner.User:
		p.report.Missing = append(p.report.Missing, "changes: the account for changes must not be the one that scans")
	}
}
