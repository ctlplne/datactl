package atlassian

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

type probe struct {
	report *connector.CheckReport
	proofs []string
}

// try records one harmless read, or what it needs.
func (p *probe) try(what, grant string, err error) (bool, error) {
	switch {
	case err == nil:
		p.proofs = append(p.proofs, what)
		return true, nil
	case errors.Is(err, connector.ErrDenied) || errors.Is(err, ErrCredential):
		// The gateway answers 401 for a missing scope as well.
		p.report.Missing = append(p.report.Missing, fmt.Sprintf("%s: refused. It needs %s.", what, grant))
	case errors.Is(err, connector.ErrNotFound):
		p.report.Warnings = append(p.report.Warnings, what+": not found, so it could not be proven")
	default:
		return false, err
	}
	return false, nil
}

func (b *base) start(ctx context.Context, product string) (connector.CheckReport, error) {
	r := connector.CheckReport{Product: product, Properties: map[string]string{}}
	who, err := b.identity(ctx)
	if err != nil {
		return r, err
	}
	r.Reachable, r.Identity = true, "account "+who+" on site "+b.set.cloud
	r.Warnings = append(r.Warnings, "scopes beyond the need are not looked for; give the token read scopes only")
	if b.set.site == "" {
		r.Warnings = append(r.Warnings, "set site_url (https://NAME.atlassian.net): without it datactl cannot tell whether anybody on the internet reads a space or project")
	} else if ok, err := b.siteProved(ctx); err != nil {
		return r, err
	} else if !ok {
		r.Missing = append(r.Missing, "site_url: the address did not say that it is the site of cloud_id, so anonymous access is not checked")
	}
	return r, nil
}

// Check proves what the settings need with reads that change nothing.
func (s *confluence) Check(ctx context.Context) (connector.CheckReport, error) {
	r, err := s.start(ctx, "Confluence Cloud")
	if err != nil {
		return r, err
	}
	p := &probe{report: &r}
	var page1 struct {
		Results []space `json:"results"`
	}
	err = s.cl.get(ctx, "/wiki/api/v2/spaces", url.Values{"limit": {"1"}}, &page1)
	if ok, err := p.try("list spaces", "read:space:confluence", err); err != nil || !ok {
		return r, err
	}
	_, err = s.groupNamesStrict(ctx)
	if _, err := p.try("list groups", "read:group:confluence and the Can use permission", err); err != nil {
		return r, err
	}
	if len(page1.Results) > 0 {
		sp := page1.Results[0]
		var a struct{}
		err = s.cl.get(ctx, "/wiki/api/v2/spaces/"+url.PathEscape(sp.ID)+"/permissions", url.Values{"limit": {"1"}}, &a)
		if _, err := p.try("read space permissions", "read:space.permission:confluence", err); err != nil {
			return r, err
		}
		var pages struct {
			Results []page `json:"results"`
		}
		err = s.cl.get(ctx, "/wiki/api/v2/spaces/"+url.PathEscape(sp.ID)+"/pages", url.Values{"limit": {"1"}}, &pages)
		ok, err := p.try("list pages", "read:page:confluence", err)
		if err != nil {
			return r, err
		}
		if ok && len(pages.Results) > 0 {
			id := pages.Results[0].ID
			_, err = s.restrictionOf(ctx, id)
			if _, err := p.try("read page restrictions", "read:content-details:confluence", err); err != nil {
				return r, err
			}
			if s.set.attachments {
				err = s.cl.get(ctx, "/wiki/api/v2/pages/"+url.PathEscape(id)+"/attachments", url.Values{"limit": {"1"}}, &a)
				if _, err := p.try("list attachments", "read:attachment:confluence", err); err != nil {
					return r, err
				}
			}
		}
	}
	r.Warnings = append(r.Warnings, "pages that are restricted against this account are not seen at all")
	s.checkChanger(ctx, &r)
	r.ReadProof = "read: " + strings.Join(p.proofs, ", ")
	return r, nil
}

func (s *confluence) groupNamesStrict(ctx context.Context) (int, error) {
	var a struct {
		Results []struct{} `json:"results"`
	}
	err := s.cl.get(ctx, "/wiki/rest/api/group", url.Values{"limit": {"1"}}, &a)
	return len(a.Results), err
}

// Check proves what the settings need with reads that change nothing.
func (s *jira) Check(ctx context.Context) (connector.CheckReport, error) {
	r, err := s.start(ctx, "Jira Cloud")
	if err != nil {
		return r, err
	}
	p := &probe{report: &r}
	var projects struct {
		Values []project `json:"values"`
	}
	err = s.cl.get(ctx, "/rest/api/3/project/search", url.Values{"maxResults": {"1"}}, &projects)
	if ok, err := p.try("list projects", "read:jira-work", err); err != nil || !ok {
		return r, err
	}
	if len(projects.Values) > 0 {
		pr := projects.Values[0]
		var a struct{}
		err = s.cl.get(ctx, "/rest/api/3/search/jql", url.Values{"jql": {"project = " + quoted(pr.Key)}, "maxResults": {"1"}}, &a)
		if _, err := p.try("search issues", "read:jira-work", err); err != nil {
			return r, err
		}
		_, err = s.permissions(ctx, pr)
		if _, err := p.try("read the permission scheme", "the Administer Jira permission and manage:jira-configuration", err); err != nil {
			return r, err
		}
		err = s.cl.get(ctx, "/rest/api/3/applicationrole", nil, &[]struct{}{})
		if _, err := p.try("list product access groups", "the Administer Jira permission and manage:jira-configuration", err); err != nil {
			return r, err
		}
	}
	r.ReadProof = "read: " + strings.Join(p.proofs, ", ")
	return r, nil
}
