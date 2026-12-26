package github

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

type probe struct {
	report *connector.CheckReport
	proofs []string
}

// try records one harmless read, or the permission it needs.
func (p *probe) try(what, permission string, err error) (bool, error) {
	switch {
	case err == nil || errors.Is(err, errEnough) || errors.Is(err, errEmpty):
		p.proofs = append(p.proofs, what)
		return true, nil
	case errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrNotFound):
		p.report.Missing = append(p.report.Missing, fmt.Sprintf("%s: refused. It needs %s.", what, permission))
	default:
		return false, err
	}
	return false, nil
}

func (s *session) one(ctx context.Context, path, field string) error {
	err := list(ctx, s, path, nil, field, func(struct{}) error { return errEnough })
	if errors.Is(err, errEnough) {
		return nil
	}
	return err
}

// allowed are the permissions that reading needs, with the level.
var allowed = map[string]string{"metadata": "read", "contents": "read", "issues": "read", "pull_requests": "read", "members": "read",
	"administration": "read", "organization_administration": "read", "organization_plan": "read"}

// Check proves what the settings need with reads that change nothing, and names
// the permissions of an App that go beyond them.
func (s *session) Check(ctx context.Context) (connector.CheckReport, error) {
	r := connector.CheckReport{Product: "GitHub REST API", Properties: map[string]string{}}
	p := &probe{report: &r}
	org := url.PathEscape(s.set.org)
	if s.cred.app != "" {
		g, err := s.newGrant(ctx)
		if err != nil {
			return r, err
		}
		for _, name := range slices.Sorted(maps.Keys(g.Perms)) {
			if want := allowed[name]; want == "" || g.Perms[name] != want {
				r.Excess = append(r.Excess, name+": "+g.Perms[name])
			}
		}
		r.Identity = "GitHub App " + s.cred.app + ", installation " + s.cred.installation
		if g.Selection == "selected" {
			r.Warnings = append(r.Warnings, "the app is installed on selected repositories only: the others are not seen at all")
		}
	} else {
		who, err := s.who(ctx)
		if err != nil {
			return r, err
		}
		r.Identity = "token of " + who
		r.Warnings = append(r.Warnings, "a personal token ends with its owner and its expiry, and its permissions cannot be read back: a GitHub App is the better way")
	}
	repos, err := s.repositories(ctx, connector.Scope{})
	if ok, err := p.try("list repositories", "metadata: read", err); err != nil || !ok {
		return r, err
	}
	r.Reachable = true
	var o struct {
		Base *string `json:"default_repository_permission"`
	}
	err = s.get(ctx, "/orgs/"+org, &o)
	if err == nil && o.Base == nil {
		r.Missing = append(r.Missing, "read the base permission: not shown. It needs organisation Administration: read, or the token of an owner.")
	}
	if _, err := p.try("read the organisation", "the organisation to exist and be visible", err); err != nil {
		return r, err
	}
	if _, err := p.try("list members", "members: read", s.one(ctx, "/orgs/"+org+"/members", "")); err != nil {
		return r, err
	}
	if _, err := p.try("list teams", "members: read", s.one(ctx, "/orgs/"+org+"/teams", "")); err != nil {
		return r, err
	}
	if len(repos) > 0 {
		x := repos[0]
		path := api(x.FullName)
		depth, count := 0, 0
		err := s.files(ctx, x.FullName, x.Branch, "", &depth, &count, func(entry) error { return errEnough })
		reads := []struct {
			what, permission string
			on               bool
			err              error
		}{{"read files", "contents: read", true, err},
			{"list commits", "contents: read", s.set.historyDays > 0, s.one(ctx, path+"/commits", "")},
			{"list issues", "issues: read", s.set.issues, s.one(ctx, path+"/issues", "")},
			{"list pull request comments", "pull_requests: read", s.set.issues, s.one(ctx, path+"/pulls/comments", "")},
			{"list releases", "contents: read", s.set.releases, s.one(ctx, path+"/releases", "")},
			{"list teams of a repository", "administration: read", true, s.one(ctx, path+"/teams", "")},
			{"list collaborators", "administration: read", true, s.one(ctx, path+"/collaborators", "")},
			{"list deploy keys", "administration: read", true, s.one(ctx, path+"/keys", "")},
		}
		for _, read := range reads {
			if !read.on {
				continue
			}
			// A repository without a commit answers 409 for its history.
			if read.what == "list commits" && read.err != nil && strings.Contains(read.err.Error(), "http 409") {
				read.err = nil
			}
			if _, err := p.try(read.what, read.permission, read.err); err != nil {
				return r, err
			}
		}
	}
	if err := s.one(ctx, "/orgs/"+org+"/installations", "installations"); errors.Is(err, connector.ErrDenied) || errors.Is(err, connector.ErrNotFound) {
		r.Warnings = append(r.Warnings, "installed apps cannot be listed, so they are not shown as readers")
	} else if err != nil {
		return r, err
	}
	if s.set.activity {
		a := newSession(s.cfg, s.set, credential{token: "audit_token"})
		defer func() { _ = a.Close() }()
		if _, err := p.try("read the audit log", "GitHub Enterprise Cloud and an owner's token with read:audit_log", a.one(ctx, "/orgs/"+org+"/audit-log", "")); err != nil {
			return r, err
		}
	}
	if s.set.changeAccount != "" {
		c := &changer{s: newSession(s.cfg, s.set, changeCredential(s.set)), scan: s}
		defer func() { _ = c.s.Close() }()
		if _, err := c.Identity(ctx); err != nil {
			r.Missing = append(r.Missing, "changes: the credential for changes does not sign in as change_user, or that is the account that scans")
		}
	}
	r.ReadProof = "read: " + strings.Join(p.proofs, ", ")
	return r, nil
}

// Leaving lists how to take away what was set up for datactl, from the settings
// alone.
func (*conn) Leaving(cfg connector.Config, _ string) []connector.LeavingStep {
	get := func(k string) string { return cfg.Setting(descriptor, k) }
	var out []connector.LeavingStep
	add := func(title, where, note string) {
		out = append(out, connector.LeavingStep{Title: title, Where: where, Note: note})
	}
	if get("change_user") != "" {
		add("Uninstall the app for changes, or revoke its token", "Organisation settings, GitHub Apps, or the token owner's developer settings",
			"Do this first: it can remove access and change visibility.")
	}
	if get("activity") == "true" {
		add("Revoke the audit log token", "The token owner's developer settings", "")
	}
	if get("app_id") != "" {
		add("Uninstall the datactl app and delete its private keys", "Organisation settings, GitHub Apps", "Delete the app too if it exists only for datactl.")
	} else {
		add("Revoke the fine-grained token that datactl used", "The token owner's developer settings, fine-grained tokens", "")
	}
	return out
}
