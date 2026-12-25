package slack

import (
	"errors"
	"net/url"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
)

// maxScopes bounds what is kept about one app.
const maxScopes = 200

// apps lists the apps that the organisation has approved, with the scopes they
// ask for. Only Enterprise Grid offers this, and it says what an app may do,
// not which channels it is in, so it gives no grant.
func (c *collector) apps() error {
	who, err := c.s.identify(c.ctx)
	if err != nil {
		return err
	}
	params := url.Values{"enterprise_id": {who.Enterprise}, "limit": {"100"}}
	err = paged(c.ctx, c.s, c.s.pages("admin.apps.approved.list", tier2, params), "approved_apps", func(a struct {
		App struct {
			ID        string `json:"id"`
			Name      string `json:"name"`
			Developer string `json:"developer_type"`
		} `json:"app"`
		Scopes []struct {
			Name string `json:"name"`
		} `json:"scopes"`
	}) error {
		var scopes []string
		for _, s := range a.Scopes {
			if v := safeScope(s.Name); v != "" && len(scopes) < maxScopes {
				scopes = append(scopes, v)
			}
		}
		slices.Sort(scopes)
		return c.principal(connector.Principal{Ref: connector.Ref{ID: "slack:app:" + a.App.ID}, Kind: "application", Name: a.App.Name,
			Attributes: map[string]string{"scopes": strings.Join(slices.Compact(scopes), " "), "developer": a.App.Developer, "approved": "organisation"}})
	})
	if errors.Is(err, connector.ErrDenied) || errors.Is(err, ErrPlan) {
		// An approval gives no access to a channel, so the read is complete.
		c.s.note("approved apps were not read (the scope admin.apps:read is missing or the plan lacks it): none are shown, also none that were read before")
		return nil
	}
	return err
}
