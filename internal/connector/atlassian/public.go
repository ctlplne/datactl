package atlassian

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/cloudhttp"
	"github.com/ctlplne/datactl/internal/version"
)

// Atlassian's descriptions do not say how anonymous access shows in the
// permissions of a space, so the site is asked: the same request, to the site's
// own address, without any credential. Getting the thing back proves that
// anybody gets it. A refusal or a redirect to a sign-in page from the site means
// that it is not public. Anything else is unknown. The gateway at
// api.atlassian.com is not asked: nothing says that it answers requests without
// a credential, so its refusal would prove nothing.
type answer int

const (
	refused answer = iota
	shown
	unsure
)

// unsigned sends a request to the site without a credential.
func (c *client) unsigned(ctx context.Context, address string) (*http.Response, []byte, error) {
	resp, err := c.hc.Do(ctx, func() (*http.Request, error) { //nolint:bodyclose // closed by ReadLimited
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
		if err == nil {
			req.Header.Set("Accept", "application/json")
			req.Header.Set("User-Agent", "datactl/"+version.Get().Version)
		}
		return req, err
	})
	if err != nil {
		return nil, nil, err
	}
	b, err := cloudhttp.ReadLimited(resp, maxJSON)
	return resp, b, err
}

// ours reports whether the address in the settings is the site with the
// configured cloud ID. Atlassian's page on finding the cloud ID names this
// request.
func (c *client) ours(ctx context.Context, site string) (bool, error) {
	resp, b, err := c.unsigned(ctx, site+"/_edge/tenant_info") //nolint:bodyclose // read and closed there
	var got struct {
		Cloud string `json:"cloudId"`
	}
	if err != nil || resp.StatusCode != http.StatusOK || json.Unmarshal(b, &got) != nil || got.Cloud == "" {
		return false, ctx.Err()
	}
	return strings.EqualFold(got.Cloud, c.cloud), nil
}

// signIn reports a redirect to a page that asks for a sign-in.
func signIn(resp *http.Response) bool {
	if resp.StatusCode != http.StatusFound && resp.StatusCode != http.StatusSeeOther && resp.StatusCode != http.StatusTemporaryRedirect {
		return false
	}
	u, err := resp.Location()
	return err == nil && (u.Hostname() == "id.atlassian.com" || strings.Contains(u.Path, "/login"))
}

// anonymous asks the site for one object by its ID without a credential.
func (c *client) anonymous(ctx context.Context, site, path string, q url.Values, id string) (answer, error) {
	address := site + path
	if len(q) > 0 {
		address += "?" + q.Encode()
	}
	resp, b, err := c.unsigned(ctx, address) //nolint:bodyclose // read and closed there
	if err != nil {
		return unsure, ctx.Err()
	}
	if signIn(resp) {
		return refused, nil
	}
	var got struct {
		ID string `json:"id"`
	}
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound:
		return refused, nil
	case http.StatusOK:
		if json.Unmarshal(b, &got) == nil && got.ID == id {
			return shown, nil
		}
	}
	return unsure, nil
}

// ask is one request that public sends: a container and, unless that already
// answers, one thing inside it.
type ask struct {
	path, id string
	query    url.Values
}

func (c *client) public(ctx context.Context, site string, asks ...ask) (answer, error) {
	out := refused
	for _, a := range asks {
		got, err := c.anonymous(ctx, site, a.path, a.query, a.id)
		if err != nil {
			return unsure, err
		}
		if got == shown {
			return shown, nil
		}
		out = max(out, got)
	}
	return out, nil
}

// open records that anybody reads a container without signing in.
func (f *facts) open(object string) error {
	who, err := f.anyone()
	if err != nil {
		return err
	}
	return f.grant(object, who, "readable without signing in", []string{"list", "read"}, true, "")
}

const (
	unsureReason = "asked without signing in, the site answered neither yes nor no, so whether anybody can read it is unknown"
	otherSite    = "site_url did not prove to be the site of cloud_id, so nothing was asked without signing in and whether anybody can read this is unknown"
	noSite       = "whether anybody can read this site without signing in is unknown: set site_url (https://NAME.atlassian.net) so that it can be asked"
)

// siteProved says once whether the configured address is the site.
func (b *base) siteProved(ctx context.Context) (bool, error) {
	if b.proved == nil {
		ok, err := b.cl.ours(ctx, b.set.site)
		if err != nil {
			return false, err
		}
		b.proved = &ok
	}
	return *b.proved, nil
}

// unprobed is the one thing under the site that stands for anonymous access
// when it cannot be asked about. A gap on the site itself would keep every
// permission below it from ever being seen as removed.
func (b *base) unprobed() connector.Object {
	return connector.Object{Ref: connector.Ref{Account: b.set.cloud, ID: b.id("unknown", "anonymous"), Path: b.cl.product + "/anonymous access"},
		Parent: b.id("site"), Kind: "setting", Name: "anonymous access", State: connector.StateDenied, StateNote: noSite}
}
