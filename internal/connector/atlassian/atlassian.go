package atlassian

import (
	"context"
	"errors"
	"fmt"
	"html"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

// Connector kinds.
const (
	Confluence = "confluence"
	Jira       = "jira"
)

const (
	defaultMaxFile = 100 << 20
	// defaultOverlap covers that search dates are read in the account's time
	// zone, which is not known: no zone is more than 14 hours from UTC.
	defaultOverlap = 26
)

var now = time.Now

// plainSite lets a test stand in for a site on this machine.
var plainSite = func(*url.URL) bool { return false }

func shared(extra ...connector.Setting) []connector.Setting {
	return append([]connector.Setting{
		{Key: "cloud_id", Title: "Cloud ID of the site", Required: true, Help: "In Atlassian Administration (admin.atlassian.com), the part of the address after /s/."},
		{Key: "token", Title: "API token or client secret", Secret: true, Required: true, Help: "Best: a service account (Administration, Directory, Service accounts) with an API token that has read scopes only. Or the secret of its OAuth 2.0 credential, with the client ID below."},
		{Key: "client_id", Title: "OAuth 2.0 client ID", Help: "Only for an OAuth 2.0 credential of a service account."},
		{Key: "email", Title: "Account e-mail", Help: "Only when the token is a personal account's API token."},
		{Key: "site_url", Title: "Address of the site", Help: "https://NAME.atlassian.net. datactl asks it, without any credential, whether anybody on the internet can read a space or project. Without it that is not known."},
		{Key: "attachments", Title: "Read attachments", Options: []string{"true", "false"}, Default: "true"},
		{Key: "max_file_bytes", Title: "Largest attachment that is read", Default: strconv.Itoa(defaultMaxFile)},
		{Key: "overlap_hours", Title: "Hours read again", Default: strconv.Itoa(defaultOverlap), Help: "A scan of changes reads this much before the last one, so that nothing falls between time zones."},
	}, extra...)
}

type settings struct {
	cloud, email, clientID, changeUser, changeEmail string
	site                                            string
	attachments                                     bool
	maxFile                                         int64
	overlap                                         time.Duration
}

func parse(d connector.Descriptor, cfg connector.Config) (*settings, error) {
	g := func(k string) string { return cfg.Setting(d, k) }
	s := &settings{cloud: g("cloud_id"), email: g("email"), clientID: g("client_id"), attachments: g("attachments") == "true",
		changeUser: g("change_user"), changeEmail: g("change_email")}
	if s.cloud == "" || len(s.cloud) > 64 || strings.Trim(s.cloud, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
		return nil, errors.New("cloud_id must be the site's ID: lower-case letters, digits and dashes")
	}
	if v := strings.TrimSuffix(strings.TrimSpace(g("site_url")), "/"); v != "" {
		u, err := url.Parse(v)
		if err != nil || u.Path != "" || u.User != nil || u.RawQuery != "" || !plainSite(u) && (u.Scheme != "https" || !strings.HasSuffix(u.Hostname(), ".atlassian.net")) {
			return nil, errors.New("site_url must be the address of the site, https://NAME.atlassian.net")
		}
		s.site = u.String()
	}
	n, err := strconv.ParseInt(g("max_file_bytes"), 10, 64)
	if err != nil || n < 1 || n > 1<<31 {
		return nil, errors.New("max_file_bytes must be a positive number")
	}
	s.maxFile = n
	h, err := strconv.Atoi(g("overlap_hours"))
	if err != nil || h < 1 || h > 240 {
		return nil, errors.New("overlap_hours must be a number from 1 to 240")
	}
	s.overlap = time.Duration(h) * time.Hour
	return s, nil
}

func endpoints(s *settings, kind string) ([]netx.Rule, error) {
	list := []struct{ address, purpose string }{{hosts.api, "api"}}
	if s.clientID != "" {
		list = append(list, struct{ address, purpose string }{hosts.auth, "token requests"})
	}
	if s.site != "" {
		list = append(list, struct{ address, purpose string }{s.site, "public access checks"})
	}
	if s.attachments && kind == Confluence {
		list = append(list, struct{ address, purpose string }{hosts.media, "attachment downloads"})
	}
	var out []netx.Rule
	seen := map[string]bool{}
	for _, x := range list {
		r, err := rule(x.address, "source "+kind+" "+x.purpose)
		if err != nil {
			return nil, err
		}
		if k := r.Host + ":" + strconv.Itoa(r.Port); !seen[k] {
			seen[k] = true
			out = append(out, r)
		}
	}
	return out, nil
}

// Register adds both kinds to the connector registry.
func Register() {
	connector.Register(NewConfluence())
	connector.Register(NewJira())
}

type base struct {
	cl  *client
	set *settings
	*notes
	proved *bool
}

func (b *base) Close() error { b.cl.hc.Close(); return nil }

func open(cfg connector.Config, d connector.Descriptor) (base, error) {
	s, err := parse(d, cfg)
	if err != nil {
		return base{}, err
	}
	if cfg.Net == nil {
		return base{}, errors.New("atlassian: no network policy; refusing to connect")
	}
	return base{cl: newClient(cfg, d.Kind, s.cloud, s.email, s.clientID, "token"), set: s, notes: &notes{}}, nil
}

// id builds an object ID from the provider's IDs.
func (b *base) id(parts ...string) string {
	out := b.cl.product + "://" + b.set.cloud
	for _, p := range parts {
		out += "/" + url.PathEscape(p)
	}
	return out
}

func (b *base) parseID(v string) ([]string, bool) {
	rest, ok := strings.CutPrefix(v, b.cl.product+"://"+b.set.cloud+"/")
	if !ok || len(v) > 2048 {
		return nil, false
	}
	parts := strings.Split(rest, "/")
	for i, p := range parts {
		x, err := url.PathUnescape(p)
		if err != nil || x == "" || x == "." || x == ".." {
			return nil, false
		}
		parts[i] = x
	}
	return parts, true
}

func label(name string) string {
	if name = strings.ReplaceAll(strings.TrimSpace(name), "/", "_"); name == "" {
		return "_"
	}
	return name
}

func inScope(scope connector.Scope, o connector.Object) bool {
	if ok, _ := scope.Match(o.Ref.Path); ok {
		return true
	}
	return (o.Kind == "site" || o.Kind == "space" || o.Kind == "project") && scope.MayContain(o.Ref.Path)
}

// plain takes the text out of Confluence's storage format, which is XHTML.
func plain(markup string) string {
	var b strings.Builder
	for i := 0; i < len(markup); {
		c := markup[i]
		if c != '<' {
			b.WriteByte(c)
			i++
			continue
		}
		if strings.HasPrefix(markup[i:], "<![CDATA[") {
			end := strings.Index(markup[i+9:], "]]>")
			if end < 0 {
				end = len(markup) - i - 9
			}
			b.WriteString(markup[i+9 : i+9+end])
			i += 9 + end + 3
			continue
		}
		end := strings.IndexByte(markup[i:], '>')
		if end < 0 {
			break
		}
		b.WriteByte(' ')
		i += end + 1
	}
	return html.UnescapeString(b.String())
}

// text collects the text of any JSON value, such as an issue field or a
// document in Atlassian's document format.
func text(v any, depth int, out *strings.Builder, limit int64) {
	if depth > 30 || int64(out.Len()) >= limit {
		return
	}
	switch x := v.(type) {
	case string:
		out.WriteString(x + "\n")
	case float64:
		out.WriteString(strconv.FormatFloat(x, 'f', -1, 64) + "\n")
	case []any:
		for _, e := range x {
			text(e, depth+1, out, limit)
		}
	case map[string]any:
		if s, ok := x["text"].(string); ok {
			out.WriteString(s + "\n")
			return
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			// Who wrote something and where it lives are not content.
			if k != "self" && k != "avatarUrls" && k != "accountId" && k != "iconUrl" && k != "type" && k != "id" {
				keys = append(keys, k)
			}
		}
		slices.Sort(keys)
		for _, k := range keys {
			text(x[k], depth+1, out, limit)
		}
	}
}

// identity reports the account that a client signs in as.
func (b *base) identity(ctx context.Context) (string, error) {
	var me struct {
		ID string `json:"accountId"`
	}
	path := "/rest/api/3/myself"
	if b.cl.product == Confluence {
		path = "/wiki/rest/api/user/current"
	}
	if err := b.cl.get(ctx, path, nil, &me); err != nil {
		return "", err
	}
	if me.ID == "" {
		return "", fmt.Errorf("%w (accountId)", errShape)
	}
	return me.ID, nil
}
