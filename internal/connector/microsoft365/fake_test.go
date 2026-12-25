package microsoft365

// A stand-in for Microsoft Graph, the token service and the SharePoint download
// host, written from the public documentation. It checks application
// permissions per request, pages, keeps delta tokens, sends ETags, throttles on
// request and records everything it is asked.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/netx"
)

const (
	Tenant     = "0b8c1f3a-1111-4222-8333-444455556666"
	ScanApp    = "aaaaaaaa-0000-4000-8000-000000000001"
	ChangeApp  = "bbbbbbbb-0000-4000-8000-000000000002"
	scanSecret = "stand-in-scan-secret"
	chgSecret  = "stand-in-change-secret"
)

type FApp struct {
	Secret   string
	CertPEM  []byte
	Roles    []string
	Selected map[string]bool // sites granted with Sites.Selected
	SPRoles  []string        // application permissions of the SharePoint API
}

type FPerm struct {
	ID       string
	Roles    []string
	Link     string // scope: anonymous, organization, users, existingAccess; "" is a direct grant
	LinkType string
	Password bool
	Expires  time.Time
	Users    []string // user IDs
	Groups   []string
	Claims   []string // claim login names
	Sites    []string // site group IDs
	Invite   string
}

type FItem struct {
	ID, Name, Parent string
	Folder           bool
	Content          string
	Version          int      // content version
	Meta             int      // metadata and sharing version
	Perms            []*FPerm // nil inherits from the parent
	Malware          bool
	CheckedOut       bool
	Encrypted        bool
	Labels           []string
	Retention        string
	DenyRead         bool
	deleted          bool
	seq              int
}

type FDrive struct {
	ID, Name string
	Items    []*FItem // Items[0] is the root
}

type FList struct {
	ID, Name, Template string
	Columns            []string
	Rows               []map[string]any
}

type FSite struct {
	ID, Name string
	Personal bool
	Denied   bool
	Drives   []*FDrive
	Lists    []*FList
	// SharePoint's own groups and administrators, by group ID, with the login
	// names of their users.
	SiteGroups map[string][]string
	Admins     []string
	Closed     bool // SharePoint refuses to list users
}

type FUser struct {
	ID, UPN string
	Guest   bool
	Drives  []*FDrive
	Folders []*FFolder
	NoMail  bool
}

type FFolder struct {
	ID, Name, Parent string
	Messages         []*FMail
}

type FMail struct {
	ID, MIME string
	Change   int
}

type FGroup struct {
	ID      string
	Members []string // user or group IDs
	Hidden  bool
	Denied  bool
}

type FChannel struct {
	ID, Name, Type string
	Members        []string
	External       []string // members of another organisation
	Messages       []*FMessage
}

type FMessage struct {
	ID, Body string
	Version  int
	Deleted  bool
	Replies  []*FMessage
}

type FTeam struct {
	ID, Name string
	Channels []*FChannel
}

type Seen struct {
	Method, Host, Path, Query, Body string
	Auth, Range, IfMatch, Prefer    string
}

type Fake struct {
	mu     sync.Mutex
	Apps   map[string]*FApp
	Sites  []*FSite
	Users  []*FUser
	Groups []*FGroup
	Teams  []*FTeam

	PageSize    int
	Hook        func(w http.ResponseWriter, r *http.Request) bool
	Expired     bool // delta tokens issued before this was set are gone
	StickyReads int  // deleted permissions stay listed for this many reads
	Requests    []Seen
	seq         int
	tokens      map[string]*FApp
	spTokens    map[string]*FApp
	// spPagesElsewhere makes SharePoint name its next page on another host.
	spPagesElsewhere string
	sticky           map[string]*stuck
	Server           *httptest.Server
	Files            *httptest.Server // the SharePoint host of downloads
}

type stuck struct {
	perms []*FPerm
	left  int
}

func NewFake(t testing.TB) *Fake {
	f := &Fake{Apps: map[string]*FApp{}, PageSize: 100, tokens: map[string]*FApp{}, spTokens: map[string]*FApp{}, sticky: map[string]*stuck{}}
	f.Apps[ScanApp] = &FApp{Secret: scanSecret, Roles: []string{"Sites.Read.All", "Files.Read.All", "User.Read.All", "GroupMember.Read.All",
		"Team.ReadBasic.All", "Channel.ReadBasic.All", "ChannelMember.Read.All", "ChannelMessage.Read.All", "Mail.Read"}}
	f.Apps[ChangeApp] = &FApp{Secret: chgSecret, Roles: []string{"Files.ReadWrite.All"}}
	f.Server = httptest.NewServer(http.HandlerFunc(f.serve))
	f.Files = httptest.NewServer(http.HandlerFunc(f.download))
	t.Cleanup(func() { f.Server.Close(); f.Files.Close() })
	sharePointHost = f.Files.URL
	stand = &standIn{graph: f.Server.URL, login: f.Server.URL, downloads: []string{f.Files.URL}}
	old := retryBase
	retryBase = time.Millisecond
	t.Cleanup(func() { stand, retryBase = nil, old })
	return f
}

func (f *Fake) Settings(extra map[string]string) map[string]string {
	m := map[string]string{"tenant_id": Tenant, "sharepoint_hostname": "contoso", "credential_mode": ModeSecret, "client_id": ScanApp}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func (f *Fake) Config(t testing.TB, extra map[string]string) connector.Config {
	cfg := connector.Config{Settings: f.Settings(extra), Net: netx.NewPolicy(), Budget: connector.Budget{RequestsPerSecond: 100000},
		Secrets: func(_ context.Context, key string) (string, error) {
			return map[string]string{"client_secret": scanSecret, "change_client_secret": chgSecret}[key], nil
		}}
	rules, err := New().Endpoints(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Net.Set(rules)
	return cfg
}

func (f *Fake) Seen() []Seen {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.Requests)
}

// Edit changes the world while no request runs.
func (f *Fake) Edit(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}

// Touch marks an item as changed, for the delta query.
func (f *Fake) Touch(it *FItem) { f.seq++; it.seq = f.seq; it.Meta++ }

func (f *Fake) Delete(it *FItem) { f.Touch(it); it.deleted = true }

func (d *FDrive) Item(id string) *FItem {
	for _, it := range d.Items {
		if it.ID == id && !it.deleted {
			return it
		}
	}
	return nil
}

func (d *FDrive) folderPath(id string) string {
	it := d.Item(id)
	if it == nil || it == d.Items[0] {
		return ""
	}
	return d.folderPath(it.Parent) + "/" + it.Name
}

// Effective returns the permissions of an item: its own, or those of the
// nearest folder above that has its own.
func (d *FDrive) Effective(it *FItem) []*FPerm {
	for depth := 0; it != nil && depth < 64; depth++ {
		if it.Perms != nil {
			return it.Perms
		}
		it = d.Item(it.Parent)
	}
	return nil
}

func (f *Fake) drives() []*FDrive {
	var out []*FDrive
	for _, s := range f.Sites {
		out = append(out, s.Drives...)
	}
	for _, u := range f.Users {
		out = append(out, u.Drives...)
	}
	return out
}

func (f *Fake) drive(id string) (*FDrive, *FSite) {
	for _, s := range f.Sites {
		for _, d := range s.Drives {
			if d.ID == id {
				return d, s
			}
		}
	}
	for _, d := range f.drives() {
		if d.ID == id {
			return d, nil
		}
	}
	return nil, nil
}

func graphError(w http.ResponseWriter, status int, code, inner string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	e := map[string]any{"code": code, "message": "A message that names things and must not be repeated: payroll.xlsx"}
	if inner != "" {
		e["innerError"] = map[string]any{"code": inner}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"error": e})
}

func answer(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (f *Fake) record(r *http.Request) []byte {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	f.Requests = append(f.Requests, Seen{Method: r.Method, Host: r.Host, Path: r.URL.Path, Query: r.URL.RawQuery, Body: string(body),
		Auth: r.Header.Get("Authorization"), Range: r.Header.Get("Range"), IfMatch: r.Header.Get("If-Match"), Prefer: r.Header.Get("Prefer")})
	return body
}

func (f *Fake) download(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record(r)
	if strings.Contains(r.URL.Path, "/_api/") {
		f.rest(w, r)
		return
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) != 3 || parts[0] != "dl" || !strings.HasPrefix(r.URL.Query().Get("tempauth"), "preauth-") {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	d, _ := f.drive(parts[1])
	it := d.Item(parts[2])
	if it == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	data := []byte(it.Content)
	var end int
	if _, err := fmt.Sscanf(r.Header.Get("Range"), "bytes=0-%d", &end); err == nil && end+1 < len(data) {
		w.WriteHeader(http.StatusPartialContent)
		data = data[:end+1]
	}
	_, _ = w.Write(data)
}

var restPath = regexp.MustCompile(`^/sites/([^/]+)/_api/web/(sitegroups\((\d+)\)/users|sitegroups|siteusers)$`)

// rest is the part of SharePoint's REST interface that lists users of a site,
// in the OData verbose form.
func (f *Fake) rest(w http.ResponseWriter, r *http.Request) {
	app := f.spTokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	m := restPath.FindStringSubmatch(r.URL.Path)
	switch {
	case app == nil || r.Method != http.MethodGet || r.Header.Get("Accept") != "application/json;odata=verbose":
		w.WriteHeader(http.StatusUnauthorized)
		return
	case !slices.Contains(app.SPRoles, "Sites.FullControl.All"):
		graphError(w, 403, "accessDenied", "")
		return
	}
	i := slices.IndexFunc(f.Sites, func(s *FSite) bool { return m != nil && s.Name == m[1] })
	if i < 0 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	site := f.Sites[i]
	if site.Closed {
		graphError(w, 403, "accessDenied", "")
		return
	}
	var logins []string
	switch {
	case m[3] != "":
		logins = site.SiteGroups[m[3]]
	case m[2] == "siteusers" && r.URL.Query().Get("$filter") == "IsSiteAdmin eq true":
		logins = site.Admins
	}
	skip, _ := strconv.Atoi(r.URL.Query().Get("$skiptoken"))
	end := min(skip+f.PageSize, len(logins))
	results := []obj{}
	for n, l := range logins[min(skip, end):end] {
		results = append(results, obj{"Id": skip + n + 1, "LoginName": l, "Title": "Title of " + l})
	}
	d := obj{"results": results}
	if end < len(logins) {
		q := r.URL.Query()
		q.Set("$skiptoken", strconv.Itoa(end))
		host := f.Files.URL
		if f.spPagesElsewhere != "" {
			host = f.spPagesElsewhere
		}
		d["__next"] = host + r.URL.Path + "?" + q.Encode()
	}
	answer(w, obj{"d": d})
}

func (f *Fake) token(w http.ResponseWriter, body []byte) {
	form := parseForm(string(body))
	app := f.Apps[form["client_id"]]
	sharePoint := form["scope"] == f.Files.URL+"/.default"
	ok := app != nil && form["grant_type"] == "client_credentials" && (form["scope"] == f.Server.URL+"/.default" || sharePoint)
	if ok && form["client_assertion"] != "" {
		ok = f.validAssertion(app, form["client_id"], form["client_assertion"])
	} else if ok {
		ok = form["client_secret"] == app.Secret
	}
	if !ok {
		w.WriteHeader(http.StatusUnauthorized)
		answer(w, map[string]any{"error": "invalid_client", "error_description": "AADSTS7000215 for " + form["client_secret"]})
		return
	}
	roles := app.Roles
	if sharePoint {
		roles = app.SPRoles
	}
	claims, _ := json.Marshal(map[string]any{"roles": roles, "oid": "cccccccc-0000-4000-8000-000000000003"})
	f.seq++
	tok := "h." + base64.RawURLEncoding.EncodeToString(claims) + ".s" + strconv.Itoa(f.seq)
	if sharePoint {
		// SharePoint takes applications with a certificate only.
		if form["client_assertion"] != "" {
			f.spTokens[tok] = app
		}
	} else {
		f.tokens[tok] = app
	}
	answer(w, map[string]any{"access_token": tok, "expires_in": 3599, "token_type": "Bearer"})
}

func (f *Fake) validAssertion(app *FApp, client, jwt string) bool {
	if app.CertPEM == nil {
		return jwt == "projected.service.account-token" // a federated credential
	}
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return false
	}
	enc := base64.RawURLEncoding
	h, _ := enc.DecodeString(parts[0])
	c, _ := enc.DecodeString(parts[1])
	sig, _ := enc.DecodeString(parts[2])
	var header map[string]string
	var claims struct {
		Aud, Iss, Sub, Jti string
		Nbf, Exp           int64
	}
	if json.Unmarshal(h, &header) != nil || json.Unmarshal(c, &claims) != nil {
		return false
	}
	_, thumb, err := crypto.CertificateThumbprints(app.CertPEM)
	return err == nil && header["alg"] == "PS256" && header["x5t#S256"] == thumb && claims.Iss == client && claims.Sub == client && claims.Jti != "" &&
		claims.Aud == f.Server.URL+"/"+Tenant+"/oauth2/v2.0/token" && claims.Exp-claims.Nbf <= 600 && claims.Exp > time.Now().Unix() &&
		crypto.VerifyPS256(app.CertPEM, []byte(parts[0]+"."+parts[1]), sig) == nil
}

func (f *Fake) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body := f.record(r)
	if r.URL.Path == "/"+Tenant+"/oauth2/v2.0/token" {
		f.token(w, body)
		return
	}
	app := f.tokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	if app == nil {
		graphError(w, 401, "InvalidAuthenticationToken", "")
		return
	}
	if f.Hook != nil && f.Hook(w, r) {
		return
	}
	p, ok := strings.CutPrefix(r.URL.Path, "/v1.0/")
	if !ok {
		graphError(w, 400, "BadRequest", "")
		return
	}
	for _, route := range routes {
		m := route.path.FindStringSubmatch(p)
		if m == nil || route.method != r.Method {
			continue
		}
		if !f.allowed(app, route, m) {
			code := "accessDenied"
			if route.directory {
				code = "Authorization_RequestDenied"
			}
			graphError(w, 403, code, "")
			return
		}
		route.handle(f, w, r, m[1:], body)
		return
	}
	graphError(w, 404, "itemNotFound", "")
}

type route struct {
	method    string
	path      *regexp.Regexp
	roles     []string // any of these
	directory bool
	site      func(f *Fake, m []string) string // the site, for Sites.Selected
	handle    func(f *Fake, w http.ResponseWriter, r *http.Request, m []string, body []byte)
}

func (f *Fake) allowed(app *FApp, rt route, m []string) bool {
	if slices.ContainsFunc(rt.roles, func(r string) bool { return slices.Contains(app.Roles, r) }) {
		return true
	}
	return rt.site != nil && slices.Contains(app.Roles, "Sites.Selected") && app.Selected[rt.site(f, m[1:])]
}

func siteOfDrive(f *Fake, m []string) string {
	if _, s := f.drive(m[0]); s != nil {
		return s.ID
	}
	return ""
}

func siteOfID(_ *Fake, m []string) string { return m[0] }

var (
	readFiles  = []string{"Files.Read.All", "Files.ReadWrite.All", "Sites.Read.All", "Sites.ReadWrite.All"}
	writeFiles = []string{"Files.ReadWrite.All", "Sites.ReadWrite.All"}
	readSites  = []string{"Sites.Read.All", "Sites.ReadWrite.All"}
	routes     []route
)

func rt(method, pattern string, roles []string, site func(*Fake, []string) string, h func(*Fake, http.ResponseWriter, *http.Request, []string, []byte)) {
	routes = append(routes, route{method: method, path: regexp.MustCompile("^" + pattern + "$"), roles: roles, site: site, handle: h,
		directory: pattern == "users" || strings.HasPrefix(pattern, "groups")})
}

func parseForm(body string) map[string]string {
	v, _ := url.ParseQuery(body)
	out := map[string]string{}
	for k := range v {
		out[k] = v.Get(k)
	}
	return out
}

// pageOf answers one page of a collection with a skip token.
func pageOf[T any](f *Fake, w http.ResponseWriter, r *http.Request, list []T) {
	skip, _ := strconv.Atoi(r.URL.Query().Get("$skiptoken"))
	size := f.PageSize
	if top, err := strconv.Atoi(r.URL.Query().Get("$top")); err == nil && top < size {
		size = top
	}
	skip = min(skip, len(list))
	end := min(skip+size, len(list))
	out := map[string]any{"value": append([]T{}, list[skip:end]...)}
	if end < len(list) {
		q := r.URL.Query()
		q.Set("$skiptoken", strconv.Itoa(end))
		out["@odata.nextLink"] = f.Server.URL + r.URL.EscapedPath() + "?" + q.Encode()
	}
	answer(w, out)
}

type obj = map[string]any

// sharePointHost is the address of the running stand-in's SharePoint host.
var sharePointHost string

func siteJSON(s *FSite) obj {
	return obj{"id": s.ID, "name": s.Name, "displayName": s.Name, "webUrl": sharePointHost + "/sites/" + s.Name, "isPersonalSite": s.Personal}
}

func (f *Fake) userByID(id string) *FUser {
	for _, u := range f.Users {
		if u.ID == id || u.UPN == id {
			return u
		}
	}
	return nil
}

func userJSON(u *FUser) obj {
	typ := "Member"
	if u.Guest {
		typ = "Guest"
	}
	return obj{"id": u.ID, "displayName": "Name of " + u.ID, "userPrincipalName": u.UPN, "mail": u.UPN, "userType": typ, "accountEnabled": true}
}

func (f *Fake) group(id string) *FGroup {
	for _, g := range f.Groups {
		if g.ID == id {
			return g
		}
	}
	return nil
}

func etag(it *FItem) string { return fmt.Sprintf("\"{%s},%d\"", it.ID, it.Version+it.Meta) }

func (f *Fake) itemJSON(d *FDrive, it *FItem, inDelta bool) obj {
	if it.deleted {
		return obj{"id": it.ID, "deleted": obj{}}
	}
	out := obj{"id": it.ID, "name": it.Name, "size": len(it.Content), "eTag": etag(it), "webUrl": "https://contoso.sharepoint.com/x/" + it.ID,
		"createdDateTime": "2026-01-02T03:04:05Z", "lastModifiedDateTime": "2026-01-02T03:04:05Z"}
	// OneDrive for Business leaves cTag out of delta results.
	if !inDelta {
		out["cTag"] = fmt.Sprintf("\"c:{%s},%d\"", it.ID, it.Version)
	}
	pr := obj{"driveId": d.ID, "id": it.Parent}
	if it == d.Items[0] {
		out["root"] = obj{}
		out["folder"] = obj{}
		out["parentReference"] = obj{"driveId": d.ID}
		return out
	}
	if !inDelta {
		pr["path"] = "/drives/" + d.ID + "/root:" + d.folderPath(it.Parent)
	}
	out["parentReference"] = pr
	if it.Folder {
		out["folder"] = obj{}
		return out
	}
	out["file"] = obj{"mimeType": "text/plain", "hashes": obj{"quickXorHash": crypto.Digest([]byte(it.Content)) + strconv.Itoa(it.Version)}}
	if it.Malware {
		out["malware"] = obj{"description": "x"}
	}
	if it.CheckedOut {
		out["publication"] = obj{"level": "checkout"}
	}
	return out
}

func permJSON(f *Fake, p *FPerm) obj {
	out := obj{"id": p.ID, "roles": p.Roles, "shareId": "secret-share-id-" + p.ID}
	var sets []obj
	for _, u := range p.Users {
		sets = append(sets, obj{"user": obj{"id": u, "displayName": "Name of " + u}, "siteUser": obj{"id": "7", "loginName": "i:0#.f|membership|x"}})
	}
	for _, g := range p.Groups {
		sets = append(sets, obj{"group": obj{"id": g, "displayName": "Group " + g}})
	}
	for _, c := range p.Claims {
		sets = append(sets, obj{"siteUser": obj{"id": "4", "displayName": "A claim", "loginName": c}})
	}
	for _, s := range p.Sites {
		sets = append(sets, obj{"siteGroup": obj{"id": s, "displayName": "Site group " + s}})
	}
	if p.Link != "" {
		out["link"] = obj{"scope": p.Link, "type": p.LinkType, "webUrl": "https://contoso.sharepoint.com/:x:/s/secret-link-" + p.ID}
		if len(sets) > 0 {
			out["grantedToIdentitiesV2"] = sets
		}
	} else if len(sets) > 0 {
		out["grantedToV2"] = sets[0]
		if len(sets) > 1 {
			out["grantedToIdentitiesV2"] = sets[1:]
		}
	}
	if p.Invite != "" {
		out["invitation"] = obj{"email": p.Invite, "signInRequired": true}
	}
	if p.Password {
		out["hasPassword"] = true
	}
	out["expirationDateTime"] = "0001-01-01T00:00:00Z"
	if !p.Expires.IsZero() {
		out["expirationDateTime"] = p.Expires.UTC().Format(time.RFC3339)
	}
	return out
}

// delta answers the delta query: a page of the state, or of the changes since a
// token. Tokens are "kind-from-offset".
func (f *Fake) delta(w http.ResponseWriter, r *http.Request, m []string, _ []byte) {
	d, _ := f.drive(m[0])
	if d == nil {
		graphError(w, 404, "itemNotFound", "")
		return
	}
	var since, offset int
	if r.URL.Query().Get("token") == "latest" {
		q := r.URL.Query()
		q.Set("token", fmt.Sprintf("%d.0", max(f.seq, 1)))
		answer(w, obj{"value": []obj{}, "@odata.deltaLink": f.Server.URL + r.URL.Path + "?" + q.Encode()})
		return
	}
	if tok := r.URL.Query().Get("token"); tok != "" {
		if _, err := fmt.Sscanf(tok, "%d.%d", &since, &offset); err != nil {
			graphError(w, 400, "invalidRequest", "")
			return
		}
		if f.Expired && since > 0 && offset == 0 {
			w.Header().Set("Location", f.Server.URL+r.URL.Path)
			graphError(w, 410, "resyncRequired", "resyncChangesApplyDifferences")
			return
		}
	}
	var list []*FItem
	for _, it := range d.Items {
		if since == 0 && !it.deleted || since > 0 && it.seq > since {
			list = append(list, it)
		}
	}
	size := f.PageSize
	if top, err := strconv.Atoi(r.URL.Query().Get("$top")); err == nil && top < size {
		size = top
	}
	offset = min(offset, len(list))
	end := min(offset+size, len(list))
	values := []obj{}
	for _, it := range list[offset:end] {
		values = append(values, f.itemJSON(d, it, true))
	}
	out := obj{"value": values}
	q := r.URL.Query()
	if end < len(list) {
		q.Set("token", fmt.Sprintf("%d.%d", since, end))
		out["@odata.nextLink"] = f.Server.URL + r.URL.Path + "?" + q.Encode()
	} else {
		q.Set("token", fmt.Sprintf("%d.0", max(f.seq, 1)))
		out["@odata.deltaLink"] = f.Server.URL + r.URL.Path + "?" + q.Encode()
	}
	answer(w, out)
}

func (f *Fake) item(w http.ResponseWriter, m []string) (*FDrive, *FItem) {
	d, _ := f.drive(m[0])
	var it *FItem
	if d != nil {
		it = d.Item(m[1])
	}
	if it == nil {
		graphError(w, 404, "itemNotFound", "")
	} else if it.DenyRead {
		graphError(w, 403, "accessDenied", "")
		return nil, nil
	}
	return d, it
}

func drivesJSON(list []*FDrive) []obj {
	out := []obj{}
	for _, d := range list {
		out = append(out, obj{"id": d.ID, "name": d.Name, "driveType": "documentLibrary"})
	}
	return out
}

func (f *Fake) siteByID(id string) *FSite {
	for _, s := range f.Sites {
		if s.ID == id {
			return s
		}
	}
	return nil
}

func (f *Fake) openSite(w http.ResponseWriter, id string) *FSite {
	s := f.siteByID(id)
	switch {
	case s == nil:
		graphError(w, 404, "itemNotFound", "")
	case s.Denied:
		graphError(w, 403, "accessDenied", "")
		return nil
	}
	return s
}

func messageJSON(m *FMessage) obj {
	out := obj{"id": m.ID, "etag": strconv.Itoa(m.Version), "messageType": "message", "createdDateTime": "2026-02-03T04:05:06Z",
		"body": obj{"contentType": "html", "content": m.Body}, "reactions": []obj{{"reactionType": "reaction-that-is-not-read"}}}
	if m.Deleted {
		out["deletedDateTime"] = "2026-02-04T00:00:00Z"
	}
	return out
}

func (f *Fake) channel(team, id string) *FChannel {
	for _, t := range f.Teams {
		if t.ID == team {
			for _, c := range t.Channels {
				if c.ID == id {
					return c
				}
			}
		}
	}
	return nil
}

const seg = "([^/]+)"

func init() {
	rt("GET", "sites/getAllSites", readSites, nil, func(f *Fake, w http.ResponseWriter, r *http.Request, _ []string, _ []byte) {
		var out []obj
		for _, s := range f.Sites {
			out = append(out, siteJSON(s))
		}
		pageOf(f, w, r, out)
	})
	rt("GET", "sites/"+seg, readSites, siteOfID, func(f *Fake, w http.ResponseWriter, _ *http.Request, m []string, _ []byte) {
		if s := f.openSite(w, m[0]); s != nil {
			answer(w, siteJSON(s))
		}
	})
	rt("GET", "sites/[^/]+:/sites/"+seg, readSites, nil, func(f *Fake, w http.ResponseWriter, _ *http.Request, m []string, _ []byte) {
		i := slices.IndexFunc(f.Sites, func(s *FSite) bool { return s.Name == m[0] })
		if i < 0 {
			graphError(w, 404, "itemNotFound", "")
		} else if s := f.openSite(w, f.Sites[i].ID); s != nil {
			answer(w, siteJSON(s))
		}
	})
	rt("GET", "sites/"+seg+"/drives", readFiles, siteOfID, func(f *Fake, w http.ResponseWriter, r *http.Request, m []string, _ []byte) {
		if s := f.openSite(w, m[0]); s != nil {
			pageOf(f, w, r, drivesJSON(s.Drives))
		}
	})
	rt("GET", "sites/"+seg+"/lists", readSites, siteOfID, func(f *Fake, w http.ResponseWriter, r *http.Request, m []string, _ []byte) {
		if s := f.openSite(w, m[0]); s != nil {
			out := []obj{}
			for _, l := range s.Lists {
				out = append(out, obj{"id": l.ID, "displayName": l.Name, "list": obj{"template": l.Template}})
			}
			pageOf(f, w, r, out)
		}
	})
	list := func(f *Fake, site, id string) *FList {
		if s := f.siteByID(site); s != nil {
			for _, l := range s.Lists {
				if l.ID == id {
					return l
				}
			}
		}
		return &FList{}
	}
	rt("GET", "sites/"+seg+"/lists/"+seg+"/columns", readSites, siteOfID, func(f *Fake, w http.ResponseWriter, r *http.Request, m []string, _ []byte) {
		out := []obj{}
		for _, c := range list(f, m[0], m[1]).Columns {
			out = append(out, obj{"name": c})
		}
		pageOf(f, w, r, out)
	})
	rt("GET", "sites/"+seg+"/lists/"+seg+"/items", readSites, siteOfID, func(f *Fake, w http.ResponseWriter, r *http.Request, m []string, _ []byte) {
		out := []obj{}
		for i, row := range list(f, m[0], m[1]).Rows {
			out = append(out, obj{"id": strconv.Itoa(i + 1), "fields": row})
		}
		pageOf(f, w, r, out)
	})
	rt("GET", "users/"+seg+"/drives", readFiles, nil, func(f *Fake, w http.ResponseWriter, r *http.Request, m []string, _ []byte) {
		u := f.userByID(m[0])
		if u == nil || len(u.Drives) == 0 {
			graphError(w, 404, "itemNotFound", "")
			return
		}
		pageOf(f, w, r, drivesJSON(u.Drives))
	})
	rt("GET", "drives/"+seg+"/root/delta", readFiles, siteOfDrive, (*Fake).delta)
	rt("GET", "drives/"+seg+"/items/"+seg, readFiles, siteOfDrive, func(f *Fake, w http.ResponseWriter, r *http.Request, m []string, _ []byte) {
		d, it := f.item(w, m)
		if it == nil {
			return
		}
		out := f.itemJSON(d, it, false)
		if r.URL.Query().Get("$select") == "" && !it.Folder {
			out["@microsoft.graph.downloadUrl"] = f.Files.URL + "/dl/" + d.ID + "/" + it.ID + "?tempauth=preauth-" + it.ID
		}
		answer(w, out)
	})
	rt("GET", "drives/"+seg+"/items/"+seg+"/children", readFiles, siteOfDrive, func(f *Fake, w http.ResponseWriter, r *http.Request, m []string, _ []byte) {
		d, it := f.item(w, m)
		if it == nil {
			return
		}
		out := []obj{}
		for _, c := range d.Items[1:] {
			if c.Parent == it.ID && !c.deleted {
				out = append(out, f.itemJSON(d, c, false))
			}
		}
		pageOf(f, w, r, out)
	})
	rt("GET", "groups/"+seg+"/owners", []string{"GroupMember.Read.All"}, nil, func(f *Fake, w http.ResponseWriter, r *http.Request, m []string, _ []byte) {
		out := []obj{}
		if g := f.group(m[0]); g != nil && len(g.Members) > 0 {
			out = append(out, obj{"@odata.type": "#microsoft.graph.user", "id": g.Members[0]})
		}
		pageOf(f, w, r, out)
	})
	rt("GET", "drives/"+seg+"/items/"+seg+"/permissions", readFiles, siteOfDrive, func(f *Fake, w http.ResponseWriter, r *http.Request, m []string, _ []byte) {
		d, it := f.item(w, m)
		if it == nil {
			return
		}
		perms := d.Effective(it)
		if s := f.sticky[m[0]+"/"+m[1]]; s != nil && s.left > 0 {
			s.left--
			perms = s.perms
		}
		out := []obj{}
		for _, p := range perms {
			out = append(out, permJSON(f, p))
		}
		pageOf(f, w, r, out)
	})
	rt("DELETE", "drives/"+seg+"/items/"+seg+"/permissions/"+seg, writeFiles, nil, func(f *Fake, w http.ResponseWriter, r *http.Request, m []string, _ []byte) {
		d, it := f.item(w, m)
		if it == nil {
			return
		}
		if v := r.Header.Get("If-Match"); v != "" && v != etag(it) {
			graphError(w, 412, "preconditionFailed", "")
			return
		}
		before := d.Effective(it)
		i := slices.IndexFunc(before, func(p *FPerm) bool { return p.ID == m[2] })
		if i < 0 {
			graphError(w, 404, "itemNotFound", "")
			return
		}
		// What inherited from here keeps following it; an item that only
		// inherited gets permissions of its own.
		if it.Perms == nil {
			it.Perms = slices.Clone(before)
		}
		if f.StickyReads > 0 {
			f.sticky[m[0]+"/"+m[1]] = &stuck{perms: before, left: f.StickyReads}
		}
		it.Perms = slices.DeleteFunc(slices.Clone(it.Perms), func(p *FPerm) bool { return p.ID == m[2] })
		f.Touch(it)
		w.WriteHeader(http.StatusNoContent)
	})
	rt("POST", "drives/"+seg+"/items/"+seg+"/invite", writeFiles, nil, func(f *Fake, w http.ResponseWriter, _ *http.Request, m []string, body []byte) {
		d, it := f.item(w, m)
		if it == nil {
			return
		}
		var in struct {
			Recipients []struct {
				ObjectID string `json:"objectId"`
			} `json:"recipients"`
			Roles []string `json:"roles"`
			Send  bool     `json:"sendInvitation"`
		}
		if json.Unmarshal(body, &in) != nil || len(in.Recipients) == 0 || len(in.Roles) == 0 || in.Send {
			graphError(w, 400, "invalidRequest", "")
			return
		}
		if it.Perms == nil {
			it.Perms = slices.Clone(d.Effective(it))
		}
		f.seq++
		p := &FPerm{ID: "invited-" + strconv.Itoa(f.seq), Roles: in.Roles}
		for _, r := range in.Recipients {
			if f.group(r.ObjectID) != nil {
				p.Groups = append(p.Groups, r.ObjectID)
			} else {
				p.Users = append(p.Users, r.ObjectID)
			}
		}
		it.Perms = append(it.Perms, p)
		f.Touch(it)
		answer(w, obj{"value": []obj{permJSON(f, p)}})
	})
	rt("POST", "drives/"+seg+"/items/"+seg+"/extractSensitivityLabels", readFiles, siteOfDrive, func(f *Fake, w http.ResponseWriter, _ *http.Request, m []string, _ []byte) {
		_, it := f.item(w, m)
		if it == nil {
			return
		}
		if it.Encrypted {
			graphError(w, 423, "fileDoubleKeyEncrypted", "")
			return
		}
		out := []obj{}
		for _, l := range it.Labels {
			out = append(out, obj{"sensitivityLabelId": l, "assignmentMethod": "standard", "tenantId": Tenant})
		}
		answer(w, obj{"labels": out})
	})
	rt("GET", "drives/"+seg+"/items/"+seg+"/retentionLabel", readFiles, siteOfDrive, func(f *Fake, w http.ResponseWriter, _ *http.Request, m []string, _ []byte) {
		_, it := f.item(w, m)
		switch {
		case it == nil:
		case it.Retention == "":
			graphError(w, 404, "itemNotFound", "")
		default:
			answer(w, obj{"name": it.Retention})
		}
	})
	rt("GET", "users", []string{"User.Read.All"}, nil, func(f *Fake, w http.ResponseWriter, r *http.Request, _ []string, _ []byte) {
		out := []obj{}
		for _, u := range f.Users {
			out = append(out, userJSON(u))
		}
		pageOf(f, w, r, out)
	})
	groups := []string{"GroupMember.Read.All", "Group.Read.All"}
	rt("GET", "groups", groups, nil, func(f *Fake, w http.ResponseWriter, r *http.Request, _ []string, _ []byte) {
		out := []obj{}
		for _, g := range f.Groups {
			out = append(out, obj{"id": g.ID})
		}
		pageOf(f, w, r, out)
	})
	rt("GET", "groups/"+seg, groups, nil, func(f *Fake, w http.ResponseWriter, _ *http.Request, m []string, _ []byte) {
		g := f.group(m[0])
		switch {
		case g == nil:
			graphError(w, 404, "Request_ResourceNotFound", "")
		case g.Denied:
			graphError(w, 403, "Authorization_RequestDenied", "")
		default:
			v := obj{"id": g.ID, "displayName": "Group " + g.ID, "groupTypes": []string{}}
			if g.Hidden {
				v["visibility"] = "HiddenMembership"
			}
			answer(w, v)
		}
	})
	rt("GET", "groups/"+seg+"/members", groups, nil, func(f *Fake, w http.ResponseWriter, r *http.Request, m []string, _ []byte) {
		out := []obj{}
		if g := f.group(m[0]); g != nil && !g.Hidden {
			for _, id := range g.Members {
				if u := f.userByID(id); u != nil {
					v := userJSON(u)
					v["@odata.type"] = "#microsoft.graph.user"
					out = append(out, v)
				} else {
					out = append(out, obj{"@odata.type": "#microsoft.graph.group", "id": id, "displayName": "Group " + id})
				}
			}
		}
		pageOf(f, w, r, out)
	})
	rt("GET", "teams", []string{"Team.ReadBasic.All"}, nil, func(f *Fake, w http.ResponseWriter, r *http.Request, _ []string, _ []byte) {
		out := []obj{}
		for _, t := range f.Teams {
			out = append(out, obj{"id": t.ID, "displayName": t.Name})
		}
		pageOf(f, w, r, out)
	})
	rt("GET", "teams/"+seg+"/allChannels", []string{"Channel.ReadBasic.All"}, nil, func(f *Fake, w http.ResponseWriter, r *http.Request, m []string, _ []byte) {
		out := []obj{}
		for _, t := range f.Teams {
			if t.ID == m[0] {
				for _, c := range t.Channels {
					out = append(out, obj{"id": c.ID, "displayName": c.Name, "membershipType": c.Type, "tenantId": Tenant})
				}
			}
		}
		pageOf(f, w, r, out)
	})
	rt("GET", "teams/"+seg+"/channels/"+seg+"/allMembers", []string{"ChannelMember.Read.All"}, nil, func(f *Fake, w http.ResponseWriter, r *http.Request, m []string, _ []byte) {
		out := []obj{}
		if c := f.channel(m[0], m[1]); c != nil {
			for _, id := range c.Members {
				out = append(out, obj{"userId": id, "displayName": "Name of " + id, "tenantId": Tenant})
			}
			for _, id := range c.External {
				out = append(out, obj{"userId": id, "displayName": "Name of " + id, "tenantId": "99999999-0000-4000-8000-000000000009"})
			}
		}
		pageOf(f, w, r, out)
	})
	rt("GET", "teams/"+seg+"/channels/"+seg+"/filesFolder", readFiles, nil, func(_ *Fake, w http.ResponseWriter, _ *http.Request, m []string, _ []byte) {
		answer(w, obj{"id": "folder-of-" + m[1], "parentReference": obj{"driveId": "drive-of-" + m[0]}})
	})
	messages := []string{"ChannelMessage.Read.All"}
	rt("GET", "teams/"+seg+"/channels/"+seg+"/messages", messages, nil, func(f *Fake, w http.ResponseWriter, r *http.Request, m []string, _ []byte) {
		out := []obj{}
		if c := f.channel(m[0], m[1]); c != nil {
			for _, msg := range c.Messages {
				v := messageJSON(msg)
				replies := []obj{}
				for _, rep := range msg.Replies {
					replies = append(replies, messageJSON(rep))
				}
				v["replies"] = replies
				out = append(out, v)
			}
		}
		pageOf(f, w, r, out)
	})
	one := func(f *Fake, w http.ResponseWriter, list []*FMessage, id string) *FMessage {
		for _, m := range list {
			if m.ID == id {
				return m
			}
		}
		graphError(w, 404, "NotFound", "")
		return nil
	}
	rt("GET", "teams/"+seg+"/channels/"+seg+"/messages/"+seg, messages, nil, func(f *Fake, w http.ResponseWriter, _ *http.Request, m []string, _ []byte) {
		if c := f.channel(m[0], m[1]); c != nil {
			if msg := one(f, w, c.Messages, m[2]); msg != nil {
				answer(w, messageJSON(msg))
			}
		}
	})
	rt("GET", "teams/"+seg+"/channels/"+seg+"/messages/"+seg+"/replies/"+seg, messages, nil, func(f *Fake, w http.ResponseWriter, _ *http.Request, m []string, _ []byte) {
		if c := f.channel(m[0], m[1]); c != nil {
			if msg := one(f, w, c.Messages, m[2]); msg != nil {
				if rep := one(f, w, msg.Replies, m[3]); rep != nil {
					answer(w, messageJSON(rep))
				}
			}
		}
	})
	mailbox := func(f *Fake, w http.ResponseWriter, id string) *FUser {
		u := f.userByID(id)
		if u == nil || u.NoMail {
			graphError(w, 404, "MailboxNotEnabledForRESTAPI", "")
			return nil
		}
		return u
	}
	folders := func() func(*Fake, http.ResponseWriter, *http.Request, []string, []byte) {
		return func(f *Fake, w http.ResponseWriter, r *http.Request, m []string, _ []byte) {
			u := mailbox(f, w, m[0])
			if u == nil {
				return
			}
			under := ""
			if len(m) > 1 {
				under = m[1]
			}
			out := []obj{}
			for _, fo := range u.Folders {
				if fo.Parent == under {
					n := 0
					for _, c := range u.Folders {
						if c.Parent == fo.ID {
							n++
						}
					}
					out = append(out, obj{"id": fo.ID, "displayName": fo.Name, "childFolderCount": n})
				}
			}
			pageOf(f, w, r, out)
		}
	}
	mail := []string{"Mail.Read"}
	lists := []string{"Mail.Read", "Mail.ReadBasic.All"}
	rt("GET", "users/"+seg+"/mailFolders", lists, nil, folders())
	rt("GET", "users/"+seg+"/mailFolders/"+seg+"/childFolders", lists, nil, folders())
	messagesOf := func(u *FUser, folder string) []obj {
		out := []obj{}
		for _, fo := range u.Folders {
			if folder == "" || fo.ID == folder {
				for _, msg := range fo.Messages {
					out = append(out, obj{"id": msg.ID, "changeKey": strconv.Itoa(msg.Change), "receivedDateTime": "2026-03-04T05:06:07Z"})
				}
			}
		}
		return out
	}
	rt("GET", "users/"+seg+"/mailFolders/"+seg+"/messages", lists, nil, func(f *Fake, w http.ResponseWriter, r *http.Request, m []string, _ []byte) {
		if u := mailbox(f, w, m[0]); u != nil {
			pageOf(f, w, r, messagesOf(u, m[1]))
		}
	})
	rt("GET", "users/"+seg+"/messages", lists, nil, func(f *Fake, w http.ResponseWriter, r *http.Request, m []string, _ []byte) {
		if u := mailbox(f, w, m[0]); u != nil {
			pageOf(f, w, r, messagesOf(u, ""))
		}
	})
	message := func(f *Fake, w http.ResponseWriter, user, id string) *FMail {
		if u := mailbox(f, w, user); u != nil {
			for _, fo := range u.Folders {
				for _, msg := range fo.Messages {
					if msg.ID == id {
						return msg
					}
				}
			}
			graphError(w, 404, "ErrorItemNotFound", "")
		}
		return nil
	}
	rt("GET", "users/"+seg+"/messages/"+seg, lists, nil, func(f *Fake, w http.ResponseWriter, _ *http.Request, m []string, _ []byte) {
		if msg := message(f, w, m[0], m[1]); msg != nil {
			answer(w, obj{"id": msg.ID, "changeKey": strconv.Itoa(msg.Change)})
		}
	})
	rt("GET", "users/"+seg+"/messages/"+seg+"/\\$value", mail, nil, func(f *Fake, w http.ResponseWriter, _ *http.Request, m []string, _ []byte) {
		if msg := message(f, w, m[0], m[1]); msg != nil {
			w.Header().Set("Content-Type", "message/rfc822")
			_, _ = io.WriteString(w, msg.MIME)
		}
	})
	rt("GET", "users/"+seg+"/messages/"+seg+"/attachments", mail, nil, func(f *Fake, w http.ResponseWriter, _ *http.Request, _ []string, _ []byte) {
		answer(w, obj{"value": []obj{}})
	})
}
