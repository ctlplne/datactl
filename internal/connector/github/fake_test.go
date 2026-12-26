package github

// A stand-in for the GitHub REST API of an Enterprise Server, written from the
// reference pages named in doc.go. It checks the credential and the permission
// of every request, shows a repository only as GitHub would, pages with the
// Link header and records every request.

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	org         = "acme"
	scanApp     = "1001"
	changeApp   = "2002"
	scanInstall = "11"
	chgInstall  = "22"
	auditToken  = "stand-in-audit-log-token"
)

type FUser struct {
	ID    int64
	Login string
}

type FTeam struct {
	ID      int64
	Slug    string
	Parent  string
	Members []string // direct
}

type FKey struct {
	ID       int64
	Title    string
	Key      string
	ReadOnly bool
}

type FCommit struct {
	SHA   string
	At    time.Time
	Files []change
}

type FIssue struct {
	Number         int64
	Title, Body    string
	Comments       []string
	ReviewComments []string
	Pull           bool
	Updated        time.Time
}

type FAsset struct {
	ID      int64
	Name    string
	Content string
}

type FRelease struct {
	ID        int64
	Tag, Body string
	Assets    []FAsset
}

type FRepo struct {
	ID            int64
	Name          string
	Visibility    string
	Branches      map[string]map[string]string // branch to path to content
	Submodules    []string
	Commits       []FCommit // newest first
	Issues        []FIssue
	Releases      []FRelease
	Teams         map[string]string // slug to permission
	Collaborators map[string]string // login to permission
	Keys          []FKey
	Wiki          bool
	Pushed        time.Time
}

type FApp struct {
	ID        int64
	Selection string
	Contents  string
}

type Seen struct{ Method, Path, Query, Auth string }

type Fake struct {
	mu       sync.Mutex
	Users    []FUser
	Owners   []string
	Members  []string
	Base     string
	Teams    []*FTeam
	Repos    []*FRepo
	Apps     []FApp
	Audit    []map[string]any
	Perms    map[string]string // of the installation that scans
	PageSize int
	// Truncate lists a tree only directory by directory; Redirect sends the
	// download of an asset elsewhere first.
	Truncate, Redirect bool
	Refuse             func(path string) int
	Limit              func(w http.ResponseWriter, path string) bool
	Ignore             bool
	Drop               func(path, query string) string
	Dropped            func()
	Requests           []Seen
	Server             *httptest.Server
	keyPEM             string
}

func NewFake(t testing.TB) *Fake {
	f := &Fake{PageSize: 2, Base: "read", Perms: map[string]string{"metadata": "read", "contents": "read", "issues": "read", "pull_requests": "read", "members": "read",
		"administration": "read", "organization_administration": "read"}}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f.keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	f.Server = httptest.NewServer(http.HandlerFunc(f.answer))
	t.Cleanup(f.Server.Close)
	oldPlain, oldNow := plainAllowed, now
	plainAllowed = func(u *url.URL) bool { return u.Hostname() == "127.0.0.1" }
	now = func() time.Time { return time.Date(2026, 3, 20, 12, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { plainAllowed, now = oldPlain, oldNow })
	return f
}

func (f *Fake) Settings(extra map[string]string) map[string]string {
	m := map[string]string{"url": f.Server.URL, "organization": org, "app_id": scanApp, "installation_id": scanInstall}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

var changeSettings = map[string]string{"change_user": changeApp, "change_installation_id": chgInstall}

func (f *Fake) Secrets() map[string]string {
	return map[string]string{"private_key": f.keyPEM, "change_private_key": f.keyPEM, "audit_token": auditToken}
}

func (f *Fake) Config(t testing.TB, extra map[string]string) connector.Config {
	cfg := connector.Config{Settings: f.Settings(extra), Net: netx.NewPolicy(), Budget: connector.Budget{RequestsPerSecond: 100000},
		Secrets: func(_ context.Context, key string) (string, error) { return f.Secrets()[key], nil }}
	rules, err := New().Endpoints(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Net.Set(rules)
	return cfg
}

func (f *Fake) Edit(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}

func (f *Fake) Repo(name string) *FRepo {
	for _, r := range f.Repos {
		if r.Name == name {
			return r
		}
	}
	return nil
}

func (f *Fake) user(login string) FUser {
	for _, u := range f.Users {
		if u.Login == login {
			return u
		}
	}
	return FUser{}
}

func (f *Fake) team(slug string) *FTeam {
	for _, t := range f.Teams {
		if t.Slug == slug {
			return t
		}
	}
	return nil
}

// teamMembers are those of a team and of its child teams.
func (f *Fake) teamMembers(slug string) []string {
	out := slices.Clone(f.team(slug).Members)
	for _, t := range f.Teams {
		if t.Parent == slug {
			out = append(out, f.teamMembers(t.Slug)...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

type js = map[string]any

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *Fake) account(login string) js {
	return js{"login": login, "id": f.user(login).ID, "type": "User"}
}

func rightsJSON(level string) js {
	order := []string{"pull", "triage", "push", "maintain", "admin"}
	at := slices.Index(order, level)
	out := js{}
	for i, v := range order {
		out[v] = i <= at
	}
	return out
}

// listing pages a list and names the next page in the Link header.
func (f *Fake) listing(w http.ResponseWriter, r *http.Request, field string, items []js) {
	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	page = max(page, 1)
	from := min((page-1)*f.PageSize, len(items))
	end := min(from+f.PageSize, len(items))
	if end < len(items) {
		q.Set("page", strconv.Itoa(page+1))
		w.Header().Set("Link", "<"+f.Server.URL+r.URL.EscapedPath()+"?"+q.Encode()+`>; rel="next"`)
	}
	out := append([]js{}, items[from:end]...)
	if field == "" {
		reply(w, 200, out)
		return
	}
	reply(w, 200, js{"total_count": len(items), field: out})
}

// answer serves a request and, when asked to, takes a field out of the answer.
func (f *Fake) answer(w http.ResponseWriter, r *http.Request) {
	rec := httptest.NewRecorder()
	f.serve(rec, r)
	body := rec.Body.Bytes()
	f.mu.Lock()
	if f.Drop != nil {
		if field := f.Drop(r.URL.Path, r.URL.RawQuery); field != "" {
			var v any
			if json.Unmarshal(body, &v) == nil && drop(v, strings.Split(field, ".")) {
				body, _ = json.Marshal(v)
				f.Dropped()
			}
		}
	}
	f.mu.Unlock()
	for k, vs := range rec.Header() {
		w.Header()[k] = vs
	}
	w.WriteHeader(rec.Code)
	_, _ = w.Write(body)
}

func drop(v any, path []string) bool {
	found := false
	switch x := v.(type) {
	case []any:
		if path[0] == "*" {
			for _, e := range x {
				found = drop(e, path[1:]) || found
			}
		}
	case map[string]any:
		child, ok := x[path[0]]
		if !ok {
			return false
		}
		if len(path) == 1 {
			delete(x, path[0])
			return true
		}
		return drop(child, path[1:])
	}
	return found
}

func blobSHA(content string) string {
	return strings.TrimPrefix(crypto.Digest([]byte(content)), "sha256:")[:40]
}

// credential returns the permissions that a request comes with.
func (f *Fake) credential(r *http.Request) (map[string]string, string) {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	switch token {
	case "ghs-scan":
		return f.Perms, "scan"
	case "ghs-change":
		return map[string]string{"metadata": "read", "administration": "write", "members": "read"}, "change"
	case auditToken:
		return map[string]string{"audit": "read"}, "audit"
	}
	if parts := strings.Split(token, "."); len(parts) == 3 {
		var c struct {
			Iss      string `json:"iss"`
			Iat, Exp int64
		}
		b, _ := base64.RawURLEncoding.DecodeString(parts[1])
		if json.Unmarshal(b, &c) == nil && c.Exp-c.Iat <= 600 && c.Exp > now().Unix() && (c.Iss == scanApp || c.Iss == changeApp) {
			return nil, "jwt:" + c.Iss
		}
	}
	return nil, ""
}

func (f *Fake) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	f.Requests = append(f.Requests, Seen{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Auth: r.Header.Get("Authorization")})
	if name, ok := strings.CutPrefix(r.URL.Path, "/assets-store/"); ok {
		_, _ = io.WriteString(w, "asset bytes of "+name)
		return
	}
	path, ok := strings.CutPrefix(r.URL.Path, "/api/v3")
	if !ok || r.Header.Get("User-Agent") == "" || r.Header.Get("X-GitHub-Api-Version") == "" {
		reply(w, 400, js{})
		return
	}
	if f.Limit != nil && f.Limit(w, path) {
		return
	}
	perms, who := f.credential(r)
	if who == "" {
		reply(w, 401, js{"message": "Bad credentials"})
		return
	}
	seg := strings.Split(strings.Trim(path, "/"), "/")
	if app, ok := strings.CutPrefix(who, "jwt:"); ok {
		switch {
		case path == "/app":
			id, _ := strconv.Atoi(app)
			reply(w, 200, js{"id": id, "slug": "datactl"})
		case r.Method == http.MethodPost && len(seg) == 4 && seg[0] == "app" && seg[3] == "access_tokens" && (app == scanApp && seg[2] == scanInstall || app == changeApp && seg[2] == chgInstall):
			token, granted := "ghs-scan", f.Perms
			if app == changeApp {
				token, granted = "ghs-change", map[string]string{"administration": "write"}
			}
			reply(w, 201, js{"token": token, "expires_at": now().Add(time.Hour).Format(time.RFC3339), "permissions": granted, "repository_selection": "all"})
		default:
			reply(w, 401, js{})
		}
		return
	}
	if f.Refuse != nil {
		if status := f.Refuse(path); status != 0 {
			reply(w, status, js{"message": "refused"})
			return
		}
	}
	need := func(name, level string) bool {
		if v := perms[name]; v == level || v == "write" {
			return true
		}
		reply(w, 403, js{"message": "Resource not accessible by integration"})
		return false
	}
	if r.Method != http.MethodGet && !need("administration", "write") {
		return
	}
	q := r.URL.Query()
	switch {
	case path == "/installation/repositories":
		var out []js
		for _, x := range f.Repos {
			out = append(out, f.repoJSON(x))
		}
		f.listing(w, r, "repositories", out)
	case len(seg) == 2 && seg[0] == "orgs":
		out := js{"login": org, "id": 1}
		if need := perms["organization_administration"]; need != "" || who == "change" {
			out["default_repository_permission"] = f.Base
		}
		reply(w, 200, out)
	case len(seg) == 3 && seg[0] == "orgs" && seg[2] == "members":
		if !need("members", "read") {
			return
		}
		list := f.Members
		if q.Get("role") == "admin" {
			list = f.Owners
		}
		var out []js
		for _, m := range list {
			out = append(out, f.account(m))
		}
		f.listing(w, r, "", out)
	case len(seg) == 3 && seg[0] == "orgs" && seg[2] == "teams":
		if !need("members", "read") {
			return
		}
		var out []js
		for _, t := range f.Teams {
			out = append(out, js{"id": t.ID, "slug": t.Slug, "name": t.Slug})
		}
		f.listing(w, r, "", out)
	case len(seg) == 5 && seg[0] == "orgs" && seg[2] == "teams" && seg[4] == "members":
		if !need("members", "read") || f.team(seg[3]) == nil {
			return
		}
		var out []js
		for _, m := range f.teamMembers(seg[3]) {
			out = append(out, f.account(m))
		}
		f.listing(w, r, "", out)
	case len(seg) == 7 && seg[0] == "orgs" && seg[2] == "teams" && seg[4] == "repos":
		x := f.Repo(seg[6])
		if x == nil {
			reply(w, 404, js{})
			return
		}
		var in struct{ Permission string }
		_ = json.Unmarshal(body, &in)
		switch {
		case f.Ignore:
		case r.Method == http.MethodDelete:
			delete(x.Teams, seg[3])
		case r.Method == http.MethodPut:
			x.Teams[seg[3]] = in.Permission
		}
		w.WriteHeader(http.StatusNoContent)
	case len(seg) == 3 && seg[0] == "orgs" && seg[2] == "installations":
		if !need("organization_administration", "read") {
			return
		}
		var out []js
		for _, a := range f.Apps {
			out = append(out, js{"app_id": a.ID, "app_slug": "app" + strconv.FormatInt(a.ID, 10), "repository_selection": a.Selection, "permissions": js{"contents": a.Contents}})
		}
		f.listing(w, r, "installations", out)
	case len(seg) == 3 && seg[0] == "orgs" && seg[2] == "audit-log":
		if who != "audit" {
			reply(w, 403, js{})
			return
		}
		var out []js
		out = append(out, f.Audit...)
		f.listing(w, r, "", out)
	case len(seg) >= 3 && seg[0] == "repos" && seg[1] == org:
		x := f.Repo(seg[2])
		if x == nil {
			reply(w, 404, js{"message": "Not Found"})
			return
		}
		f.repository(w, r, x, seg[3:], body, need)
	default:
		reply(w, 404, js{"message": "Not Found"})
	}
}

func (f *Fake) repoJSON(x *FRepo) js {
	return js{"id": x.ID, "name": x.Name, "full_name": org + "/" + x.Name, "visibility": x.Visibility, "private": x.Visibility != "public", "fork": false, "archived": false,
		"default_branch": "main", "pushed_at": x.Pushed.Format(time.RFC3339), "updated_at": x.Pushed.Format(time.RFC3339), "has_wiki": x.Wiki}
}

func (f *Fake) repository(w http.ResponseWriter, r *http.Request, x *FRepo, seg []string, body []byte, need func(string, string) bool) {
	q := r.URL.Query()
	notFound := func() { reply(w, 404, js{"message": "Not Found"}) }
	at := func(i int) string {
		if i < len(seg) {
			return seg[i]
		}
		return ""
	}
	switch at(0) {
	case "":
		if r.Method == http.MethodPatch {
			var in struct{ Visibility string }
			if json.Unmarshal(body, &in) == nil && !f.Ignore {
				x.Visibility = in.Visibility
			}
		}
		reply(w, 200, f.repoJSON(x))
	case "git":
		if !need("contents", "read") {
			return
		}
		if at(1) == "blobs" {
			for _, files := range x.Branches {
				for _, content := range files {
					if blobSHA(content) == at(2) {
						encoded := base64.StdEncoding.EncodeToString([]byte(content))
						reply(w, 200, js{"content": encoded, "encoding": "base64", "size": len(content), "sha": at(2)})
						return
					}
				}
			}
			notFound()
			return
		}
		branch := strings.Join(seg[2:], "/")
		branch, under, sub := strings.Cut(branch, ":")
		files, ok := x.Branches[branch]
		if !ok {
			if len(x.Branches) == 0 {
				reply(w, 409, js{"message": "Git Repository is empty."})
				return
			}
			notFound()
			return
		}
		out := []js{}
		for path, content := range files {
			out = append(out, js{"path": path, "mode": "100644", "type": "blob", "sha": blobSHA(content), "size": len(content)})
		}
		for _, s := range x.Submodules {
			out = append(out, js{"path": s, "mode": "160000", "type": "commit", "sha": blobSHA(s)})
		}
		slices.SortFunc(out, func(a, b js) int { return strings.Compare(a["path"].(string), b["path"].(string)) })
		if f.Truncate && q.Get("recursive") != "" {
			reply(w, 200, js{"sha": blobSHA(branch), "tree": []js{}, "truncated": true})
			return
		}
		if f.Truncate {
			// One level: what is directly in the directory.
			prefix := ""
			if sub {
				prefix = under + "/"
			}
			level, dirs := []js{}, map[string]bool{}
			for _, e := range out {
				rest, ok := strings.CutPrefix(e["path"].(string), prefix)
				if !ok {
					continue
				}
				if dir, _, deeper := strings.Cut(rest, "/"); deeper {
					if !dirs[dir] {
						dirs[dir] = true
						level = append(level, js{"path": dir, "mode": "040000", "type": "tree", "sha": branch + ":" + prefix + dir})
					}
					continue
				}
				e["path"] = rest
				level = append(level, e)
			}
			out = level
		}
		reply(w, 200, js{"sha": blobSHA(branch), "tree": out, "truncated": false})
	case "commits":
		if !need("contents", "read") {
			return
		}
		if at(1) == "" {
			since, _ := time.Parse(time.RFC3339, q.Get("since"))
			var out []js
			for _, c := range x.Commits {
				if !c.At.Before(since) && q.Get("sha") != "other" {
					out = append(out, js{"sha": c.SHA, "commit": js{"committer": js{"date": c.At.Format(time.RFC3339)}}})
				}
			}
			f.listing(w, r, "", out)
			return
		}
		for _, c := range x.Commits {
			if c.SHA == at(1) {
				files := []js{}
				for _, ch := range c.Files {
					m := js{"filename": ch.Filename, "status": ch.Status}
					if ch.Patch != nil {
						m["patch"] = *ch.Patch
					}
					if ch.Previous != "" {
						m["previous_filename"] = ch.Previous
					}
					files = append(files, m)
				}
				reply(w, 200, js{"sha": c.SHA, "files": files})
				return
			}
		}
		notFound()
	case "issues":
		if !need("issues", "read") {
			return
		}
		one := func(i FIssue) js {
			out := js{"number": i.Number, "title": i.Title, "body": i.Body, "updated_at": i.Updated.Format(time.RFC3339)}
			if i.Pull {
				out["pull_request"] = js{"url": "x"}
			}
			return out
		}
		if at(1) == "" {
			since, _ := time.Parse(time.RFC3339, q.Get("since"))
			var out []js
			for _, i := range x.Issues {
				if !i.Updated.Before(since) && q.Get("state") == "all" {
					out = append(out, one(i))
				}
			}
			f.listing(w, r, "", out)
			return
		}
		for _, i := range x.Issues {
			if strconv.FormatInt(i.Number, 10) != at(1) {
				continue
			}
			if at(2) == "comments" {
				var out []js
				for _, c := range i.Comments {
					out = append(out, js{"body": c})
				}
				f.listing(w, r, "", out)
				return
			}
			reply(w, 200, one(i))
			return
		}
		notFound()
	case "pulls":
		if !need("pull_requests", "read") {
			return
		}
		var out []js
		for _, i := range x.Issues {
			if strconv.FormatInt(i.Number, 10) == at(1) || at(1) == "comments" {
				for _, c := range i.ReviewComments {
					out = append(out, js{"body": c})
				}
			}
		}
		f.listing(w, r, "", out)
	case "releases":
		if !need("contents", "read") {
			return
		}
		one := func(rel FRelease) js {
			assets := []js{}
			for _, a := range rel.Assets {
				assets = append(assets, js{"id": a.ID, "name": a.Name, "size": len(a.Content), "content_type": "text/plain", "digest": "sha256:" + blobSHA(a.Content)})
			}
			return js{"id": rel.ID, "tag_name": rel.Tag, "name": rel.Tag, "body": rel.Body, "updated_at": "2026-03-01T00:00:00Z", "assets": assets}
		}
		var out []js
		for _, rel := range x.Releases {
			if at(1) == "assets" {
				for _, a := range rel.Assets {
					if strconv.FormatInt(a.ID, 10) == at(2) && r.Header.Get("Accept") == "application/octet-stream" {
						if f.Redirect {
							w.Header().Set("Location", f.Server.URL+"/assets-store/"+a.Name+"?signature=stand-in")
							w.WriteHeader(http.StatusFound)
							return
						}
						_, _ = io.WriteString(w, a.Content)
						return
					}
				}
				continue
			}
			if at(1) == strconv.FormatInt(rel.ID, 10) {
				reply(w, 200, one(rel))
				return
			}
			out = append(out, one(rel))
		}
		if at(1) != "" {
			notFound()
			return
		}
		f.listing(w, r, "", out)
	case "teams":
		if !need("administration", "read") {
			return
		}
		var out []js
		for _, t := range f.Teams {
			if p := x.Teams[t.Slug]; p != "" {
				out = append(out, js{"id": t.ID, "slug": t.Slug, "name": t.Slug, "permissions": rightsJSON(p)})
			}
		}
		f.listing(w, r, "", out)
	case "collaborators":
		if !need("administration", "read") {
			return
		}
		if r.Method == http.MethodDelete {
			if !f.Ignore {
				delete(x.Collaborators, at(1))
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var out []js
		for _, u := range f.Users {
			p := x.Collaborators[u.Login]
			if p == "" || q.Get("affiliation") == "outside" && slices.Contains(f.Members, u.Login) {
				continue
			}
			c := f.account(u.Login)
			c["permissions"] = rightsJSON(p)
			out = append(out, c)
		}
		f.listing(w, r, "", out)
	case "keys":
		if !need("administration", "read") {
			return
		}
		switch r.Method {
		case http.MethodDelete:
			if !f.Ignore {
				x.Keys = slices.DeleteFunc(x.Keys, func(k FKey) bool { return strconv.FormatInt(k.ID, 10) == at(1) })
			}
			w.WriteHeader(http.StatusNoContent)
		case http.MethodPost:
			var in struct {
				Title, Key string
				ReadOnly   bool `json:"read_only"`
			}
			_ = json.Unmarshal(body, &in)
			if !f.Ignore {
				x.Keys = append(x.Keys, FKey{ID: 9000 + int64(len(f.Requests)), Title: in.Title, Key: in.Key, ReadOnly: in.ReadOnly})
			}
			reply(w, 201, js{})
		default:
			var out []js
			for _, k := range x.Keys {
				out = append(out, js{"id": k.ID, "title": k.Title, "key": k.Key, "read_only": k.ReadOnly})
			}
			f.listing(w, r, "", out)
		}
	case "invitations":
		f.listing(w, r, "", nil)
	default:
		notFound()
	}
}
