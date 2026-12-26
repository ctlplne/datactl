package gitlab

// A stand-in for the GitLab REST API, written from the reference pages named in
// doc.go. It checks the token of every request, pages with the Link header and
// records every request.

import (
	"context"
	"encoding/base64"
	"encoding/json"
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
	scanToken = "stand-in-group-token-scan"
	chgToken  = "stand-in-group-token-change"
	scanUser  = 900
	chgUser   = 901
)

type FMember struct {
	User, Level int
	Expires     string
}

type FShare struct {
	Group, Level int
	Expires      string
}

type FGroup struct {
	ID, Parent int
	Path, IPs  string
	Members    []FMember
	Shares     []FShare
	Tokens     []FDeployToken
}

type FDeployKey struct {
	ID      int
	Title   string
	Key     string
	CanPush bool
}

type FDeployToken struct {
	ID      int
	Scopes  []string
	Revoked bool
}

type FCommit struct {
	ID    string
	At    time.Time
	Diffs []diff
}

type FNote struct {
	Body     string
	Internal bool
}

type FThread struct {
	IID          int
	Title, Body  string
	Confidential bool
	Notes        []FNote
	Updated      time.Time
}

type FProject struct {
	ID, Group  int
	Name       string
	Visibility string
	Access     map[string]string // feature to access level
	Members    []FMember
	Shares     []FShare
	Branches   map[string]map[string]string
	Commits    []FCommit // newest first
	Issues     []FThread
	Merges     []FThread
	Snippets   map[int]string
	Wiki       map[string]string
	Keys       []FDeployKey
	Tokens     []FDeployToken
	Bots       []int
	Activity   time.Time
}

type Seen struct{ Method, Path, Query, Token string }

type Fake struct {
	mu       sync.Mutex
	Groups   []*FGroup
	Projects []*FProject
	Scopes   []string
	PageSize int
	Refuse   func(path string) int
	Ignore   bool
	Drop     func(path string) string
	Dropped  func()
	Audit    []map[string]any
	Requests []Seen
	Server   *httptest.Server
}

func NewFake(t testing.TB) *Fake {
	f := &Fake{PageSize: 2, Scopes: []string{"read_api", "read_repository"}}
	f.Server = httptest.NewServer(http.HandlerFunc(f.answer))
	t.Cleanup(f.Server.Close)
	oldPlain, oldNow := plainAllowed, now
	plainAllowed = func(u *url.URL) bool { return u.Hostname() == "127.0.0.1" }
	now = func() time.Time { return time.Date(2026, 3, 20, 12, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { plainAllowed, now = oldPlain, oldNow })
	return f
}

func (f *Fake) Settings(extra map[string]string) map[string]string {
	m := map[string]string{"url": f.Server.URL, "group": "acme"}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func (f *Fake) Config(t testing.TB, extra map[string]string) connector.Config {
	cfg := connector.Config{Settings: f.Settings(extra), Net: netx.NewPolicy(), Budget: connector.Budget{RequestsPerSecond: 100000},
		Secrets: func(_ context.Context, key string) (string, error) {
			return map[string]string{"token": scanToken, "change_token": chgToken}[key], nil
		}}
	rules, err := New().Endpoints(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Net.Set(rules)
	return cfg
}

func (f *Fake) Group(id int) *FGroup {
	for _, g := range f.Groups {
		if g.ID == id {
			return g
		}
	}
	return nil
}

func (f *Fake) Project(id int) *FProject {
	for _, p := range f.Projects {
		if p.ID == id {
			return p
		}
	}
	return nil
}

func (f *Fake) full(g *FGroup) string {
	if p := f.Group(g.Parent); p != nil {
		return f.full(p) + "/" + g.Path
	}
	return g.Path
}

// all are the members of a group with those inherited from the groups around
// it, each at the highest level.
func (f *Fake) all(g *FGroup) []FMember {
	best := map[int]FMember{}
	for ; g != nil; g = f.Group(g.Parent) {
		for _, m := range g.Members {
			if m.Level > best[m.User].Level {
				best[m.User] = m
			}
		}
	}
	var out []FMember
	for _, m := range best {
		out = append(out, m)
	}
	slices.SortFunc(out, func(a, b FMember) int { return a.User - b.User })
	return out
}

type js = map[string]any

func name(user int) string { return "user" + strconv.Itoa(user) }

func memberJSON(m FMember) js {
	out := js{"id": m.User, "username": name(m.User), "state": "active", "access_level": m.Level, "expires_at": nil}
	if m.Expires != "" {
		out["expires_at"] = m.Expires
	}
	return out
}

func sharesJSON(list []FShare) []js {
	out := []js{}
	for _, x := range list {
		out = append(out, js{"group_id": x.Group, "group_access_level": x.Level, "expires_at": x.Expires})
	}
	return out
}

func (f *Fake) groupJSON(g *FGroup) js {
	return js{"id": g.ID, "full_path": f.full(g), "parent_id": g.Parent, "shared_with_groups": sharesJSON(g.Shares), "ip_restriction_ranges": g.IPs}
}

func (f *Fake) projectJSON(p *FProject) js {
	out := js{"id": p.ID, "path_with_namespace": f.full(f.Group(p.Group)) + "/" + p.Name, "visibility": p.Visibility, "default_branch": "main",
		"last_activity_at": p.Activity.Format(time.RFC3339), "shared_with_groups": sharesJSON(p.Shares), "namespace": js{"id": p.Group, "kind": "group"}}
	for field, feature := range map[string]string{"repository_access_level": code, "issues_access_level": issues, "merge_requests_access_level": merges,
		"wiki_access_level": wiki, "snippets_access_level": snippets, "builds_access_level": artifacts, "package_registry_access_level": packages} {
		level := p.Access[feature]
		if level == "" {
			level = "enabled"
		}
		out[field] = level
	}
	return out
}

func (f *Fake) reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (f *Fake) listing(w http.ResponseWriter, r *http.Request, items []js) {
	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	page = max(page, 1)
	from := min((page-1)*f.PageSize, len(items))
	end := min(from+f.PageSize, len(items))
	if end < len(items) {
		q.Set("page", strconv.Itoa(page+1))
		w.Header().Set("Link", "<"+f.Server.URL+r.URL.EscapedPath()+"?"+q.Encode()+`>; rel="next"`)
	}
	f.reply(w, append([]js{}, items[from:end]...))
}

func (f *Fake) answer(w http.ResponseWriter, r *http.Request) {
	rec := httptest.NewRecorder()
	f.serve(rec, r)
	body := rec.Body.Bytes()
	f.mu.Lock()
	if f.Drop != nil {
		if field := f.Drop(r.URL.Path); field != "" {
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

func (f *Fake) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	token := r.Header.Get("Private-Token")
	f.Requests = append(f.Requests, Seen{r.Method, r.URL.Path, r.URL.RawQuery, token})
	raw, ok := strings.CutPrefix(r.URL.EscapedPath(), "/api/v4")
	if !ok || token != scanToken && token != chgToken {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if f.Refuse != nil {
		if status := f.Refuse(r.URL.Path); status != 0 {
			w.WriteHeader(status)
			return
		}
	}
	if r.Method != http.MethodGet && token != chgToken {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	_ = r.ParseForm()
	seg := strings.Split(strings.Trim(raw, "/"), "/")
	for i := range seg {
		seg[i], _ = url.PathUnescape(seg[i])
	}
	at := func(i int) string {
		if i < len(seg) {
			return seg[i]
		}
		return ""
	}
	notFound := func() { w.WriteHeader(http.StatusNotFound) }
	switch {
	case at(0) == "user":
		id := scanUser
		if token == chgToken {
			id = chgUser
		}
		f.reply(w, js{"id": id, "username": name(id)})
	case at(0) == "personal_access_tokens":
		f.reply(w, js{"user_id": scanUser, "scopes": f.Scopes, "expires_at": nil})
	case at(0) == "groups":
		var g *FGroup
		for _, x := range f.Groups {
			if strconv.Itoa(x.ID) == at(1) || f.full(x) == at(1) {
				g = x
			}
		}
		if g == nil {
			notFound()
			return
		}
		f.group(w, r, g, seg[2:], notFound)
	case at(0) == "projects":
		id, _ := strconv.Atoi(at(1))
		p := f.Project(id)
		if p == nil {
			notFound()
			return
		}
		f.project(w, r, p, seg[2:], notFound)
	default:
		notFound()
	}
}

func members(list []FMember) []js {
	out := []js{}
	for _, m := range list {
		out = append(out, memberJSON(m))
	}
	return out
}

func (f *Fake) writes(r *http.Request, list *[]FMember, shares *[]FShare, what, id string) {
	if f.Ignore {
		return
	}
	n, _ := strconv.Atoi(id)
	number := func(k string) int { v, _ := strconv.Atoi(r.PostForm.Get(k)); return v }
	switch {
	case what == "members" && r.Method == http.MethodDelete:
		*list = slices.DeleteFunc(*list, func(m FMember) bool { return m.User == n })
	case what == "members":
		*list = append(*list, FMember{number("user_id"), number("access_level"), r.PostForm.Get("expires_at")})
	case what == "share" && r.Method == http.MethodDelete:
		*shares = slices.DeleteFunc(*shares, func(x FShare) bool { return x.Group == n })
	case what == "share":
		*shares = append(*shares, FShare{number("group_id"), number("group_access"), r.PostForm.Get("expires_at")})
	}
}

func deployTokens(list []FDeployToken) []js {
	out := []js{}
	for _, t := range list {
		out = append(out, js{"id": t.ID, "name": "token" + strconv.Itoa(t.ID), "revoked": t.Revoked, "expired": false, "scopes": t.Scopes})
	}
	return out
}

func (f *Fake) group(w http.ResponseWriter, r *http.Request, g *FGroup, seg []string, notFound func()) {
	at := func(i int) string {
		if i < len(seg) {
			return seg[i]
		}
		return ""
	}
	switch at(0) {
	case "":
		f.reply(w, f.groupJSON(g))
	case "descendant_groups":
		var out []js
		for _, x := range f.Groups {
			for up := f.Group(x.Parent); up != nil; up = f.Group(up.Parent) {
				if up == g {
					out = append(out, f.groupJSON(x))
				}
			}
		}
		f.listing(w, r, out)
	case "projects":
		var out []js
		for _, p := range f.Projects {
			for up := f.Group(p.Group); up != nil; up = f.Group(up.Parent) {
				if up == g {
					out = append(out, f.projectJSON(p))
				}
			}
		}
		f.listing(w, r, out)
	case "members":
		if r.Method != http.MethodGet {
			f.writes(r, &g.Members, &g.Shares, "members", at(1))
			if r.Method == http.MethodDelete && r.URL.Query().Get("skip_subresources") != "true" && !f.Ignore {
				f.below(g, at(1))
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if at(1) == "all" {
			f.listing(w, r, members(f.all(g)))
			return
		}
		f.listing(w, r, members(g.Members))
	case "share":
		f.writes(r, &g.Members, &g.Shares, "share", at(1))
		w.WriteHeader(http.StatusNoContent)
	case "access_tokens":
		f.listing(w, r, nil)
	case "deploy_tokens":
		if r.Method == http.MethodDelete {
			for i := range g.Tokens {
				if strconv.Itoa(g.Tokens[i].ID) == at(1) && !f.Ignore {
					g.Tokens[i].Revoked = true
				}
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		f.listing(w, r, deployTokens(g.Tokens))
	default:
		notFound()
	}
}

func (f *Fake) project(w http.ResponseWriter, r *http.Request, p *FProject, seg []string, notFound func()) {
	q := r.URL.Query()
	at := func(i int) string {
		if i < len(seg) {
			return seg[i]
		}
		return ""
	}
	since, _ := time.Parse(time.RFC3339, q.Get("since"))
	switch at(0) {
	case "":
		if r.Method == http.MethodPut && !f.Ignore {
			p.Visibility = r.PostForm.Get("visibility")
		}
		f.reply(w, f.projectJSON(p))
	case "members":
		if r.Method != http.MethodGet {
			f.writes(r, &p.Members, &p.Shares, "members", at(1))
			w.WriteHeader(http.StatusNoContent)
			return
		}
		f.listing(w, r, members(p.Members))
	case "share":
		f.writes(r, &p.Members, &p.Shares, "share", at(1))
		w.WriteHeader(http.StatusNoContent)
	case "access_tokens":
		var out []js
		for _, b := range p.Bots {
			out = append(out, js{"id": b, "user_id": b})
		}
		f.listing(w, r, out)
	case "deploy_tokens":
		if r.Method == http.MethodDelete {
			for i := range p.Tokens {
				if strconv.Itoa(p.Tokens[i].ID) == at(1) && !f.Ignore {
					p.Tokens[i].Revoked = true
				}
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		f.listing(w, r, deployTokens(p.Tokens))
	case "deploy_keys":
		switch r.Method {
		case http.MethodDelete:
			if !f.Ignore {
				p.Keys = slices.DeleteFunc(p.Keys, func(k FDeployKey) bool { return strconv.Itoa(k.ID) == at(1) })
			}
			w.WriteHeader(http.StatusNoContent)
		case http.MethodPost:
			if !f.Ignore {
				p.Keys = append(p.Keys, FDeployKey{5000 + len(f.Requests), r.PostForm.Get("title"), r.PostForm.Get("key"), r.PostForm.Get("can_push") == "true"})
			}
			w.WriteHeader(http.StatusCreated)
		default:
			var out []js
			for _, k := range p.Keys {
				out = append(out, js{"id": k.ID, "title": k.Title, "key": k.Key, "can_push": k.CanPush, "expires_at": nil})
			}
			f.listing(w, r, out)
		}
	case "repository":
		switch at(1) {
		case "tree":
			files, ok := p.Branches[q.Get("ref")]
			if q.Get("ref") == "" {
				files, ok = p.Branches["main"]
			}
			if !ok {
				notFound()
				return
			}
			var out []js
			for path, content := range files {
				out = append(out, js{"id": blobSHA(content), "path": path, "type": "blob", "mode": "100644", "name": path})
			}
			slices.SortFunc(out, func(a, b js) int { return strings.Compare(a["path"].(string), b["path"].(string)) })
			f.listing(w, r, out)
		case "blobs":
			for _, files := range p.Branches {
				for _, content := range files {
					if blobSHA(content) == at(2) {
						f.reply(w, js{"content": base64.StdEncoding.EncodeToString([]byte(content)), "encoding": "base64", "size": len(content)})
						return
					}
				}
			}
			notFound()
		case "commits":
			if at(2) == "" {
				var out []js
				for _, c := range p.Commits {
					if !c.At.Before(since) && q.Get("ref_name") == "main" {
						out = append(out, js{"id": c.ID, "committed_date": c.At.Format(time.RFC3339)})
					}
				}
				f.listing(w, r, out)
				return
			}
			for _, c := range p.Commits {
				if c.ID == at(2) {
					var out []js
					for _, d := range c.Diffs {
						out = append(out, js{"old_path": d.Old, "new_path": d.New, "diff": d.Diff, "deleted_file": d.Deleted, "renamed_file": d.Renamed, "too_large": d.TooBig, "collapsed": false})
					}
					f.listing(w, r, out)
					return
				}
			}
			notFound()
		}
	case "issues", "merge_requests":
		list := p.Issues
		if at(0) == "merge_requests" {
			list = p.Merges
		}
		after, _ := time.Parse(time.RFC3339, q.Get("updated_after"))
		one := func(i FThread) js {
			return js{"iid": i.IID, "title": i.Title, "description": i.Body, "updated_at": i.Updated.Format(time.RFC3339), "confidential": i.Confidential}
		}
		if at(1) == "" {
			var out []js
			for _, i := range list {
				if !i.Updated.Before(after) {
					out = append(out, one(i))
				}
			}
			f.listing(w, r, out)
			return
		}
		for _, i := range list {
			if strconv.Itoa(i.IID) != at(1) {
				continue
			}
			if at(2) == "notes" {
				var out []js
				for _, n := range i.Notes {
					out = append(out, js{"body": n.Body, "internal": n.Internal, "system": false})
				}
				f.listing(w, r, out)
				return
			}
			f.reply(w, one(i))
			return
		}
		notFound()
	case "snippets":
		if at(1) == "" {
			var out []js
			for id := range p.Snippets {
				out = append(out, js{"id": id, "title": "s", "file_name": "snippet.txt", "updated_at": "2026-03-01T00:00:00Z"})
			}
			f.listing(w, r, out)
			return
		}
		id, _ := strconv.Atoi(at(1))
		_, _ = io.WriteString(w, p.Snippets[id])
	case "wikis":
		if at(1) != "" {
			f.reply(w, js{"slug": at(1), "title": at(1), "content": p.Wiki[at(1)]})
			return
		}
		var out []js
		for slug, content := range p.Wiki {
			out = append(out, js{"slug": slug, "title": slug, "content": content})
		}
		f.listing(w, r, out)
	case "uploads":
		f.listing(w, r, []js{{"id": 1, "filename": "scan.pdf", "size": 12}})
	case "packages":
		if at(2) == "package_files" {
			f.listing(w, r, []js{{"id": 4, "file_name": "lib.tar.gz", "size": 99}})
			return
		}
		f.listing(w, r, []js{{"id": 3, "name": "lib", "version": "1.0"}})
	case "jobs":
		f.listing(w, r, []js{{"id": 8, "artifacts_file": js{"filename": "artifacts.zip", "size": 7}}, {"id": 9}})
	case "audit_events":
		var out []js
		if p.ID == f.Projects[0].ID {
			out = append(out, f.Audit...)
		}
		f.listing(w, r, out)
	default:
		notFound()
	}
}

// below ends a user's direct memberships in the subgroups and projects of a
// group, as GitLab does unless it is told not to.
func (f *Fake) below(g *FGroup, user string) {
	n, _ := strconv.Atoi(user)
	out := func(list *[]FMember) {
		*list = slices.DeleteFunc(*list, func(m FMember) bool { return m.User == n })
	}
	inside := func(id int) bool {
		for x := f.Group(id); x != nil; x = f.Group(x.Parent) {
			if x == g {
				return true
			}
		}
		return false
	}
	for _, x := range f.Groups {
		if x != g && inside(x.ID) {
			out(&x.Members)
		}
	}
	for _, p := range f.Projects {
		if inside(p.Group) {
			out(&p.Members)
		}
	}
}
