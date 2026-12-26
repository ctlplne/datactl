package atlassian

// A stand-in for the Confluence Cloud and Jira Cloud REST APIs behind the
// api.atlassian.com gateway, written from the paths and shapes named in doc.go.
// It hides from the scanning account the pages restricted against it, pages
// every listing, and records every request.

import (
	"context"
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
	"github.com/ctlplne/datactl/internal/netx"
)

const (
	cloud     = "11111111-2222-3333-4444-555555555555"
	scanner   = "acc-scan"
	remover   = "acc-change"
	scanToken = "stand-in-api-token-scan"
	chgToken  = "stand-in-api-token-change"
)

type FPerm struct {
	ID                     int
	Type, Who, Key, Target string
}

type FSpace struct {
	ID, Key          string
	Public, Archived bool
	Perms            []FPerm
}

type FPage struct {
	ID, Space, Parent, Title, Body string
	Users, Groups                  []string // view restriction
	Comments                       []string
	Files                          map[string]string // attachment ID to content
	Version                        int
	Blog                           bool
	Modified                       time.Time
}

type FHolder struct{ Type, Parameter, Value string }

type FProject struct {
	ID, Key string
	Public  bool
	Browse  []FHolder
	Roles   map[string][]string // role ID to actors: "user:x" or "group:y"
	Lead    string
}

type FIssue struct {
	ID, Project, Key, Text, Level, Reporter, Assignee string
	Custom                                            []string // accounts in customfield_10001
	Comments                                          []string
	Restricted                                        []FVisibility
	Files                                             map[string]string
	Updated                                           time.Time
}

type Seen struct{ Method, Path, Query, Auth string }

type Fake struct {
	mu       sync.Mutex
	Spaces   []*FSpace
	Pages    []*FPage
	Projects []*FProject
	Issues   []*FIssue
	Groups   map[string][]string
	Levels   map[string][]FHolder
	Apps     map[string][]string // application role to group IDs
	PageSize int
	Refuse   func(path string) int // HTTP status to answer instead
	Ignore   bool                  // writes answer success and change nothing
	Requests []Seen
	// Anonymous answers every request without a credential with this status;
	// 200 with a page that is not the thing asked for.
	Anonymous int
	// SiteID is what the site says its cloud ID is; SignIn redirects requests
	// without a credential there instead of refusing them.
	SiteID string
	SignIn string
	// Drop names a field to take out of the answer to a request.
	Drop    func(path, query string) string
	Dropped func()
	Server  *httptest.Server
}

func NewFake(t testing.TB) *Fake {
	f := &Fake{PageSize: 2, SiteID: cloud, Groups: map[string][]string{}, Levels: map[string][]FHolder{}, Apps: map[string][]string{}}
	f.Server = httptest.NewServer(http.HandlerFunc(f.answer))
	t.Cleanup(f.Server.Close)
	old, oldNow, oldPlain := hosts, now, plainSite
	plainSite = func(u *url.URL) bool { return u.Hostname() == "127.0.0.1" }
	hosts = hostSet{api: f.Server.URL, auth: f.Server.URL, media: f.Server.URL}
	now = func() time.Time { return time.Date(2026, 3, 20, 12, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { hosts, now, plainSite = old, oldNow, oldPlain })
	return f
}

func (f *Fake) Settings(extra map[string]string) map[string]string {
	m := map[string]string{"cloud_id": cloud, "site_url": f.Server.URL}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func (f *Fake) Config(t testing.TB, c connector.Connector, extra map[string]string) connector.Config {
	cfg := connector.Config{Settings: f.Settings(extra), Net: netx.NewPolicy(), Budget: connector.Budget{RequestsPerSecond: 100000},
		Secrets: func(_ context.Context, key string) (string, error) {
			return map[string]string{"token": scanToken, "change_token": chgToken}[key], nil
		}}
	rules, err := c.Endpoints(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Net.Set(rules)
	return cfg
}

func (f *Fake) Page(id string) *FPage {
	for _, p := range f.Pages {
		if p.ID == id {
			return p
		}
	}
	return nil
}

type js = map[string]any

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// cursor answers a Confluence listing with a next link.
func (f *Fake) cursor(w http.ResponseWriter, r *http.Request, items []js) {
	from, _ := strconv.Atoi(r.URL.Query().Get("cursor"))
	from = min(from, len(items))
	end := min(from+f.PageSize, len(items))
	out := js{"results": append([]js{}, items[from:end]...), "_links": js{}}
	if end < len(items) {
		// The link names another host: only its cursor may be used.
		out["_links"] = js{"next": "https://elsewhere.example/wiki/next?cursor=" + strconv.Itoa(end)}
	}
	reply(w, out)
}

func (f *Fake) numbered(w http.ResponseWriter, r *http.Request, start, field string, items []js) {
	from, _ := strconv.Atoi(r.URL.Query().Get(start))
	from = min(from, len(items))
	end := min(from+f.PageSize, len(items))
	reply(w, js{field: append([]js{}, items[from:end]...), "total": len(items), "isLast": end == len(items)})
}

func user(id string) js {
	return js{"accountId": id, "accountType": "atlassian", "displayName": "Name " + id, "active": true}
}

// visible reports whether an account may view a page: every restriction on the
// way up names it.
func (f *Fake) visible(account string, p *FPage) bool {
	for ; p != nil; p = f.Page(p.Parent) {
		if len(p.Users)+len(p.Groups) > 0 && !slices.Contains(p.Users, account) &&
			!slices.ContainsFunc(p.Groups, func(g string) bool { return slices.Contains(f.Groups[g], account) }) {
			return false
		}
	}
	return true
}

func (f *Fake) pageJSON(p *FPage, body bool) js {
	out := js{"id": p.ID, "title": p.Title, "spaceId": p.Space, "parentId": nil, "parentType": nil, "version": js{"number": p.Version, "createdAt": p.Modified.Format(time.RFC3339)}}
	if p.Parent != "" {
		out["parentId"], out["parentType"] = p.Parent, "page"
	}
	if body {
		out["body"] = js{"storage": js{"value": "<p>" + p.Body + "</p>", "representation": "storage"}}
	}
	return out
}

func (f *Fake) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Requests = append(f.Requests, Seen{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Auth: r.Header.Get("Authorization")})
	account := map[string]string{"Bearer " + scanToken: scanner, "Bearer " + chgToken: remover}[r.Header.Get("Authorization")]
	// The site itself: its ID, and what it shows without signing in. The
	// gateway answers nothing without a credential.
	if !strings.HasPrefix(r.URL.Path, "/ex/") && !strings.HasPrefix(r.URL.Path, "/oauth/") {
		switch {
		case r.Header.Get("Authorization") != "":
			w.WriteHeader(http.StatusBadRequest)
		case r.URL.Path == "/_edge/tenant_info":
			reply(w, js{"cloudId": f.SiteID})
		case f.SignIn != "":
			w.Header().Set("Location", f.SignIn)
			w.WriteHeader(http.StatusFound)
		default:
			f.public(w, r)
		}
		return
	}
	if account == "" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	path, confluence := strings.CutPrefix(r.URL.Path, "/ex/confluence/"+cloud)
	if !confluence {
		var ok bool
		if path, ok = strings.CutPrefix(r.URL.Path, "/ex/jira/"+cloud); !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
	}
	if f.Refuse != nil {
		if status := f.Refuse(path); status != 0 {
			w.WriteHeader(status)
			return
		}
	}
	if confluence {
		f.confluence(w, r, path, account)
		return
	}
	f.jira(w, r, path, account)
}

func (f *Fake) confluence(w http.ResponseWriter, r *http.Request, path, account string) {
	q := r.URL.Query()
	seg := strings.Split(strings.Trim(path, "/"), "/")
	notFound := func() { w.WriteHeader(http.StatusNotFound) }
	switch {
	case path == "/wiki/rest/api/user/current":
		reply(w, user(account))
	case path == "/wiki/api/v2/spaces":
		var out []js
		for _, s := range f.Spaces {
			status := "current"
			if s.Archived {
				status = "archived"
			}
			out = append(out, js{"id": s.ID, "key": s.Key, "name": "Space " + s.Key, "status": status})
		}
		f.cursor(w, r, out)
	case path == "/wiki/rest/api/group":
		var out []js
		for id := range f.Groups {
			out = append(out, js{"id": id, "name": "group-" + id})
		}
		slices.SortFunc(out, func(a, b js) int { return strings.Compare(a["id"].(string), b["id"].(string)) })
		f.numbered(w, r, "start", "results", out)
	case len(seg) == 6 && seg[3] == "group" && seg[5] == "membersByGroupId":
		members, ok := f.Groups[seg[4]]
		if !ok {
			notFound()
			return
		}
		var out []js
		for _, m := range members {
			out = append(out, user(m))
		}
		f.numbered(w, r, "start", "results", out)
	case len(seg) == 6 && seg[3] == "spaces" && seg[5] == "permissions":
		for _, s := range f.Spaces {
			if s.ID != seg[4] {
				continue
			}
			var out []js
			for _, p := range s.Perms {
				out = append(out, js{"id": strconv.Itoa(p.ID), "principal": js{"type": p.Type, "id": p.Who}, "operation": js{"key": p.Key, "targetType": p.Target}})
			}
			f.cursor(w, r, out)
			return
		}
		notFound()
	case len(seg) == 6 && seg[3] == "spaces" && seg[5] == "pages", path == "/wiki/api/v2/blogposts":
		space, blog := q.Get("space-id"), true
		if len(seg) == 6 {
			space, blog = seg[4], false
		}
		var out []js
		for _, p := range f.Pages {
			if p.Space == space && p.Blog == blog && f.visible(account, p) && (q.Get("depth") != "root" || p.Parent == "") {
				out = append(out, f.pageJSON(p, false))
			}
		}
		f.cursor(w, r, out)
	case len(seg) >= 5 && (seg[3] == "pages" || seg[3] == "blogposts"):
		p := f.Page(seg[4])
		if p == nil || p.Blog != (seg[3] == "blogposts") || !f.visible(account, p) {
			notFound()
			return
		}
		switch {
		case len(seg) == 5:
			reply(w, f.pageJSON(p, q.Get("body-format") == "storage"))
		case seg[5] == "attachments":
			var out []js
			for id, content := range p.Files {
				out = append(out, js{"id": id, "title": id + ".txt", "mediaType": "text/plain", "fileSize": len(content), "version": js{"number": 1}})
			}
			slices.SortFunc(out, func(a, b js) int { return strings.Compare(a["id"].(string), b["id"].(string)) })
			f.cursor(w, r, out)
		case seg[5] == "footer-comments", seg[5] == "inline-comments":
			var out []js
			if seg[5] == "footer-comments" {
				for _, c := range p.Comments {
					out = append(out, js{"body": js{"storage": js{"value": "<p>" + c + "</p>"}}})
				}
			}
			f.cursor(w, r, out)
		default:
			notFound()
		}
	case len(seg) == 8 && seg[3] == "content" && seg[5] == "child" && seg[6] == "attachment":
		notFound()
	case len(seg) == 9 && seg[3] == "content" && seg[5] == "child" && seg[8] == "download":
		p := f.Page(seg[4])
		if p == nil || !f.visible(account, p) || p.Files[seg[7]] == "" {
			notFound()
			return
		}
		_, _ = io.WriteString(w, p.Files[seg[7]])
	case len(seg) >= 8 && seg[3] == "content" && seg[5] == "restriction" && seg[6] == "byOperation" && seg[7] == "read":
		p := f.Page(seg[4])
		if p == nil {
			notFound()
			return
		}
		if len(seg) == 8 && r.Method == http.MethodGet {
			users, groups := []js{}, []js{}
			for _, u := range p.Users {
				users = append(users, user(u))
			}
			for _, g := range p.Groups {
				groups = append(groups, js{"id": g, "name": "group-" + g})
			}
			reply(w, js{"operation": "read", "restrictions": js{"user": js{"results": users}, "group": js{"results": groups}}})
			return
		}
		list, who := &p.Users, q.Get("accountId")
		if len(seg) == 10 && seg[8] == "byGroupId" {
			list, who = &p.Groups, seg[9]
		}
		switch {
		case f.Ignore:
		case r.Method == http.MethodDelete:
			*list = slices.DeleteFunc(*list, func(x string) bool { return x == who })
		case r.Method == http.MethodPut:
			*list = append(*list, who)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		reply(w, js{})
	case len(seg) == 7 && seg[3] == "space" && seg[5] == "permission" && r.Method == http.MethodDelete:
		for _, s := range f.Spaces {
			if s.Key == seg[4] && !f.Ignore {
				s.Perms = slices.DeleteFunc(s.Perms, func(p FPerm) bool { return strconv.Itoa(p.ID) == seg[6] })
			}
		}
		w.WriteHeader(http.StatusNoContent)
	case path == "/wiki/rest/api/search":
		from := between(q.Get("cql"), `lastmodified >= "`)
		var out []js
		for _, p := range f.Pages {
			if p.Modified.Format("2006-01-02 15:04") >= from && f.visible(account, p) {
				kind := "page"
				if p.Blog {
					kind = "blogpost"
				}
				out = append(out, js{"content": js{"id": p.ID, "type": kind}})
			}
		}
		f.cursor(w, r, out)
	default:
		notFound()
	}
}

func between(s, after string) string {
	_, rest, _ := strings.Cut(s, after)
	v, _, _ := strings.Cut(rest, `"`)
	return v
}

func (f *Fake) issueJSON(i *FIssue, fields string) js {
	all := js{"summary": "Issue " + i.Key, "description": js{"type": "doc", "content": []js{{"type": "paragraph", "content": []js{{"type": "text", "text": i.Text}}}}},
		"customfield_10001": []js{}, "updated": i.Updated.Format("2006-01-02T15:04:05.000-0700"), "project": js{"id": i.Project, "key": f.project(i.Project).Key}, "security": nil, "reporter": nil, "assignee": nil, "comment": f.commentsJSON(i)}
	if i.Level != "" {
		all["security"] = js{"id": i.Level, "name": "level " + i.Level}
	}
	if i.Reporter != "" {
		all["reporter"] = user(i.Reporter)
	}
	if i.Assignee != "" {
		all["assignee"] = user(i.Assignee)
	}
	custom := []js{}
	for _, u := range i.Custom {
		custom = append(custom, user(u))
	}
	all["customfield_10001"] = custom
	files := []js{}
	for id, content := range i.Files {
		files = append(files, js{"id": id, "filename": id + ".txt", "mimeType": "text/plain", "size": len(content)})
	}
	all["attachment"] = files
	if fields != "*all" {
		for k := range all {
			if !slices.Contains(strings.Split(fields, ","), k) {
				delete(all, k)
			}
		}
	}
	return js{"id": i.ID, "key": i.Key, "fields": all}
}

func (f *Fake) project(id string) *FProject {
	for _, p := range f.Projects {
		if p.ID == id {
			return p
		}
	}
	return nil
}

func (f *Fake) jira(w http.ResponseWriter, r *http.Request, path, account string) {
	q := r.URL.Query()
	seg := strings.Split(strings.Trim(path, "/"), "/")
	notFound := func() { w.WriteHeader(http.StatusNotFound) }
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	switch {
	case path == "/rest/api/3/myself":
		reply(w, user(account))
	case path == "/rest/api/3/project/search":
		var out []js
		for _, p := range f.Projects {
			out = append(out, js{"id": p.ID, "key": p.Key, "name": "Project " + p.Key})
		}
		f.numbered(w, r, "startAt", "values", out)
	case path == "/rest/api/3/search/jql":
		jql := q.Get("jql")
		var list []*FIssue
		since := between(jql, `updated >= "`)
		for _, i := range f.Issues {
			p := f.project(i.Project)
			if strings.Contains(jql, `project = "`+p.Key+`"`) && (since == "" || i.Updated.Format("2006-01-02 15:04") >= since) && (!strings.Contains(jql, "level is not EMPTY") || i.Level != "") {
				list = append(list, i)
			}
		}
		from, _ := strconv.Atoi(q.Get("nextPageToken"))
		end := min(from+f.PageSize, len(list))
		out := js{"issues": []js{}, "isLast": end == len(list)}
		for _, i := range list[min(from, end):end] {
			out["issues"] = append(out["issues"].([]js), f.issueJSON(i, q.Get("fields")))
		}
		if end < len(list) {
			out["nextPageToken"] = strconv.Itoa(end)
		}
		reply(w, out)
	case path == "/rest/api/3/field":
		reply(w, []js{{"id": "summary", "name": "Summary"}, {"id": "customfield_10001", "name": "Reviewers", "custom": true}})
	case path == "/rest/api/3/applicationrole":
		var out []js
		for key, groups := range f.Apps {
			list := []js{}
			for _, g := range groups {
				list = append(list, js{"groupId": g, "name": "group-" + g})
			}
			out = append(out, js{"key": key, "groupDetails": list})
		}
		reply(w, out)
	case path == "/rest/api/3/group/member":
		members, ok := f.Groups[q.Get("groupId")]
		if !ok {
			notFound()
			return
		}
		var out []js
		for _, m := range members {
			out = append(out, user(m))
		}
		f.numbered(w, r, "startAt", "values", out)
	case path == "/rest/api/3/issuesecurityschemes/level/member":
		var out []js
		for _, h := range f.Levels[q.Get("levelId")] {
			out = append(out, js{"holder": js{"type": h.Type, "parameter": h.Parameter, "value": h.Value}, "issueSecurityLevelId": q.Get("levelId")})
		}
		f.numbered(w, r, "startAt", "values", out)
	case len(seg) == 5 && seg[3] == "project":
		if p := f.project(seg[4]); p != nil {
			reply(w, js{"id": p.ID, "key": p.Key, "lead": user(p.Lead)})
			return
		}
		notFound()
	case len(seg) == 6 && seg[3] == "project" && seg[5] == "permissionscheme":
		id, _ := strconv.Atoi(seg[4])
		reply(w, js{"id": id + 1, "name": "scheme"})
	case len(seg) == 6 && seg[3] == "permissionscheme" && seg[5] == "permission":
		id, _ := strconv.Atoi(seg[4])
		p := f.project(strconv.Itoa(id - 1))
		if p == nil {
			notFound()
			return
		}
		out := []js{{"id": 1, "permission": "EDIT_ISSUES", "holder": js{"type": "anyone"}}}
		for _, h := range p.Browse {
			out = append(out, js{"id": 2, "permission": "BROWSE_PROJECTS", "holder": js{"type": h.Type, "parameter": h.Parameter, "value": h.Value}})
		}
		reply(w, js{"permissions": out})
	case len(seg) == 7 && seg[3] == "project" && seg[5] == "role":
		p := f.project(seg[4])
		actors := []js{}
		for _, a := range p.Roles[seg[6]] {
			kind, id, _ := strings.Cut(a, ":")
			if kind == "user" {
				actors = append(actors, js{"displayName": "Name " + id, "actorUser": js{"accountId": id}})
			} else {
				actors = append(actors, js{"displayName": "group-" + id, "actorGroup": js{"groupId": id, "name": "group-" + id}})
			}
		}
		reply(w, js{"name": "role " + seg[6], "actors": actors})
	case len(seg) == 5 && seg[3] == "issue", len(seg) == 6 && seg[3] == "issue" && seg[5] == "comment":
		for _, i := range f.Issues {
			if i.ID != seg[4] {
				continue
			}
			if len(seg) == 5 {
				reply(w, f.issueJSON(i, q.Get("fields")))
				return
			}
			out := f.commentsJSON(i)["comments"].([]js)
			f.numbered(w, r, "startAt", "comments", out)
			return
		}
		notFound()
	case len(seg) == 6 && seg[3] == "attachment" && seg[4] == "content":
		for _, i := range f.Issues {
			if v, ok := i.Files[seg[5]]; ok && q.Get("redirect") == "false" {
				_, _ = io.WriteString(w, v)
				return
			}
		}
		notFound()
	default:
		notFound()
	}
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
			// Removing what is empty changes nothing that matters.
			if child == nil || child == "" {
				return false
			}
			delete(x, path[0])
			return true
		}
		return drop(child, path[1:])
	}
	return found
}

// commentsJSON is the comment field of an issue: a page of comments.
func (f *Fake) commentsJSON(i *FIssue) js {
	out := []js{}
	for _, c := range i.Comments {
		out = append(out, commentJSON(c, FVisibility{}))
	}
	for _, c := range i.Restricted {
		out = append(out, commentJSON(c.Text, c))
	}
	return js{"comments": out, "total": len(out), "startAt": 0, "maxResults": 100}
}

func commentJSON(text string, v FVisibility) js {
	c := js{"body": js{"type": "doc", "content": []js{{"type": "text", "text": text}}}, "author": js{"accountId": "acc-author"}}
	if v.Type != "" {
		c["visibility"] = js{"type": v.Type, "identifier": v.ID, "value": v.Name}
	}
	return c
}

// FVisibility is a comment that only a group or a project role may read.
type FVisibility struct{ Type, ID, Name, Text string }

// public answers a request without a credential: the space, project, page or
// issue if it is public, otherwise 401.
func (f *Fake) public(w http.ResponseWriter, r *http.Request) {
	if f.Anonymous != 0 {
		w.WriteHeader(f.Anonymous)
		_, _ = io.WriteString(w, "<html>sign in</html>")
		return
	}
	seg := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	id := seg[len(seg)-1]
	open := func(space string) bool {
		return slices.ContainsFunc(f.Spaces, func(s *FSpace) bool { return s.ID == space && s.Public })
	}
	switch kind := seg[len(seg)-2]; {
	case kind == "spaces" && open(id):
	case kind == "pages" && f.Page(id) != nil && open(f.Page(id).Space) && f.visible("", f.Page(id)):
	case kind == "project" && f.project(id) != nil && f.project(id).Public:
	case kind == "issue" && slices.ContainsFunc(f.Issues, func(i *FIssue) bool { return i.ID == id && i.Level == "" && f.project(i.Project).Public }):
	default:
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	reply(w, js{"id": id})
}
