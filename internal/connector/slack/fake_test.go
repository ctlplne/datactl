package slack

// A stand-in for the Slack Web API, the file host and the Audit Logs API,
// written from Slack's reference pages: every method answers {"ok": ...},
// checks the scopes of the token, pages by cursor (files.list by page number),
// hides from a token what its account is not in, and records every request.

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
	team       = "T0001"
	enterprise = "E0001"
	scanUser   = "U0SCAN"
	chgUser    = "U0CHANGE"
	scanToken  = "stand-in-user-token-scan"
	chgToken   = "stand-in-user-token-change"
	logToken   = "stand-in-user-token-audit"
)

type FUser struct {
	ID, Name, Team                                        string
	Guest, SingleGuest, Stranger, Deleted, Bot, InNowhere bool
}

type FMessage struct {
	TS, User, Text, Edited string
	Replies                []*FMessage
}

type FChannel struct {
	ID, Name, Team                        string
	Private, IM, MPIM, Archived, External bool
	Members                               []string
	Messages                              []*FMessage
	Broken                                string // error code that every method about it answers
}

type FFile struct {
	ID, Name, User, Content string
	Channels                []string // conversations it is shared in
	Link, Remote            bool
	Created                 int64
	URL                     string // overrides url_private
}

type FToken struct {
	User   string
	Bot    bool
	Scopes []string
}

type Seen struct {
	Method, Host, Path, Query, Body, Auth string
}

type Fake struct {
	mu       sync.Mutex
	Users    []*FUser
	Channels []*FChannel
	Files    []*FFile
	Groups   map[string][]string // user group ID to members
	Tokens   map[string]*FToken
	Teams    []string            // workspaces of the organisation
	Apps     map[string][]string // approved app ID to its scopes
	Audit    []map[string]any
	PageSize int
	// ThreadSign leaves reply_count out of history messages, as the reference
	// page does, and marks a thread by this field only: thread_ts, latest_reply
	// or none.
	ThreadSign string
	Hook       func(w http.ResponseWriter, r *http.Request) bool
	Requests   []Seen
	Server     *httptest.Server
	Host       *httptest.Server // files
}

func parseForm(body string) url.Values {
	v, _ := url.ParseQuery(body)
	return v
}

func keys(m map[string][]string) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

func NewFake(t testing.TB) *Fake {
	all := []string{"channels:read", "groups:read", "im:read", "mpim:read", "channels:history", "groups:history", "im:history", "mpim:history",
		"users:read", "users:read.email", "usergroups:read", "files:read", "team:read", "admin.teams:read", "admin.conversations:read", "admin.apps:read"}
	f := &Fake{PageSize: 100, Groups: map[string][]string{}, Teams: []string{team}, Tokens: map[string]*FToken{
		scanToken: {User: scanUser, Scopes: all},
		chgToken:  {User: chgUser, Scopes: []string{"files:write", "files:read", "groups:write", "channels:write", "channels:read", "groups:read", "users:read"}},
		logToken:  {User: "U0OWNER", Scopes: []string{"auditlogs:read"}},
	}}
	f.Server = httptest.NewServer(http.HandlerFunc(f.serve))
	f.Host = httptest.NewServer(http.HandlerFunc(f.file))
	t.Cleanup(func() { f.Server.Close(); f.Host.Close() })
	oldHosts, oldPace, oldRetry, oldNow := hosts, paceScale, retryBase, now
	hosts = hostSet{api: f.Server.URL, files: f.Host.URL, audit: f.Server.URL}
	paceScale, retryBase = 0, time.Millisecond
	now = func() time.Time { return time.Date(2026, 3, 20, 12, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { hosts, paceScale, retryBase, now = oldHosts, oldPace, oldRetry, oldNow })
	return f
}

func (f *Fake) Settings(extra map[string]string) map[string]string {
	m := map[string]string{"history_days": "30"}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func (f *Fake) Config(t testing.TB, extra map[string]string) connector.Config {
	cfg := connector.Config{Settings: f.Settings(extra), Net: netx.NewPolicy(), Budget: connector.Budget{RequestsPerSecond: 100000},
		Secrets: func(_ context.Context, key string) (string, error) {
			return map[string]string{"token": scanToken, "change_token": chgToken, "audit_token": logToken}[key], nil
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

func (f *Fake) Edit(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}

func (f *Fake) Channel(id string) *FChannel {
	for _, c := range f.Channels {
		if c.ID == id {
			return c
		}
	}
	return nil
}

func (f *Fake) File(id string) *FFile {
	for _, x := range f.Files {
		if x.ID == id {
			return x
		}
	}
	return nil
}

func (f *Fake) user(id string) *FUser {
	for _, u := range f.Users {
		if u.ID == id {
			return u
		}
	}
	return nil
}

func (f *Fake) record(r *http.Request) []byte {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	f.Requests = append(f.Requests, Seen{Method: r.Method, Host: r.Host, Path: r.URL.Path, Query: r.URL.RawQuery, Body: string(body), Auth: r.Header.Get("Authorization")})
	return body
}

type js = map[string]any

func reply(w http.ResponseWriter, v js) {
	w.Header().Set("Content-Type", "application/json")
	if _, ok := v["ok"]; !ok {
		v["ok"] = true
	}
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code string) { reply(w, js{"ok": false, "error": code}) }

func (f *Fake) file(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record(r)
	tok := f.Tokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	x := f.File(strings.TrimPrefix(r.URL.Path, "/files-pri/"))
	switch {
	case tok == nil || !slices.Contains(tok.Scopes, "files:read"):
		w.WriteHeader(http.StatusForbidden)
	case x == nil:
		w.WriteHeader(http.StatusNotFound)
	default:
		_, _ = io.WriteString(w, x.Content)
	}
}

// sees reports whether an account may see a conversation at all.
func (f *Fake) sees(account string, c *FChannel) bool {
	return !c.Private && !c.IM && !c.MPIM || slices.Contains(c.Members, account)
}

func (f *Fake) conversation(c *FChannel) js {
	out := js{"id": c.ID, "name": c.Name, "is_private": c.Private || c.IM || c.MPIM, "is_im": c.IM, "is_mpim": c.MPIM, "is_archived": c.Archived,
		"is_ext_shared": c.External, "is_org_shared": c.Team == "*", "is_shared": c.External || c.Team == "*"}
	if c.External {
		out["connected_team_ids"] = []string{"T0PARTNER"}
	}
	return out
}

func (f *Fake) fileJSON(account string, x *FFile) js {
	public, private := js{}, js{}
	channels, groups, ims := []string{}, []string{}, []string{}
	for _, id := range x.Channels {
		c := f.Channel(id)
		switch {
		case c == nil:
		case !c.Private && !c.IM && !c.MPIM:
			channels, public[id] = append(channels, id), []js{}
		case !slices.Contains(c.Members, account):
			// "groups and ims return data only if the caller is a member"
		case c.IM:
			ims, private[id] = append(ims, id), []js{}
		default:
			groups, private[id] = append(groups, id), []js{}
		}
	}
	url := f.Host.URL + "/files-pri/" + x.ID
	if x.URL != "" {
		url = x.URL
	}
	out := js{"id": x.ID, "name": x.Name, "title": x.Name, "mimetype": "text/plain", "filetype": "text", "mode": "hosted", "size": len(x.Content),
		"created": x.Created, "user": x.User, "is_public": len(channels) > 0, "public_url_shared": x.Link, "url_private": url,
		"channels": channels, "groups": groups, "ims": ims, "shares": js{"public": public, "private": private}}
	if x.Link {
		out["permalink_public"] = "https://slack-files.example/secret-public-" + x.ID
	}
	if x.Remote {
		out["mode"], out["is_external"], out["url_private"] = "external", true, "https://elsewhere.example/doc"
	}
	return out
}

// pageOf answers a cursor paged list. An answer can be short of the limit.
func pageOf[T any](f *Fake, w http.ResponseWriter, p map[string]string, field string, list []T) {
	from, _ := strconv.Atoi(strings.TrimPrefix(p["cursor"], "c="))
	size := f.PageSize
	if l, err := strconv.Atoi(p["limit"]); err == nil && l < size {
		size = l
	}
	from = min(from, len(list))
	end := min(from+size, len(list))
	next := ""
	if end < len(list) {
		next = "c=" + strconv.Itoa(end)
	}
	reply(w, js{field: append([]T{}, list[from:end]...), "response_metadata": js{"next_cursor": next}})
}

var scopeOf = map[string]string{"team.info": "team:read", "users.list": "users:read", "usergroups.list": "usergroups:read", "usergroups.users.list": "usergroups:read",
	"files.list": "files:read", "files.info": "files:read", "files.revokePublicURL": "files:write", "admin.teams.list": "admin.teams:read", "admin.apps.approved.list": "admin.apps:read",
	"admin.conversations.search": "admin.conversations:read"}

func kindScope(c *FChannel, what string) string {
	switch {
	case c.IM:
		return "im:" + what
	case c.MPIM:
		return "mpim:" + what
	case c.Private:
		return "groups:" + what
	}
	return "channels:" + what
}

func inRange(ts, oldest, latest string) bool {
	v, _ := strconv.ParseFloat(ts, 64)
	lo, _ := strconv.ParseFloat(oldest, 64)
	if latest != "" {
		if hi, _ := strconv.ParseFloat(latest, 64); v > hi {
			return false
		}
	}
	return v >= lo
}

func (f *Fake) messageJSON(m *FMessage) js {
	out := js{"type": "message", "ts": m.TS, "user": m.User, "text": m.Text, "reactions": []js{{"name": "reaction-that-is-not-read"}}}
	if m.Edited != "" {
		out["edited"] = js{"user": m.User, "ts": m.Edited}
	}
	if len(m.Replies) > 0 {
		last := m.Replies[len(m.Replies)-1].TS
		switch f.ThreadSign {
		case "":
			out["reply_count"], out["thread_ts"] = len(m.Replies), m.TS
		case "thread_ts":
			out["thread_ts"] = m.TS
		case "latest_reply":
			out["latest_reply"] = last
		}
	}
	return out
}

func (f *Fake) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body := f.record(r)
	if f.Hook != nil && f.Hook(w, r) {
		return
	}
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	tok := f.Tokens[token]
	if r.URL.Path == "/audit/v1/logs" {
		f.audit(w, r, tok)
		return
	}
	method, ok := strings.CutPrefix(r.URL.Path, "/api/")
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if tok == nil {
		fail(w, "invalid_auth")
		return
	}
	p := map[string]string{}
	values := r.URL.Query()
	if r.Method == http.MethodPost {
		values = parseForm(string(body))
	}
	for k := range values {
		p[k] = values.Get(k)
	}
	writes := method == "conversations.kick" || method == "files.revokePublicURL" || method == "auth.test" || method == "admin.teams.list" || method == "admin.conversations.search"
	if (r.Method == http.MethodPost) != writes {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	need := func(scope string) bool {
		if slices.Contains(tok.Scopes, scope) {
			return true
		}
		reply(w, js{"ok": false, "error": "missing_scope", "needed": scope})
		return false
	}
	if s := scopeOf[method]; s != "" && !need(s) {
		return
	}
	// about returns the conversation a method is about, or answers why not.
	about := func() *FChannel {
		c := f.Channel(p["channel"])
		switch {
		case c == nil || !f.sees(tok.User, c):
			fail(w, "channel_not_found")
		case c.Broken != "":
			fail(w, c.Broken)
		default:
			return c
		}
		return nil
	}
	switch method {
	case "auth.test":
		out := js{"team_id": team, "team": "Acme", "user_id": tok.User, "url": "https://acme.example/"}
		if tok.Bot {
			out["bot_id"] = "B0001"
		}
		if len(f.Teams) > 1 {
			out["enterprise_id"] = enterprise
		}
		reply(w, out)
	case "team.info":
		reply(w, js{"team": js{"id": team, "name": "Acme"}})
	case "admin.teams.list":
		var out []js
		for _, id := range f.Teams {
			out = append(out, js{"id": id, "name": "Acme " + id})
		}
		pageOf(f, w, p, "teams", out)
	case "admin.apps.approved.list":
		if p["enterprise_id"] != enterprise || p["team_id"] != "" {
			fail(w, "invalid_arguments")
			return
		}
		var out []js
		for _, id := range slices.Sorted(keys(f.Apps)) {
			var scopes []js
			for _, s := range f.Apps[id] {
				scopes = append(scopes, js{"name": s, "token_type": "bot"})
			}
			out = append(out, js{"app": js{"id": id, "name": "App " + id, "developer_type": "third_party"}, "scopes": scopes})
		}
		pageOf(f, w, p, "approved_apps", out)
	case "users.list":
		var out []js
		for _, u := range f.Users {
			t := u.Team
			if t == "" {
				t = team
			}
			// A token of an organisation lists the people of one workspace.
			if p["team_id"] != "" && t != p["team_id"] && !u.Stranger {
				continue
			}
			out = append(out, js{"id": u.ID, "team_id": t, "name": u.Name, "real_name": u.Name, "deleted": u.Deleted, "is_bot": u.Bot,
				"is_restricted": u.Guest || u.SingleGuest, "is_ultra_restricted": u.SingleGuest, "is_stranger": u.Stranger, "profile": js{"email": u.Name + "@acme.example"}})
		}
		pageOf(f, w, p, "members", out)
	case "conversations.list":
		var out []js
		for _, c := range f.Channels {
			kind := map[bool]string{true: "im"}[c.IM]
			if c.MPIM {
				kind = "mpim"
			}
			if kind == "" {
				kind = map[bool]string{true: "private_channel", false: "public_channel"}[c.Private]
			}
			if !strings.Contains(p["types"], kind) || !f.sees(tok.User, c) || p["team_id"] != "" && c.Team != "" && c.Team != "*" && c.Team != p["team_id"] {
				continue
			}
			if !need(kindScope(c, "read")) {
				return
			}
			out = append(out, f.conversation(c))
		}
		pageOf(f, w, p, "channels", out)
	case "admin.conversations.search":
		var out []js
		for _, c := range f.Channels {
			t := c.Team
			if t == "" {
				t = team
			}
			if !c.IM && !c.MPIM && strings.Contains(p["team_ids"], t) {
				out = append(out, f.conversation(c))
			}
		}
		pageOf(f, w, p, "conversations", out)
	case "conversations.members":
		if c := about(); c != nil && need(kindScope(c, "read")) {
			pageOf(f, w, p, "members", c.Members)
		}
	case "conversations.history":
		c := about()
		if c == nil || !need(kindScope(c, "history")) {
			return
		}
		if tok.Bot && !slices.Contains(c.Members, tok.User) {
			fail(w, "not_in_channel")
			return
		}
		var out []js
		for i := len(c.Messages) - 1; i >= 0; i-- { // newest first
			if m := c.Messages[i]; inRange(m.TS, p["oldest"], p["latest"]) {
				out = append(out, f.messageJSON(m))
			}
		}
		pageOf(f, w, p, "messages", out)
	case "conversations.replies":
		c := about()
		if c == nil || !need(kindScope(c, "history")) {
			return
		}
		for _, m := range c.Messages {
			if m.TS == p["ts"] {
				out := []js{f.messageJSON(m)}
				for _, x := range m.Replies {
					out = append(out, f.messageJSON(x))
				}
				pageOf(f, w, p, "messages", out)
				return
			}
		}
		fail(w, "thread_not_found")
	case "usergroups.list":
		var out []js
		for _, id := range slices.Sorted(keys(f.Groups)) {
			out = append(out, js{"id": id, "name": "group-" + id})
		}
		reply(w, js{"usergroups": out})
	case "usergroups.users.list":
		reply(w, js{"users": f.Groups[p["usergroup"]]})
	case "files.list":
		var out []js
		since, _ := strconv.ParseInt(p["ts_from"], 10, 64)
		for _, x := range f.Files {
			if x.Created >= since && f.visible(tok.User, x) {
				out = append(out, f.fileJSON(tok.User, x))
			}
		}
		count, _ := strconv.Atoi(p["count"])
		count = min(count, f.PageSize)
		page, _ := strconv.Atoi(p["page"])
		page = max(page, 1)
		pages := (len(out) + count - 1) / count
		from := min((page-1)*count, len(out))
		reply(w, js{"files": append([]js{}, out[from:min(from+count, len(out))]...), "paging": js{"count": count, "total": len(out), "page": page, "pages": pages}})
	case "files.info":
		x := f.File(p["file"])
		if x == nil || !f.visible(tok.User, x) {
			fail(w, "file_not_found")
			return
		}
		reply(w, js{"file": f.fileJSON(tok.User, x)})
	case "files.revokePublicURL":
		x := f.File(p["file"])
		if x == nil || !f.visible(tok.User, x) {
			fail(w, "file_not_found")
			return
		}
		x.Link = false
		reply(w, js{"file": f.fileJSON(tok.User, x)})
	case "conversations.kick":
		c := about()
		if c == nil {
			return
		}
		if !need(map[bool]string{true: "groups:write", false: "channels:write"}[c.Private]) {
			return
		}
		switch {
		case !slices.Contains(c.Members, tok.User):
			fail(w, "not_in_channel")
		case p["user"] == tok.User:
			fail(w, "cant_kick_self")
		case c.Name == "general":
			fail(w, "cant_kick_from_general")
		case !slices.Contains(c.Members, p["user"]):
			fail(w, "not_in_channel")
		default:
			c.Members = slices.DeleteFunc(c.Members, func(u string) bool { return u == p["user"] })
			reply(w, js{"errors": js{}})
		}
	default:
		fail(w, "unknown_method")
	}
}

// visible: a file is seen by its uploader and by whoever sees a conversation
// that it is shared in.
func (f *Fake) visible(account string, x *FFile) bool {
	return x.User == account || x.Link || slices.ContainsFunc(x.Channels, func(id string) bool { c := f.Channel(id); return c != nil && f.sees(account, c) })
}

func (f *Fake) audit(w http.ResponseWriter, r *http.Request, tok *FToken) {
	if tok == nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if !slices.Contains(tok.Scopes, "auditlogs:read") {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	oldest, _ := strconv.ParseInt(r.URL.Query().Get("oldest"), 10, 64)
	entries := []js{}
	for _, e := range f.Audit { // newest first
		if int64(e["date_create"].(int)) >= oldest {
			entries = append(entries, e)
		}
	}
	from, _ := strconv.Atoi(r.URL.Query().Get("cursor"))
	end := min(from+f.PageSize, len(entries))
	next := ""
	if end < len(entries) {
		next = strconv.Itoa(end)
	}
	reply(w, js{"entries": entries[min(from, end):end], "response_metadata": js{"next_cursor": next}})
}
