package googleworkspace

// A stand-in for the parts of Google that the connector talks to, written from
// the reference pages listed in doc.go. It records every request, verifies the
// signature of every assertion and lets a token do only what its scope and the
// person it was issued for allow. It is not Google: see the operator page for
// what only a real tenant can show.

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/netx"
)

const (
	scanSA   = "datactl-scan@proj-one.iam.gserviceaccount.com"
	changeSA = "datactl-change@proj-one.iam.gserviceaccount.com"
	admin    = "admin@example.test"
)

type gFile struct {
	id, name, mime, parent, drive, owner string
	content                              string
	perms                                []permission
	rev, version                         int
	trashed, blocked, huge               bool
	labels                               []string
	target                               string
}

type gMail struct {
	id, subject, from, body string
	labels                  []string
}

type gChange struct {
	file    string
	removed bool
	drive   bool // a change of the shared drive itself
}

type tokenInfo struct{ iss, sub, scope string }

type request struct {
	method, path, sub, scope, iss string
}

type fake struct {
	t   *testing.T
	srv *httptest.Server

	mu       sync.Mutex
	users    map[string]*dirUser
	groups   map[string][]dirMember
	domains  []string
	drives   []sharedDrive
	members  map[string][]permission // drive id
	files    map[string]*gFile
	mail     map[string][]*gMail
	changes  map[string][]gChange // unit key
	history  map[string][]map[string]any
	historyN map[string]int
	expired  map[string]bool // unit key: positions are no longer accepted

	delegated map[string][]string // service account -> scopes
	keys      map[string]*rsa.PrivateKey
	tokens    map[string]tokenInfo
	issued    []tokenInfo
	log       []request
	hook      func(w http.ResponseWriter, r *http.Request, ti tokenInfo) bool
}

var (
	keyOnce  sync.Once
	testKeys map[string]*rsa.PrivateKey
)

func keys() map[string]*rsa.PrivateKey {
	keyOnce.Do(func() {
		testKeys = map[string]*rsa.PrivateKey{}
		for _, n := range []string{scanSA, changeSA} {
			k, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				panic(err)
			}
			testKeys[n] = k
		}
	})
	return testKeys
}

func keyFile(sa string) string {
	der, _ := x509.MarshalPKCS8PrivateKey(keys()[sa])
	b, _ := json.Marshal(map[string]string{"type": "service_account", "client_email": sa, "client_id": "1122334455", "private_key_id": "k1",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))})
	return string(b)
}

var readScopes = []string{scopeDriveRead, scopeDriveMeta, scopeLabels, scopeGmailRead, scopeGmailMeta, scopeUsers, scopeGroups, scopeMembers, scopeDomains}

func (f *fake) setHook(h func(w http.ResponseWriter, r *http.Request, ti tokenInfo) bool) {
	f.mu.Lock()
	f.hook = h
	f.mu.Unlock()
}

// edit changes the stand-in's data between requests.
func (f *fake) edit(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

func newFake(t *testing.T) *fake {
	f := &fake{t: t, users: map[string]*dirUser{}, groups: map[string][]dirMember{}, domains: []string{"example.test"}, members: map[string][]permission{}, files: map[string]*gFile{},
		mail: map[string][]*gMail{}, changes: map[string][]gChange{}, history: map[string][]map[string]any{}, historyN: map[string]int{}, expired: map[string]bool{},
		delegated: map[string][]string{scanSA: slices.Clone(readScopes), changeSA: {scopeDriveWrite}}, keys: keys(), tokens: map[string]tokenInfo{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	f.addUser(admin, "/", false)
	return f
}

func (f *fake) addUser(email, ou string, suspended bool) {
	u := &dirUser{ID: "u-" + strings.Split(email, "@")[0], PrimaryEmail: email, OrgUnitPath: ou, Suspended: suspended, IsAdmin: email == admin}
	u.Name.FullName = strings.Split(email, "@")[0]
	f.users[email] = u
}

func (f *fake) addFile(x gFile) *gFile {
	if x.mime == "" {
		x.mime = "text/plain"
	}
	if x.rev == 0 {
		x.rev = 1
	}
	x.version = 1
	if x.drive == "" && !slices.ContainsFunc(x.perms, func(p permission) bool { return p.Role == "owner" }) {
		x.perms = append([]permission{{ID: "own-" + x.owner, Type: "user", Role: "owner", EmailAddress: x.owner}}, x.perms...)
	}
	f.files[x.id] = &x
	return &x
}

func (f *fake) record(change gChange, units ...string) {
	for _, u := range units {
		f.changes[u] = append(f.changes[u], change)
	}
}

func unitOf(x *gFile) string {
	if x.drive != "" {
		return "d:" + x.drive
	}
	return "u:" + x.owner
}

func (f *fake) newMail(email string, m *gMail) {
	f.mail[email] = append(f.mail[email], m)
	f.event(email, "messagesAdded", m.id)
}

func (f *fake) event(email, kind, id string) {
	f.historyN[email]++
	f.history[email] = append(f.history[email], map[string]any{"id": strconv.Itoa(f.historyN[email]), kind: []any{map[string]any{"message": map[string]any{"id": id}}}})
}

// memberOf reports whether a person is named by a group, through groups.
func (f *fake) memberOf(email, group string, seen map[string]bool) bool {
	if seen[group] {
		return false
	}
	seen[group] = true
	for _, m := range f.groups[group] {
		switch {
		case m.Type == "CUSTOMER" && f.users[email] != nil, m.Email == email, m.Type == "GROUP" && f.memberOf(email, m.Email, seen):
			return true
		}
	}
	return false
}

func (f *fake) names(email string, p permission) bool {
	switch p.Type {
	case "user":
		return p.EmailAddress == email
	case "group":
		return f.memberOf(email, p.EmailAddress, map[string]bool{})
	case "domain":
		return strings.HasSuffix(email, "@"+p.Domain)
	}
	return true
}

func (f *fake) canSee(email string, x *gFile, write bool) bool {
	return slices.ContainsFunc(x.perms, func(p permission) bool {
		return f.names(email, p) && (!write || p.Role == "owner" || p.Role == "writer" || p.Role == "organizer" || p.Role == "fileOrganizer")
	})
}

func apiErr(w http.ResponseWriter, status int, reason string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": status, "message": "text that must never be repeated", "errors": []any{map[string]any{"reason": reason}}}})
}

func send(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fake) tokenEndpoint(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	if r.PostForm.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	refuse := func(code string) {
		w.WriteHeader(http.StatusBadRequest)
		send(w, map[string]string{"error": code, "error_description": "text that must never be repeated"})
	}
	parts := strings.Split(r.PostForm.Get("assertion"), ".")
	if len(parts) != 3 {
		refuse("invalid_grant")
		return
	}
	var claims struct {
		Iss, Sub, Scope, Aud string
		Iat, Exp             int64
	}
	b, _ := base64.RawURLEncoding.DecodeString(parts[1])
	_ = json.Unmarshal(b, &claims)
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	k := f.keys[claims.Iss]
	switch {
	case k == nil || rsa.VerifyPKCS1v15(&k.PublicKey, crypto.SHA256, sum[:], sig) != nil, claims.Aud != f.srv.URL+"/token", claims.Exp-claims.Iat > 3600:
		refuse("invalid_grant")
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if u := f.users[claims.Sub]; u == nil || u.Suspended {
		refuse("invalid_grant")
		return
	}
	for _, sc := range strings.Fields(claims.Scope) {
		if !slices.Contains(f.delegated[claims.Iss], sc) {
			refuse("unauthorized_client")
			return
		}
	}
	tok := "tok-" + strconv.Itoa(len(f.issued)+1)
	ti := tokenInfo{claims.Iss, claims.Sub, claims.Scope}
	f.tokens[tok] = ti
	f.issued = append(f.issued, ti)
	send(w, map[string]any{"access_token": tok, "expires_in": 3600, "token_type": "Bearer"})
}

func (f *fake) serve(w http.ResponseWriter, r *http.Request) {
	p := r.URL.EscapedPath()
	switch {
	case p == "/token":
		f.tokenEndpoint(w, r)
		return
	case p == "/sts":
		var in map[string]string
		if r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&in) != nil || in["grantType"] == "" || in["subjectToken"] == "" || in["subjectTokenType"] == "" || in["requestedTokenType"] == "" || in["audience"] == "" || in["scope"] == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		send(w, map[string]any{"access_token": "federated-token", "expires_in": 3600})
		return
	case strings.HasSuffix(p, ":signJwt"):
		if r.Header.Get("Authorization") != "Bearer federated-token" {
			apiErr(w, 403, "forbidden")
			return
		}
		var in struct {
			Payload string `json:"payload"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		enc := base64.RawURLEncoding
		signing := enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + enc.EncodeToString([]byte(in.Payload))
		sum := sha256.Sum256([]byte(signing))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, f.keys[scanSA], crypto.SHA256, sum[:])
		send(w, map[string]string{"signedJwt": signing + "." + enc.EncodeToString(sig)})
		return
	}
	f.mu.Lock()
	ti, ok := f.tokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	hook := f.hook
	f.log = append(f.log, request{r.Method, p, ti.sub, ti.scope, ti.iss})
	f.mu.Unlock()
	if !ok {
		apiErr(w, 401, "authError")
		return
	}
	if hook != nil && hook(w, r, ti) {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case strings.HasPrefix(p, "/admin/directory/v1/"):
		f.directory(w, r, strings.TrimPrefix(p, "/admin/directory/v1/"), ti)
	case strings.HasPrefix(p, "/gmail/v1/users/"):
		f.gmail(w, r, strings.TrimPrefix(p, "/gmail/v1/users/"), ti)
	case p == "/v2/labels" && ti.scope == scopeLabels:
		send(w, map[string]any{"labels": []any{map[string]any{"id": "lbl-conf", "properties": map[string]any{"title": "Confidential"}}}})
	case strings.HasPrefix(p, "/drive/v3/"):
		f.drive(w, r, strings.TrimPrefix(p, "/drive/v3/"), ti)
	default:
		apiErr(w, 403, "insufficientPermissions")
	}
}

// page cuts a listing with the page tokens of the APIs.
func page[T any](q url.Values, sizeKey string, all []T) ([]T, string) {
	start, _ := strconv.Atoi(strings.TrimPrefix(q.Get("pageToken"), "p"))
	n, _ := strconv.Atoi(q.Get(sizeKey))
	if n <= 0 {
		n = 100
	}
	start = min(start, len(all))
	end := min(start+n, len(all))
	next := ""
	if end < len(all) {
		next = "p" + strconv.Itoa(end)
	}
	return all[start:end], next
}

func list(w http.ResponseWriter, key string, items any, next string) {
	out := map[string]any{key: items}
	if next != "" {
		out["nextPageToken"] = next
	}
	send(w, out)
}

func (f *fake) directory(w http.ResponseWriter, r *http.Request, p string, ti tokenInfo) {
	need := func(scope string) bool {
		if ti.scope != scope || ti.sub != admin {
			apiErr(w, 403, "insufficientPermissions")
			return false
		}
		return true
	}
	q := r.URL.Query()
	switch {
	case p == "users" && need(scopeUsers):
		var all []dirUser
		for _, u := range f.users {
			all = append(all, *u)
		}
		sort.Slice(all, func(i, j int) bool { return all[i].PrimaryEmail < all[j].PrimaryEmail })
		items, next := page(q, "maxResults", all)
		list(w, "users", items, next)
	case p == "groups" && need(scopeGroups):
		var all []dirGroup
		for email := range f.groups {
			all = append(all, dirGroup{ID: "g-" + email, Email: email})
		}
		sort.Slice(all, func(i, j int) bool { return all[i].Email < all[j].Email })
		items, next := page(q, "maxResults", all)
		list(w, "groups", items, next)
	case strings.HasPrefix(p, "groups/") && strings.HasSuffix(p, "/members") && need(scopeMembers):
		g, _ := url.PathUnescape(strings.TrimSuffix(strings.TrimPrefix(p, "groups/"), "/members"))
		ms, ok := f.groups[g]
		if !ok {
			apiErr(w, 404, "notFound")
			return
		}
		items, next := page(q, "maxResults", ms)
		list(w, "members", items, next)
	case strings.HasSuffix(p, "/domains") && need(scopeDomains):
		var all []map[string]any
		for i, d := range f.domains {
			all = append(all, map[string]any{"domainName": d, "isPrimary": i == 0})
		}
		send(w, map[string]any{"domains": all})
	}
}

func (f *fake) gmail(w http.ResponseWriter, r *http.Request, p string, ti tokenInfo) {
	userPart, rest, _ := strings.Cut(p, "/")
	email, _ := url.PathUnescape(userPart)
	if email != ti.sub || ti.scope != scopeGmailRead && ti.scope != scopeGmailMeta {
		apiErr(w, 403, "insufficientPermissions")
		return
	}
	q := r.URL.Query()
	switch {
	case rest == "profile":
		send(w, map[string]any{"emailAddress": email, "historyId": strconv.Itoa(f.historyN[email])})
	case rest == "labels":
		send(w, map[string]any{"labels": []any{map[string]any{"id": "INBOX", "name": "INBOX", "type": "system"}, map[string]any{"id": "Label_1", "name": "Payroll", "type": "user"}}})
	case rest == "messages":
		if q.Get("includeSpamTrash") != "true" {
			apiErr(w, 400, "invalidArgument")
			return
		}
		var ids []map[string]string
		for _, m := range f.mail[email] {
			ids = append(ids, map[string]string{"id": m.id})
		}
		items, next := page(q, "maxResults", ids)
		list(w, "messages", items, next)
	case strings.HasPrefix(rest, "messages/"):
		id := strings.TrimPrefix(rest, "messages/")
		i := slices.IndexFunc(f.mail[email], func(m *gMail) bool { return m.id == id })
		if i < 0 {
			apiErr(w, 404, "notFound")
			return
		}
		m := f.mail[email][i]
		out := map[string]any{"id": m.id, "labelIds": m.labels, "sizeEstimate": len(m.body), "internalDate": "1704067200000"}
		if q.Get("format") == "raw" {
			if ti.scope != scopeGmailRead {
				apiErr(w, 403, "insufficientPermissions") // the metadata scope never gives a body
				return
			}
			out["raw"] = base64.URLEncoding.EncodeToString([]byte("Subject: " + m.subject + "\r\nFrom: " + m.from + "\r\n\r\n" + m.body))
		} else if q.Get("format") == "metadata" {
			out["payload"] = map[string]any{"headers": []any{map[string]string{"name": "Subject", "value": m.subject}, map[string]string{"name": "From", "value": m.from}}}
		}
		send(w, out)
	case rest == "history":
		start, err := strconv.Atoi(q.Get("startHistoryId"))
		if err != nil || f.expired["m:"+email] {
			apiErr(w, 404, "notFound")
			return
		}
		var all []map[string]any
		for _, h := range f.history[email] {
			if n, _ := strconv.Atoi(h["id"].(string)); n > start {
				all = append(all, h)
			}
		}
		items, next := page(q, "maxResults", all)
		out := map[string]any{"history": items, "historyId": strconv.Itoa(f.historyN[email])}
		if next != "" {
			out["nextPageToken"] = next
		}
		send(w, out)
	default:
		apiErr(w, 404, "notFound")
	}
}

func (f *fake) resource(x *gFile) map[string]any {
	m := map[string]any{"id": x.id, "name": x.name, "mimeType": x.mime, "version": strconv.Itoa(x.version), "createdTime": "2024-01-01T00:00:00Z", "modifiedTime": "2024-01-02T00:00:00Z",
		"trashed": x.trashed, "capabilities": map[string]any{"canDownload": !x.blocked}}
	if x.parent != "" {
		m["parents"] = []string{x.parent}
	}
	if x.drive != "" {
		m["driveId"] = x.drive
	} else {
		m["owners"] = []any{map[string]string{"emailAddress": x.owner}}
	}
	if x.mime == mimeShortcut {
		m["shortcutDetails"] = map[string]string{"targetId": x.target}
	} else if !strings.HasPrefix(x.mime, mimeNative) {
		m["size"] = strconv.Itoa(len(x.content))
		m["headRevisionId"] = "r" + strconv.Itoa(x.rev)
		m["md5Checksum"] = fmt.Sprintf("%032x", x.rev)
	}
	if len(x.labels) > 0 {
		var l []any
		for _, id := range x.labels {
			l = append(l, map[string]string{"id": id})
		}
		m["labelInfo"] = map[string]any{"labels": l}
	}
	return m
}

func (f *fake) sorted(keep func(*gFile) bool) []*gFile {
	var out []*gFile
	for _, x := range f.files {
		if keep(x) {
			out = append(out, x)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
	return out
}

func (f *fake) driveMember(email, id string) bool {
	return slices.ContainsFunc(f.members[id], func(p permission) bool { return f.names(email, p) })
}

func (f *fake) drive(w http.ResponseWriter, r *http.Request, p string, ti tokenInfo) {
	q := r.URL.Query()
	write := r.Method != http.MethodGet
	switch {
	case write && ti.scope != scopeDriveWrite, !write && ti.scope != scopeDriveRead && ti.scope != scopeDriveMeta && ti.scope != scopeDriveWrite:
		apiErr(w, 403, "insufficientPermissions")
		return
	case q.Get("useDomainAdminAccess") == "true" && ti.sub != admin:
		apiErr(w, 403, "insufficientPermissions")
		return
	}
	switch {
	case p == "about":
		send(w, map[string]any{"user": map[string]string{"emailAddress": ti.sub}})
	case p == "drives":
		if ti.scope != scopeDriveRead && ti.scope != scopeDriveWrite {
			apiErr(w, 403, "insufficientPermissions") // drives.list takes drive or drive.readonly only
			return
		}
		items, next := page(q, "pageSize", f.drives)
		list(w, "drives", items, next)
	case p == "changes/startPageToken":
		key := "u:" + ti.sub
		if d := q.Get("driveId"); d != "" {
			key = "d:" + d
		}
		send(w, map[string]string{"startPageToken": strconv.Itoa(len(f.changes[key]) + 1)})
	case p == "changes":
		key := "u:" + ti.sub
		if d := q.Get("driveId"); d != "" {
			if !f.driveMember(ti.sub, d) {
				apiErr(w, 403, "forbidden")
				return
			}
			key = "d:" + d
		}
		n, err := strconv.Atoi(q.Get("pageToken"))
		if err != nil || f.expired[key] {
			apiErr(w, 400, "invalid")
			return
		}
		all := f.changes[key][min(n-1, len(f.changes[key])):]
		size, _ := strconv.Atoi(q.Get("pageSize"))
		items := []any{}
		for _, c := range all[:min(size, len(all))] {
			if c.drive {
				items = append(items, map[string]any{"changeType": "drive", "driveId": q.Get("driveId")})
				continue
			}
			x := f.files[c.file]
			removed := c.removed || x == nil
			m := map[string]any{"fileId": c.file, "changeType": "file", "removed": removed}
			// includeCorpusRemovals gives the file when it can still be reached.
			if x != nil && (!removed || q.Get("includeCorpusRemovals") == "true" && f.canSee(ti.sub, x, false)) {
				m["file"] = f.resource(x)
			}
			items = append(items, m)
		}
		out := map[string]any{"changes": items}
		if size < len(all) {
			out["nextPageToken"] = strconv.Itoa(n + size)
		} else {
			out["newStartPageToken"] = strconv.Itoa(len(f.changes[key]) + 1)
		}
		send(w, out)
	case p == "files":
		var sel []*gFile
		owner, mime, not := "", "", false
		for _, term := range strings.Split(q.Get("q"), " and ") {
			switch {
			case term == "":
			case strings.HasSuffix(term, " in owners"):
				owner = strings.Trim(strings.TrimSuffix(term, " in owners"), "'")
			case strings.HasPrefix(term, "mimeType "):
				not = strings.HasPrefix(term, "mimeType != ")
				mime = strings.Trim(term[strings.Index(term, "'"):], "'")
			default:
				apiErr(w, 400, "invalid")
				return
			}
		}
		keep := func(x *gFile) bool { return mime == "" || (x.mime == mime) != not }
		if q.Get("corpora") == "drive" {
			id := q.Get("driveId")
			if !f.driveMember(ti.sub, id) || q.Get("includeItemsFromAllDrives") != "true" || q.Get("supportsAllDrives") != "true" {
				apiErr(w, 404, "notFound")
				return
			}
			sel = f.sorted(func(x *gFile) bool { return x.drive == id && keep(x) })
		} else if q.Get("q") == "" {
			sel = f.sorted(func(x *gFile) bool { return f.canSee(ti.sub, x, false) })
		} else {
			if owner != ti.sub {
				apiErr(w, 400, "invalid")
				return
			}
			sel = f.sorted(func(x *gFile) bool { return x.drive == "" && x.owner == ti.sub && keep(x) })
		}
		items, next := page(q, "pageSize", sel)
		out := []any{}
		for _, x := range items {
			m := f.resource(x)
			if x.drive == "" && strings.Contains(q.Get("fields"), "permissions(") {
				m["permissions"] = x.perms
			}
			out = append(out, m)
		}
		list(w, "files", out, next)
	case strings.HasPrefix(p, "files/"):
		parts := strings.Split(strings.TrimPrefix(p, "files/"), "/")
		id, _ := url.PathUnescape(parts[0])
		if members, isDrive := f.members[id]; isDrive && len(parts) >= 2 && parts[1] == "permissions" {
			if q.Get("useDomainAdminAccess") != "true" {
				apiErr(w, 404, "notFound")
				return
			}
			f.permissions(w, r, parts, &members, func() { f.members[id] = members })
			return
		}
		x := f.files[id]
		if x == nil || !f.canSee(ti.sub, x, false) {
			apiErr(w, 404, "notFound")
			return
		}
		switch {
		case len(parts) == 1 && q.Get("alt") == "media":
			switch {
			case ti.scope == scopeDriveMeta:
				apiErr(w, 403, "insufficientPermissions")
			case x.blocked:
				apiErr(w, 403, "cannotDownloadFile")
			case strings.HasPrefix(x.mime, mimeNative):
				apiErr(w, 403, "fileNotDownloadable")
			default:
				http.ServeContent(w, r, "", time.Time{}, strings.NewReader(x.content))
			}
		case len(parts) == 1:
			send(w, f.resource(x))
		case parts[1] == "export":
			switch {
			case ti.scope == scopeDriveMeta:
				apiErr(w, 403, "insufficientPermissions")
			case x.huge:
				apiErr(w, 403, "exportSizeLimitExceeded")
			default:
				w.Header().Set("Content-Type", q.Get("mimeType"))
				_, _ = io.WriteString(w, x.content)
			}
		case parts[1] == "permissions":
			if write && !f.canSee(ti.sub, x, true) {
				apiErr(w, 403, "insufficientFilePermissions")
				return
			}
			perms := x.perms
			f.permissions(w, r, parts, &perms, func() { x.perms = perms; x.version++; f.record(gChange{file: id}, unitOf(x)) })
		}
	default:
		apiErr(w, 404, "notFound")
	}
}

func (f *fake) permissions(w http.ResponseWriter, r *http.Request, parts []string, perms *[]permission, saved func()) {
	q := r.URL.Query()
	if len(parts) == 2 {
		if r.Method == http.MethodPost {
			var p permission
			if q.Has("sendNotificationEmail") {
				var peek permission
				b, _ := io.ReadAll(r.Body)
				_ = json.Unmarshal(b, &peek)
				if peek.Type != "user" && peek.Type != "group" {
					apiErr(w, 403, "sendNotificationEmail")
					return
				}
				r.Body = io.NopCloser(strings.NewReader(string(b)))
			}
			_ = json.NewDecoder(r.Body).Decode(&p)
			p.ID = permID(p)
			*perms = append(*perms, p)
			saved()
			send(w, p)
			return
		}
		items, next := page(q, "pageSize", *perms)
		list(w, "permissions", items, next)
		return
	}
	pid, _ := url.PathUnescape(parts[2])
	i := slices.IndexFunc(*perms, func(p permission) bool { return p.ID == pid })
	if i < 0 {
		apiErr(w, 404, "notFound")
		return
	}
	switch r.Method {
	case http.MethodGet:
		send(w, (*perms)[i])
	case http.MethodDelete:
		if len((*perms)[i].Details) > 0 && !(*perms)[i].direct() {
			apiErr(w, 403, "cannotModifyInheritedPermission")
			return
		}
		*perms = slices.Delete(slices.Clone(*perms), i, i+1)
		saved()
		w.WriteHeader(http.StatusNoContent)
	case http.MethodPatch:
		var in permission
		_ = json.NewDecoder(r.Body).Decode(&in)
		next := slices.Clone(*perms)
		if q.Get("removeExpiration") == "true" {
			next[i].ExpirationTime = ""
		} else {
			next[i].ExpirationTime = in.ExpirationTime
		}
		*perms = next
		saved()
		send(w, next[i])
	}
}

func permID(p permission) string {
	switch p.Type {
	case "anyone":
		return "anyoneWithLink"
	case "domain":
		return "dom-" + p.Domain
	}
	return "id-" + p.EmailAddress
}

func grantee(typ, who, role string) permission {
	p := permission{Type: typ, Role: role}
	switch typ {
	case "user", "group":
		p.EmailAddress = who
	case "domain":
		p.Domain = who
	}
	p.ID = permID(p)
	return p
}

// session helpers ---------------------------------------------------------------

func use(t *testing.T, f *fake) {
	t.Helper()
	u, _ := url.Parse(f.srv.URL)
	was := apiBases
	apiBases.token, apiBases.drive, apiBases.admin, apiBases.gmail, apiBases.labels = f.srv.URL+"/token", f.srv.URL, f.srv.URL, f.srv.URL, f.srv.URL
	testProviders[u.Host] = true
	t.Cleanup(func() { apiBases = was; delete(testProviders, u.Host) })
}

func init() { retryBase = time.Millisecond }

func config(t *testing.T, f *fake, set map[string]string, secrets map[string]string) connector.Config {
	t.Helper()
	use(t, f)
	u, _ := url.Parse(f.srv.URL)
	port, _ := strconv.Atoi(u.Port())
	settings := map[string]string{"customer_id": "C0test", "admin_email": admin, "users": "*", "credential_mode": ModeServiceAccountKey}
	for k, v := range set {
		settings[k] = v
	}
	all := map[string]string{"service_account_key": keyFile(scanSA), "change_service_account_key": keyFile(changeSA)}
	for k, v := range secrets {
		all[k] = v
	}
	return connector.Config{SourceID: "src_test", Settings: settings, ReadFile: connectortest.ReadFile,
		Net:    netx.NewPolicy(netx.Rule{Host: u.Hostname(), Port: port, Purpose: "test"}),
		Budget: connector.Budget{RequestsPerSecond: 5000, MaxConcurrency: 4},
		Secrets: func(_ context.Context, k string) (string, error) {
			if v, ok := all[k]; ok {
				return v, nil
			}
			return "", os.ErrNotExist
		}}
}

func open(t *testing.T, f *fake, set map[string]string) *session {
	t.Helper()
	cfg := config(t, f, set, nil)
	if _, err := New().Endpoints(cfg); err != nil {
		t.Fatalf("settings rejected: %v", err)
	}
	s, err := New().Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s.(*session)
}

// estate is a small company: two people in scope, a manager elsewhere, a
// suspended account, groups with nesting, a shared drive and files.
func estate(t *testing.T) *fake {
	f := newFake(t)
	f.addUser("ana@example.test", "/Finance", false)
	f.addUser("ben@example.test", "/Sales", false)
	f.addUser("eve@example.test", "/Finance", true)
	f.groups["finance@example.test"] = []dirMember{{Email: "ana@example.test", Type: "USER"}, {Email: "leads@example.test", Type: "GROUP"}}
	f.groups["leads@example.test"] = []dirMember{{Email: "ben@example.test", Type: "USER"}, {Email: "partner@other.test", Type: "USER"}}
	f.drives = []sharedDrive{{ID: "drv1", Name: "Finance"}}
	f.members["drv1"] = []permission{grantee("group", "finance@example.test", "writer")}
	inherited := grantee("group", "finance@example.test", "writer")
	_ = json.Unmarshal([]byte(`{"permissionDetails":[{"permissionType":"member","inherited":true,"inheritedFrom":"drv1","role":"writer"}]}`), &inherited)
	guest := grantee("user", "partner@other.test", "reader")
	_ = json.Unmarshal([]byte(`{"permissionDetails":[{"permissionType":"file","inherited":false,"role":"reader"}]}`), &guest)
	f.addFile(gFile{id: "s1", name: "ledger.txt", drive: "drv1", parent: "drv1", content: "ledger", perms: []permission{inherited, guest}})
	f.addFile(gFile{id: "d1", name: "plans", mime: mimeFolder, owner: "ana@example.test"})
	f.addFile(gFile{id: "f1", name: "budget.txt", owner: "ana@example.test", parent: "d1", content: "0123456789", labels: []string{"lbl-conf"},
		perms: []permission{grantee("user", "ben@example.test", "writer"), grantee("anyone", "", "reader"), grantee("domain", "example.test", "commenter"), grantee("group", "vendors@other.test", "reader")}})
	f.addFile(gFile{id: "f2", name: "memo", mime: "application/vnd.google-apps.document", owner: "ana@example.test", content: "memo text"})
	f.addFile(gFile{id: "f3", name: "link to budget", mime: mimeShortcut, owner: "ben@example.test", target: "f1"})
	f.addFile(gFile{id: "f4", name: "locked.pdf", owner: "ben@example.test", content: "x", blocked: true})
	f.addFile(gFile{id: "f5", name: "huge", mime: "application/vnd.google-apps.document", owner: "ben@example.test", huge: true})
	f.addFile(gFile{id: "f9", name: "private-of-eve.txt", owner: "eve@example.test", content: "eve"})
	f.mail["ana@example.test"] = []*gMail{{id: "m1", subject: "Salary run", from: "hr@example.test", body: "salary table", labels: []string{"INBOX"}}}
	f.historyN["ana@example.test"] = 10
	f.mail["eve@example.test"] = []*gMail{{id: "m9", subject: "eve", from: "x@example.test", body: "secret of eve"}}
	return f
}

func discover(t *testing.T, s connector.Session, scope connector.Scope) ([]connector.Object, []string) {
	t.Helper()
	var objs []connector.Object
	var cps []string
	if err := s.Discover(context.Background(), scope, "", func(o connector.Object) error { objs = append(objs, o); return nil }, func(c string) error { cps = append(cps, c); return nil }); err != nil {
		t.Fatal(err)
	}
	return objs, cps
}

func byName(objs []connector.Object) map[string]connector.Object {
	out := map[string]connector.Object{}
	for _, o := range objs {
		out[o.Name] = o
	}
	return out
}
