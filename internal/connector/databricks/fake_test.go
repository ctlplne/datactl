package databricks

// A stand-in for a workspace, written from the pages that doc.go lists. It is
// strict: a path, query parameter, body field or statement that it does not
// know is a failure of the test.

import (
	"context"
	"encoding/json"
	"io"
	"maps"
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
	"github.com/ctlplne/datactl/internal/netx"
)

const (
	scanApp, scanSecret     = "scan-app", "secret-of-the-scanner"
	changeApp, changeSecret = "change-app", "secret-of-the-changer"
	hostName                = "dbc-1.cloud.databricks.com"
)

type obj = map[string]any

type fake struct {
	t   *testing.T
	srv *httptest.Server
	mu  sync.Mutex

	owner                              string // of the metastore
	catalogs                           []obj
	schemas                            map[string][]obj // by catalog
	tables, volumes, functions, models map[string][]obj // by catalog.schema
	locations, credentials, recipients []obj
	shares                             map[string][]obj               // objects of a share
	sharedWith                         map[string][]string            // recipients of a share
	grants                             map[string]map[string][]string // type/full -> principal -> privileges
	policies                           map[string][]obj               // type/full
	users, principals, groups          []obj
	rows                               map[string][][]*string // by quoted name
	files                              map[string]string
	modified                           map[string]int64
	history                            [][]*string
	denied                             []string // substrings of the path that are refused

	stray      []obj // further entries of every directory
	stuck      bool  // listings give the same token for ever
	pageSize   int
	requests   []string
	statements []string
	problems   []string
}

func newFake(t *testing.T) *fake {
	t.Helper()
	f := &fake{t: t, schemas: map[string][]obj{}, tables: map[string][]obj{}, volumes: map[string][]obj{}, functions: map[string][]obj{}, models: map[string][]obj{},
		shares: map[string][]obj{}, sharedWith: map[string][]string{}, grants: map[string]map[string][]string{}, policies: map[string][]obj{},
		rows: map[string][][]*string{}, files: map[string]string{}, modified: map[string]int64{}, pageSize: 1000}
	f.srv = httptest.NewServer(f)
	u, _ := url.Parse(f.srv.URL)
	testAPI = u
	t.Cleanup(func() {
		testAPI = nil
		f.srv.Close()
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.problems) > 0 {
			t.Errorf("the stand-in was sent what it does not allow:\n%s", strings.Join(f.problems, "\n"))
		}
	})
	return f
}

func (f *fake) settings(extra map[string]string) map[string]string {
	set := map[string]string{"workspace_url": "https://" + hostName, "client_id": scanApp, "warehouse_id": "wh1", "change_client_id": changeApp}
	maps.Copy(set, extra)
	return set
}

func secrets() map[string]string {
	return map[string]string{"client_secret": scanSecret, "change_client_secret": changeSecret, "token": "dapi" + "-invented-token"}
}

func (f *fake) config(extra map[string]string) connector.Config {
	u, _ := url.Parse(f.srv.URL)
	port, _ := strconv.Atoi(u.Port())
	return connector.Config{SourceID: "src_test", Settings: f.settings(extra), Net: netx.NewPolicy(netx.Rule{Host: u.Hostname(), Port: port, Purpose: "test"}),
		Budget:  connector.Budget{RequestsPerSecond: 100000},
		Secrets: func(_ context.Context, k string) (string, error) { return secrets()[k], nil }}
}

func (f *fake) session(extra map[string]string) *session {
	f.t.Helper()
	s, err := New().Open(context.Background(), f.config(extra))
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = s.Close() })
	return s.(*session)
}

func (f *fake) grant(securable, principal string, privileges ...string) {
	if f.grants[securable] == nil {
		f.grants[securable] = map[string][]string{}
	}
	f.grants[securable][principal] = append(f.grants[securable][principal], privileges...)
}

func answer(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func refuse(w http.ResponseWriter, status int, code string) {
	answer(w, status, obj{"error_code": code, "message": "secret-name-in-message"})
}

// page sends one page of a listing. The token is the number of the next item,
// and the first page of a long listing is empty, which the API allows.
func (f *fake) page(w http.ResponseWriter, r *http.Request, field string, items []obj) {
	q := r.URL.Query()
	if f.stuck {
		answer(w, 200, obj{field: []obj{}, "next_page_token": "1"})
		return
	}
	from, _ := strconv.Atoi(q.Get("page_token"))
	if q.Get("page_token") == "" && len(items) > f.pageSize {
		answer(w, 200, obj{field: []obj{}, "next_page_token": "0"})
		return
	}
	to := min(len(items), from+f.pageSize)
	out := obj{field: items[from:to]}
	if to < len(items) {
		out["next_page_token"] = strconv.Itoa(to)
	}
	answer(w, 200, out)
}

func (f *fake) allow(r *http.Request, params ...string) {
	for k := range r.URL.Query() {
		if !slices.Contains(params, k) {
			f.problems = append(f.problems, "parameter "+k+" of "+r.URL.Path)
		}
	}
}

func assignments(m map[string][]string, only string) []obj {
	out := []obj{}
	for _, p := range slices.Sorted(maps.Keys(m)) {
		if len(m[p]) > 0 && (only == "" || only == p) {
			out = append(out, obj{"principal": p, "privileges": m[p]})
		}
	}
	return out
}

// effective is what a principal holds on an object directly and through what
// is above it.
func (f *fake) effective(kind, full, principal string) []obj {
	var privileges []obj
	add := func(securable, fromType, from string) {
		for _, p := range f.grants[securable][principal] {
			x := obj{"privilege": p}
			if fromType != "" {
				x["inherited_from_type"], x["inherited_from_name"] = fromType, from
			}
			privileges = append(privileges, x)
		}
	}
	add(kind+"/"+full, "", "")
	parts := strings.Split(full, ".")
	if kind != "metastore" && kind != "catalog" {
		add("catalog/"+parts[0], "CATALOG", parts[0])
	}
	if len(parts) == 3 {
		add("schema/"+parts[0]+"."+parts[1], "SCHEMA", parts[0]+"."+parts[1])
	}
	if len(privileges) == 0 {
		return []obj{}
	}
	return []obj{{"principal": principal, "privileges": privileges}}
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	path := r.URL.EscapedPath()
	f.requests = append(f.requests, r.Method+" "+path)
	if path == "/oidc/v1/token" {
		id, secret, _ := r.BasicAuth()
		form, _ := url.ParseQuery(string(body))
		if r.Method != http.MethodPost || form.Get("grant_type") != "client_credentials" || form.Get("scope") == "" || len(form) != 2 {
			f.problems = append(f.problems, "token request "+string(body))
		}
		if secrets()[map[string]string{scanApp: "client_secret", changeApp: "change_client_secret"}[id]] != secret {
			refuse(w, 401, "invalid_client")
			return
		}
		answer(w, 200, obj{"access_token": "token-of-" + id, "token_type": "Bearer", "expires_in": 3600})
		return
	}
	who, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer token-of-")
	if !ok && r.Header.Get("Authorization") == "Bearer "+secrets()["token"] {
		who, ok = scanApp, true
	}
	if !ok {
		refuse(w, 401, "UNAUTHENTICATED")
		return
	}
	for _, d := range f.denied {
		if strings.Contains(r.Method+" "+path, d) {
			refuse(w, 403, "PERMISSION_DENIED")
			return
		}
	}
	q := r.URL.Query()
	if file, ok := strings.CutPrefix(path, "/api/2.0/fs/files"); ok && r.Method == http.MethodGet {
		f.allow(r)
		p, _ := url.PathUnescape(file)
		content, found := f.files[p]
		if !found {
			refuse(w, 404, "NOT_FOUND")
			return
		}
		if h := r.Header.Get("If-Unmodified-Since"); h != "" {
			since, err := http.ParseTime(h)
			if err != nil {
				f.problems = append(f.problems, "time "+h)
			}
			if time.UnixMilli(f.modified[p]).Truncate(time.Second).After(since) {
				refuse(w, 412, "FAILED_PRECONDITION")
				return
			}
		}
		if h := r.Header.Get("Range"); h != "" {
			m := regexp.MustCompile(`^bytes=0-(\d+)$`).FindStringSubmatch(h)
			if m == nil {
				f.problems = append(f.problems, "range "+h)
			} else if n, _ := strconv.Atoi(m[1]); n+1 < len(content) {
				w.WriteHeader(http.StatusPartialContent)
				_, _ = io.WriteString(w, content[:n+1])
				return
			}
		}
		_, _ = io.WriteString(w, content)
		return
	}
	if dir, ok := strings.CutPrefix(path, "/api/2.0/fs/directories"); ok && r.Method == http.MethodGet {
		f.allow(r, "page_token")
		d, _ := url.PathUnescape(dir)
		seen := map[string]obj{}
		for _, p := range slices.Sorted(maps.Keys(f.files)) {
			rest, under := strings.CutPrefix(p, d+"/")
			if !under {
				continue
			}
			if name, _, deeper := strings.Cut(rest, "/"); deeper {
				seen[name] = obj{"name": name, "path": d + "/" + name + "/", "is_directory": true}
			} else {
				seen[name] = obj{"name": name, "path": p, "is_directory": false, "file_size": len(f.files[p]), "last_modified": f.modified[p]}
			}
		}
		var items []obj
		for _, n := range slices.Sorted(maps.Keys(seen)) {
			items = append(items, seen[n])
		}
		f.page(w, r, "contents", append(items, f.stray...))
		return
	}
	if rest, ok := strings.CutPrefix(path, "/api/2.0/preview/scim/v2/"); ok && r.Method == http.MethodGet {
		if rest == "Me" {
			f.allow(r)
			var groups []obj
			for _, g := range f.groups {
				for _, m := range g["members"].([]obj) {
					if m["value"] == "id-"+who {
						groups = append(groups, obj{"display": g["displayName"]})
					}
				}
			}
			answer(w, 200, obj{"userName": who, "groups": groups})
			return
		}
		f.allow(r, "startIndex", "count")
		l := map[string][]obj{"Users": f.users, "ServicePrincipals": f.principals, "Groups": f.groups}[rest]
		start, _ := strconv.Atoi(q.Get("startIndex"))
		from := max(0, start-1)
		answer(w, 200, obj{"totalResults": len(l), "Resources": l[min(from, len(l)):min(from+min(f.pageSize, 100), len(l))]})
		return
	}
	if rest, ok := strings.CutPrefix(path, "/api/2.0/sql/statements"); ok {
		f.statement(w, r, rest, body)
		return
	}
	rest, ok := strings.CutPrefix(path, "/api/2.1/unity-catalog/")
	if !ok {
		f.problems = append(f.problems, r.Method+" "+path)
		refuse(w, 404, "ENDPOINT_NOT_FOUND")
		return
	}
	parts := strings.Split(rest, "/")
	for i := range parts {
		parts[i], _ = url.PathUnescape(parts[i])
	}
	in := q.Get("catalog_name") + "." + q.Get("schema_name")
	switch {
	case r.Method == http.MethodPatch && (parts[0] == "permissions" && len(parts) == 3 || parts[0] == "shares" && len(parts) == 3 && parts[2] == "permissions"):
		f.patch(w, r, who, parts, body)
	case r.Method != http.MethodGet:
		f.problems = append(f.problems, r.Method+" "+path)
		refuse(w, 400, "BAD_REQUEST")
	case rest == "metastore_summary":
		f.allow(r)
		answer(w, 200, obj{"metastore_id": "m1", "name": "main metastore", "owner": f.owner, "cloud": "aws", "region": "eu-central-1"})
	case rest == "catalogs":
		f.allow(r, "max_results", "page_token", "include_browse")
		f.page(w, r, "catalogs", f.catalogs)
	case rest == "schemas":
		f.allow(r, "max_results", "page_token", "include_browse", "catalog_name")
		f.page(w, r, "schemas", f.schemas[q.Get("catalog_name")])
	case rest == "tables" || rest == "volumes" || rest == "functions" || rest == "models":
		f.allow(r, "max_results", "page_token", "include_browse", "catalog_name", "schema_name")
		field := rest
		if rest == "models" {
			field = "registered_models"
		}
		f.page(w, r, field, map[string]map[string][]obj{"tables": f.tables, "volumes": f.volumes, "functions": f.functions, "models": f.models}[rest][in])
	case parts[0] == "tables" && len(parts) == 2:
		f.allow(r)
		n := strings.SplitN(parts[1], ".", 3)
		for _, t := range f.tables[n[0]+"."+n[1]] {
			if t["name"] == n[2] {
				answer(w, 200, t)
				return
			}
		}
		refuse(w, 404, "TABLE_DOES_NOT_EXIST")
	case rest == "external-locations":
		f.allow(r, "max_results", "page_token", "include_browse")
		f.page(w, r, "external_locations", f.locations)
	case rest == "storage-credentials":
		f.allow(r, "max_results", "page_token")
		f.page(w, r, "storage_credentials", f.credentials)
	case rest == "recipients":
		f.allow(r, "max_results", "page_token")
		f.page(w, r, "recipients", f.recipients)
	case rest == "shares":
		f.allow(r, "max_results", "page_token")
		var l []obj
		for _, n := range slices.Sorted(maps.Keys(f.shares)) {
			l = append(l, obj{"name": n, "owner": f.owner})
		}
		f.page(w, r, "shares", l)
	case parts[0] == "shares" && len(parts) == 2:
		f.allow(r, "include_shared_data")
		answer(w, 200, obj{"name": parts[1], "objects": f.shares[parts[1]]})
	case parts[0] == "shares" && len(parts) == 3 && parts[2] == "permissions":
		f.allow(r, "max_results", "page_token")
		var l []obj
		for _, p := range f.sharedWith[parts[1]] {
			l = append(l, obj{"principal": p, "privileges": []string{"SELECT"}})
		}
		f.page(w, r, "privilege_assignments", l)
	case parts[0] == "permissions" && len(parts) == 3:
		f.allow(r, "max_results", "page_token", "principal")
		f.page(w, r, "privilege_assignments", assignments(f.grants[parts[1]+"/"+parts[2]], q.Get("principal")))
	case parts[0] == "effective-permissions" && len(parts) == 3:
		f.allow(r, "max_results", "page_token", "principal")
		f.page(w, r, "privilege_assignments", f.effective(parts[1], parts[2], q.Get("principal")))
	case parts[0] == "policies" && len(parts) == 3:
		f.allow(r, "max_results", "page_token", "include_inherited")
		n := strings.Split(parts[2], ".")
		l := append([]obj{}, f.policies["catalog/"+n[0]]...)
		if len(n) > 1 {
			l = append(l, f.policies["schema/"+n[0]+"."+n[1]]...)
		}
		if len(n) > 2 {
			l = append(l, f.policies["table/"+parts[2]]...)
		}
		f.page(w, r, "policies", l)
	default:
		f.problems = append(f.problems, r.Method+" "+path)
		refuse(w, 404, "ENDPOINT_NOT_FOUND")
	}
}

func (f *fake) patch(w http.ResponseWriter, r *http.Request, who string, parts []string, body []byte) {
	f.allow(r)
	var in struct {
		Changes []struct {
			Principal string   `json:"principal"`
			Add       []string `json:"add"`
			Remove    []string `json:"remove"`
		} `json:"changes"`
	}
	d := json.NewDecoder(strings.NewReader(string(body)))
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil || len(in.Changes) != 1 {
		f.problems = append(f.problems, "change "+string(body))
	}
	if who != changeApp {
		f.problems = append(f.problems, "a change by "+who)
	}
	for _, c := range in.Changes {
		if parts[0] == "shares" {
			f.sharedWith[parts[1]] = slices.DeleteFunc(f.sharedWith[parts[1]], func(p string) bool { return len(c.Remove) > 0 && p == c.Principal })
			if len(c.Add) > 0 {
				f.sharedWith[parts[1]] = append(f.sharedWith[parts[1]], c.Principal)
			}
			continue
		}
		key := parts[1] + "/" + parts[2]
		for _, p := range c.Add {
			f.grant(key, c.Principal, p)
		}
		if f.grants[key] != nil {
			f.grants[key][c.Principal] = slices.DeleteFunc(f.grants[key][c.Principal], func(p string) bool { return slices.Contains(c.Remove, p) })
		}
	}
	answer(w, 200, obj{"privilege_assignments": []obj{}})
}

var (
	sampleSQL = regexp.MustCompile("^SELECT (.+) FROM ((?:`(?:[^`]|``)*`\\.){2}`(?:[^`]|``)*`) LIMIT (\\d+)$")
	exprRE    = regexp.MustCompile("(?:(?:to_json|left)\\()?(`(?:[^`]|``)*`)(?:(?:, 65536)?\\) AS `(?:[^`]|``)*`)?(?:, |$)")
)

func (f *fake) statement(w http.ResponseWriter, r *http.Request, rest string, body []byte) {
	var in struct {
		Statement string  `json:"statement"`
		Warehouse string  `json:"warehouse_id"`
		Wait      string  `json:"wait_timeout"`
		OnWait    string  `json:"on_wait_timeout"`
		Format    string  `json:"format"`
		Disposed  string  `json:"disposition"`
		Params    []param `json:"parameters"`
		Rows      int64   `json:"row_limit"`
		Bytes     int64   `json:"byte_limit"`
	}
	d := json.NewDecoder(strings.NewReader(string(body)))
	d.DisallowUnknownFields()
	if r.Method != http.MethodPost || rest != "" || d.Decode(&in) != nil || in.Warehouse != "wh1" || in.Wait != "30s" {
		f.problems = append(f.problems, r.Method+" statements"+rest+" "+string(body))
		refuse(w, 400, "BAD_REQUEST")
		return
	}
	f.statements = append(f.statements, in.Statement)
	var rows [][]*string
	table, isProbe := strings.CutPrefix(in.Statement, "SELECT 1 FROM ")
	switch {
	case isProbe && strings.HasSuffix(table, " LIMIT 1"):
		rows = [][]*string{{ptr("1")}}
	case in.Statement == qActivity:
		if len(in.Params) != 2 || in.Params[0].Name != "from" || in.Params[1].Name != "to" || in.Params[0].Type != "TIMESTAMP" {
			f.problems = append(f.problems, "parameters "+string(body))
		}
		at := func(v string) int64 {
			t, _ := time.Parse("2006-01-02 15:04:05.000", v)
			return t.UnixMilli()
		}
		for _, row := range f.history {
			ms, _ := strconv.ParseInt(*row[0], 10, 64)
			if ms >= at(in.Params[0].Value) && ms < at(in.Params[1].Value) {
				rows = append(rows, row)
			}
		}
	default:
		m := sampleSQL.FindStringSubmatch(in.Statement)
		if m == nil || exprRE.ReplaceAllString(m[1], "") != "" || len(in.Params) != 0 {
			f.problems = append(f.problems, "statement "+in.Statement)
			refuse(w, 400, "BAD_REQUEST")
			return
		}
		data, found := f.rows[m[2]]
		if !found {
			answer(w, 200, obj{"statement_id": "s1", "status": obj{"state": "FAILED", "error": obj{"error_code": "NOT_FOUND", "sql_state": "42P01", "message": "secret-name-in-message"}}})
			return
		}
		n, _ := strconv.Atoi(m[3])
		// The stored rows hold one value for each column of the table; the
		// statement says which it wants.
		var want []int
		parts := strings.Split(strings.ReplaceAll(m[2], "``", "\x00"), "`")
		for _, t := range f.tables[parts[1]+"."+parts[3]] {
			if t["name"] != strings.ReplaceAll(parts[5], "\x00", "`") {
				continue
			}
			for _, e := range exprRE.FindAllStringSubmatch(m[1], -1) {
				name := strings.ReplaceAll(strings.Trim(e[1], "`"), "``", "`")
				for i, c := range t["columns"].([]obj) {
					if c["name"] == name {
						want = append(want, i)
					}
				}
			}
		}
		for _, row := range data[:min(n, len(data))] {
			var out []*string
			for _, i := range want {
				out = append(out, row[i])
			}
			rows = append(rows, out)
		}
	}
	answer(w, 200, obj{"statement_id": "s1", "status": obj{"state": "SUCCEEDED"}, "manifest": obj{"truncated": false}, "result": obj{"data_array": rows}})
}

func ptr(s string) *string { return &s }
