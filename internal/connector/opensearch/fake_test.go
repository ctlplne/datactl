package opensearch

// A stand-in for a cluster of either product, written from the vendor pages that
// doc.go names. It is strict: it knows only the requests on those pages, checks
// the sign-in of every one and fails the test for anything else.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

type m = map[string]any

type fakeIndex struct {
	name    string
	mapping m
	docs    []fakeDoc
	closed  bool
}

type fakeDoc struct {
	id     string
	source m
}

type fakeCluster struct {
	t  testing.TB
	mu sync.Mutex

	elastic  bool
	secured  bool
	anonRole []string // roles of a request without a credential; nil refuses it
	proxy    bool     // something in front refuses requests without a credential
	drop     bool     // writes are answered and not kept

	indices []*fakeIndex
	streams map[string][]string // data stream to backing indices
	aliases map[string]map[string]m
	repos   m

	docs      map[string]m // security documents by kind, then name
	passwords map[string]string
	audit     []m

	denied   map[string]bool // "METHOD path" that is refused
	requests []string
	pits     map[string]string
	nextPIT  int
	// before runs before a request is answered.
	before func(request string)
}

func newFake(t testing.TB, elastic bool) *fakeCluster {
	return &fakeCluster{t: t, elastic: elastic, secured: true, streams: map[string][]string{}, aliases: map[string]map[string]m{}, repos: m{},
		docs: map[string]m{}, passwords: map[string]string{"datactl_scan": "scan-pw", "datactl_change": "change-pw"}, denied: map[string]bool{}, pits: map[string]string{}}
}

func (f *fakeCluster) doc(kind, name string, v any) {
	if f.docs[kind] == nil {
		f.docs[kind] = m{}
	}
	// Through JSON, so that what is stored is what a server would return.
	b, err := json.Marshal(v)
	if err != nil {
		f.t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		f.t.Fatal(err)
	}
	f.docs[kind][name] = out
}

func (f *fakeCluster) index(name string) *fakeIndex {
	for _, i := range f.indices {
		if i.name == name {
			return i
		}
	}
	return nil
}

// resolve turns a name of an index, stream or alias, or a pattern, into the
// indices that a search reads.
func (f *fakeCluster) resolve(name string) []*fakeIndex {
	var out []*fakeIndex
	if b, ok := f.streams[name]; ok {
		for _, x := range b {
			out = append(out, f.index(x))
		}
		return out
	}
	for _, i := range f.indices {
		if glob(name, i.name) || f.aliases[i.name][name] != nil {
			out = append(out, i)
		}
	}
	return out
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, kind string) {
	w.WriteHeader(code)
	// Real answers quote the request; datactl must not pass that on.
	reply(w, m{"error": m{"type": kind, "reason": "secret-canary in the reason"}, "status": code})
}

func (f *fakeCluster) who(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	switch {
	case h == "":
		return "", false
	case h == "ApiKey the-key":
		return "key", true
	case strings.HasPrefix(h, "AWS4-HMAC-SHA256 Credential=AKIDTEST/"):
		if !strings.Contains(h, "/eu-west-1/es/aws4_request") || r.Header.Get("X-Amz-Date") == "" || r.Header.Get("X-Amz-Content-Sha256") == "" {
			return "", false
		}
		return "iam", true
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(h, "Basic "))
	user, pw, _ := strings.Cut(string(raw), ":")
	if err != nil || f.passwords[user] == "" || f.passwords[user] != pw {
		return "", false
	}
	return user, true
}

func (f *fakeCluster) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := r.URL.Path
	request := r.Method + " " + path
	f.requests = append(f.requests, request)
	if f.before != nil {
		f.before(request)
	}
	user, signed := f.who(r)
	if !signed && r.Header.Get("Authorization") != "" {
		fail(w, 401, "security_exception")
		return
	}
	if !signed && (f.proxy || f.secured && f.anonRole == nil) {
		fail(w, 401, "security_exception")
		return
	}
	if f.denied[request] && signed {
		fail(w, 403, "security_exception")
		return
	}
	var body m
	raw, _ := io.ReadAll(r.Body)
	var ops []m
	if len(raw) > 0 {
		if raw[0] == '[' {
			if err := json.Unmarshal(raw, &ops); err != nil {
				f.t.Errorf("%s: %v", request, err)
			}
		} else if err := json.Unmarshal(raw, &body); err != nil {
			f.t.Errorf("%s: %v", request, err)
		}
	}
	seg := strings.Split(strings.Trim(path, "/"), "/")
	osAPI := !f.elastic && f.secured && strings.HasPrefix(path, "/_plugins/_security/")
	esAPI := f.elastic && f.secured && strings.HasPrefix(path, "/_security/")
	switch {
	case request == "GET /":
		v := m{"number": "2.19.1", "distribution": "opensearch"}
		tag := "The OpenSearch Project: https://opensearch.org/"
		if f.elastic {
			v, tag = m{"number": "9.1.0", "build_flavor": "default"}, "You Know, for Search"
		}
		reply(w, m{"name": "node-1", "cluster_name": "shop", "cluster_uuid": "Uu1", "version": v, "tagline": tag})
	case request == "GET /_cat/indices":
		var rows []m
		for _, i := range f.indices {
			status := "open"
			if i.closed {
				status = "close"
			}
			rows = append(rows, m{"health": "green", "status": status, "index": i.name, "uuid": "u-" + i.name, "docs.count": strconv.Itoa(len(i.docs)), "store.size": strconv.Itoa(100 * len(i.docs))})
		}
		reply(w, rows)
	case request == "GET /_data_stream":
		list := []m{}
		for _, n := range sortedKeys(f.streams) {
			var b []m
			for _, x := range f.streams[n] {
				b = append(b, m{"index_name": x})
			}
			list = append(list, m{"name": n, "indices": b})
		}
		reply(w, m{"data_streams": list})
	case request == "GET /_alias":
		out := m{}
		for _, i := range f.indices {
			a := f.aliases[i.name]
			if a == nil {
				a = map[string]m{}
			}
			out[i.name] = m{"aliases": a}
		}
		reply(w, out)
	case r.Method == http.MethodGet && len(seg) == 2 && seg[1] == "_mapping":
		out := m{}
		for _, i := range f.resolve(seg[0]) {
			out[i.name] = m{"mappings": i.mapping}
		}
		if len(out) == 0 {
			fail(w, 404, "index_not_found_exception")
			return
		}
		reply(w, out)
	case request == "GET /_snapshot":
		reply(w, f.repos)
	case request == "GET /_xpack" && f.elastic:
		reply(w, m{"features": m{"security": m{"available": true, "enabled": f.secured}}})
	case r.Method == http.MethodPost && !f.elastic && len(seg) == 3 && seg[1] == "_search" && seg[2] == "point_in_time",
		r.Method == http.MethodPost && f.elastic && len(seg) == 2 && seg[1] == "_pit":
		if r.URL.Query().Get("keep_alive") == "" {
			fail(w, 400, "illegal_argument_exception")
			return
		}
		f.nextPIT++
		id := "pit" + strconv.Itoa(f.nextPIT)
		f.pits[id] = seg[0]
		if f.elastic {
			reply(w, m{"id": id})
		} else {
			reply(w, m{"pit_id": id, "creation_time": 1})
		}
	case request == "DELETE /_search/point_in_time" && !f.elastic:
		for _, id := range body["pit_id"].([]any) {
			delete(f.pits, id.(string))
		}
		reply(w, m{"pits": []any{}})
	case request == "DELETE /_pit" && f.elastic:
		delete(f.pits, body["id"].(string))
		reply(w, m{"succeeded": true})
	case r.Method == http.MethodPost && seg[len(seg)-1] == "_search":
		f.search(w, seg, body)
	case request == "GET /_plugins/_security/authinfo" && !f.elastic:
		if !f.secured {
			fail(w, 400, "")
			return
		}
		name, roles := user, f.rolesOf(user)
		if !signed {
			name, roles = "opendistro_security_anonymous", f.anonRole
		}
		reply(w, m{"user_name": name, "roles": roles, "backend_roles": []any{}})
	case request == "GET /_security/_authenticate" && esAPI:
		name, roles := user, f.rolesOf(user)
		if !signed {
			name, roles = "_es_anonymous_user", f.anonRole
		}
		reply(w, m{"username": name, "roles": roles})
	case r.Method == http.MethodGet && osAPI && len(seg) == 4 && seg[3] == "securityconfig":
		reply(w, m{"config": m{"dynamic": m{"authc": m{"basic_internal_auth_domain": m{"http_enabled": true, "authentication_backend": m{"type": "intern"}}}, "authz": m{}}}})
	case r.Method == http.MethodGet && osAPI && len(seg) == 4 && slices.Contains([]string{"internalusers", "roles", "rolesmapping", "actiongroups"}, seg[3]):
		reply(w, orEmpty(f.docs[seg[3]]))
	case osAPI && len(seg) == 5 && seg[3] == "rolesmapping" && (r.Method == http.MethodGet || r.Method == http.MethodPatch):
		doc, ok := f.docs["rolesmapping"][seg[4]].(m)
		if !ok {
			fail(w, 404, "")
			return
		}
		if r.Method == http.MethodPatch {
			if user != "datactl_change" {
				f.t.Errorf("%s by %s", request, user)
			}
			if f.drop {
				ops = nil
			}
			for _, op := range ops {
				field := strings.TrimPrefix(op["path"].(string), "/")
				if op["op"] != "replace" && op["op"] != "add" {
					f.t.Error("unsupported patch operation")
					fail(w, 400, "")
					return
				}
				if _, ok := doc[field]; !ok && op["op"] == "replace" {
					fail(w, 400, "")
					return
				}
				// The security plugin can omit an empty list from its document.
				if values, ok := op["value"].([]any); ok && len(values) == 0 {
					delete(doc, field)
				} else {
					doc[field] = op["value"]
				}
			}
			reply(w, m{"status": "OK"})
			return
		}
		reply(w, m{seg[4]: doc})
	case request == "GET /_security/user" && esAPI:
		reply(w, orEmpty(f.docs["user"]))
	case request == "GET /_security/role" && esAPI:
		reply(w, orEmpty(f.docs["role"]))
	case request == "GET /_security/role_mapping" && esAPI:
		reply(w, orEmpty(f.docs["role_mapping"]))
	case request == "GET /_security/api_key" && esAPI:
		if r.URL.Query().Get("with_limited_by") != "true" {
			f.t.Error("API keys asked without their limits")
		}
		keys := []any{}
		for _, n := range sortedKeys(f.docs["api_key"]) {
			keys = append(keys, f.docs["api_key"][n])
		}
		reply(w, m{"api_keys": keys})
	case esAPI && len(seg) == 3 && seg[1] == "role" && (r.Method == http.MethodGet || r.Method == http.MethodPut):
		if r.Method == http.MethodPut {
			if user != "datactl_change" {
				f.t.Errorf("%s by %s", request, user)
			}
			if body["transient_metadata"] != nil {
				fail(w, 400, "illegal_argument_exception")
				return
			}
			f.docs["role"][seg[2]] = body
			reply(w, m{"role": m{"created": false}})
			return
		}
		doc, ok := f.docs["role"][seg[2]]
		if !ok {
			fail(w, 404, "")
			return
		}
		reply(w, m{seg[2]: doc})
	case request == "POST /_security/user/_has_privileges" && esAPI:
		out := m{"cluster": m{}, "index": m{"*": m{}}}
		for _, p := range body["cluster"].([]any) {
			out["cluster"].(m)[p.(string)] = f.docs["has"]["cluster:"+p.(string)] == true
		}
		for _, p := range body["index"].([]any)[0].(m)["privileges"].([]any) {
			out["index"].(m)["*"].(m)[p.(string)] = f.docs["has"]["index:"+p.(string)] == true
		}
		reply(w, out)
	default:
		if !strings.Contains(path, "_security") {
			f.t.Errorf("a request that no page documents: %s", request)
		}
		fail(w, 400, "illegal_argument_exception")
	}
}

func orEmpty(v m) m {
	if v == nil {
		return m{}
	}
	return v
}

func (f *fakeCluster) rolesOf(user string) []string {
	if u, ok := f.docs["internalusers"][user].(m); ok {
		return strs(u["opendistro_security_roles"])
	}
	if u, ok := f.docs["user"][user].(m); ok {
		return strs(u["roles"])
	}
	return nil
}

func (f *fakeCluster) search(w http.ResponseWriter, seg []string, body m) {
	name := ""
	if len(seg) == 2 {
		name = seg[0]
	}
	pit, _ := body["pit"].(m)
	if pit != nil {
		if name != "" {
			fail(w, 400, "action_request_validation_exception") // no index with a point in time
			return
		}
		var ok bool
		if name, ok = f.pits[pit["id"].(string)]; !ok {
			fail(w, 404, "search_context_missing_exception")
			return
		}
	}
	size := int(body["size"].(float64))
	if size > maxSample {
		fail(w, 400, "illegal_argument_exception")
		return
	}
	type row struct {
		index string
		n     int
		id    string
		src   m
	}
	var rows []row
	if strings.HasPrefix(name, "security-auditlog") {
		for n, e := range f.audit {
			rows = append(rows, row{"security-auditlog-2026.12.26", n, "a" + strconv.Itoa(n), e})
		}
	} else {
		found := f.resolve(name)
		if len(found) == 0 {
			fail(w, 404, "index_not_found_exception")
			return
		}
		n := 0
		for _, i := range found {
			for _, d := range i.docs {
				rows = append(rows, row{i.name, n, d.id, d.source})
				n++
			}
		}
	}
	if q, ok := body["query"].(m); ok {
		if ids, ok := q["ids"].(m); ok {
			want := strs(ids["values"])
			rows = slices.DeleteFunc(rows, func(r row) bool { return !slices.Contains(want, r.id) })
		}
		if fs, ok := q["function_score"].(m); ok {
			rs := fs["random_score"].(m)
			if rs["field"] != "_seq_no" || rs["seed"] == nil {
				f.t.Errorf("an unstable random sample: %v", rs)
			}
			// Any fixed order that depends on the seed.
			seed := int(rs["seed"].(float64))
			slices.SortStableFunc(rows, func(a, b row) int { return (a.n*7+seed)%11 - (b.n*7+seed)%11 })
		}
	}
	if after, ok := body["search_after"].([]any); ok {
		from := int(after[0].(float64))
		rows = slices.DeleteFunc(rows, func(r row) bool { return r.n <= from })
	}
	rows = rows[:min(len(rows), size)]
	hits := []m{}
	for _, r := range rows {
		src := r.src
		switch s := body["_source"].(type) {
		case bool:
			if !s {
				src = nil
			}
		case m:
			keep := strs(s["includes"])
			flat := map[string]any{}
			flatten("", src, flat, 0)
			src = m{}
			for k, v := range flat {
				if slices.ContainsFunc(keep, func(p string) bool { return k == p || strings.HasPrefix(k, p+".") }) {
					src[k] = v
				}
			}
		}
		hits = append(hits, m{"_index": r.index, "_id": r.id, "_source": src, "sort": []any{r.n}})
	}
	out := m{"hits": m{"hits": hits}}
	if pit != nil {
		out["pit_id"] = pit["id"]
	}
	reply(w, out)
}

// config starts the stand-in behind TLS and returns what an operator would
// configure for it.
func (f *fakeCluster) config(extra map[string]string) connector.Config {
	srv := httptest.NewTLSServer(f)
	f.t.Cleanup(srv.Close)
	dir := f.t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		f.t.Fatal(err)
	}
	addr := srv.Listener.Addr().(*net.TCPAddr)
	settings := map[string]string{"hosts": addr.String(), "tls_ca": ca, "user": "datactl_scan", "change_user": "datactl_change"}
	for k, v := range extra {
		settings[k] = v
	}
	secrets := map[string]string{"password": "scan-pw", "change_password": "change-pw", "api_key": "the-key", "secret_access_key": "k"}
	return connector.Config{Settings: settings, Net: netx.NewPolicy(netx.Rule{Host: "127.0.0.1", Port: addr.Port, Purpose: "stand-in"}),
		Secrets:  func(_ context.Context, k string) (string, error) { return secrets[k], nil },
		ReadFile: func(_ context.Context, p string) ([]byte, error) { return os.ReadFile(p) },
		Budget:   connector.Budget{RequestsPerSecond: 10000}}
}
