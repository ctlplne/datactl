package bigquery

// A stand-in for the BigQuery, Resource Manager, IAM, Analytics Hub and token
// APIs, written from the reference pages named in doc.go. It records every
// request and refuses what it does not know.

import (
	"context"
	gocrypto "crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"maps"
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

type obj = map[string]any

type fake struct {
	t   *testing.T
	srv *httptest.Server
	mu  sync.Mutex

	datasets map[string]obj            // id -> resource, with "access" and "etag"
	tables   map[string]map[string]obj // dataset -> table -> resource
	rows     map[string][]any          // dataset.table -> rows in f/v form
	policies map[string]obj            // "projects/p", "folders/1" or "dataset.table"
	parents  map[string]string
	rowPol   map[string][]string
	roles    map[string][]string
	listings []obj
	history  [][]string

	denied   map[string]bool // path suffixes that answer 403
	throttle int
	pageSize int
	lost     int // writes to apply and answer with a broken connection
	version  int
	scopes   map[string][]string // account -> scopes that tokens were asked for

	requests []string
	bodies   []obj
	problems []string
}

var keyOnce = sync.OnceValue(func() *rsa.PrivateKey { k, _ := rsa.GenerateKey(rand.Reader, 2048); return k })

const scanEmail = "datactl-scan@proj-one-12345.iam.gserviceaccount.com"
const changeEmail = "datactl-change@proj-one-12345.iam.gserviceaccount.com"

func keyFile(email string) string {
	der, _ := x509.MarshalPKCS8PrivateKey(keyOnce())
	b, _ := json.Marshal(obj{"type": "service_account", "client_email": email, "private_key_id": "k1",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))})
	return string(b)
}

func newFake(t *testing.T) *fake {
	t.Helper()
	f := &fake{t: t, datasets: map[string]obj{}, tables: map[string]map[string]obj{}, rows: map[string][]any{}, policies: map[string]obj{}, parents: map[string]string{},
		rowPol: map[string][]string{}, scopes: map[string][]string{}, roles: map[string][]string{}, denied: map[string]bool{}, pageSize: 1000}
	f.roles["roles/bigquery.dataViewer"] = []string{"bigquery.tables.getData", "bigquery.tables.list", "bigquery.datasets.get"}
	f.roles["roles/bigquery.dataEditor"] = []string{"bigquery.tables.getData", "bigquery.tables.updateData", "bigquery.tables.delete", "bigquery.tables.list"}
	f.roles["roles/bigquery.dataOwner"] = []string{"bigquery.tables.getData", "bigquery.tables.updateData", "bigquery.datasets.update", "bigquery.datasets.setIamPolicy", "bigquery.tables.list"}
	f.roles["roles/bigquery.metadataViewer"] = []string{"bigquery.tables.list", "bigquery.datasets.get"}
	f.roles["roles/bigquery.jobUser"] = []string{"bigquery.jobs.create"}
	f.roles["roles/viewer"] = []string{"bigquery.datasets.get"}
	f.roles["roles/owner"] = []string{"resourcemanager.projects.setIamPolicy"}
	f.srv = httptest.NewServer(f)
	u, _ := url.Parse(f.srv.URL)
	testBase = u
	retryBase = time.Millisecond
	t.Cleanup(func() {
		testBase = nil
		f.srv.Close()
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.problems) > 0 {
			t.Errorf("the stand-in was sent what it does not allow: %s", strings.Join(f.problems, "\n"))
		}
	})
	return f
}

func (f *fake) config(extra map[string]string) connector.Config {
	u, _ := url.Parse(f.srv.URL)
	port, _ := strconv.Atoi(u.Port())
	set := map[string]string{"project": "proj-one-12345", "credential_mode": ModeServiceAccountKey}
	maps.Copy(set, extra)
	secrets := map[string]string{"service_account_key": keyFile(scanEmail), "change_service_account_key": keyFile(changeEmail)}
	return connector.Config{SourceID: "src_test", Settings: set, Budget: connector.Budget{RequestsPerSecond: 5000},
		Net:     netx.NewPolicy(netx.Rule{Host: u.Hostname(), Port: port, Purpose: "test"}),
		Secrets: func(_ context.Context, k string) (string, error) { return secrets[k], nil }}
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

func (f *fake) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.requests)
}

func (f *fake) etag() string { f.version++; return "etag-" + strconv.Itoa(f.version) }

func write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func refuse(w http.ResponseWriter, status int, reason string) {
	write(w, status, obj{"error": obj{"code": status, "message": "Access Denied: secret-name-in-message", "errors": []any{obj{"reason": reason}}}})
}

func paged(w http.ResponseWriter, r *http.Request, key string, all []any, size int, extra obj) {
	start, _ := strconv.Atoi(r.URL.Query().Get("pageToken"))
	end := min(start+size, len(all))
	out := obj{key: all[min(start, len(all)):end]}
	maps.Copy(out, extra)
	if end < len(all) {
		name := "nextPageToken"
		if key == "rows" {
			name = "pageToken"
		}
		out[name] = strconv.Itoa(end)
	}
	write(w, 200, out)
}

func (f *fake) token(w http.ResponseWriter, body string) {
	form, _ := url.ParseQuery(body)
	parts := strings.Split(form.Get("assertion"), ".")
	if len(parts) != 3 {
		write(w, 400, obj{"error": "invalid_grant"})
		return
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	claims, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var c struct{ Iss, Scope string }
	_ = json.Unmarshal(claims, &c)
	if rsa.VerifyPKCS1v15(&keyOnce().PublicKey, gocrypto.SHA256, sum[:], sig) != nil {
		write(w, 400, obj{"error": "invalid_grant"})
		return
	}
	f.scopes[c.Iss] = append(f.scopes[c.Iss], c.Scope)
	write(w, 200, obj{"access_token": "at:" + c.Iss + "|" + c.Scope, "expires_in": 3600})
}

// scopeAllows is the list of authorization scopes of each method page.
func scopeAllows(scope string, r *http.Request) bool {
	const base = "https://www.googleapis.com/auth/"
	switch s := strings.TrimPrefix(scope, base); {
	case s == "cloud-platform":
		return true
	case strings.HasPrefix(r.URL.Path, "/v1/") && strings.Contains(r.URL.Path, "/dataExchanges"):
		return s == "bigquery"
	case strings.HasPrefix(r.URL.Path, "/v1/"):
		return s == "iam"
	case s == "cloud-platform.read-only":
		return r.Method != http.MethodPatch && !strings.HasSuffix(r.URL.Path, ":setIamPolicy")
	}
	return false
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, _ := io.ReadAll(r.Body)
	path := r.URL.Path
	if path == "/token" {
		f.token(w, string(raw))
		return
	}
	f.requests = append(f.requests, r.Method+" "+path+" "+r.URL.Query().Encode())
	switch {
	case path == "/v1/token": // the security token service
		form, _ := url.ParseQuery(string(raw))
		if form.Get("subject_token") != "platform-token" || form.Get("audience") == "" {
			write(w, 400, obj{"error": "invalid_grant"})
			return
		}
		write(w, 200, obj{"access_token": "at:federated", "expires_in": 3600})
		return
	case strings.HasSuffix(path, ":generateAccessToken"):
		if r.Header.Get("Authorization") != "Bearer at:federated" {
			refuse(w, 403, "accessDenied")
			return
		}
		write(w, 200, obj{"accessToken": "at:" + scanEmail, "expireTime": time.Now().Add(time.Hour).Format(time.RFC3339)})
		return
	case strings.HasPrefix(path, "/computeMetadata/"):
		if r.Header.Get("Metadata-Flavor") != "Google" {
			refuse(w, 403, "accessDenied")
		} else if strings.HasSuffix(path, "/email") {
			_, _ = io.WriteString(w, scanEmail)
		} else {
			write(w, 200, obj{"access_token": "at:" + scanEmail, "expires_in": 3600})
		}
		return
	}
	var body obj
	_ = json.Unmarshal(raw, &body)
	if body != nil {
		f.bodies = append(f.bodies, body)
	}
	who, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer at:")
	who, scope, _ := strings.Cut(who, "|")
	if scope != "" && !scopeAllows(scope, r) {
		refuse(w, 403, "insufficientScopes")
		f.problems = append(f.problems, scope+" used for "+r.Method+" "+path)
		return
	}
	if !ok {
		refuse(w, 401, "authError")
		return
	}
	if f.throttle > 0 {
		f.throttle--
		w.Header().Set("Retry-After", "0")
		refuse(w, 429, "rateLimitExceeded")
		return
	}
	for suffix, on := range f.denied {
		if on && strings.HasSuffix(path, suffix) {
			refuse(w, 403, "accessDenied")
			return
		}
	}
	writes := strings.HasSuffix(path, ":setIamPolicy") || r.Method == http.MethodPatch
	if writes && who != changeEmail {
		f.problems = append(f.problems, "a write by "+who)
		refuse(w, 403, "accessDenied")
		return
	}
	lose := writes && f.lost > 0
	if lose {
		f.lost--
		defer panic(http.ErrAbortHandler)
		w = httptest.NewRecorder()
	}
	const bq = "/bigquery/v2/projects/proj-one-12345"
	switch {
	case strings.HasPrefix(path, bq):
		f.bigquery(w, r, strings.TrimPrefix(path, bq), body)
	case strings.HasPrefix(path, "/v3/"):
		f.resourceManager(w, r, strings.TrimPrefix(path, "/v3/"), body)
	case strings.HasPrefix(path, "/v1/") && strings.Contains(path, "/dataExchanges"):
		if strings.HasSuffix(path, "/dataExchanges") {
			write(w, 200, obj{"dataExchanges": []any{obj{"name": "projects/proj-one-12345/locations/eu/dataExchanges/x1"}}})
		} else {
			write(w, 200, obj{"listings": f.listings})
		}
	case strings.HasPrefix(path, "/v1/"):
		p, known := f.roles[strings.TrimPrefix(path, "/v1/")]
		if !known {
			refuse(w, 404, "notFound")
			return
		}
		write(w, 200, obj{"includedPermissions": p})
	default:
		f.problems = append(f.problems, r.Method+" "+path)
		refuse(w, 404, "notFound")
	}
}

func (f *fake) resourceManager(w http.ResponseWriter, r *http.Request, name string, body obj) {
	name, verb, _ := strings.Cut(name, ":")
	switch verb {
	case "":
		write(w, 200, obj{"name": name, "parent": f.parents[name]})
	case "getIamPolicy":
		p := f.policies[name]
		if p == nil {
			p = obj{"etag": "e0"}
		}
		write(w, 200, p)
	case "setIamPolicy":
		f.setPolicy(w, name, body)
	case "testIamPermissions":
		var held []any
		for _, p := range body["permissions"].([]any) {
			if p == "bigquery.tables.create" && f.denied["has-excess"] == false && f.policies["excess"] != nil {
				held = append(held, p)
			}
		}
		write(w, 200, obj{"permissions": held})
	default:
		f.problems = append(f.problems, r.Method+" "+name+":"+verb)
		refuse(w, 404, "notFound")
	}
}

func (f *fake) setPolicy(w http.ResponseWriter, name string, body obj) {
	p, _ := body["policy"].(map[string]any)
	old := f.policies[name]
	if old == nil {
		old = obj{"etag": "e0"}
	}
	if p == nil || p["etag"] != old["etag"] {
		refuse(w, 409, "aborted")
		return
	}
	for _, b := range p["bindings"].([]any) {
		if m, _ := b.(map[string]any)["members"].([]any); len(m) == 0 {
			refuse(w, 400, "invalid")
			return
		}
	}
	p["etag"] = f.etag()
	f.policies[name] = p
	write(w, 200, p)
}

func (f *fake) bigquery(w http.ResponseWriter, r *http.Request, path string, body obj) {
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	switch {
	case path == "/datasets" && r.Method == http.MethodGet:
		var all []any
		for _, d := range slices.Sorted(maps.Keys(f.datasets)) {
			all = append(all, obj{"datasetReference": obj{"datasetId": d}})
		}
		paged(w, r, "datasets", all, f.pageSize, nil)
	case path == "/queries" && r.Method == http.MethodPost:
		f.query(w, body)
	case strings.HasPrefix(path, "/queries/"):
		write(w, 200, obj{"jobComplete": true, "rows": f.historyRows()})
	case parts[0] == "datasets" && len(parts) == 2:
		d := f.datasets[parts[1]]
		switch {
		case d == nil:
			refuse(w, 404, "notFound")
		case r.Method == http.MethodGet:
			write(w, 200, d)
		case r.Method == http.MethodPatch:
			if r.Header.Get("If-Match") != d["etag"] {
				refuse(w, 412, "conditionNotMet")
				return
			}
			d["access"], d["etag"] = body["access"], f.etag()
			write(w, 200, d)
		}
	case parts[0] == "datasets" && len(parts) == 3 && parts[2] == "tables":
		var all []any
		for _, n := range slices.Sorted(maps.Keys(f.tables[parts[1]])) {
			all = append(all, obj{"tableReference": obj{"datasetId": parts[1], "tableId": n}})
		}
		paged(w, r, "tables", all, f.pageSize, nil)
	case len(parts) >= 4 && parts[2] == "tables":
		name, verb, _ := strings.Cut(parts[3], ":")
		t := f.tables[parts[1]][name]
		key := parts[1] + "." + name
		switch {
		case t == nil:
			refuse(w, 404, "notFound")
		case verb == "getIamPolicy":
			p := f.policies[key]
			if p == nil {
				p = obj{"etag": "e0"}
			}
			write(w, 200, p)
		case verb == "setIamPolicy":
			f.setPolicy(w, key, body)
		case len(parts) == 4:
			write(w, 200, t)
		case parts[4] == "rowAccessPolicies":
			var all []any
			for _, p := range f.rowPol[key] {
				all = append(all, obj{"rowAccessPolicyReference": obj{"policyId": p}})
			}
			write(w, 200, obj{"rowAccessPolicies": all})
		case parts[4] == "data":
			f.data(w, r, t, key)
		}
	default:
		f.problems = append(f.problems, r.Method+" "+path)
		refuse(w, 404, "notFound")
	}
}

// data is tabledata.list: it answers with the selected top level fields only.
func (f *fake) data(w http.ResponseWriter, r *http.Request, t obj, key string) {
	if t["type"] != "TABLE" && t["type"] != "SNAPSHOT" {
		refuse(w, 400, "invalid")
		return
	}
	selected := strings.Split(r.URL.Query().Get("selectedFields"), ",")
	all := f.rows[key]
	out := f.pick(t, all, selected)
	start, _ := strconv.Atoi(r.URL.Query().Get("startIndex"))
	if r.URL.Query().Get("pageToken") == "" {
		out = out[min(start, len(out)):]
	}
	size := f.pageSize
	if n, _ := strconv.Atoi(r.URL.Query().Get("maxResults")); n > 0 {
		size = min(size, n)
	}
	paged(w, r, "rows", out, size, obj{"totalRows": strconv.Itoa(len(all))})
}

func (f *fake) pick(t obj, rows []any, selected []string) []any {
	fields := t["schema"].(obj)["fields"].([]any)
	var at []int
	for i, x := range fields {
		if selected == nil || slices.Contains(selected, x.(obj)["name"].(string)) {
			at = append(at, i)
		}
	}
	var out []any
	for _, row := range rows {
		cells := row.(obj)["f"].([]any)
		var sel []any
		for _, i := range at {
			sel = append(sel, cells[i])
		}
		out = append(out, obj{"f": sel})
	}
	return out
}

func (f *fake) historyRows() []any {
	var out []any
	for _, h := range f.history {
		var cells []any
		for _, v := range h {
			cells = append(cells, obj{"v": v})
		}
		out = append(out, obj{"f": cells})
	}
	return out
}

func (f *fake) query(w http.ResponseWriter, body obj) {
	sql, _ := body["query"].(string)
	if body["maximumBytesBilled"] == nil || body["useLegacySql"] != false {
		f.problems = append(f.problems, "a query without maximumBytesBilled: "+sql)
	}
	switch {
	case body["dryRun"] == true:
		write(w, 200, obj{"jobComplete": true})
	case strings.Contains(sql, "INFORMATION_SCHEMA.JOBS_BY_PROJECT"):
		// The first answer is not complete: the client has to ask again.
		write(w, 200, obj{"jobComplete": false, "jobReference": obj{"jobId": "job1", "location": "eu"}})
	case strings.Contains(sql, "`EXPENSIVE`"):
		refuse(w, 400, "bytesBilledLimitExceeded")
	case strings.HasPrefix(sql, "SELECT `") && strings.Contains(sql, " LIMIT "):
		write(w, 200, obj{"jobComplete": true, "rows": []any{obj{"f": []any{obj{"v": "from-a-view"}}}}})
	default:
		f.problems = append(f.problems, sql)
		refuse(w, 400, "invalidQuery")
	}
}
