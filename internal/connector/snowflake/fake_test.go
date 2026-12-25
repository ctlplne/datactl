package snowflake

// A stand-in for the Snowflake SQL API, written from the reference pages named
// in doc.go. It knows the statements that the connector is allowed to send and
// refuses every other one. SHOW, GRANT and REVOKE act on the same grant rows
// that the ACCOUNT_USAGE views return, without their delay.

import (
	"compress/gzip"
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

type rec = map[string]string

type table struct {
	columns []string
	rows    [][]*string
}

type fake struct {
	t   *testing.T
	srv *httptest.Server
	mu  sync.Mutex

	views map[string][]rec  // ACCOUNT_USAGE view -> rows, keys in upper case
	data  map[string]*table // qualified quoted name -> rows
	// show rows of SHOW STREAMS and LIST; future grants by "SCHEMA name"
	streams []rec
	files   map[string][]rec
	futures map[string][]rec

	deniedViews map[string]bool
	deniedData  map[string]bool
	throttle    int  // requests to refuse with 429
	async       bool // answer 202 first
	stuck       bool // keep answering 202
	partSize    int
	expireAll   int // tokens to call expired
	lost        int // writes to apply and then answer with a broken connection

	keys     map[string]*rsa.PrivateKey // user -> key
	refresh  string
	sent     []string
	requests []string
	pending  map[string]*reply
	n        int
	problems []string
}

type reply struct {
	cols  []string
	rows  [][]*string
	polls int
}

func pkcs8(k *rsa.PrivateKey) string {
	b, _ := x509.MarshalPKCS8PrivateKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b}))
}

func newKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

var scanKeyOnce, changeKeyOnce = sync.OnceValue(func() *rsa.PrivateKey { k, _ := rsa.GenerateKey(rand.Reader, 2048); return k }),
	sync.OnceValue(func() *rsa.PrivateKey { k, _ := rsa.GenerateKey(rand.Reader, 2048); return k })

func newFake(t *testing.T) *fake {
	t.Helper()
	f := &fake{t: t, views: map[string][]rec{}, data: map[string]*table{}, files: map[string][]rec{}, futures: map[string][]rec{},
		deniedViews: map[string]bool{}, deniedData: map[string]bool{}, pending: map[string]*reply{}, partSize: 1 << 20,
		keys: map[string]*rsa.PrivateKey{"DATACTL_SCAN": scanKeyOnce(), "DATACTL_CHANGE": changeKeyOnce()}, refresh: "refresh-" + "value"}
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

func (f *fake) add(view string, r rec) { f.views[view] = append(f.views[view], r) }

func (f *fake) settings(extra map[string]string) map[string]string {
	s := map[string]string{"account": "myorg-acct", "user": "DATACTL_SCAN", "role": "DATACTL_SCAN", "warehouse": "DATACTL_WH", "auth_mode": ModeKeyPair}
	maps.Copy(s, extra)
	return s
}

func (f *fake) config(extra map[string]string) connector.Config {
	u, _ := url.Parse(f.srv.URL)
	port, _ := strconv.Atoi(u.Port())
	secrets := map[string]string{"private_key": pkcs8(f.keys["DATACTL_SCAN"]), "change_private_key": pkcs8(f.keys["DATACTL_CHANGE"]),
		"oauth_client_secret": "client:se cret", "oauth_refresh_token": f.refresh}
	return connector.Config{SourceID: "src_test", Settings: f.settings(extra), Budget: connector.Budget{RequestsPerSecond: 2000}, Net: netx.NewPolicy(netx.Rule{Host: u.Hostname(), Port: port, Purpose: "test"}),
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

func (f *fake) statements() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.sent)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func refuse(w http.ResponseWriter, status int, code, state string) {
	// The message holds what an error of the service can hold: names.
	writeJSON(w, status, rec{"code": code, "sqlState": state, "message": "SQL error: secret-name-in-message", "statementHandle": "0000-handle-err"})
}

// signedIn checks the token as the service does and returns the user.
func (f *fake) signedIn(r *http.Request) (string, bool) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return "", false
	}
	if r.Header.Get("X-Snowflake-Authorization-Token-Type") == "OAUTH" {
		return "DATACTL_SCAN", tok == "oauth-access-1" || tok == "oauth-access-2"
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return "", false
	}
	var c struct {
		Iss, Sub string
		Iat, Exp int64
	}
	b, _ := base64.RawURLEncoding.DecodeString(parts[1])
	if json.Unmarshal(b, &c) != nil || c.Exp-c.Iat > 3600 || c.Exp < time.Now().Unix() {
		return "", false
	}
	account, user, ok := strings.Cut(c.Sub, ".")
	k := f.keys[user]
	if !ok || account != "MYORG-ACCT" || k == nil {
		return "", false
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	sum := sha256.Sum256(der)
	if c.Iss != c.Sub+".SHA256:"+base64.StdEncoding.EncodeToString(sum[:]) {
		return "", false
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	d := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	return user, rsa.VerifyPKCS1v15(&k.PublicKey, gocrypto.SHA256, d[:], sig) == nil
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	q := r.URL.Query()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path+" "+q.Encode())
	if r.URL.Path == "/oauth/token-request" {
		f.token(w, r, string(body))
		return
	}
	user, ok := f.signedIn(r)
	if !ok {
		refuse(w, 401, "390144", "")
		return
	}
	if f.expireAll > 0 {
		f.expireAll--
		refuse(w, 401, "390318", "")
		return
	}
	if f.throttle > 0 {
		f.throttle--
		w.Header().Set("Retry-After", "0")
		refuse(w, 429, "390505", "")
		return
	}
	path, ok := strings.CutPrefix(r.URL.Path, "/api/v2/statements")
	switch {
	case ok && path == "" && r.Method == http.MethodPost:
		f.statement(w, user, q, body)
	case ok && r.Method == http.MethodPost && strings.HasSuffix(path, "/cancel"):
		writeJSON(w, 200, rec{"code": "000000"})
	case ok && r.Method == http.MethodGet:
		f.poll(w, strings.TrimPrefix(path, "/"), q.Get("partition"))
	default:
		f.problems = append(f.problems, r.Method+" "+r.URL.Path)
		refuse(w, 404, "", "")
	}
}

func (f *fake) token(w http.ResponseWriter, r *http.Request, body string) {
	form, _ := url.ParseQuery(body)
	id, secret, _ := strings.Cut(basicOf(r), ":")
	if id != url.QueryEscape("client id=") || secret != url.QueryEscape("client:se cret") || form.Get("grant_type") != "refresh_token" || form.Get("refresh_token") != f.refresh {
		writeJSON(w, 400, rec{"error": "invalid_grant", "message": "secret-name-in-message"})
		return
	}
	f.n++
	writeJSON(w, 200, map[string]any{"access_token": "oauth-access-" + strconv.Itoa(min(f.n, 2)), "expires_in": 600, "token_type": "Bearer"})
}

func basicOf(r *http.Request) string {
	b, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(r.Header.Get("Authorization"), "Basic "))
	return string(b)
}

type request struct {
	Statement, Warehouse, Role string
	Timeout                    int
	Parameters                 map[string]string
	Bindings                   map[string]struct{ Type, Value string }
}

func (f *fake) statement(w http.ResponseWriter, user string, q url.Values, body []byte) {
	var req request
	if json.Unmarshal(body, &req) != nil || q.Get("requestId") == "" || req.Timeout < 1 || !strings.HasPrefix(req.Parameters["query_tag"], "datactl:src_") || req.Role == "" {
		f.problems = append(f.problems, "a statement without requestId, timeout, role or query tag")
		refuse(w, 400, "390142", "")
		return
	}
	var args []string
	for i := 1; i <= len(req.Bindings); i++ {
		args = append(args, req.Bindings[strconv.Itoa(i)].Value)
	}
	f.sent = append(f.sent, req.Statement)
	cols, rows, status, code := f.answer(user, req, args)
	if status == 200 && f.lost > 0 && (strings.HasPrefix(req.Statement, "REVOKE ") || strings.HasPrefix(req.Statement, "GRANT ")) {
		f.lost--
		panic(http.ErrAbortHandler)
	}
	if status != 200 {
		state := map[string]string{"002003": "42S02", "003001": "42501"}[code]
		refuse(w, status, code, state)
		return
	}
	f.n++
	handle := "01-handle-" + strconv.Itoa(f.n)
	rep := &reply{cols: cols, rows: rows}
	f.pending[handle] = rep
	if f.async {
		writeJSON(w, 202, rec{"code": "333334", "statementHandle": handle, "statementStatusUrl": "https://elsewhere.invalid/x"})
		return
	}
	f.result(w, handle, rep)
}

func (f *fake) result(w http.ResponseWriter, handle string, rep *reply) {
	var rowType []rec
	for _, c := range rep.cols {
		rowType = append(rowType, rec{"name": c, "type": "text"})
	}
	var parts []map[string]int
	for i := 0; i == 0 || i < len(rep.rows); i += f.partSize {
		parts = append(parts, map[string]int{"rowCount": min(f.partSize, len(rep.rows)-i), "uncompressedSize": 100})
	}
	writeJSON(w, 200, map[string]any{"code": "090001", "sqlState": "00000", "statementHandle": handle, "createdOn": time.Now().UnixMilli(),
		"resultSetMetaData": map[string]any{"numRows": len(rep.rows), "format": "jsonv2", "rowType": rowType, "partitionInfo": parts},
		"data":              rep.rows[:min(f.partSize, len(rep.rows))]})
}

func (f *fake) poll(w http.ResponseWriter, handle, partition string) {
	rep := f.pending[handle]
	if rep == nil {
		refuse(w, 404, "", "")
		return
	}
	if partition == "" {
		rep.polls++
		if f.stuck || rep.polls < 2 {
			writeJSON(w, 202, rec{"code": "333334", "statementHandle": handle})
			return
		}
		f.result(w, handle, rep)
		return
	}
	p, _ := strconv.Atoi(partition)
	start := min(p*f.partSize, len(rep.rows))
	w.Header().Set("Content-Encoding", "gzip")
	z := gzip.NewWriter(w)
	_ = json.NewEncoder(z).Encode(map[string]any{"data": rep.rows[start:min(start+f.partSize, len(rep.rows))]})
	_ = z.Close()
}

// selected names the columns of the select list of a statement.
func selected(sql string) []string {
	list := strings.TrimPrefix(sql, "SELECT ")
	depth, quoted, start := 0, false, 0
	var items []string
	for i := 0; i < len(list); i++ {
		switch c := list[i]; {
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == ',' && depth == 0:
			items, start = append(items, list[start:i]), i+1
		case depth == 0 && strings.HasPrefix(list[i:], " FROM "):
			items = append(items, list[start:i])
			i = len(list)
		}
	}
	for i, it := range items {
		it = strings.TrimSpace(it)
		if at := strings.LastIndex(it, " AS "); at >= 0 {
			it = it[at+4:]
		}
		it = strings.TrimPrefix(it, "A.")
		if parts, err := splitName(it); err == nil {
			it = parts[0]
		}
		items[i] = it
	}
	return items
}

func project(cols []string, list []rec) [][]*string {
	out := [][]*string{}
	for _, r := range list {
		row := make([]*string, len(cols))
		for i, c := range cols {
			if v, ok := r[c]; ok {
				row[i] = &v
			}
		}
		out = append(out, row)
	}
	return out
}

func num(v string) int64 { n, _ := strconv.ParseInt(v, 10, 64); return n }

var (
	sampleForm = regexp.MustCompile(`^SELECT (.+) FROM ((?:"(?:[^"]|"")*"\.){2}"(?:[^"]|"")*")( SAMPLE ROW \((\d+) ROWS\)| SAMPLE SYSTEM \([0-9.]+\)(?: SEED \(\d+\))? LIMIT (\d+)| LIMIT (\d+))$`)
	exprForm   = regexp.MustCompile(`^(?:(?:TO_VARCHAR|LEFT)\()?("(?:[^"]|"")*")`)
	roleWord   = `((?:DATABASE )?ROLE|USER) ((?:"(?:[^"]|"")*"\.?)+)`
	revokeRole = regexp.MustCompile(`^(REVOKE|GRANT) ` + roleWord + ` (?:FROM|TO) ` + roleWord + `$`)
	revokePriv = regexp.MustCompile(`^(REVOKE|GRANT) ([A-Z ]+?) ON (DATABASE|SCHEMA|TABLE|VIEW|MATERIALIZED VIEW|EXTERNAL TABLE|DYNAMIC TABLE|ICEBERG TABLE|STAGE) ((?:"(?:[^"]|"")*"\.?)+) (?:FROM|TO) ` + roleWord + `( WITH GRANT OPTION)?$`)
)

func (f *fake) answer(user string, req request, args []string) (cols []string, rows [][]*string, status int, code string) {
	sql := req.Statement
	ok := func(c []string, list []rec) ([]string, [][]*string, int, string) { return c, project(c, list), 200, "" }
	if strings.HasPrefix(sql, "SHOW ") || revokeRole.MatchString(sql) || revokePriv.MatchString(sql) {
		return f.command(user, req)
	}
	needWarehouse := req.Warehouse == "DATACTL_WH"
	if !needWarehouse {
		return nil, nil, 422, "000606"
	}
	if name, found := strings.CutPrefix(sql, "LIST @"); found {
		list, known := f.files[name]
		if !known || f.deniedData[name] {
			return nil, nil, 422, "003001"
		}
		return ok([]string{"name", "size", "md5", "last_modified"}, list)
	}
	switch sql {
	case qNow:
		return ok([]string{"NOW_MS"}, []rec{{"NOW_MS": strconv.FormatInt(time.Now().UnixMilli(), 10)}})
	case qWhoAmI:
		return ok(selected(sql), []rec{{"U": user, "R": req.Role, "W": req.Warehouse, "A": "XY12345", "G": "AWS_EU_CENTRAL_1", "V": "9.1", "S": `{"roles":"","value":""}`}})
	}
	if m := sampleForm.FindStringSubmatch(sql); m != nil {
		return f.sample(m)
	}
	m := regexp.MustCompile(`FROM SNOWFLAKE\.ACCOUNT_USAGE\.([A-Z_]+)`).FindStringSubmatch(sql)
	if m == nil {
		f.problems = append(f.problems, sql)
		return nil, nil, 422, "001003"
	}
	view := m[1]
	if f.deniedViews[view] {
		return nil, nil, 422, "002003"
	}
	all := f.views[view]
	if sql == probe(view) {
		return ok([]string{"X"}, []rec{{"X": "1"}})
	}
	where := func(keep func(rec) bool) []rec {
		return slices.DeleteFunc(slices.Clone(all), func(r rec) bool { return !keep(r) })
	}
	live := func(r rec) bool { return r["DELETED_MS"] == "" && r["DELETED"] == "" }
	changed := func(r rec) bool { return num(r["ALTERED_MS"]) > num(args[0]) || num(r["DELETED_MS"]) > num(args[1]) }
	byNum := func(list []rec, col string) []rec {
		slices.SortStableFunc(list, func(a, b rec) int { return int(num(a[col]) - num(b[col])) })
		return list
	}
	var out []rec
	switch sql {
	case qDatabases:
		out = byNum(where(live), "DATABASE_ID")
	case qDatabasesChanged, qSchemasChanged, qTablesChanged, qStagesChanged:
		out = where(changed)
	case qSchemas:
		out = where(func(r rec) bool { return live(r) && r["CATALOG_NAME"] == args[0] })
	case qSchemasAll, qTablesAll, qStagesAll:
		out = where(live)
	case qTables:
		out = byNum(where(func(r rec) bool { return live(r) && r["TABLE_CATALOG"] == args[0] && num(r["TABLE_ID"]) > num(args[1]) }), "TABLE_ID")
		out = out[:min(len(out), 500)]
	case qColumns:
		out = byNum(where(func(r rec) bool {
			return r["TABLE_CATALOG"] == args[0] && num(r["TABLE_ID"]) >= num(args[1]) && num(r["TABLE_ID"]) <= num(args[2])
		}), "TABLE_ID")
	case qColumnsOfTable:
		out = where(func(r rec) bool { return r["TABLE_ID"] == args[0] })
	case qStages:
		out = where(func(r rec) bool { return live(r) && r["STAGE_CATALOG"] == args[0] })
	case qShares, qTagReferences, qPolicyReference, qUsers, qRoles, qGrantsToUsers, qGrantsToRoles, qGrantsToShares:
		out = all
	case qProbeTable:
		out = where(func(r rec) bool { return live(r) && r["TABLE_TYPE"] == "BASE TABLE" })
	case qAccessHistory:
		out = where(func(r rec) bool { return num(r["HOUR_MS"]) > num(args[0]) && num(r["HOUR_MS"]) <= num(args[1]) })
	default:
		f.problems = append(f.problems, sql)
		return nil, nil, 422, "001003"
	}
	return ok(selected(sql), out)
}

func (f *fake) sample(m []string) ([]string, [][]*string, int, string) {
	d := f.data[m[2]]
	if d == nil || f.deniedData[m[2]] {
		return nil, nil, 422, "002003"
	}
	limit := int(num(m[4] + m[5] + m[6]))
	if m[1] == "1 AS X" {
		return []string{"X"}, project([]string{"X"}, []rec{{"X": "1"}}), 200, ""
	}
	var cols []string
	var at []int
	for _, e := range strings.Split(m[1], ", ") {
		if em := exprForm.FindStringSubmatch(e); em != nil {
			names, _ := splitName(em[1])
			if i := slices.Index(d.columns, names[0]); i >= 0 {
				cols, at = append(cols, names[0]), append(at, i)
			}
		}
	}
	out := [][]*string{}
	for _, r := range d.rows[:min(limit, len(d.rows))] {
		row := make([]*string, len(at))
		for i, c := range at {
			row[i] = r[c]
		}
		out = append(out, row)
	}
	return cols, out, 200, ""
}

func unquoted(s string) []string { p, _ := splitName(strings.TrimSuffix(s, ".")); return p }

// command answers SHOW, GRANT and REVOKE from the grant rows.
func (f *fake) command(user string, req request) ([]string, [][]*string, int, string) {
	sql := req.Statement
	rows := func(cols []string, list []rec) ([]string, [][]*string, int, string) {
		return cols, project(cols, list), 200, ""
	}
	grantCols := []string{"created_on", "privilege", "granted_on", "name", "granted_to", "grantee_name", "grant_option", "granted_by"}
	shownName := func(r rec) string {
		var p []string
		switch strings.ReplaceAll(r["GRANTED_ON"], " ", "_") {
		case "ACCOUNT":
			return "ACCT"
		case "ROLE", "DATABASE":
			p = []string{r["NAME"]}
		case "DATABASE_ROLE", "SCHEMA":
			p = []string{r["TABLE_CATALOG"], r["NAME"]}
		default:
			p = []string{r["TABLE_CATALOG"], r["TABLE_SCHEMA"], r["NAME"]}
		}
		for i, x := range p {
			if x != strings.ToUpper(x) || strings.ContainsAny(x, `". `) {
				p[i] = quote(x)
			}
		}
		return strings.Join(p, ".")
	}
	show := func(r rec) rec {
		return rec{"created_on": r["CREATED_ON"], "privilege": r["PRIVILEGE"], "granted_on": r["GRANTED_ON"], "name": shownName(r), "granted_to": r["GRANTED_TO"],
			"grantee_name": r["GRANTEE_NAME"], "grant_option": r["GRANT_OPTION"], "granted_by": r["GRANTED_BY"]}
	}
	switch {
	case sql == qShowStreams:
		return rows([]string{"name", "database_name", "schema_name", "owner", "table_name", "source_type", "mode", "stale", "comment"}, f.streams)
	case strings.HasPrefix(sql, "SHOW FUTURE GRANTS IN "):
		return rows([]string{"privilege", "grant_on", "grant_to", "grantee_name"}, f.futures[strings.TrimPrefix(sql, "SHOW FUTURE GRANTS IN ")])
	case strings.HasPrefix(sql, "SHOW GRANTS TO USER "):
		name := unquoted(strings.TrimPrefix(sql, "SHOW GRANTS TO USER "))[0]
		var out []rec
		for _, r := range f.views["GRANTS_TO_USERS"] {
			if r["GRANTEE_NAME"] == name {
				out = append(out, rec{"role": r["ROLE"], "grantee_name": name, "granted_by": r["GRANTED_BY"]})
			}
		}
		return rows([]string{"created_on", "role", "granted_to", "grantee_name", "granted_by"}, out)
	case strings.HasPrefix(sql, "SHOW GRANTS OF ROLE "):
		name := unquoted(strings.TrimPrefix(sql, "SHOW GRANTS OF ROLE "))[0]
		var out []rec
		for _, r := range f.views["GRANTS_TO_USERS"] {
			if r["ROLE"] == name {
				out = append(out, rec{"created_on": r["CREATED_ON"], "role": name, "granted_to": "USER", "grantee_name": r["GRANTEE_NAME"], "granted_by": r["GRANTED_BY"]})
			}
		}
		for _, r := range f.views["GRANTS_TO_ROLES"] {
			if r["GRANTED_ON"] == "ROLE" && r["NAME"] == name && r["PRIVILEGE"] == "USAGE" {
				out = append(out, rec{"created_on": r["CREATED_ON"], "role": name, "granted_to": r["GRANTED_TO"], "grantee_name": r["GRANTEE_NAME"], "granted_by": r["GRANTED_BY"]})
			}
		}
		return rows([]string{"created_on", "role", "granted_to", "grantee_name", "granted_by"}, out)
	case strings.HasPrefix(sql, "SHOW GRANTS TO "):
		rest := strings.TrimPrefix(sql, "SHOW GRANTS TO ")
		to, db := "ROLE", ""
		if r, ok := strings.CutPrefix(rest, "DATABASE ROLE "); ok {
			rest, to = r, "DATABASE_ROLE"
		} else {
			rest = strings.TrimPrefix(rest, "ROLE ")
		}
		p := unquoted(rest)
		if len(p) == 2 {
			db, p = p[0], p[1:]
		}
		var out []rec
		for _, r := range f.views["GRANTS_TO_ROLES"] {
			if r["GRANTED_TO"] == to && r["GRANTEE_NAME"] == p[0] && (db == "" || r["TABLE_CATALOG"] == db || r["NAME"] == db) {
				out = append(out, show(r))
			}
		}
		return rows(grantCols, out)
	}
	// GRANT and REVOKE need the role that may manage grants.
	if req.Role != "DATACTL_CHANGE" || user != "DATACTL_CHANGE" {
		return nil, nil, 422, "003001"
	}
	grantee := func(word, name string) (string, string, string) {
		p := unquoted(name)
		switch word {
		case "USER":
			return "USER", "", p[0]
		case "ROLE":
			return "ROLE", "", p[0]
		}
		return "DATABASE_ROLE", p[0], p[1]
	}
	done := func() ([]string, [][]*string, int, string) {
		return rows([]string{"status"}, []rec{{"status": "Statement executed successfully."}})
	}
	if m := revokeRole.FindStringSubmatch(sql); m != nil {
		_, roleDB, role := grantee(m[2], m[3])
		to, _, name := grantee(m[4], m[5])
		view, match := "GRANTS_TO_ROLES", func(r rec) bool {
			return r["GRANTEE_NAME"] == name && r["GRANTED_TO"] == to && r["NAME"] == role && r["PRIVILEGE"] == "USAGE" && (roleDB == "" || r["TABLE_CATALOG"] == roleDB)
		}
		made := rec{"PRIVILEGE": "USAGE", "GRANTED_ON": "ROLE", "NAME": role, "GRANTED_TO": to, "GRANTEE_NAME": name, "GRANT_OPTION": "false"}
		if roleDB != "" {
			made["GRANTED_ON"], made["TABLE_CATALOG"] = "DATABASE_ROLE", roleDB
		}
		if to == "USER" {
			view, match = "GRANTS_TO_USERS", func(r rec) bool { return r["GRANTEE_NAME"] == name && r["ROLE"] == role }
			made = rec{"ROLE": role, "GRANTEE_NAME": name, "GRANTED_TO": "USER"}
		}
		f.change(view, m[1], match, made)
		return done()
	}
	m := revokePriv.FindStringSubmatch(sql)
	to, _, name := grantee(m[5], m[6])
	on, p := strings.ReplaceAll(m[3], " ", "_"), unquoted(m[4])
	made := rec{"PRIVILEGE": m[2], "GRANTED_ON": on, "GRANTED_TO": to, "GRANTEE_NAME": name, "GRANT_OPTION": strconv.FormatBool(m[7] != ""), "NAME": p[len(p)-1]}
	if len(p) > 1 {
		made["TABLE_CATALOG"] = p[0]
	}
	if len(p) > 2 {
		made["TABLE_SCHEMA"] = p[1]
	}
	f.change("GRANTS_TO_ROLES", m[1], func(r rec) bool {
		return r["PRIVILEGE"] == m[2] && r["GRANTED_ON"] == on && r["GRANTED_TO"] == to && r["GRANTEE_NAME"] == name && r["NAME"] == made["NAME"] &&
			r["TABLE_CATALOG"] == made["TABLE_CATALOG"] && r["TABLE_SCHEMA"] == made["TABLE_SCHEMA"]
	}, made)
	return done()
}

func (f *fake) change(view, verb string, match func(rec) bool, made rec) {
	if verb == "REVOKE" {
		f.views[view] = slices.DeleteFunc(f.views[view], match)
		return
	}
	f.n++
	made["GRANTED_BY"], made["CREATED_ON"] = "DATACTL_CHANGE", "made-"+strconv.Itoa(f.n)
	f.add(view, made)
}
