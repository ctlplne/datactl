package redshift

// A stand-in for the Redshift Data API and for what the catalogue views of a
// warehouse answer. The API shape is that of the AWS SDK module redshiftdata,
// the views those of the pages named in doc.go. It knows the statements that
// the connector may send, refuses every other one, and applies to each user the
// visibility that the pages describe.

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

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

type rec = map[string]string

type fake struct {
	t   *testing.T
	srv *httptest.Server
	mu  sync.Mutex

	views map[string][]rec // by the constant statement that reads them
	// by schema
	tables, classes, columns, tableInfo, viewDefs, late map[string][]rec
	data                                                map[string][][]*string // qualified name -> rows
	cols                                                map[string][]string
	// users: what each database user can see
	users map[string]*user

	denied map[string]bool // a text that a statement contains
	quiet  bool            // the policy views give others no rows and no error
	// HAS_TABLE_PRIVILEGE: what the warehouse knows that differs from the
	// views, as "user table" -> answer
	truth    map[string]bool
	noHas    bool // the function refuses
	asked    int
	hasUsers []string // whom HAS_TABLE_PRIVILEGE was asked about
	throttle int
	slow     int // DescribeStatement answers STARTED this many times
	pageSize int

	sql       []string
	asUser    []string
	cancelled int
	problems  []string
	pending   map[string]*pending
	n         int
}

type user struct {
	superuser, syslog, systemTables, secadmin bool
}

type pending struct {
	cols  []string
	rows  [][]*string
	fail  string
	polls int
}

const keyID, keySecret = "AKIDSTANDIN", "stand-in-" + "secret-value"

func newFake(t *testing.T) *fake {
	t.Helper()
	f := &fake{t: t, views: map[string][]rec{}, tables: map[string][]rec{}, classes: map[string][]rec{}, columns: map[string][]rec{}, tableInfo: map[string][]rec{},
		viewDefs: map[string][]rec{}, late: map[string][]rec{}, data: map[string][][]*string{}, cols: map[string][]string{}, denied: map[string]bool{},
		pageSize: 1000, pending: map[string]*pending{},
		users: map[string]*user{"datactl_scan": {syslog: true, systemTables: true}, "datactl_grants": {syslog: true, systemTables: true, secadmin: true}, "datactl_change": {superuser: true}}}
	f.srv = httptest.NewServer(f)
	u, _ := url.Parse(f.srv.URL)
	testAPI = u
	pollFirst = time.Millisecond
	t.Cleanup(func() {
		testAPI = nil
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
	set := map[string]string{"database": "dev", "region": "eu-central-1", "cluster_identifier": "analytics", "credential_mode": ModeStatic, "access_key_id": keyID, "user": "datactl_scan"}
	maps.Copy(set, extra)
	return connector.Config{SourceID: "src_test", Settings: set, Net: netx.NewPolicy(netx.Rule{Host: u.Hostname(), Port: port, Purpose: "test"}),
		Secrets: func(_ context.Context, k string) (string, error) {
			return map[string]string{"secret_access_key": keySecret}[k], nil
		}}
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
	return slices.Clone(f.sql)
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func refuse(w http.ResponseWriter, status int, code string) {
	w.Header().Set("X-Amzn-Errortype", code)
	reply(w, status, map[string]string{"__type": code, "message": "secret-name-in-message"})
}

// signed signs the request again with the known key and compares, as the
// service does.
func signed(r *http.Request, body []byte) bool {
	got := r.Header.Get("Authorization")
	if !strings.HasPrefix(got, "AWS4-HMAC-SHA256 Credential="+keyID+"/") || !strings.Contains(got, "/eu-central-1/redshift-data/aws4_request") {
		return false
	}
	at, err := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
	if err != nil {
		return false
	}
	again, _ := http.NewRequest(r.Method, "http://"+r.Host+r.URL.RequestURI(), strings.NewReader(string(body)))
	_, names, _ := strings.Cut(got, "SignedHeaders=")
	names, _, _ = strings.Cut(names, ",")
	for _, n := range strings.Split(names, ";") {
		if n != "host" && n != "content-length" {
			again.Header[http.CanonicalHeaderKey(n)] = r.Header[http.CanonicalHeaderKey(n)]
		}
	}
	sum := sha256Hex(body)
	if v4.NewSigner().SignHTTP(context.Background(), aws.Credentials{AccessKeyID: keyID, SecretAccessKey: keySecret}, again, sum, "redshift-data", "eu-central-1", at) != nil {
		return false
	}
	return again.Header.Get("Authorization") == got
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	if !signed(r, body) {
		refuse(w, 400, "InvalidSignatureException")
		return
	}
	if f.throttle > 0 {
		f.throttle--
		refuse(w, 400, "ThrottlingException")
		return
	}
	var in struct {
		Sql, Database, ClusterIdentifier, DbUser, SecretArn, WorkgroupName, Id, NextToken string
		Parameters                                                                        []struct{ Name, Value string }
	}
	_ = json.Unmarshal(body, &in)
	switch r.Header.Get("X-Amz-Target") {
	case "RedshiftData.ExecuteStatement":
		who := in.DbUser
		if in.SecretArn != "" {
			who = in.SecretArn[strings.LastIndexByte(in.SecretArn, ':')+1:]
		}
		u := f.users[who]
		if u == nil || in.Database != "dev" || in.ClusterIdentifier != "analytics" && in.WorkgroupName == "" {
			refuse(w, 400, "ValidationException")
			return
		}
		var params []string
		for _, p := range in.Parameters {
			params = append(params, p.Value)
		}
		f.sql, f.asUser = append(f.sql, in.Sql), append(f.asUser, who)
		f.n++
		id := "00000000-0000-0000-0000-" + strconv.Itoa(100000000000+f.n)
		p := &pending{}
		p.cols, p.rows, p.fail = f.answer(who, u, in.Sql, params)
		f.pending[id] = p
		reply(w, 200, map[string]any{"Id": id, "Database": "dev"})
	case "RedshiftData.DescribeStatement":
		p := f.pending[in.Id]
		switch p.polls++; {
		case p.polls <= f.slow:
			reply(w, 200, map[string]any{"Id": in.Id, "Status": "STARTED"})
		case p.fail != "":
			reply(w, 200, map[string]any{"Id": in.Id, "Status": "FAILED", "Error": p.fail})
		default:
			reply(w, 200, map[string]any{"Id": in.Id, "Status": "FINISHED", "HasResultSet": p.cols != nil})
		}
	case "RedshiftData.GetStatementResult":
		p := f.pending[in.Id]
		start, _ := strconv.Atoi(in.NextToken)
		end := min(start+f.pageSize, len(p.rows))
		var meta []map[string]string
		for _, c := range p.cols {
			meta = append(meta, map[string]string{"name": c})
		}
		records := [][]map[string]any{}
		for _, row := range p.rows[start:end] {
			var fields []map[string]any
			for _, v := range row {
				if v == nil {
					fields = append(fields, map[string]any{"isNull": true})
				} else {
					fields = append(fields, map[string]any{"stringValue": *v})
				}
			}
			records = append(records, fields)
		}
		out := map[string]any{"ColumnMetadata": meta, "Records": records, "TotalNumRows": len(p.rows)}
		if end < len(p.rows) {
			out["NextToken"] = strconv.Itoa(end)
		}
		reply(w, 200, out)
	case "RedshiftData.CancelStatement":
		f.cancelled++
		reply(w, 200, map[string]any{"Status": true})
	default:
		f.problems = append(f.problems, "target "+r.Header.Get("X-Amz-Target"))
		refuse(w, 400, "ValidationException")
	}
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
		case c == '\'':
			for i++; i < len(list) && list[i] != '\''; i++ {
			}
		case quoted:
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == ',' && depth == 0:
			items, start = append(items, list[start:i]), i+1
		case depth == 0 && strings.HasPrefix(list[i:], " FROM "):
			items = append(items, list[start:i])
			i, start = len(list), -1
		}
	}
	if start >= 0 {
		items = append(items, list[start:])
	}
	for i, it := range items {
		it = strings.TrimSpace(it)
		if at := strings.LastIndex(it, " AS "); at >= 0 {
			it = it[at+4:]
		}
		if at := strings.LastIndexByte(it, '.'); at >= 0 && !strings.HasPrefix(it, `"`) {
			it = it[at+1:]
		}
		items[i] = strings.Trim(it, `"`)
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

const word = `"(?:[^"]|"")*"`

var (
	sampleForm = regexp.MustCompile(`^SELECT (.+) FROM (` + word + `\.` + word + `) LIMIT (\d+)$`)
	roleForm   = regexp.MustCompile(`^(REVOKE|GRANT) ROLE (` + word + `) (?:FROM|TO) (ROLE )?(` + word + `)( WITH ADMIN OPTION)?$`)
	privForm   = regexp.MustCompile(`^(REVOKE|GRANT) ([A-Z]+)(?: \(([^)]*)\))? ON (SCHEMA |TABLE )?(` + word + `(?:\.` + word + `)?) (?:FROM|TO) (ROLE |GROUP )?(` + word + `|PUBLIC)( WITH GRANT OPTION)?$`)
)

func names(s string) []string {
	var out []string
	for _, m := range regexp.MustCompile(word).FindAllString(s, -1) {
		out = append(out, strings.ReplaceAll(m[1:len(m)-1], `""`, `"`))
	}
	return out
}

func (f *fake) answer(who string, u *user, sql string, params []string) ([]string, [][]*string, string) {
	const denied = "ERROR: permission denied for relation secret-name-in-message"
	for text, on := range f.denied {
		if on && strings.Contains(sql, text) {
			return nil, nil, denied
		}
	}
	ok := func(list []rec) ([]string, [][]*string, string) { c := selected(sql); return c, project(c, list), "" }
	if m := roleForm.FindStringSubmatch(sql); m != nil {
		if !u.superuser {
			return nil, nil, denied
		}
		role, grantee := names(m[2])[0], names(m[4])[0]
		view, a, b := qUserGrants, "user_name", "role_name"
		if m[3] != "" {
			view, a, b = qRoleParents, "role_name", "granted_role_name"
		}
		f.change(view, m[1], func(r rec) bool { return r[a] == grantee && r[b] == role }, rec{a: grantee, b: role})
		return nil, nil, ""
	}
	if m := privForm.FindStringSubmatch(sql); m != nil {
		if !u.superuser {
			return nil, nil, "" // nothing of another grantor is revoked, and nothing is said
		}
		kind, grantee := strings.ToLower(strings.TrimSpace(m[6])), "public"
		switch {
		case m[7] == "PUBLIC":
			kind = "public"
		case kind == "":
			kind, grantee = "user", names(m[7])[0]
		default:
			grantee = names(m[7])[0]
		}
		object := names(m[5])
		made := rec{"privilege_type": m[2], "identity_name": grantee, "identity_type": kind, "admin_option": strconv.FormatBool(m[8] != "")}
		view := qRelationPriv
		same := func(r rec) bool {
			return r["privilege_type"] == m[2] && r["identity_name"] == grantee && r["identity_type"] == kind
		}
		switch {
		case m[3] != "":
			view = qColumnPriv
			for _, c := range names(m[3]) {
				one := maps.Clone(made)
				one["namespace_name"], one["relation_name"], one["column_name"] = object[0], object[1], c
				f.change(view, m[1], func(r rec) bool {
					return same(r) && r["namespace_name"] == object[0] && r["relation_name"] == object[1] && r["column_name"] == c
				}, one)
			}
			return nil, nil, ""
		case m[4] == "SCHEMA ":
			view = qSchemaPriv
			made["namespace_name"], made["privilege_scope"] = object[0], "SCHEMA"
		default:
			made["namespace_name"], made["relation_name"] = object[0], object[1]
		}
		f.change(view, m[1], func(r rec) bool {
			return same(r) && r["namespace_name"] == made["namespace_name"] && r["relation_name"] == made["relation_name"] && r["privilege_scope"] == made["privilege_scope"]
		}, made)
		return nil, nil, ""
	}
	if m := sampleForm.FindStringSubmatch(sql); m != nil {
		name := m[2]
		rows, known := f.data[name]
		if !known {
			return nil, nil, `ERROR: relation "x" does not exist`
		}
		if m[1] == "1 AS x" {
			return []string{"x"}, project([]string{"x"}, []rec{{"x": "1"}}), ""
		}
		want := names(m[1])
		var out [][]*string
		limit, _ := strconv.Atoi(m[3])
		for _, row := range rows[:min(len(rows), limit)] {
			var sel []*string
			for _, c := range want {
				sel = append(sel, row[slices.Index(f.cols[name], c)])
			}
			out = append(out, sel)
		}
		return want, out, ""
	}
	if strings.HasPrefix(sql, "SELECT HAS_TABLE_PRIVILEGE(") {
		if f.noHas {
			return nil, nil, "ERROR: function is not supported on user tables secret-name-in-message"
		}
		cols := selected(sql)
		if len(cols)*2 != len(params) || strings.Count(sql, "HAS_TABLE_PRIVILEGE(:p") != len(cols) {
			f.problems = append(f.problems, sql)
		}
		answers := rec{}
		for i, c := range cols {
			f.asked++
			user, table := params[2*i], params[2*i+1]
			f.hasUsers = append(f.hasUsers, user)
			has, set := f.truth[user+" "+table]
			if !set {
				has = f.holds(user, names(table))
			}
			answers[c] = strconv.FormatBool(has)
		}
		return cols, project(cols, []rec{answers}), ""
	}
	if view, found := strings.CutPrefix(sql, "SELECT 1 AS x FROM "); found {
		view = strings.TrimSuffix(view, " LIMIT 1")
		return []string{"x"}, project([]string{"x"}, []rec{{"x": "1"}}), map[bool]string{true: denied}[f.denied[view]]
	}
	// visible filters rows of others as the page of each view says.
	visible := func(all []rec, sees bool, name string) []rec {
		if sees || u.superuser {
			return all
		}
		return slices.DeleteFunc(slices.Clone(all), func(r rec) bool { return r[name] != who })
	}
	switch sql {
	case qSelf:
		return ok([]rec{{"u": who, "d": "dev", "v": "PostgreSQL 8.0.2 on Redshift 1.0.1"}})
	case qSelfInfo:
		access := "RESTRICTED"
		if u.syslog {
			access = "UNRESTRICTED"
		}
		return ok([]rec{{"superuser": strconv.FormatBool(u.superuser), "syslog_access": access}})
	case qSelfRoles:
		var out []rec
		if u.secadmin {
			out = append(out, rec{"role_name": "sys:secadmin"})
		}
		for _, r := range f.views[qUserGrants] {
			if r["user_name"] == who {
				out = append(out, r)
			}
		}
		return ok(out)
	case qAccessSystem:
		var out []rec
		if u.systemTables {
			out = append(out, rec{"identity_name": who, "identity_type": "user"})
		}
		return ok(out)
	case qRoleParents:
		return ok(visible(f.views[sql], u.systemTables, "role_name"))
	case qUserGrants:
		return ok(visible(f.views[sql], u.systemTables, "user_name"))
	case qSchemaPriv, qDatabasePriv, qColumnPriv:
		return ok(visible(f.views[sql], u.systemTables, "identity_name"))
	case qDefaultPriv:
		return ok(visible(f.views[sql], u.systemTables, "grantee_name"))
	case qRelationPriv:
		return ok(visible(f.views[sql], u.syslog, "identity_name"))
	case qRLSAttached:
		if !u.secadmin && !u.superuser {
			if f.quiet {
				return ok(nil)
			}
			return nil, nil, denied
		}
		return ok(f.views[sql])
	case qMasksAttached:
		if !u.secadmin && !u.superuser {
			return ok(nil)
		}
		return ok(f.views[sql])
	case qRLSOn, qSchemas, qNamespaces, qUsers, qGroups, qRoles, qDatashares, qShareObjects, qShareConsumers, qActivity:
		if sql == qActivity {
			return ok(slices.DeleteFunc(slices.Clone(f.views[sql]), func(r rec) bool { return r["started"] <= params[0] || r["started"] > params[1] }))
		}
		return ok(f.views[sql])
	}
	bySchema := map[string]map[string][]rec{qTables: f.tables, qClasses: f.classes, qColumns: f.columns, qTableInfo: f.tableInfo, qViews: f.viewDefs, qLateColumns: f.late}
	if m, known := bySchema[sql]; known {
		return ok(m[params[0]])
	}
	if sql == qColumnsOfTable {
		var out []rec
		for _, r := range append(slices.Clone(f.columns[params[0]]), f.late[params[0]]...) {
			if r["table_name"] == params[1] {
				out = append(out, r)
			}
		}
		return ok(out)
	}
	f.problems = append(f.problems, sql)
	return nil, nil, "ERROR: syntax error"
}

func (f *fake) change(view, verb string, match func(rec) bool, made rec) {
	if verb == "REVOKE" {
		f.views[view] = slices.DeleteFunc(f.views[view], match)
		return
	}
	f.views[view] = append(f.views[view], made)
}

// holds answers as the warehouse would from all its grants: SELECT on the
// table, on the tables of its schema, or ownership, through groups, roles and
// PUBLIC.
func (f *fake) holds(user string, table []string) bool {
	held := map[string]bool{"user " + user: true, "public public": true}
	uid := ""
	for _, u := range f.views[qUsers] {
		if u["usename"] == user {
			uid = u["usesysid"]
			if u["usesuper"] == "t" || u["usesuper"] == "true" {
				return true
			}
		}
	}
	for _, g := range f.views[qGroups] {
		if slices.Contains(strings.Split(strings.Trim(g["grolist"], "{}"), ","), uid) {
			held["group "+g["groname"]] = true
		}
	}
	for _, g := range f.views[qUserGrants] {
		if g["user_name"] == user {
			held["role "+g["role_name"]] = true
		}
	}
	for range f.views[qRoleParents] {
		for _, g := range f.views[qRoleParents] {
			if held["role "+g["role_name"]] {
				held["role "+g["granted_role_name"]] = true
			}
		}
	}
	for _, c := range f.classes[table[0]] {
		if c["relname"] == table[1] && c["relowner"] == uid {
			return true
		}
	}
	for _, g := range f.views[qRelationPriv] {
		if g["namespace_name"] == table[0] && g["relation_name"] == table[1] && g["privilege_type"] == "SELECT" && held[g["identity_type"]+" "+g["identity_name"]] {
			return true
		}
	}
	for _, g := range f.views[qSchemaPriv] {
		if g["namespace_name"] == table[0] && g["privilege_type"] == "SELECT" && g["privilege_scope"] == "TABLES" && held[g["identity_type"]+" "+g["identity_name"]] {
			return true
		}
	}
	return false
}
