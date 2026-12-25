package awsaccount

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/smithy-go/encoding/cbor"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/netx"
)

// call is one request that the stand-in received.
type call struct {
	host, account, region, service, op, method, path string
	cbor                                             bool // Smithy RPC v2 with CBOR
	form                                             url.Values
	body                                             string
	query                                            url.Values
}

// reply is what an operation answers. items are the entries of a list; the
// stand-in cuts them into pages of one, so that every list is paged.
type reply struct {
	status int
	code   string // an error code; the body is made for the protocol
	body   string
	header map[string]string
}

// fakeAWS answers the query, EC2, JSON and REST protocols of AWS. Requests are
// routed by the service of their signature and the operation, as AWS does.
type fakeAWS struct {
	t   *testing.T
	srv *httptest.Server

	mu       sync.Mutex
	calls    []call
	badHosts []string
	keys     map[string]string // access key ID to account
	// deny refuses an operation: "account/region/service:Op", with * for any part.
	deny map[string]bool
	// throttle refuses an operation that many times with Retry-After.
	throttle map[string]int
	// ops answers the operations, keyed by "service:Op".
	ops       map[string]func(c call) reply
	assumed   []string // role ARN and external ID of each AssumeRole
	retryWait string
}

func newFake(t *testing.T) *fakeAWS {
	f := &fakeAWS{t: t, keys: map[string]string{}, deny: map[string]bool{}, throttle: map[string]int{}, ops: map[string]func(call) reply{}, retryWait: "0"}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	old := wrapTransport
	wrapTransport = func(policy *netx.Policy, _ http.RoundTripper) http.RoundTripper {
		return roundTrip(func(r *http.Request) (*http.Response, error) {
			// The same rule that the real transport applies at dialling time.
			if _, ok := policy.Check(r.URL.Hostname(), 443); !ok || r.URL.Scheme != "https" {
				f.mu.Lock()
				f.badHosts = append(f.badHosts, r.URL.Scheme+"://"+r.URL.Host)
				f.mu.Unlock()
				return nil, netx.ErrNotAllowed
			}
			out := r.Clone(r.Context())
			out.Host = r.URL.Hostname()
			u, _ := url.Parse(f.srv.URL)
			out.URL.Scheme, out.URL.Host = u.Scheme, u.Host
			return http.DefaultTransport.RoundTrip(out)
		})
	}
	wait := retryBase
	retryBase = time.Millisecond
	t.Cleanup(func() {
		wrapTransport, retryBase = old, wait
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.badHosts) > 0 {
			t.Errorf("requests to hosts that are not allowed: %v", f.badHosts)
		}
	})
	return f
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

var credentialPattern = regexp.MustCompile(`Credential=([^/]+)/\d{8}/([^/]+)/([^/]+)/aws4_request`)

// restOps names the operations of the REST protocols by method and path.
var restOps = []struct{ service, method, path, op string }{
	{"backup", "GET", `^/backup-vaults/?$`, "ListBackupVaults"},
	{"backup", "GET", `^/backup-vaults/[^/]+/recovery-points/?$`, "ListRecoveryPointsByBackupVault"},
	{"backup", "GET", `^/backup-vaults/[^/]+/access-policy$`, "GetBackupVaultAccessPolicy"},
	{"es", "GET", `^/2021-01-01/domain$`, "ListDomainNames"},
	{"es", "POST", `^/2021-01-01/opensearch/domain-info$`, "DescribeDomains"},
	{"elasticfilesystem", "GET", `^/2015-02-01/file-systems$`, "DescribeFileSystems"},
	{"elasticfilesystem", "GET", `^/2015-02-01/file-systems/[^/]+/backup-policy$`, "DescribeBackupPolicy"},
	{"elasticfilesystem", "GET", `^/2015-02-01/file-systems/[^/]+/policy$`, "DescribeFileSystemPolicy"},
	{"kafka", "GET", `^/api/v2/clusters$`, "ListClustersV2"},
	{"kafka", "GET", `^/v1/clusters/.+/policy$`, "GetClusterPolicy"},
	{"bedrock", "POST", `^/knowledgebases/$`, "ListKnowledgeBases"},
	{"bedrock", "POST", `^/knowledgebases/[^/]+/datasources/$`, "ListDataSources"},
	{"bedrock", "GET", `^/knowledgebases/[^/]+/datasources/[^/]+$`, "GetDataSource"},
}

func (f *fakeAWS) route(r *http.Request, body string) (call, bool) {
	m := credentialPattern.FindStringSubmatch(r.Header.Get("Authorization"))
	c := call{host: r.Host, method: r.Method, path: r.URL.Path, body: body, query: r.URL.Query()}
	if m == nil {
		return c, false
	}
	f.mu.Lock()
	c.account = f.keys[m[1]]
	f.mu.Unlock()
	c.region, c.service = m[2], m[3]
	// MemoryDB speaks Smithy RPC v2 with CBOR; the bodies are turned into
	// JSON here and back in the answer.
	if _, op, ok := strings.Cut(c.path, "/operation/"); ok && r.Header.Get("Smithy-Protocol") == "rpc-v2-cbor" {
		v, err := cbor.Decode([]byte(body))
		if err != nil {
			return c, false
		}
		b, err := json.Marshal(fromCBOR(v))
		if err != nil {
			return c, false
		}
		c.op, c.body, c.cbor = op, string(b), true
		return c, true
	}
	if target := r.Header.Get("X-Amz-Target"); target != "" {
		_, c.op, _ = strings.Cut(target, ".")
		return c, true
	}
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		c.form, _ = url.ParseQuery(body)
		c.op = c.form.Get("Action")
		return c, true
	}
	switch {
	case c.service == "s3" && strings.Contains(c.host, ".s3-control."):
		c.service = "s3control"
		switch {
		case strings.HasSuffix(c.path, "/publicAccessBlock"):
			c.op = "GetPublicAccessBlock"
		case strings.HasSuffix(c.path, "/accesspoint"):
			c.op = "ListAccessPoints"
		case strings.HasSuffix(c.path, "/policy"):
			c.op = "GetAccessPointPolicy"
		}
		return c, c.op != ""
	case c.service == "s3":
		bucket, _, virtual := strings.Cut(c.host, ".s3.")
		if !virtual {
			c.op = "ListBuckets"
			return c, true
		}
		c.path = "/" + bucket
		for _, sub := range []string{"publicAccessBlock", "policyStatus", "policy", "acl", "encryption", "versioning", "replication", "tagging"} {
			if c.query.Has(sub) {
				c.op = sub
			}
		}
		return c, c.op != ""
	}
	for _, x := range restOps {
		if x.service == c.service && x.method == r.Method && regexp.MustCompile(x.path).MatchString(c.path) {
			c.op = x.op
			return c, true
		}
	}
	return c, false
}

func (f *fakeAWS) denied(c call) bool {
	for k := range f.deny {
		scope, op, _ := strings.Cut(k, ":")
		p := strings.Split(scope, "/")
		if op == c.op && (p[0] == "*" || p[0] == c.account) && (p[1] == "*" || p[1] == c.region) && p[2] == c.service {
			return true
		}
	}
	return false
}

func (f *fakeAWS) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	c, ok := f.route(r, string(body))
	if !ok {
		f.t.Errorf("stand-in: unknown request %s %s%s", r.Method, r.Host, r.URL.Path)
		w.WriteHeader(http.StatusNotImplemented)
		return
	}
	f.mu.Lock()
	f.calls = append(f.calls, c)
	denied := f.denied(c)
	throttled := f.throttle[c.service+":"+c.op] > 0
	if throttled {
		f.throttle[c.service+":"+c.op]--
	}
	handler := f.ops[c.service+":"+c.op]
	f.mu.Unlock()
	var out reply
	switch {
	case c.account == "":
		out = reply{status: 403, code: "InvalidClientTokenId"}
	case denied:
		out = reply{status: 403, code: "AccessDenied"}
		if c.service == "ec2" {
			out.code = "UnauthorizedOperation"
		}
		if isJSON(c.service) {
			out = reply{status: 400, code: "AccessDeniedException"}
		}
	case throttled:
		out = reply{status: 400, code: "Throttling", header: map[string]string{"Retry-After": f.retryWait}}
		switch {
		case c.service == "ec2":
			out.status, out.code = 503, "RequestLimitExceeded"
		case isJSON(c.service):
			out.code = "ThrottlingException"
		}
	case handler == nil:
		out = f.empty(c)
	default:
		out = handler(c)
	}
	for k, v := range out.header {
		w.Header().Set(k, v)
	}
	if out.status == 0 {
		out.status = 200
	}
	if out.code != "" {
		out.body = errorBody(w, c, out.code)
	}
	if c.cbor {
		var v any
		if err := json.Unmarshal([]byte(out.body), &v); err != nil {
			f.t.Errorf("stand-in: %s answer is not JSON: %v", c.op, err)
		}
		out.body = string(cbor.Encode(toCBOR(v)))
		w.Header().Set("Smithy-Protocol", "rpc-v2-cbor")
		w.Header().Set("Content-Type", "application/cbor")
	}
	w.WriteHeader(out.status)
	_, _ = io.WriteString(w, out.body)
}

func toCBOR(v any) cbor.Value {
	switch x := v.(type) {
	case map[string]any:
		m := cbor.Map{}
		for k, e := range x {
			m[k] = toCBOR(e)
		}
		return m
	case []any:
		l := cbor.List{}
		for _, e := range x {
			l = append(l, toCBOR(e))
		}
		return l
	case string:
		return cbor.String(x)
	case float64:
		return cbor.Uint(uint64(x))
	case bool:
		return cbor.Bool(x)
	}
	return &cbor.Nil{}
}

func fromCBOR(v cbor.Value) any {
	switch x := v.(type) {
	case cbor.Map:
		m := map[string]any{}
		for k, e := range x {
			m[k] = fromCBOR(e)
		}
		return m
	case cbor.List:
		l := []any{}
		for _, e := range x {
			l = append(l, fromCBOR(e))
		}
		return l
	case cbor.String:
		return string(x)
	case cbor.Uint:
		return float64(x)
	case cbor.Bool:
		return bool(x)
	}
	return nil
}

func isJSON(service string) bool {
	switch service {
	case "dynamodb", "memorydb", "kinesis", "secretsmanager", "organizations", "sagemaker", "fsx", "sqs", "es", "elasticfilesystem", "kafka", "bedrock", "backup", "redshift-serverless", "aoss":
		return true
	}
	return false
}

// errorBody writes an error as each protocol documents it. The message carries
// what a real one would: an ARN and the word secret.
func errorBody(w http.ResponseWriter, c call, code string) string {
	message := "User: arn:aws:iam::" + c.account + ":user/someone is not authorized; request " + leakMarker
	switch {
	case c.service == "ec2":
		return "<Response><Errors><Error><Code>" + code + "</Code><Message>" + message + "</Message></Error></Errors><RequestID>r1</RequestID></Response>"
	case isJSON(c.service):
		w.Header().Set("X-Amzn-ErrorType", code)
		b, _ := json.Marshal(map[string]string{"__type": code, "message": message})
		return string(b)
	case c.service == "s3":
		return "<Error><Code>" + code + "</Code><Message>" + message + "</Message><RequestId>r1</RequestId></Error>"
	}
	return "<ErrorResponse><Error><Type>Sender</Type><Code>" + code + "</Code><Message>" + message + "</Message></Error><RequestId>r1</RequestId></ErrorResponse>"
}

const leakMarker = "PROVIDER-MESSAGE-TEXT"

// empty is the answer of a list that has nothing.
func (f *fakeAWS) empty(c call) reply {
	switch {
	case c.service == "ec2":
		return ec2OK(c.op, "")
	case c.service == "s3control" && c.op == "GetPublicAccessBlock":
		return reply{status: 404, code: "NoSuchPublicAccessBlockConfiguration"}
	case c.service == "s3control":
		return reply{body: "<ListAccessPointsResult><AccessPointList/></ListAccessPointsResult>"}
	case c.service == "s3" && c.op == "ListBuckets":
		return reply{body: "<ListAllMyBucketsResult><Buckets/></ListAllMyBucketsResult>"}
	case isJSON(c.service):
		return reply{body: "{}"}
	}
	return queryOK(c.op, "")
}

func queryOK(op, inner string) reply {
	return reply{body: "<" + op + "Response><" + op + "Result>" + inner + "</" + op + "Result></" + op + "Response>"}
}

func ec2OK(op, inner string) reply {
	return reply{body: "<" + op + "Response>" + inner + "</" + op + "Response>"}
}

func x(name string, inner ...string) string {
	return "<" + name + ">" + strings.Join(inner, "") + "</" + name + ">"
}

func text(name, value string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(value))
	return x(name, b.String())
}

// page returns the entry at the place that the token names and the next token.
func page(items []string, token string) (entry, next string) {
	n, _ := strconv.Atoi(strings.TrimPrefix(token, "t"))
	if n < len(items) {
		entry = items[n]
	}
	if n+1 < len(items) {
		next = "t" + strconv.Itoa(n+1)
	}
	return entry, next
}

// queryList pages a list of the query protocol by Marker.
func queryList(op, list string, items []string) func(call) reply {
	return func(c call) reply {
		entry, next := page(items, c.form.Get("Marker"))
		inner := x(list, entry)
		if next != "" {
			inner += text("Marker", next)
		}
		return queryOK(op, inner)
	}
}

func ec2List(op, set string, items []string) func(call) reply {
	return func(c call) reply {
		entry, next := page(items, c.form.Get("NextToken"))
		inner := x(set, entry)
		if next != "" {
			inner += text("nextToken", next)
		}
		return ec2OK(op, inner)
	}
}

// jsonList pages a list of a JSON or REST protocol. in names the token of the
// request, in the body or the query; out names the token of the answer.
func jsonList(field, in, out string, items []any) func(call) reply {
	return func(c call) reply {
		token := c.query.Get(in)
		var body map[string]any
		if json.Unmarshal([]byte(c.body), &body) == nil {
			if t, ok := body[in].(string); ok {
				token = t
			}
		}
		n, _ := strconv.Atoi(strings.TrimPrefix(token, "t"))
		res := map[string]any{field: []any{}}
		if n < len(items) {
			res[field] = []any{items[n]}
		}
		if n+1 < len(items) {
			res[out] = "t" + strconv.Itoa(n+1)
		}
		return js(res)
	}
}

func js(v any) reply {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return reply{body: string(b)}
}

// field reads a member of a JSON request body.
func (c call) field(name string) string {
	var body map[string]any
	_ = json.Unmarshal([]byte(c.body), &body)
	v, _ := body[name].(string)
	return v
}

func (f *fakeAWS) count(service, op string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c.service == service && c.op == op {
			n++
		}
	}
	return n
}

// operations lists the distinct "service:Op" that were called.
func (f *fakeAWS) operations() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	set := map[string]bool{}
	for _, c := range f.calls {
		set[c.service+":"+c.op] = true
	}
	var out []string
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Keys and secrets are put together at run time.
var (
	testKeyID  = "AKIA" + strings.Repeat("T", 16)
	testSecret = "secret" + strings.Repeat("Q", 34)
)

// openFake opens a session against the stand-in, signed in with a static key of
// the account.
func openFake(t *testing.T, f *fakeAWS, account string, extra map[string]string) (*session, connector.Config) {
	t.Helper()
	f.mu.Lock()
	f.keys[testKeyID] = account
	f.mu.Unlock()
	settings := map[string]string{"credential_mode": "static", "access_key_id": testKeyID, "regions": "eu-west-1", "home_region": "eu-west-1"}
	for k, v := range extra {
		settings[k] = v
	}
	cfg := connector.Config{SourceID: "src_test", Settings: settings, ReadFile: connectortest.ReadFile,
		Secrets: func(_ context.Context, key string) (string, error) {
			if key == "secret_access_key" {
				return testSecret, nil
			}
			return "", nil
		},
		Budget: connector.Budget{RequestsPerSecond: 100_000, MaxConcurrency: 4}}
	rules, err := New().Endpoints(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Net = netx.NewPolicy(rules...)
	s, err := New().Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s.(*session), cfg
}

// listing is the outcome of one Discover.
type listing struct {
	objects     map[string]connector.Object
	order       []string
	checkpoints []string
}

func discover(t *testing.T, s *session, scope connector.Scope, cursor string) listing {
	t.Helper()
	l := listing{objects: map[string]connector.Object{}}
	err := s.Discover(context.Background(), scope, cursor, func(o connector.Object) error {
		if o.Parent != "" {
			if _, ok := l.objects[o.Parent]; !ok && cursor == "" {
				t.Errorf("%s was emitted before its parent %s", o.Ref.ID, o.Parent)
			}
		}
		l.objects[o.Ref.ID] = o
		l.order = append(l.order, o.Ref.ID)
		return nil
	}, func(c string) error {
		if len(l.checkpoints) > 0 && c <= l.checkpoints[len(l.checkpoints)-1] {
			t.Errorf("checkpoint %q does not follow %q", c, l.checkpoints[len(l.checkpoints)-1])
		}
		l.checkpoints = append(l.checkpoints, c)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func (l listing) attr(t *testing.T, id, key string) string {
	t.Helper()
	o, ok := l.objects[id]
	if !ok {
		var have []string
		for k := range l.objects {
			have = append(have, k)
		}
		slices.Sort(have)
		t.Fatalf("no object %s; have %s", id, fmt.Sprint(have))
	}
	return o.Attributes[key]
}
