package dynamodb

// A stand-in for DynamoDB, its streams, IAM and the token service, written from
// the vendor pages that doc.go names. It is strict: it recomputes the signature
// of every request with the secret of the key, and fails the test for a request
// that it does not know. DynamoDB Local is not used.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/netx"
)

type m = map[string]any

const (
	acct   = "123456789012"
	region = "eu-west-1"
	// Test values that exist only in this file.
	scanKey, scanSecret     = "AKIDSCAN", "scan-secret"
	changeKey, changeSecret = "AKIDCHANGE", "change-secret"
)

func tableARN(name string) string {
	return "arn:aws:dynamodb:" + region + ":" + acct + ":table/" + name
}

type fakeTable struct {
	name      string
	items     []m // attribute values as DynamoDB writes them
	keys      []string
	rcu       int
	size      int
	stream    bool
	records   []time.Time // of the stream
	policy    string
	revision  int
	streamPol string
	extra     m // more of the table description
	pitr      bool
	ttl       string
	backups   []string
	exports   []string
}

type principal struct {
	name     string
	policies []string
	groups   []string
	trust    string
}

type fakeAWS struct {
	t  testing.TB
	mu sync.Mutex

	tables               map[string]*fakeTable
	users, roles, groups []principal
	caller               map[string]string // access key to ARN
	deny                 map[string]bool   // operation
	calls                []string
	scans                []m
}

func newFake(t testing.TB) *fakeAWS {
	return &fakeAWS{t: t, tables: map[string]*fakeTable{}, deny: map[string]bool{},
		caller: map[string]string{scanKey: "arn:aws:iam::" + acct + ":user/datactl", changeKey: "arn:aws:iam::" + acct + ":user/datactl-change"}}
}

func (f *fakeAWS) verify(r *http.Request, body []byte) (key, service string, ok bool) {
	auth := r.Header.Get("Authorization")
	rest, ok := strings.CutPrefix(auth, "AWS4-HMAC-SHA256 Credential=")
	if !ok {
		return "", "", false
	}
	scope := strings.SplitN(strings.SplitN(rest, ",", 2)[0], "/", 5)
	if len(scope) != 5 {
		return "", "", false
	}
	key, service = scope[0], scope[3]
	secret := map[string]string{scanKey: scanSecret, changeKey: changeSecret}[key]
	at, err := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
	if secret == "" || err != nil {
		return "", "", false
	}
	_, signed, _ := strings.Cut(rest, "SignedHeaders=")
	signed, _, _ = strings.Cut(signed, ",")
	again, err := http.NewRequest(r.Method, "https://"+r.Host+r.URL.RequestURI(), bytes.NewReader(body))
	if err != nil {
		return "", "", false
	}
	again.ContentLength = 0
	for _, h := range strings.Split(signed, ";") {
		switch h {
		case "host":
		case "content-length":
			again.ContentLength = int64(len(body))
		default:
			again.Header[http.CanonicalHeaderKey(h)] = r.Header[http.CanonicalHeaderKey(h)]
		}
	}
	sum := strings.TrimPrefix(crypto.Digest(body), "sha256:")
	if err := v4.NewSigner().SignHTTP(context.Background(), aws.Credentials{AccessKeyID: key, SecretAccessKey: secret}, again, sum, service, scope[2], at); err != nil {
		return "", "", false
	}
	return key, service, again.Header.Get("Authorization") == auth
}

func (f *fakeAWS) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	key, service, ok := f.verify(r, body)
	if !ok {
		if r.Header.Get("X-Amz-Target") == "" {
			w.Header().Set("Content-Type", "text/xml")
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `<ErrorResponse><Error><Code>SignatureDoesNotMatch</Code><Message>no</Message></Error></ErrorResponse>`)
			return
		}
		f.fail(w, 403, "SignatureDoesNotMatch")
		return
	}
	if service == "sts" || service == "iam" {
		f.query(w, key, body)
		return
	}
	_, op, _ := strings.Cut(r.Header.Get("X-Amz-Target"), ".")
	f.calls = append(f.calls, op)
	if f.deny[op] {
		f.fail(w, 400, "AccessDeniedException")
		return
	}
	var in m
	if err := json.Unmarshal(body, &in); err != nil {
		f.t.Errorf("%s: %v", op, err)
	}
	f.json(w, op, key, in)
}

func (f *fakeAWS) fail(w http.ResponseWriter, status int, code string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(m{"__type": code, "message": "secret-canary in the message"})
}

func (f *fakeAWS) table(in m) *fakeTable {
	name, _ := in["TableName"].(string)
	for _, k := range []string{"TableArn", "ResourceArn", "StreamArn"} {
		if arn, ok := in[k].(string); ok {
			_, name, _ = strings.Cut(arn, ":table/")
			name, _, _ = strings.Cut(name, "/")
		}
	}
	return f.tables[name]
}

func (f *fakeAWS) describe(t *fakeTable) m {
	d := m{"TableName": t.name, "TableArn": tableARN(t.name), "TableId": "id-" + t.name, "ItemCount": len(t.items), "TableSizeBytes": t.size,
		"CreationDateTime": 1700000000.0, "ProvisionedThroughput": m{"ReadCapacityUnits": t.rcu}}
	var keys, defs []m
	for i, k := range t.keys {
		kind := "HASH"
		if i == 1 {
			kind = "RANGE"
		}
		keys = append(keys, m{"AttributeName": k, "KeyType": kind})
		defs = append(defs, m{"AttributeName": k, "AttributeType": "S"})
	}
	d["KeySchema"], d["AttributeDefinitions"] = keys, defs
	if t.rcu == 0 {
		d["BillingModeSummary"] = m{"BillingMode": "PAY_PER_REQUEST"}
	}
	if t.stream {
		d["StreamSpecification"] = m{"StreamEnabled": true, "StreamViewType": "NEW_AND_OLD_IMAGES"}
		d["LatestStreamArn"] = tableARN(t.name) + "/stream/2026-12-26T00:00:00.000"
	}
	for k, v := range t.extra {
		d[k] = v
	}
	return d
}

func (f *fakeAWS) json(w http.ResponseWriter, op, key string, in m) {
	reply := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	t := f.table(in)
	if t == nil && op != "ListTables" && op != "DescribeExport" && op != "GetShardIterator" && op != "GetRecords" {
		f.fail(w, 400, "ResourceNotFoundException")
		return
	}
	isStream := false
	if arn, ok := in["ResourceArn"].(string); ok {
		isStream = strings.Contains(arn, "/stream/")
	}
	switch op {
	case "ListTables":
		var names []string
		for n := range f.tables {
			names = append(names, n)
		}
		slices.Sort(names)
		if from, ok := in["ExclusiveStartTableName"].(string); ok {
			names = slices.DeleteFunc(names, func(n string) bool { return n <= from })
		}
		out := m{}
		if len(names) > 2 { // small pages, to make the client follow them
			names = names[:2]
			out["LastEvaluatedTableName"] = names[1]
		}
		out["TableNames"] = names
		reply(out)
	case "DescribeTable":
		reply(m{"Table": f.describe(t)})
	case "DescribeContinuousBackups":
		status := "DISABLED"
		if t.pitr {
			status = "ENABLED"
		}
		reply(m{"ContinuousBackupsDescription": m{"ContinuousBackupsStatus": "ENABLED", "PointInTimeRecoveryDescription": m{"PointInTimeRecoveryStatus": status}}})
	case "DescribeTimeToLive":
		d := m{"TimeToLiveStatus": "DISABLED"}
		if t.ttl != "" {
			d = m{"TimeToLiveStatus": "ENABLED", "AttributeName": t.ttl}
		}
		reply(m{"TimeToLiveDescription": d})
	case "ListBackups":
		var out []m
		for _, b := range t.backups {
			out = append(out, m{"BackupArn": tableARN(t.name) + "/backup/" + b, "BackupName": b, "BackupType": "USER", "BackupStatus": "AVAILABLE"})
		}
		reply(m{"BackupSummaries": out})
	case "ListExports":
		var out []m
		for _, e := range t.exports {
			out = append(out, m{"ExportArn": tableARN(t.name) + "/export/" + e, "ExportStatus": "COMPLETED"})
		}
		reply(m{"ExportSummaries": out})
	case "DescribeExport":
		reply(m{"ExportDescription": m{"S3Bucket": "shop-exports", "S3Prefix": "ddb", "S3BucketOwner": "999999999999"}})
	case "Scan":
		f.scan(w, t, in)
	case "GetResourcePolicy":
		text := t.policy
		if isStream {
			text = t.streamPol
		}
		if text == "" {
			f.fail(w, 400, "PolicyNotFoundException")
			return
		}
		reply(m{"Policy": text, "RevisionId": strconv.Itoa(t.revision)})
	case "PutResourcePolicy", "DeleteResourcePolicy":
		if key != changeKey {
			f.t.Errorf("%s by the key that scans", op)
		}
		expect, _ := in["ExpectedRevisionId"].(string)
		have := strconv.Itoa(t.revision)
		if t.policy == "" {
			have = "NO_POLICY"
		}
		if expect == "" {
			f.t.Errorf("%s without an expected revision", op)
		}
		if expect != have {
			f.fail(w, 400, "PolicyNotFoundException")
			return
		}
		t.policy, _ = in["Policy"].(string)
		t.revision++
		reply(m{"RevisionId": strconv.Itoa(t.revision)})
	case "DescribeStream":
		reply(m{"StreamDescription": m{"Shards": []m{{"ShardId": "shardId-" + t.name}}}})
	case "GetShardIterator":
		if in["ShardIteratorType"] != "TRIM_HORIZON" {
			f.fail(w, 400, "ValidationException")
			return
		}
		reply(m{"ShardIterator": in["ShardId"].(string)[len("shardId-"):] + "/0"})
	case "GetRecords":
		name, from, _ := strings.Cut(in["ShardIterator"].(string), "/")
		n, _ := strconv.Atoi(from)
		records := []m{}
		if n < len(f.tables[name].records) {
			records = append(records, m{"eventName": "MODIFY", "dynamodb": m{"ApproximateCreationDateTime": float64(f.tables[name].records[n].Unix()),
				"NewImage": m{"note": m{"S": "secret-canary in a record"}}}})
			n++
		}
		// An open shard always has a further iterator.
		reply(m{"Records": records, "NextShardIterator": name + "/" + strconv.Itoa(n)})
	default:
		f.t.Errorf("a request that no page documents: %s", op)
		f.fail(w, 400, "UnknownOperationException")
	}
}

func (f *fakeAWS) scan(w http.ResponseWriter, t *fakeTable, in m) {
	f.scans = append(f.scans, in)
	segment, total := 0, 1
	if v, ok := in["TotalSegments"].(float64); ok {
		total, segment = int(v), int(in["Segment"].(float64))
	}
	limit := 1 << 30
	if v, ok := in["Limit"].(float64); ok {
		limit = int(v)
	}
	start := 0
	if from, ok := in["ExclusiveStartKey"].(m); ok {
		for i, it := range t.items {
			if fmt.Sprint(it[t.keys[0]]) == fmt.Sprint(from[t.keys[0]]) {
				start = i + 1
			}
		}
	}
	items, last := []m{}, -1
	for i := start; i < len(t.items) && len(items) < limit; i++ {
		if i%total == segment {
			items, last = append(items, t.items[i]), i
		}
	}
	out := m{"Items": items, "Count": len(items), "ConsumedCapacity": m{"CapacityUnits": 0.5 * float64(len(items))}}
	if len(items) == limit && last+total < len(t.items) {
		key := m{}
		for _, k := range t.keys {
			key[k] = t.items[last][k]
		}
		out["LastEvaluatedKey"] = key
	}
	_ = json.NewEncoder(w).Encode(out)
}

func (f *fakeAWS) query(w http.ResponseWriter, key string, body []byte) {
	form, err := url.ParseQuery(string(body))
	if err != nil {
		f.t.Error(err)
	}
	op := form.Get("Action")
	f.calls = append(f.calls, op)
	w.Header().Set("Content-Type", "text/xml")
	if f.deny[op] {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `<ErrorResponse><Error><Code>AccessDenied</Code><Message>no</Message></Error></ErrorResponse>`)
		return
	}
	switch op {
	case "GetCallerIdentity":
		fmt.Fprintf(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>%s</Account><Arn>%s</Arn><UserId>u</UserId></GetCallerIdentityResult></GetCallerIdentityResponse>`, acct, f.caller[key])
	case "GetAccountAuthorizationDetails":
		var b strings.Builder
		b.WriteString(`<GetAccountAuthorizationDetailsResponse><GetAccountAuthorizationDetailsResult><IsTruncated>false</IsTruncated>`)
		list := func(outer, kind, nameTag, policyTag string, all []principal) {
			b.WriteString("<" + outer + ">")
			for _, p := range all {
				fmt.Fprintf(&b, "<member><%s>%s</%s><Arn>arn:aws:iam::%s:%s/%s</Arn><%s>", nameTag, p.name, nameTag, acct, kind, p.name, policyTag)
				for i, doc := range p.policies {
					fmt.Fprintf(&b, "<member><PolicyName>p%d</PolicyName><PolicyDocument>%s</PolicyDocument></member>", i, url.PathEscape(doc))
				}
				b.WriteString("</" + policyTag + ">")
				if len(p.groups) > 0 {
					b.WriteString("<GroupList>")
					for _, g := range p.groups {
						b.WriteString("<member>" + g + "</member>")
					}
					b.WriteString("</GroupList>")
				}
				if p.trust != "" {
					b.WriteString("<AssumeRolePolicyDocument>" + url.PathEscape(p.trust) + "</AssumeRolePolicyDocument>")
				}
				b.WriteString("</member>")
			}
			b.WriteString("</" + outer + ">")
		}
		list("UserDetailList", "user", "UserName", "UserPolicyList", f.users)
		list("GroupDetailList", "group", "GroupName", "GroupPolicyList", f.groups)
		list("RoleDetailList", "role", "RoleName", "RolePolicyList", f.roles)
		b.WriteString(`</GetAccountAuthorizationDetailsResult></GetAccountAuthorizationDetailsResponse>`)
		fmt.Fprint(w, b.String())
	default:
		f.t.Errorf("a request that no page documents: %s", op)
		w.WriteHeader(http.StatusBadRequest)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// start leads the AWS host names to the stand-in, keeping the rule that the
// real transport applies when it dials.
func (f *fakeAWS) start() {
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	f.t.Cleanup(srv.Close)
	old := wrapTransport
	wrapTransport = func(policy *netx.Policy, _ http.RoundTripper) http.RoundTripper {
		return roundTrip(func(r *http.Request) (*http.Response, error) {
			if _, ok := policy.Check(r.URL.Hostname(), 443); !ok || r.URL.Scheme != "https" {
				f.t.Errorf("a request to a host that is not allowed: %s", r.URL.Host)
				return nil, netx.ErrNotAllowed
			}
			out := r.Clone(r.Context())
			out.Host = r.URL.Hostname()
			u, _ := url.Parse(srv.URL)
			out.URL.Scheme, out.URL.Host = u.Scheme, u.Host
			return http.DefaultTransport.RoundTrip(out)
		})
	}
	f.t.Cleanup(func() { wrapTransport = old })
}

func (f *fakeAWS) config(extra map[string]string) connector.Config {
	settings := map[string]string{"regions": region, "credential_mode": "static", "access_key_id": scanKey, "change_access_key_id": changeKey}
	for k, v := range extra {
		settings[k] = v
	}
	cfg := connector.Config{Settings: settings, Budget: connector.Budget{RequestsPerSecond: 100000},
		Secrets: func(_ context.Context, k string) (string, error) {
			switch k {
			case "secret_access_key":
				return scanSecret, nil
			case "change_secret_access_key":
				return changeSecret, nil
			}
			return "", nil
		}}
	rules, err := New().Endpoints(cfg)
	if err != nil {
		f.t.Fatal(err)
	}
	cfg.Net = netx.NewPolicy(rules...)
	return cfg
}
