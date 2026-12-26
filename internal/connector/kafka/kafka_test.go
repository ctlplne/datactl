package kafka

// The stand-in is kfake, the in-memory broker of the franz-go project (BSD-3).
// It speaks the protocol, checks SCRAM sign-ins and enforces ACLs with code
// that shares nothing with this connector.

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/rand/v2"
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
	"time"

	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kfake"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
	"github.com/twmb/franz-go/pkg/sasl/scram"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

// card is put together at run time so that no scanner takes it for a real one.
var card = "45391488" + "03436467"

const pw = "test-password"

type broker struct {
	t     testing.TB
	c     *kfake.Cluster
	ca    string
	caDir string
	tls   *tls.Config
	mu    sync.Mutex
	seen  map[int16]int
	admin *kgo.Client
}

var scanACLs = []kfake.ACL{
	{Resource: kmsg.ACLResourceTypeTopic, Name: "*", Pattern: kmsg.ACLResourcePatternTypeLiteral, Operation: kmsg.ACLOperationRead, Allow: true},
	{Resource: kmsg.ACLResourceTypeTopic, Name: "*", Pattern: kmsg.ACLResourcePatternTypeLiteral, Operation: kmsg.ACLOperationDescribeConfigs, Allow: true},
	{Resource: kmsg.ACLResourceTypeGroup, Name: "*", Pattern: kmsg.ACLResourcePatternTypeLiteral, Operation: kmsg.ACLOperationDescribe, Allow: true},
	{Resource: kmsg.ACLResourceTypeCluster, Name: "kafka-cluster", Pattern: kmsg.ACLResourcePatternTypeLiteral, Operation: kmsg.ACLOperationDescribe, Allow: true},
	{Resource: kmsg.ACLResourceTypeCluster, Name: "kafka-cluster", Pattern: kmsg.ACLResourcePatternTypeLiteral, Operation: kmsg.ACLOperationDescribeConfigs, Allow: true},
}

// newBroker starts one broker behind TLS with SCRAM users and ACLs.
func newBroker(t testing.TB, users ...string) *broker {
	t.Helper()
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	b := &broker{t: t, seen: map[int16]int{}, caDir: t.TempDir(), tls: &tls.Config{RootCAs: nil, MinVersion: tls.VersionTLS12}}
	b.ca = filepath.Join(b.caDir, "ca.pem")
	if err := os.WriteFile(b.ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := []kfake.Opt{kfake.NumBrokers(1), kfake.ClusterID("shop-cluster"), kfake.TLS(&tls.Config{Certificates: srv.TLS.Certificates, MinVersion: tls.VersionTLS12}),
		kfake.EnableSASL(), kfake.EnableACLs(), kfake.Superuser("SCRAM-SHA-512", "admin", pw),
		kfake.User("SCRAM-SHA-512", "datactl", pw, scanACLs...), kfake.SeedTopics(2, "orders", "payments", "audit")}
	for _, u := range users {
		opts = append(opts, kfake.User("SCRAM-SHA-512", u, pw))
	}
	c, err := kfake.NewCluster(opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	b.c = c
	c.Control(func(r kmsg.Request) (kmsg.Response, error, bool) {
		c.KeepControl()
		b.mu.Lock()
		b.seen[r.Key()]++
		b.mu.Unlock()
		return nil, nil, false
	})
	b.admin = b.client("admin")
	return b
}

// client is an ordinary client of the cluster, as one of its users.
func (b *broker) client(user string, more ...kgo.Opt) *kgo.Client {
	b.t.Helper()
	roots := connector.Config{ReadFile: func(_ context.Context, p string) ([]byte, error) { return os.ReadFile(p) }}
	pool, err := roots.Authorities(context.Background(), b.ca)
	if err != nil {
		b.t.Fatal(err)
	}
	c, err := kgo.NewClient(append([]kgo.Opt{kgo.SeedBrokers(b.c.ListenAddrs()...), kgo.DialTLSConfig(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}),
		kgo.SASL(scram.Auth{User: user, Pass: pw}.AsSha512Mechanism()), kgo.DisableClientMetrics(), kgo.RequestRetries(1), kgo.RecordRetries(1)}, more...)...)
	if err != nil {
		b.t.Fatal(err)
	}
	b.t.Cleanup(c.Close)
	return c
}

func (b *broker) produce(topic string, key, value []byte, headers ...kgo.RecordHeader) {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := b.admin.ProduceSync(ctx, &kgo.Record{Topic: topic, Key: key, Value: value, Headers: headers}).FirstErr(); err != nil {
		b.t.Fatal(err)
	}
}

func (b *broker) acl(principal string, rt kmsg.ACLResourceType, name string, pattern kmsg.ACLResourcePatternType, op kmsg.ACLOperation, allow bool) {
	b.t.Helper()
	req := kmsg.NewPtrCreateACLsRequest()
	x := kmsg.NewCreateACLsRequestCreation()
	x.ResourceType, x.ResourceName, x.ResourcePatternType = rt, name, pattern
	x.Principal, x.Host, x.Operation, x.PermissionType = principal, "*", op, kmsg.ACLPermissionTypeDeny
	if allow {
		x.PermissionType = kmsg.ACLPermissionTypeAllow
	}
	req.Creations = append(req.Creations, x)
	resp, err := req.RequestWith(context.Background(), b.admin)
	if err != nil || resp.Results[0].ErrorCode != 0 {
		b.t.Fatal("create ACL", err)
	}
}

func (b *broker) config(extra map[string]string) connector.Config {
	settings := map[string]string{"brokers": strings.Join(b.c.ListenAddrs(), ","), "tls_ca": b.ca, "user": "datactl", "change_user": "admin", "super_users": "User:admin"}
	for k, v := range extra {
		settings[k] = v
	}
	var rules []netx.Rule
	addrs := b.c.ListenAddrs()
	if raw := settings["schema_registry_url"]; raw != "" {
		addrs = append(addrs, strings.TrimPrefix(raw, "http://"))
	}
	for _, a := range addrs {
		h, p, err := net.SplitHostPort(a)
		if err != nil {
			b.t.Fatal(err)
		}
		n, _ := strconv.Atoi(p)
		rules = append(rules, netx.Rule{Host: h, Port: n, Purpose: "stand-in"})
	}
	return connector.Config{Settings: settings, Net: netx.NewPolicy(rules...), Budget: connector.Budget{RequestsPerSecond: 10000},
		Secrets:  func(context.Context, string) (string, error) { return pw, nil },
		ReadFile: func(_ context.Context, p string) ([]byte, error) { return os.ReadFile(p) }}
}

func open(t testing.TB, b *broker, extra map[string]string) *session {
	t.Helper()
	s, err := New().Open(context.Background(), b.config(extra))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s.(*session)
}

func discover(t testing.TB, s *session) map[string]connector.Object {
	t.Helper()
	out := map[string]connector.Object{}
	if err := s.Discover(context.Background(), connector.Scope{}, "", func(o connector.Object) error {
		out[o.Ref.Path] = o
		return nil
	}, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	return out
}

func read(t testing.TB, s *session, o connector.Object, plan connector.ReadPlan) ([]map[string]string, connector.ReadStats) {
	t.Helper()
	for _, c := range o.Columns {
		plan.Columns = append(plan.Columns, c.Name)
	}
	var rows []map[string]string
	stats, err := s.ReadTable(context.Background(), o.Ref, plan, func(r connector.Row) error {
		row := map[string]string{}
		for i, v := range r.Values {
			if v != nil {
				row[plan.Columns[i]] = *v
			}
		}
		rows = append(rows, row)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return rows, stats
}

func framed(id uint32, body []byte) []byte {
	return append(binary.BigEndian.AppendUint32([]byte{0}, id), body...)
}

func schemaRegistry(t testing.TB) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "reader" || p != pw || r.Method != http.MethodGet {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/schemas/ids/1":
			_ = json.NewEncoder(w).Encode(map[string]string{"schema": `{"type":"record","name":"Order","fields":[{"name":"id","type":"long"},{"name":"email","type":["null","string"]},{"name":"tags","type":{"type":"array","items":"string"}}]}`})
		case "/schemas/ids/2":
			_ = json.NewEncoder(w).Encode(map[string]string{"schemaType": "PROTOBUF", "schema": `syntax = "proto3"; message P { string name = 1; }`})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestTopicsAreListedAndReadWithoutJoiningAGroup(t *testing.T) {
	b := newBroker(t)
	// An Avro datum: id 7, the second branch of the union, one tag.
	avroOrder := []byte{14, 2, 14}
	avroOrder = append(avroOrder, "a@b.org"...)
	avroOrder = append(avroOrder, 2, 6)
	avroOrder = append(avroOrder, "new"...)
	avroOrder = append(avroOrder, 0)
	b.produce("orders", []byte("o1"), []byte(`{"customer":{"email":"ada@example.org"},"lines":[{"sku":"x"},{"sku":"y"}]}`), kgo.RecordHeader{Key: "trace", Value: []byte("t1")})
	b.produce("orders", []byte("o2"), []byte("plain text with card "+card))
	b.produce("orders", nil, []byte{0xff, 0x00, 0x01})
	b.produce("payments", []byte("p1"), framed(1, avroOrder))
	b.produce("payments", []byte("p2"), framed(2, append([]byte{0, 0x0a, 0x03}, "Ada"...)))
	b.produce("payments", []byte("p3"), framed(9, []byte{1}))
	registry := schemaRegistry(t)
	s := open(t, b, map[string]string{"schema_registry_url": registry, "schema_registry_user": "reader"})
	objs := discover(t, s)
	var paths []string
	for p := range objs {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	if want := []string{"", "topic/audit", "topic/orders", "topic/payments"}; !slices.Equal(paths, want) {
		t.Fatalf("%q", paths)
	}
	o := objs["topic/orders"]
	var cols []string
	for _, c := range o.Columns {
		cols = append(cols, c.Name)
	}
	if o.Rows != 3 || o.Attributes["partitions"] != "2" || o.Attributes["cleanup_policy"] == "" ||
		!slices.Equal(cols, append(slices.Clone(fixedColumns), "customer.email", "lines[].sku")) {
		t.Errorf("%+v %q", o.Attributes, cols)
	}
	rows, stats := read(t, s, o, connector.ReadPlan{Mode: "full"})
	all, _ := json.Marshal(rows)
	if len(rows) != 3 || !stats.Complete || !strings.Contains(string(all), "ada@example.org") || !strings.Contains(string(all), `"lines[].sku":"[\"x\",\"y\"]"`) ||
		!strings.Contains(string(all), card) || !strings.Contains(string(all), `"_headers":"{\"trace\":\"t1\"}"`) {
		t.Errorf("%s %+v", all, stats)
	}
	p := objs["topic/payments"]
	rows, _ = read(t, s, p, connector.ReadPlan{Mode: "full"})
	all, _ = json.Marshal(rows)
	for _, want := range []string{`"email":"a@b.org"`, `"id":"7"`, `"tags[]":"new"`, `"f1":"Ada"`} {
		if !strings.Contains(string(all), want) {
			t.Errorf("%s is missing in %s", want, all)
		}
	}
	notes := strings.Join(s.Notes(), "; ")
	for _, want := range []string{"not text", "numbers", "schema registry did not give"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes %q", notes)
		}
	}

	// A sample is bounded and the same every time; a full read goes on where
	// it stopped.
	for i := range 40 {
		b.produce("audit", []byte(strconv.Itoa(i)), []byte("entry "+strconv.Itoa(i)))
	}
	a := discover(t, s)["topic/audit"]
	if a.Ref.Revision == objs["topic/audit"].Ref.Revision {
		t.Error("the revision did not change with the records")
	}
	one, stats := read(t, s, a, connector.ReadPlan{Mode: "sample", MaxRows: 8})
	two, _ := read(t, s, a, connector.ReadPlan{Mode: "sample", MaxRows: 8})
	if len(one) < 2 || len(one) > 8 || stats.Complete || fmt.Sprint(len(one)) != fmt.Sprint(len(two)) {
		t.Errorf("sample of %d, then %d, %+v", len(one), len(two), stats)
	}
	got := map[string]bool{}
	plan := connector.ReadPlan{Mode: "full", MaxRows: 15}
	for range 5 {
		rows, stats = read(t, s, a, plan)
		for _, r := range rows {
			got[r["_value"]] = true
		}
		if stats.Complete {
			break
		}
		plan.Since = stats.Resume
	}
	if len(got) != 40 || !stats.Complete {
		t.Errorf("%d records, %+v", len(got), stats)
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	for key, name := range map[int16]string{8: "OffsetCommit", 11: "JoinGroup", 14: "SyncGroup", 68: "ConsumerGroupHeartbeat", 19: "CreateTopics", 71: "telemetry", 72: "telemetry"} {
		if b.seen[key] != 0 {
			t.Errorf("%s was sent %d times", name, b.seen[key])
		}
	}
	if b.seen[1] == 0 {
		t.Error("nothing was fetched")
	}
}

type facts struct {
	principals map[string]*connector.Principal
	member     map[string][]string
	grants     []connector.Grant
	gaps       map[string]string
}

func readFacts(t testing.TB, s *session) facts {
	t.Helper()
	out := facts{principals: map[string]*connector.Principal{}, member: map[string][]string{}, gaps: map[string]string{}}
	if err := s.ReadAccess(context.Background(), connector.Scope{}, func(x connector.AccessFact) error {
		switch {
		case x.Principal != nil:
			out.principals[x.Principal.Ref.ID] = x.Principal
		case x.Membership != nil:
			out.member[x.Membership.Member] = append(out.member[x.Membership.Member], x.Membership.Group)
		case x.Grant != nil:
			if out.principals[x.Grant.Principal] == nil {
				t.Errorf("a grant before its principal %s", x.Grant.Principal)
			}
			out.grants = append(out.grants, *x.Grant)
		case x.Gap != nil:
			out.gaps[x.Gap.Object] = x.Gap.Reason
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func (f facts) can(who, object, action string) bool {
	held := map[string]bool{who: true}
	queue := []string{who}
	for len(queue) > 0 {
		for _, g := range f.member[queue[0]] {
			if !held[g] {
				held[g] = true
				queue = append(queue, g)
			}
		}
		queue = queue[1:]
	}
	yes := false
	for _, g := range f.grants {
		cluster, _, _ := strings.Cut(object, "/")
		onIt := g.Resource == object || g.Resource == cluster && g.Attributes["scope"] != "this"
		if held[g.Principal] && onIt && slices.Contains(g.Actions, action) {
			if g.Effect == "deny" {
				return false
			}
			yes = true
		}
	}
	return yes
}

// TestAccessAgreesWithWhatTheBrokerAllows makes random ACLs, then lets each
// user try to write and to read, and compares what the broker did with what
// the facts say.
func TestAccessAgreesWithWhatTheBrokerAllows(t *testing.T) {
	ctx := context.Background()
	users, topics := []string{"ann", "bo"}, []string{"orders", "payments", "audit"}
	compared := 0
	for seed := range uint64(12) {
		r := rand.New(rand.NewPCG(seed, 9))
		b := newBroker(t, users...)
		for range 7 {
			principal := []string{"User:ann", "User:bo", "User:*"}[r.IntN(3)]
			name, pattern := []string{"orders", "pay", "*", "a", "payments"}[r.IntN(5)], kmsg.ACLResourcePatternTypeLiteral
			if name == "pay" || name == "a" {
				pattern = kmsg.ACLResourcePatternTypePrefixed
			}
			op := []kmsg.ACLOperation{kmsg.ACLOperationRead, kmsg.ACLOperationWrite, kmsg.ACLOperationAll, kmsg.ACLOperationDescribe}[r.IntN(4)]
			b.acl(principal, kmsg.ACLResourceTypeTopic, name, pattern, op, r.IntN(4) > 0)
		}
		s := open(t, b, nil)
		got := readFacts(t, s)
		// A denial can hide a topic from the scanning user as well; what it
		// does not see it says nothing about.
		visible, err := s.listTopics(ctx, connector.Scope{})
		if err != nil {
			t.Fatal(err)
		}
		if len(got.gaps) != 0 {
			t.Fatalf("seed %d: %v", seed, got.gaps)
		}
		for _, u := range users {
			client := b.client(u)
			for _, name := range topics {
				if !slices.ContainsFunc(visible, func(x topic) bool { return x.name == name }) {
					continue
				}
				compared++
				id := "kafka:shop-cluster/topic/" + name
				// Write: produce. Read: fetch from partition 0.
				wrote := tryProduce(ctx, t, b, client, name)
				readOK := tryFetch(ctx, t, b, client, name)
				if want := got.can("kafka:user:"+u, id, "write"); want != wrote {
					t.Errorf("seed %d: %s writes %s: datactl %v, the broker %v\n%+v", seed, u, name, want, wrote, got.grants)
				}
				if want := got.can("kafka:user:"+u, id, "read"); want != readOK {
					t.Errorf("seed %d: %s reads %s: datactl %v, the broker %v", seed, u, name, want, readOK)
				}
			}
		}
		if t.Failed() {
			return
		}
	}
	if compared < 40 {
		t.Errorf("only %d users and topics were compared", compared)
	}
}

func tryProduce(ctx context.Context, t testing.TB, b *broker, c *kgo.Client, topic string) bool {
	t.Helper()
	req := kmsg.NewPtrProduceRequest()
	req.Acks, req.TimeoutMillis = -1, 5000
	x := kmsg.NewProduceRequestTopic()
	x.Topic = topic
	md := kmsg.NewPtrMetadataRequest()
	// The administrator asks for the identifier: a user without rights on the
	// topic is not told it.
	m, err := md.RequestWith(ctx, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	for _, mt := range m.Topics {
		if mt.Topic != nil && *mt.Topic == topic {
			x.TopicID = mt.TopicID
		}
	}
	p := kmsg.NewProduceRequestTopicPartition()
	x.Partitions = append(x.Partitions, p)
	req.Topics = append(req.Topics, x)
	resp, err := req.RequestWith(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	// Authorization is checked before the empty batch is looked at.
	for _, rt := range resp.Topics {
		for _, rp := range rt.Partitions {
			return rp.ErrorCode != kerr.TopicAuthorizationFailed.Code
		}
	}
	return false
}

func tryFetch(ctx context.Context, t testing.TB, b *broker, c *kgo.Client, topic string) bool {
	t.Helper()
	m, err := kmsg.NewPtrMetadataRequest().RequestWith(ctx, b.admin)
	if err != nil {
		t.Fatal(err)
	}
	req := kmsg.NewPtrFetchRequest()
	req.MaxWaitMillis, req.MaxBytes = 100, 1<<20
	x := kmsg.NewFetchRequestTopic()
	x.Topic = topic
	for _, mt := range m.Topics {
		if mt.Topic != nil && *mt.Topic == topic {
			x.TopicID = mt.TopicID
		}
	}
	p := kmsg.NewFetchRequestTopicPartition()
	p.PartitionMaxBytes = 1 << 20
	x.Partitions = append(x.Partitions, p)
	req.Topics = append(req.Topics, x)
	resp, err := req.RequestWith(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	for _, rt := range resp.Topics {
		for _, rp := range rt.Partitions {
			return rp.ErrorCode != kerr.TopicAuthorizationFailed.Code
		}
	}
	return false
}

func TestNoAuthorizerAndOpenByDefaultAreReadableByEverybody(t *testing.T) {
	b := newBroker(t, "ann")
	got := readFacts(t, open(t, b, map[string]string{"allow_if_no_acl": "true"}))
	// audit has the scanning user's rights on every topic, so it has an ACL.
	if got.can("kafka:user:ann", "kafka:shop-cluster/topic/orders", "write") {
		t.Error("a topic with an ACL is not open")
	}
	b.c.ControlKey(29, func(r kmsg.Request) (kmsg.Response, error, bool) {
		b.c.KeepControl()
		resp := r.ResponseKind().(*kmsg.DescribeACLsResponse)
		resp.ErrorCode = kerr.SecurityDisabled.Code
		return resp, nil, true
	})
	s := open(t, b, nil)
	got = readFacts(t, s)
	for _, a := range everyAction {
		if !got.can("kafka:everyone", "kafka:shop-cluster/topic/orders", a) || !got.can("kafka:anonymous", "kafka:shop-cluster/topic/audit", a) {
			t.Errorf("everybody cannot %s", a)
		}
	}
	rep, err := s.Check(context.Background())
	if err != nil || !strings.Contains(strings.Join(rep.Warnings, " "), "no authorizer") {
		t.Errorf("%+v %v", rep, err)
	}
}

func TestSuperUsersTokensAndWhatMayNotBeRead(t *testing.T) {
	b := newBroker(t, "ann")
	b.acl("User:ann", kmsg.ACLResourceTypeCluster, "kafka-cluster", kmsg.ACLResourcePatternTypeLiteral, kmsg.ACLOperationAlter, true)
	got := readFacts(t, open(t, b, map[string]string{"super_users": ""}))
	// The super users are not named, so there are some that nobody knows.
	if p := got.principals[superID]; p == nil || p.Attributes["members"] != connector.MembersUnknown {
		t.Error("unknown super users are missing")
	}
	// Alter on the cluster gives administration of everything.
	if !got.can("kafka:user:ann", "kafka:shop-cluster/topic/orders", "admin") || got.can("kafka:user:ann", "kafka:shop-cluster/topic/orders", "read") {
		t.Error("alter on the cluster")
	}
	b.c.ControlKey(29, func(r kmsg.Request) (kmsg.Response, error, bool) {
		b.c.KeepControl()
		resp := r.ResponseKind().(*kmsg.DescribeACLsResponse)
		resp.ErrorCode = kerr.ClusterAuthorizationFailed.Code
		return resp, nil, true
	})
	got = readFacts(t, open(t, b, map[string]string{"allow_if_no_acl": "true"}))
	if got.gaps["kafka:shop-cluster"] == "" {
		t.Error("no gap")
	}
	if got.can("kafka:everyone", "kafka:shop-cluster/topic/orders", "read") {
		t.Error("ACLs that may not be read are not the same as no ACLs")
	}
}

func TestAnACLIsRemovedOnlyFromTheReviewedStateAndCanBePutBack(t *testing.T) {
	ctx := context.Background()
	b := newBroker(t, "ann")
	b.acl("User:ann", kmsg.ACLResourceTypeTopic, "orders", kmsg.ACLResourcePatternTypeLiteral, kmsg.ACLOperationRead, true)
	s := open(t, b, nil)
	var ref string
	for _, g := range readFacts(t, s).grants {
		if g.Principal == "kafka:user:ann" && g.ChangeRef != "" {
			ref = g.ChangeRef
		}
	}
	c, err := New().(connector.ChangeOpener).OpenChanger(ctx, b.config(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if who, err := c.Identity(ctx); err != nil || who != "admin" {
		t.Fatalf("%q %v", who, err)
	}
	was, err := c.Inspect(ctx, ref)
	if err != nil || was.Applied || !strings.Contains(was.Text, "same second") {
		t.Fatalf("%+v %v", was, err)
	}
	b.acl("User:ann", kmsg.ACLResourceTypeTopic, "orders", kmsg.ACLResourcePatternTypeLiteral, kmsg.ACLOperationWrite, true)
	if err := c.Apply(ctx, ref, was); !errors.Is(err, connector.ErrConflict) {
		t.Fatalf("after another edit: %v", err)
	}
	if was, err = c.Inspect(ctx, ref); err != nil {
		t.Fatal(err)
	}
	if err := c.Apply(ctx, ref, was); err != nil {
		t.Fatal(err)
	}
	ann := b.client("ann")
	if tryFetch(ctx, t, b, ann, "orders") || !tryProduce(ctx, t, b, ann, "orders") {
		t.Error("the change did not take exactly the right to read")
	}
	if err := c.Revert(ctx, ref, was); err != nil {
		t.Fatal(err)
	}
	if !tryFetch(ctx, t, b, ann, "orders") {
		t.Error("the right to read did not come back")
	}
	if err := c.Revert(ctx, ref, was); !errors.Is(err, connector.ErrConflict) {
		t.Errorf("a second way back: %v", err)
	}
	if _, err := c.Inspect(ctx, "{}"); !errors.Is(err, connector.ErrImpossible) {
		t.Errorf("nonsense: %v", err)
	}
}

func TestCheckSaysWhatIsMissingTooMuchAndThatNoGroupIsJoined(t *testing.T) {
	ctx := context.Background()
	b := newBroker(t)
	b.produce("orders", nil, []byte("x"))
	rep, err := open(t, b, nil).Check(ctx)
	if err != nil || len(rep.Missing) != 0 || len(rep.Excess) != 0 || !strings.Contains(rep.ReadProof, "without joining a consumer group") || !strings.Contains(rep.ReadProof, "fetched one record") {
		t.Errorf("%+v %v", rep, err)
	}
	b.acl("User:datactl", kmsg.ACLResourceTypeTopic, "orders", kmsg.ACLResourcePatternTypeLiteral, kmsg.ACLOperationWrite, true)
	b.acl("User:datactl", kmsg.ACLResourceTypeGroup, "g", kmsg.ACLResourcePatternTypeLiteral, kmsg.ACLOperationRead, true)
	rep, err = open(t, b, nil).Check(ctx)
	if err != nil || len(rep.Excess) != 2 {
		t.Errorf("%q %v", rep.Excess, err)
	}
}

func TestOnlyConfiguredBrokersAreDialledAndTLSIsVerified(t *testing.T) {
	b := newBroker(t)
	cfg := b.config(nil)
	delete(cfg.Settings, "tls_ca")
	if _, err := New().Open(context.Background(), cfg); err == nil {
		t.Error("an unknown authority was accepted")
	}
	cfg = b.config(nil)
	cfg.Net = netx.NewPolicy()
	if _, err := New().Open(context.Background(), cfg); err == nil {
		t.Error("a broker that is not allowed was dialled")
	}
}

func TestLeavingNamesWhatWasSetUp(t *testing.T) {
	steps := New().(connector.Leaver).Leaving(connector.Config{Settings: map[string]string{"user": "datactl", "change_user": "x\nrm"}}, "")
	raw, _ := json.Marshal(steps)
	if len(steps) != 2 || !strings.Contains(string(raw), "User:datactl") || strings.Contains(string(raw), "x\\nrm") {
		t.Errorf("%s", raw)
	}
}

// TestADelegationTokenActsAsItsOwnerAndItsSecretIsWiped: kfake has no tokens,
// so the answer of a broker is built here.
func TestADelegationTokenActsAsItsOwnerAndItsSecretIsWiped(t *testing.T) {
	now := time.Now()
	live, old := kmsg.NewDescribeDelegationTokenResponseTokenDetail(), kmsg.NewDescribeDelegationTokenResponseTokenDetail()
	live.TokenID, live.PrincipalType, live.PrincipalName, live.HMAC, live.ExpiryTimestamp = "tk1", "User", "ann", []byte("secret-canary"), now.Add(time.Hour).UnixMilli()
	old.TokenID, old.PrincipalType, old.PrincipalName, old.ExpiryTimestamp = "tk0", "User", "ann", now.Add(-time.Hour).UnixMilli()
	list := []kmsg.DescribeDelegationTokenResponseTokenDetail{live, old}
	a := &collected{principals: map[string]*connector.Principal{}, memberships: map[[2]string]bool{}}
	a.tokens(list, now)
	if !a.memberships[[2]string{"kafka:token:tk1", "kafka:user:ann"}] || a.principals["kafka:token:tk0"] != nil {
		t.Errorf("%v %v", a.memberships, a.principals)
	}
	if string(list[0].HMAC) != strings.Repeat("\x00", len("secret-canary")) {
		t.Error("the secret was not wiped")
	}
}

// TestADenialTakesOnlyItsOwnOperation: a permission to write implies to
// describe; a denial of writing does not deny it.
func TestADenialTakesOnlyItsOwnOperation(t *testing.T) {
	b := binding{Operation: kmsg.ACLOperationWrite, Permission: kmsg.ACLPermissionTypeAllow}
	if got := actions(b); !slices.Equal(got, []string{"write", "list"}) {
		t.Errorf("allow: %v", got)
	}
	b.Permission = kmsg.ACLPermissionTypeDeny
	if got := actions(b); !slices.Equal(got, []string{"write"}) {
		t.Errorf("deny: %v", got)
	}
	b.Operation = kmsg.ACLOperationAll
	if got := actions(b); !slices.Equal(got, everyAction) {
		t.Errorf("deny all: %v", got)
	}
}
