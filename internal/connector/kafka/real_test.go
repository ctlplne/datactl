//go:build connectors

package kafka

// These tests run against a real broker in a container, one with an authorizer
// and SASL and one without. They need the image that the servers package names;
// without it they fail and say so.

import (
	"context"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
	"github.com/twmb/franz-go/pkg/sasl/plain"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest/servers"
	"github.com/ctlplne/datactl/internal/netx"
)

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().(*net.TCPAddr).Port
}

// startKafka runs one broker in KRaft mode.
func startKafka(t *testing.T, secured bool) *servers.Server {
	t.Helper()
	port := freePort(t)
	protocol := "PLAINTEXT"
	env := map[string]string{
		"KAFKA_NODE_ID": "1", "KAFKA_PROCESS_ROLES": "broker,controller",
		"KAFKA_CONTROLLER_LISTENER_NAMES": "CONTROLLER", "KAFKA_CONTROLLER_QUORUM_VOTERS": "1@localhost:9093",
		"KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR": "1", "KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR": "1", "KAFKA_TRANSACTION_STATE_LOG_MIN_ISR": "1",
		"KAFKA_GROUP_INITIAL_REBALANCE_DELAY_MS": "0",
	}
	if secured {
		protocol = "SASL_PLAINTEXT"
		var users []string
		for _, u := range []string{"admin", "datactl", "ann", "bo"} {
			users = append(users, `user_`+u+`="`+pw+`"`)
		}
		// In a variable name an underscore of the setting is written twice.
		env["KAFKA_LISTENER_NAME_SASL__PLAINTEXT_PLAIN_SASL_JAAS_CONFIG"] = `org.apache.kafka.common.security.plain.PlainLoginModule required username="admin" password="` + pw + `" ` + strings.Join(users, " ") + `;`
		// The image refuses to start a SASL listener without this variable,
		// whatever it holds.
		env["KAFKA_OPTS"] = "-Ddatactl.test=1"
		env["KAFKA_SASL_ENABLED_MECHANISMS"] = "PLAIN"
		env["KAFKA_SASL_MECHANISM_INTER_BROKER_PROTOCOL"] = "PLAIN"
		env["KAFKA_AUTHORIZER_CLASS_NAME"] = "org.apache.kafka.metadata.authorizer.StandardAuthorizer"
		// The controller listener does not sign in.
		env["KAFKA_SUPER_USERS"] = "User:admin;User:ANONYMOUS"
	}
	env["KAFKA_LISTENERS"] = protocol + "://:9092,CONTROLLER://:9093"
	env["KAFKA_ADVERTISED_LISTENERS"] = protocol + "://127.0.0.1:" + strconv.Itoa(port)
	env["KAFKA_LISTENER_SECURITY_PROTOCOL_MAP"] = "CONTROLLER:PLAINTEXT," + protocol + ":" + protocol
	env["KAFKA_INTER_BROKER_LISTENER_NAME"] = protocol
	return servers.Start(t, servers.Spec{Kind: "kafka", Env: env, HostPort: port, Memory: "1g", DataDir: "-"})
}

func realClient(t *testing.T, srv *servers.Server, user string) *kgo.Client {
	t.Helper()
	opts := []kgo.Opt{kgo.SeedBrokers(srv.Addr()), kgo.DisableClientMetrics()}
	if user != "" {
		opts = append(opts, kgo.SASL(plain.Auth{User: user, Pass: pw}.AsMechanism()))
	}
	c, err := kgo.NewClient(opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func realConfig(srv *servers.Server, extra map[string]string) connector.Config {
	settings := map[string]string{"brokers": srv.Addr(), "tls": "disable", "mechanism": "PLAIN", "user": "datactl", "change_user": "admin"}
	for k, v := range extra {
		settings[k] = v
	}
	return connector.Config{Settings: settings, Net: netx.NewPolicy(netx.Rule{Host: srv.Host, Port: srv.Port, Purpose: "test broker"}),
		Secrets: func(context.Context, string) (string, error) { return pw, nil }}
}

// ready waits until the broker takes a topic, and writes to it.
func ready(t *testing.T, admin *kgo.Client, topics ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	for _, name := range topics {
		req := kmsg.NewPtrCreateTopicsRequest()
		x := kmsg.NewCreateTopicsRequestTopic()
		x.Topic, x.NumPartitions, x.ReplicationFactor = name, 2, 1
		req.Topics = append(req.Topics, x)
		for {
			resp, err := req.RequestWith(ctx, admin)
			if err == nil && (resp.Topics[0].ErrorCode == 0 || resp.Topics[0].ErrorCode == 36) {
				break
			}
			if ctx.Err() != nil {
				t.Fatal("the broker took no topic:", err)
			}
			time.Sleep(200 * time.Millisecond)
		}
		for {
			err := admin.ProduceSync(ctx, &kgo.Record{Topic: name, Value: []byte(`{"email":"ada@example.org"}`)}).FirstErr()
			if err == nil {
				break
			}
			if ctx.Err() != nil {
				t.Fatal(err)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
}

func TestAgainstARealBrokerWithACLs(t *testing.T) {
	ctx := context.Background()
	srv := startKafka(t, true)
	admin := realClient(t, srv, "admin")
	ready(t, admin, "orders", "payments")
	b := &broker{t: t, admin: admin}
	for _, op := range []kmsg.ACLOperation{kmsg.ACLOperationRead, kmsg.ACLOperationDescribeConfigs} {
		b.acl("User:datactl", kmsg.ACLResourceTypeTopic, "*", kmsg.ACLResourcePatternTypeLiteral, op, true)
	}
	b.acl("User:datactl", kmsg.ACLResourceTypeGroup, "*", kmsg.ACLResourcePatternTypeLiteral, kmsg.ACLOperationDescribe, true)
	for _, op := range []kmsg.ACLOperation{kmsg.ACLOperationDescribe, kmsg.ACLOperationDescribeConfigs} {
		b.acl("User:datactl", kmsg.ACLResourceTypeCluster, "kafka-cluster", kmsg.ACLResourcePatternTypeLiteral, op, true)
	}
	b.acl("User:ann", kmsg.ACLResourceTypeTopic, "ord", kmsg.ACLResourcePatternTypePrefixed, kmsg.ACLOperationRead, true)
	b.acl("User:*", kmsg.ACLResourceTypeTopic, "payments", kmsg.ACLResourcePatternTypeLiteral, kmsg.ACLOperationWrite, true)
	b.acl("User:bo", kmsg.ACLResourceTypeTopic, "payments", kmsg.ACLResourcePatternTypeLiteral, kmsg.ACLOperationWrite, false)

	opened, err := New().Open(ctx, realConfig(srv, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = opened.Close() }()
	s := opened.(*session)
	rep, err := s.Check(ctx)
	if err != nil || len(rep.Missing) != 0 || !strings.Contains(rep.ReadProof, "fetched one record") {
		t.Fatalf("check: %+v %v", rep, err)
	}
	objs := discover(t, s)
	o := objs["topic/orders"]
	rows, stats := read(t, s, o, connector.ReadPlan{Mode: "full"})
	if len(rows) != 1 || rows[0]["email"] != "ada@example.org" || !stats.Complete || o.Attributes["retention_ms"] == "" {
		t.Fatalf("%v %+v %v", rows, stats, o.Attributes)
	}
	got := readFacts(t, s)
	if len(got.gaps) != 0 {
		t.Errorf("gaps: %v", got.gaps)
	}
	// The broker itself is the judge.
	for _, u := range []string{"ann", "bo"} {
		client := realClient(t, srv, u)
		for _, topic := range []string{"orders", "payments"} {
			id := "kafka:" + s.cluster + "/topic/" + topic
			attempt, cancel := context.WithTimeout(ctx, 20*time.Second)
			err := client.ProduceSync(attempt, &kgo.Record{Topic: topic, Value: []byte("x")}).FirstErr()
			cancel()
			if want := got.can("kafka:user:"+u, id, "write"); want != (err == nil) {
				t.Errorf("%s writes %s: datactl %v, the broker: %v", u, topic, want, err)
			}
			if want, have := got.can("kafka:user:"+u, id, "read"), tryFetch(ctx, t, b, client, topic); want != have {
				t.Errorf("%s reads %s: datactl %v, the broker %v", u, topic, want, have)
			}
		}
	}
	// Nothing that datactl did left a consumer group behind.
	groups, err := kmsg.NewPtrListGroupsRequest().RequestWith(ctx, admin)
	if err != nil || len(groups.Groups) != 0 {
		t.Errorf("consumer groups: %v %v", groups.Groups, err)
	}
	changer, err := New().(connector.ChangeOpener).OpenChanger(ctx, realConfig(srv, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = changer.Close() }()
	ref := ""
	for _, g := range got.grants {
		if g.Principal == "kafka:user:ann" && slices.Contains(g.Actions, "read") {
			ref = g.ChangeRef
		}
	}
	was, err := changer.Inspect(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	// A broker applies ACL changes through its log, so the look after the write
	// can come before them; then the outcome is reported as uncertain.
	if err := changer.Apply(ctx, ref, was); err != nil {
		t.Log(err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		now, err := changer.Inspect(ctx, ref)
		if err == nil && now.Applied {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the ACL is still there: %+v %v", now, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func TestAgainstARealBrokerWithoutAnAuthorizer(t *testing.T) {
	ctx := context.Background()
	srv := startKafka(t, false)
	ready(t, realClient(t, srv, ""), "orders")
	opened, err := New().Open(ctx, realConfig(srv, map[string]string{"mechanism": "none", "user": ""}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = opened.Close() }()
	s := opened.(*session)
	got := readFacts(t, s)
	for _, a := range everyAction {
		if !got.can("kafka:anonymous", "kafka:"+s.cluster+"/topic/orders", a) {
			t.Errorf("a client that does not sign in cannot %s", a)
		}
	}
}
