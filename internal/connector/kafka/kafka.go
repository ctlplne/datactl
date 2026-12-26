package kafka

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/sasl"
	"github.com/twmb/franz-go/pkg/sasl/oauth"
	"github.com/twmb/franz-go/pkg/sasl/plain"
	"github.com/twmb/franz-go/pkg/sasl/scram"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

// Kind is the connector kind.
const Kind = "kafka"

// Register makes the connector available to connector.Lookup.
func Register() { connector.Register(New()) }

// New returns the connector without registering it.
func New() connector.Connector { return &conn{} }

type conn struct{}

const changeGrant = "remove_grant"

var descriptor = connector.Descriptor{
	Kind:    Kind,
	Title:   "Apache Kafka",
	Family:  "operations",
	Summary: "Reads topics, partitions, consumer groups and a bounded sample of records without joining a consumer group, and reports ACLs, SASL users, super users, delegation tokens and quotas.",
	Settings: []connector.Setting{
		{Key: "brokers", Binds: true, Title: "Brokers", Required: true, Example: "kafka1.internal.example:9093,kafka2.internal.example:9093",
			Help: "Every broker by the address that it advertises, as host:port. Only these are dialled, so a broker that is missing here cannot be read."},
		{Key: "tls", Binds: true, Title: "TLS", Default: "verify", Options: []string{"verify", "disable"},
			Help: "disable sends the credential and the records in clear text."},
		{Key: "tls_ca", Binds: true, Host: connector.HostFile, Title: "CA certificate file"},
		{Key: "tls_cert", Host: connector.HostFile, Title: "Client certificate file", Help: "For mutual TLS. Needs tls_key."},
		{Key: "tls_key", Host: connector.HostCredential, Title: "Client key file"},
		{Key: "mechanism", Binds: true, Title: "Sign-in", Default: "SCRAM-SHA-512", Options: []string{"SCRAM-SHA-512", "SCRAM-SHA-256", "PLAIN", "OAUTHBEARER", "none"},
			Help: "none signs in only with the client certificate, or not at all."},
		{Key: "user", Title: "User"},
		{Key: "password", Title: "Password", Secret: true},
		{Key: "token", Title: "Bearer token", Secret: true, Help: "For OAUTHBEARER."},
		{Key: "topics", Title: "Topics", Default: "*", Help: "Names or patterns with *. Internal topics are never read."},
		{Key: "schema_records", Title: "Records inspected per topic for the field list", Default: "50", Help: "0 to 1000."},
		{Key: "schema_registry_url", Binds: true, Title: "Schema registry URL", Example: "https://registry.internal.example:8081", Help: "Needed to decode Avro and Protobuf records."},
		{Key: "schema_registry_user", Title: "Schema registry user"},
		{Key: "schema_registry_password", Title: "Schema registry password", Secret: true},
		{Key: "super_users", Title: "Super users", Example: "admin;kafka", Help: "The value of super.users of the brokers. Brokers may not reveal it."},
		{Key: "allow_if_no_acl", Title: "allow.everyone.if.no.acl.found", Default: "false", Options: []string{"false", "true"}, Help: "The value on the brokers, when they do not reveal it."},
		{Key: "change_user", Group: "changes", Title: "User for changes"},
		{Key: "change_password", Group: "changes", Title: "Password of the user for changes", Secret: true},
	},
	Permissions: []connector.Permission{
		{Operation: "discover", Grant: "kafka-acls.sh --add --allow-principal User:datactl --operation Describe --operation DescribeConfigs --topic '*' ; --operation Describe --group '*'",
			Why: "Lists topics, their settings, offsets and consumer groups.", Revoke: "kafka-acls.sh --remove with the same arguments."},
		{Operation: "sample", Grant: "kafka-acls.sh --add --allow-principal User:datactl --operation Read --topic '*'", Why: "Fetches records. No group right is needed or wanted.", Revoke: "kafka-acls.sh --remove with the same arguments."},
		{Operation: "permissions", Grant: "kafka-acls.sh --add --allow-principal User:datactl --operation Describe --operation DescribeConfigs --cluster",
			Why: "Reads ACLs, SCRAM user names, broker settings and quotas.", Revoke: "kafka-acls.sh --remove with the same arguments."},
		{Operation: "change." + changeGrant, Grant: "For another user: --operation Describe --operation Alter --cluster", Why: "Removes one ACL after approval. Alter on the cluster lets a user write any ACL.", Optional: true},
	},
	Operations: []connector.Operation{
		{Name: "discover", Support: "yes", Limits: "Topics that the user may describe, and consumer groups. Internal topics are not read."},
		{Name: "sample", Support: "yes", Limits: "The oldest and the newest records of every partition. JSON and text; Avro through a schema registry; Protobuf with field numbers as names."},
		{Name: "full_read", Support: "yes", Limits: "Every partition up to the end that it had at the start. A read can resume."},
		{Name: "permissions", Support: "partial", Limits: "ACLs of the standard authorizer. Groups and roles of another authorizer are not read."},
		{Name: "activity", Support: "no"},
		{Name: "labels", Support: "no"},
		{Name: "delta", Support: "no"},
		{Name: "change." + changeGrant, Support: "yes"},
	},
	Changes: []connector.ChangeKind{{ID: changeGrant, Title: "Remove an ACL", Grant: "Alter and Describe on the cluster", Why: "Ends what the ACL allows."}},
	Notes: []string{
		"No consumer group is joined or created and no offset is committed.",
		"Records that are compacted away or older than the retention of a topic are gone and are not read.",
	},
}

func (*conn) Descriptor() connector.Descriptor { return descriptor }

type settings struct {
	brokers       []string
	tls           bool
	caFile        string
	certFile      string
	keyFile       string
	mechanism     string
	user          string
	topics        []string
	schemaRecords int
	registry      *url.URL
	registryUser  string
	superUsers    []string
	allowNoACL    bool
	changeUser    string
}

var brokerPattern = regexp.MustCompile(`^[A-Za-z0-9._\[\]:-]+$`)

func list(v, sep string) []string {
	var out []string
	for _, x := range strings.Split(v, sep) {
		if x = strings.TrimSpace(x); x != "" && !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

func hostPort(addr string) (string, int, error) {
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, err
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 || h == "" {
		return "", 0, errors.New("not a host and port")
	}
	return h, n, nil
}

func parseSettings(cfg connector.Config) (settings, error) {
	g := func(k string) string { return cfg.Setting(descriptor, k) }
	s := settings{brokers: list(g("brokers"), ","), tls: g("tls") != "disable", caFile: g("tls_ca"), certFile: g("tls_cert"), keyFile: g("tls_key"),
		mechanism: g("mechanism"), user: g("user"), topics: list(g("topics"), ","), registryUser: g("schema_registry_user"),
		superUsers: list(g("super_users"), ";"), allowNoACL: g("allow_if_no_acl") == "true", changeUser: g("change_user")}
	if len(s.brokers) == 0 || len(s.brokers) > 64 {
		return s, errors.New("brokers names 1 to 64 brokers")
	}
	for _, b := range s.brokers {
		if _, _, err := hostPort(b); err != nil || !brokerPattern.MatchString(b) {
			return s, fmt.Errorf("broker %q is not host:port", b)
		}
	}
	for i, u := range s.superUsers {
		s.superUsers[i] = strings.TrimPrefix(u, "User:")
	}
	switch {
	case g("tls") != "verify" && g("tls") != "disable":
		return s, errors.New("tls is verify or disable")
	case (s.certFile == "") != (s.keyFile == ""):
		return s, errors.New("tls_cert and tls_key must be set together")
	case s.certFile != "" && !s.tls:
		return s, errors.New("a client certificate needs TLS")
	case !slices.Contains([]string{"SCRAM-SHA-512", "SCRAM-SHA-256", "PLAIN", "OAUTHBEARER", "none"}, s.mechanism):
		return s, errors.New("mechanism is SCRAM-SHA-512, SCRAM-SHA-256, PLAIN, OAUTHBEARER or none")
	case (strings.HasPrefix(s.mechanism, "SCRAM") || s.mechanism == "PLAIN") && s.user == "":
		return s, errors.New("user is required")
	}
	n, err := strconv.Atoi(g("schema_records"))
	if err != nil || n < 0 || n > 1000 {
		return s, errors.New("schema_records must be a number from 0 to 1000")
	}
	s.schemaRecords = n
	if raw := g("schema_registry_url"); raw != "" {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Scheme != "https" && u.Scheme != "http" {
			return s, errors.New("schema_registry_url must be an http or https address without a user or a query")
		}
		s.registry = u
	}
	return s, nil
}

// Endpoints allows the configured brokers and the schema registry.
func (*conn) Endpoints(cfg connector.Config) ([]netx.Rule, error) {
	s, err := parseSettings(cfg)
	if err != nil {
		return nil, fmt.Errorf("kafka: %w", err)
	}
	var out []netx.Rule
	for _, b := range s.brokers {
		h, p, err := hostPort(b)
		if err != nil {
			return nil, err
		}
		out = append(out, netx.Rule{Host: h, Port: p, Purpose: "kafka broker " + b})
	}
	if u := s.registry; u != nil {
		port := 80
		if u.Scheme == "https" {
			port = 443
		}
		if p := u.Port(); p != "" {
			if port, err = strconv.Atoi(p); err != nil {
				return nil, errors.New("kafka: the port of the schema registry is not a number")
			}
		}
		out = append(out, netx.Rule{Host: u.Hostname(), Port: port, Purpose: "schema registry"})
	}
	return out, nil
}

// clientOptions signs in as user with the secret under passwordKey.
func clientOptions(ctx context.Context, cfg connector.Config, set settings, user, passwordKey string) ([]kgo.Opt, error) {
	if cfg.Net == nil {
		return nil, errors.New("kafka: no network policy; refusing to connect")
	}
	var tlsConfig *tls.Config
	if set.tls {
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		if set.caFile != "" {
			roots, err := cfg.Authorities(ctx, set.caFile)
			if err != nil {
				return nil, fmt.Errorf("kafka: tls_ca: %w", err)
			}
			tlsConfig.RootCAs = roots
		}
		if set.certFile != "" {
			cert, err := cfg.File(ctx, set.certFile)
			if err != nil {
				return nil, fmt.Errorf("kafka: tls_cert: %w", err)
			}
			key, err := cfg.File(ctx, set.keyFile)
			if err != nil {
				return nil, fmt.Errorf("kafka: tls_key: %w", err)
			}
			pair, err := tls.X509KeyPair(cert, key)
			if err != nil {
				return nil, errors.New("kafka: the client certificate and key do not match or are not PEM")
			}
			tlsConfig.Certificates = []tls.Certificate{pair}
		}
	}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := cfg.Net.DialContext(ctx, network, addr)
		if err != nil || tlsConfig == nil {
			return c, err
		}
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			_ = c.Close()
			return nil, err
		}
		conf := tlsConfig.Clone()
		conf.ServerName = host
		t := tls.Client(c, conf)
		if err := t.HandshakeContext(ctx); err != nil {
			_ = c.Close()
			return nil, err
		}
		return t, nil
	}
	opts := []kgo.Opt{kgo.SeedBrokers(set.brokers...), kgo.Dialer(dial), kgo.ClientID("datactl"), kgo.DisableClientMetrics(),
		kgo.RequestRetries(3), kgo.RetryTimeout(15 * time.Second), kgo.DialTimeout(10 * time.Second)}
	secret := func(key string) (string, error) {
		if cfg.Secrets == nil {
			return "", fmt.Errorf("kafka: the secret %s cannot be read here", key)
		}
		v, err := cfg.Secrets(ctx, key)
		if err != nil {
			return "", fmt.Errorf("kafka: read the secret %s: %w", key, err)
		}
		return v, nil
	}
	var mech sasl.Mechanism
	mechanism := set.mechanism
	if passwordKey != "password" && mechanism == "OAUTHBEARER" {
		mechanism = "SCRAM-SHA-512"
	}
	switch mechanism {
	case "none":
	case "OAUTHBEARER":
		token, err := secret("token")
		if err != nil {
			return nil, err
		}
		mech = oauth.Auth{Token: token}.AsMechanism()
	default:
		pw, err := secret(passwordKey)
		if err != nil {
			return nil, err
		}
		switch mechanism {
		case "PLAIN":
			mech = plain.Auth{User: user, Pass: pw}.AsMechanism()
		case "SCRAM-SHA-256":
			mech = scram.Auth{User: user, Pass: pw}.AsSha256Mechanism()
		default:
			mech = scram.Auth{User: user, Pass: pw}.AsSha512Mechanism()
		}
	}
	if mech != nil {
		opts = append(opts, kgo.SASL(mech))
	}
	return opts, nil
}

type session struct {
	set  settings
	cfg  connector.Config
	opts []kgo.Opt
	c    *kgo.Client
	reg  *registry

	cluster string
	brokers []int32

	mu    sync.Mutex
	notes []string
}

func openAs(ctx context.Context, cfg connector.Config, set settings, user, passwordKey string) (*session, error) {
	opts, err := clientOptions(ctx, cfg, set, user, passwordKey)
	if err != nil {
		return nil, err
	}
	c, err := kgo.NewClient(opts...)
	if err != nil {
		return nil, fmt.Errorf("kafka: %w", err)
	}
	s := &session{set: set, cfg: cfg, opts: opts, c: c}
	md, err := s.metadata(ctx, []string{})
	if err != nil {
		c.Close()
		return nil, err
	}
	if md.ClusterID != nil {
		s.cluster = *md.ClusterID
	}
	if s.cluster == "" {
		c.Close()
		return nil, errors.New("kafka: the cluster has no identifier")
	}
	for _, b := range md.Brokers {
		s.brokers = append(s.brokers, b.NodeID)
		if addr := net.JoinHostPort(b.Host, strconv.Itoa(int(b.Port))); !slices.Contains(set.brokers, addr) {
			s.note("a broker advertises an address that is not in the setting brokers; its partitions cannot be read")
		}
	}
	slices.Sort(s.brokers)
	if set.registry != nil {
		if s.reg, err = newRegistry(ctx, cfg, set); err != nil {
			c.Close()
			return nil, err
		}
	}
	return s, nil
}

// Open signs in.
func (*conn) Open(ctx context.Context, cfg connector.Config) (connector.Session, error) {
	set, err := parseSettings(cfg)
	if err != nil {
		return nil, fmt.Errorf("kafka: %w", err)
	}
	return openAs(ctx, cfg, set, set.user, "password")
}

func (s *session) Close() error {
	s.c.Close()
	if s.reg != nil {
		s.reg.close()
	}
	return nil
}

func (s *session) note(n string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Contains(s.notes, n) && len(s.notes) < 50 {
		s.notes = append(s.notes, n)
	}
}

// Notes implements connector.Noter.
func (s *session) Notes() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.notes)
}

// fail keeps the code of the broker and drops its message.
func fail(what string, err error) error {
	if errors.Is(err, context.Canceled) {
		return err
	}
	var ke *kerr.Error
	if errors.As(err, &ke) {
		switch ke.Code {
		case kerr.TopicAuthorizationFailed.Code, kerr.ClusterAuthorizationFailed.Code, kerr.GroupAuthorizationFailed.Code,
			kerr.DelegationTokenAuthorizationFailed.Code, kerr.SaslAuthenticationFailed.Code:
			return fmt.Errorf("kafka: %s: %s: %w", what, ke.Message, connector.ErrDenied)
		case kerr.UnknownTopicOrPartition.Code:
			return fmt.Errorf("kafka: %s: %w", what, connector.ErrNotFound)
		}
		return fmt.Errorf("kafka: %s: %w", what, ke)
	}
	if errors.Is(err, netx.ErrNotAllowed) {
		return fmt.Errorf("kafka: %s: %w", what, netx.ErrNotAllowed)
	}
	// A closed connection during sign-in is how a broker refuses some of them.
	return fmt.Errorf("kafka: %s: no answer from the brokers", what)
}

func code(c int16) error { return kerr.ErrorForCode(c) }

// Leaving names what was set up for datactl.
func (*conn) Leaving(cfg connector.Config, identity string) []connector.LeavingStep {
	safe := regexp.MustCompile(`^[A-Za-z0-9._@-]+$`)
	var out []connector.LeavingStep
	for _, key := range []string{"user", "change_user"} {
		u := cfg.Setting(descriptor, key)
		if u == "" {
			continue
		}
		if !safe.MatchString(u) {
			u = "<the user>"
		}
		out = append(out, connector.LeavingStep{Title: "Remove the ACLs and the credential of the " + strings.ReplaceAll(key, "_", " for ") + "",
			Where:  "as a cluster administrator",
			Script: "kafka-acls.sh --bootstrap-server <broker> --remove --allow-principal User:" + u + " --cluster --topic '*' --group '*'\nkafka-configs.sh --bootstrap-server <broker> --alter --delete-config 'SCRAM-SHA-512' --entity-type users --entity-name " + u})
	}
	if len(out) == 0 {
		out = append(out, connector.LeavingStep{Title: "Remove the ACLs and the client certificate of datactl", Where: "as a cluster administrator"})
	}
	return out
}
