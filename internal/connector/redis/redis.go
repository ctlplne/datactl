// Package redis reads Redis 6.2 and later and Valkey 7.2 and later without
// changing them. One implementation serves two kinds, "redis" and "valkey".
//
// Keys are grouped into logical collections by their key pattern and type
// (user:*:profile, hash), the values of a collection are read as rows with one
// row per key, and ACL users and what they may do with each collection are
// read for the access answers. The connector never writes and never sends a
// command whose cost grows with the size of the data in one step: see guard.go.
package redis

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

// Connector kinds.
const (
	KindRedis  = "redis"
	KindValkey = "valkey"
)

// Register makes both connectors available to connector.Lookup.
func Register() {
	connector.Register(New(KindRedis))
	connector.Register(New(KindValkey))
}

// New returns the connector for a kind without registering it.
func New(kind string) connector.Connector {
	switch kind {
	case KindRedis:
		return source{desc: descriptorFor(KindRedis, "Redis", "Redis 6.2 and later (7.0 and later for access facts)")}
	case KindValkey:
		return source{desc: descriptorFor(KindValkey, "Valkey", "Valkey 7.2 and later")}
	}
	panic("redis: unknown connector kind " + kind)
}

type source struct{ desc connector.Descriptor }

func (s source) Descriptor() connector.Descriptor { return s.desc }

const aclSetup = `ACL SETUSER datactl_scan on >'<secret>' resetkeys resetchannels -@all %R~* +scan +type +ttl +pttl +strlen +getrange +hlen +hscan +llen +lrange +scard +sscan +zcard +zrange +xlen +xrange +info +dbsize +select +ping +client|setname +client|setinfo +acl|whoami +acl|list +acl|dryrun +config|get +memory|usage +object|encoding`

func descriptorFor(kind, title, versions string) connector.Descriptor {
	return connector.Descriptor{
		Kind: kind, Title: title, Family: "document",
		Summary: "Reads databases, groups keys into logical collections by key pattern and type (strings, hashes, lists, sets, sorted sets, streams and JSON), reads their values with bounded commands, and reports ACL users with what they may do to each collection. " + versions + ".",
		Settings: []connector.Setting{
			{Key: "hosts", Binds: true, Title: "Host or hosts", Required: true, Example: "cache.internal.example:6379", Help: "Comma separated host names with an optional :port, up to 8. Only the first reachable host is read; the others are alternatives for failover."},
			{Key: "port", Binds: true, Title: "Default port", Default: "6379"},
			{Key: "databases", Title: "Databases", Required: true, Example: "0,1", Help: "Comma separated database numbers, or * for every database that holds keys. A cluster has only database 0."},
			{Key: "user", Title: "User", Help: "The ACL user. Empty authenticates the default user with the password only."},
			{Key: "password", Title: "Password", Secret: true},
			{Key: "tls_mode", Binds: true, Title: "TLS mode", Default: "verify-full", Options: []string{"verify-full", "verify-ca", "require", "disable"}, Help: "verify-full checks the chain and the host name, verify-ca the chain only, require encrypts without verifying, disable is clear text. Anything but verify-full is a warning in every check."},
			{Key: "tls_ca", Binds: true, Host: connector.HostFile, Title: "CA certificate file", Example: "/etc/datactl/secrets/valkey-ca.pem", Help: "PEM file on the server, in a directory set aside for such files. Empty uses the system roots."},
			{Key: "tls_cert", Host: connector.HostFile, Title: "Client certificate file", Help: "PEM client certificate. Needs tls_key."},
			{Key: "tls_key", Host: connector.HostCredential, Title: "Client key file", Help: "PEM private key of the client certificate."},
			{Key: "key_delimiters", Title: "Key delimiters", Default: ":", Help: "Characters that split a key into segments when keys are grouped into patterns."},
			{Key: "discovery_keys", Title: "Keys inspected per database for the key patterns", Default: "20000", Help: "SCAN returns keys in hash order, so the first keys are close to a random sample. 100 to 1000000."},
			{Key: "value_bytes", Title: "Bytes read of one value", Default: "65536", Help: "A string longer than this is read up to this many bytes and counted as cut. 1024 to 8388608."},
			{Key: "elements", Title: "Elements read of one collection value", Default: "100", Help: "Fields of a hash, elements of a list, set, sorted set or stream entries read per key. 1 to 1000."},
		},
		Permissions: []connector.Permission{
			{Operation: "discover, sample, permissions", Grant: aclSetup,
				Why: "Read-only commands on every key (%R~* is Redis 7 and Valkey syntax for read access to keys; use ~* on Redis 6.2 where the command list alone keeps the account from writing). ACL DRYRUN lets the connector ask what every other user may do without becoming them. No command that blocks the server (KEYS, SMEMBERS, HGETALL, SORT) is granted.", Revoke: "ACL DELUSER datactl_scan"},
			{Operation: "JSON documents", Grant: "ACL SETUSER datactl_scan +json.type +json.get +json.debug|memory", Why: "Only for servers with the JSON module, where keys of type ReJSON-RL are read. Redis refuses the rule when the module is not loaded.", Optional: true, Revoke: "ACL SETUSER datactl_scan -json.type -json.get -json.debug|memory"},
		},
		Operations: []connector.Operation{
			{Name: "discover", Support: "yes", Limits: "Databases that hold keys and key patterns found by SCAN in a sample of the keys. Cluster mode is detected and only the node that is connected to is read."},
			{Name: "sample", Support: "yes", Limits: "The first keys in SCAN order, which is hash order."},
			{Name: "full_read", Support: "yes", Limits: "SCAN with the pattern and the type; resumable with the SCAN cursor."},
			{Name: "permissions", Support: "partial", Limits: "ACL users and their rights per collection through ACL DRYRUN (Redis 7.0 and later, Valkey 7.2 and later). Rights are tested with representative keys of a pattern."},
			{Name: "activity", Support: "no"}, {Name: "labels", Support: "no"}, {Name: "delta", Support: "no"},
		},
		Notes: []string{
			"Key names are data. Literal segments of a key pattern appear in object paths; segments that look like identifiers or vary widely are replaced by *.",
			"Redis keeps no modification time, so objects have no revision and every scan reads them again.",
		},
	}
}

const (
	tlsVerifyFull = "verify-full"
	tlsVerifyCA   = "verify-ca"
	tlsRequire    = "require"
	tlsDisable    = "disable"
)

type hostPort struct {
	host string
	port int
}

func (h hostPort) String() string { return net.JoinHostPort(h.host, strconv.Itoa(h.port)) }

type settings struct {
	hosts      []hostPort
	databases  []int
	all        bool
	user       string
	tlsMode    string
	caFile     string
	certFile   string
	keyFile    string
	delimiters string
	discover   int
	valueBytes int
	elements   int
}

func parseSettings(d connector.Descriptor, cfg connector.Config) (settings, error) {
	get := func(k string) string { return cfg.Setting(d, k) }
	var st settings
	port, err := strconv.Atoi(get("port"))
	if err != nil || port < 1 || port > 65535 {
		return st, fmt.Errorf("port %q is not a valid port number", get("port"))
	}
	for _, raw := range strings.Split(get("hosts"), ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.ContainsAny(raw, " \t@/?#=") || strings.Contains(raw, "://") || strings.HasPrefix(raw, "unix:") {
			return st, fmt.Errorf("host %q is not a host name with an optional port; unix sockets and connection strings are not supported", raw)
		}
		h, p := raw, port
		if strings.HasPrefix(raw, "[") || strings.Count(raw, ":") == 1 {
			hh, pp, err := net.SplitHostPort(raw)
			if err != nil {
				return st, fmt.Errorf("host %q: %w", raw, err)
			}
			if p, err = strconv.Atoi(pp); err != nil || p < 1 || p > 65535 {
				return st, fmt.Errorf("host %q has an invalid port", raw)
			}
			h = hh
		}
		hp := hostPort{host: strings.Trim(h, "[]"), port: p}
		if !slices.Contains(st.hosts, hp) {
			st.hosts = append(st.hosts, hp)
		}
	}
	if len(st.hosts) == 0 {
		return st, fmt.Errorf("hosts is required")
	}
	if len(st.hosts) > 8 {
		return st, fmt.Errorf("at most 8 hosts are supported")
	}
	for _, n := range strings.Split(get("databases"), ",") {
		n = strings.TrimSpace(n)
		switch n {
		case "":
		case "*":
			st.all = true
		default:
			i, err := strconv.Atoi(n)
			if err != nil || i < 0 || i > 255 {
				return st, fmt.Errorf("databases: %q is not a database number from 0 to 255 or *", n)
			}
			st.databases = append(st.databases, i)
		}
	}
	if !st.all && len(st.databases) == 0 {
		return st, fmt.Errorf("databases is required; use * for every database that holds keys")
	}
	st.user = get("user")
	st.tlsMode = get("tls_mode")
	if !slices.Contains([]string{tlsVerifyFull, tlsVerifyCA, tlsRequire, tlsDisable}, st.tlsMode) {
		return st, fmt.Errorf("tls_mode %q is not one of verify-full, verify-ca, require, disable", st.tlsMode)
	}
	st.caFile, st.certFile, st.keyFile = get("tls_ca"), get("tls_cert"), get("tls_key")
	if (st.certFile == "") != (st.keyFile == "") {
		return st, fmt.Errorf("tls_cert and tls_key must be set together")
	}
	if st.tlsMode == tlsDisable && (st.caFile != "" || st.certFile != "") {
		return st, fmt.Errorf("tls_ca, tls_cert and tls_key have no effect with tls_mode disable; remove them or choose another mode")
	}
	st.delimiters = get("key_delimiters")
	if st.delimiters == "" {
		return st, fmt.Errorf("key_delimiters must not be empty")
	}
	num := func(key string, lo, hi int) (int, error) {
		n, err := strconv.Atoi(get(key))
		if err != nil || n < lo || n > hi {
			return 0, fmt.Errorf("%s must be a number from %d to %d", key, lo, hi)
		}
		return n, nil
	}
	if st.discover, err = num("discovery_keys", 100, 1_000_000); err != nil {
		return st, err
	}
	if st.valueBytes, err = num("value_bytes", 1024, 8<<20); err != nil {
		return st, err
	}
	if st.elements, err = num("elements", 1, maxRange); err != nil {
		return st, err
	}
	return st, nil
}

// Endpoints returns exactly the configured hosts and ports.
func (s source) Endpoints(cfg connector.Config) ([]netx.Rule, error) {
	st, err := parseSettings(s.desc, cfg)
	if err != nil {
		return nil, err
	}
	rules := make([]netx.Rule, 0, len(st.hosts))
	for _, h := range st.hosts {
		rules = append(rules, netx.Rule{Host: h.host, Port: h.port, Purpose: s.desc.Kind + " " + h.String()})
	}
	return rules, nil
}

func (st settings) tlsWarning() string {
	switch st.tlsMode {
	case tlsVerifyCA:
		return "tls_mode=verify-ca checks the certificate chain but not the host name"
	case tlsRequire:
		return "tls_mode=require encrypts the connection but does not verify the server certificate, so an active attacker can impersonate the server"
	case tlsDisable:
		return "tls_mode=disable sends the password and every value in clear text"
	}
	return ""
}

func (st settings) tlsConfig(ctx context.Context, cfg connector.Config) (*tls.Config, error) {
	if st.tlsMode == tlsDisable {
		return nil, nil
	}
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	var pool *x509.CertPool
	if st.tlsMode == tlsVerifyFull || st.tlsMode == tlsVerifyCA {
		if st.caFile != "" {
			own, err := cfg.Authorities(ctx, st.caFile)
			if err != nil {
				return nil, fmt.Errorf("redis: tls_ca %s: %w", st.caFile, err)
			}
			pool = own
		} else {
			sys, err := x509.SystemCertPool()
			if err != nil {
				return nil, errors.New("redis: the system certificate roots could not be loaded; set tls_ca")
			}
			pool = sys
		}
	}
	if st.certFile != "" {
		cert, err := cfg.ClientCertificate(ctx, st.certFile, st.keyFile)
		if err != nil {
			return nil, fmt.Errorf("redis: tls_cert and tls_key: %w", err)
		}
		c.Certificates = []tls.Certificate{cert}
	}
	switch st.tlsMode {
	case tlsVerifyFull:
		c.RootCAs = pool
	case tlsVerifyCA:
		c.InsecureSkipVerify = true //nolint:gosec // the chain is verified below
		c.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no server certificate")
			}
			opts := x509.VerifyOptions{Roots: pool, Intermediates: x509.NewCertPool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
			for _, ic := range cs.PeerCertificates[1:] {
				opts.Intermediates.AddCert(ic)
			}
			_, err := cs.PeerCertificates[0].Verify(opts)
			return err
		}
	case tlsRequire:
		c.InsecureSkipVerify = true //nolint:gosec // chosen explicitly and reported as a warning by every check
	}
	return c, nil
}

// Session ------------------------------------------------------------------

var (
	maxAttempts  = 6
	retryBackoff = 250 * time.Millisecond
	retryMax     = 3 * time.Second
	// commandObserver, when set by a test, sees every command that is sent.
	commandObserver func([]string)
)

const (
	defaultTimeout = 30 * time.Second
	dialTimeout    = 10 * time.Second
)

func (s source) Open(ctx context.Context, cfg connector.Config) (connector.Session, error) {
	st, err := parseSettings(s.desc, cfg)
	if err != nil {
		return nil, err
	}
	if cfg.Net == nil {
		return nil, errors.New("redis: a network policy is required")
	}
	pw := ""
	if cfg.Secrets != nil {
		if pw, err = cfg.Secrets(ctx, "password"); err != nil {
			return nil, errors.New("redis: the password could not be resolved")
		}
	}
	tc, err := st.tlsConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	timeout := cfg.Budget.StatementTimeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	return &session{kind: s.desc.Kind, st: st, cfg: cfg, password: pw, tlsCfg: tc, timeout: timeout}, nil
}

type session struct {
	kind     string
	st       settings
	cfg      connector.Config
	password string
	tlsCfg   *tls.Config
	timeout  time.Duration

	mu    sync.Mutex
	w     *wire
	db    int
	hello info
	have  bool
}

// info is what the server said about itself.
type info struct {
	version string
	product string // redis or valkey
	mode    string // standalone, cluster or sentinel
	role    string
	major   int
}

func (s *session) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.w != nil {
		_ = s.w.close()
		s.w = nil
	}
	return nil
}

// connect dials the first host that answers and signs in.
func (s *session) connect(ctx context.Context) error {
	var last error
	for _, h := range s.st.hosts {
		dctx, cancel := context.WithTimeout(ctx, dialTimeout)
		c, err := s.cfg.Net.DialContext(dctx, "tcp", h.String())
		cancel()
		if err != nil {
			last = err
			continue
		}
		if s.tlsCfg != nil {
			tc := s.tlsCfg.Clone()
			if tc.ServerName == "" {
				tc.ServerName = h.host
			}
			tconn := tls.Client(c, tc)
			hctx, hcancel := context.WithTimeout(ctx, dialTimeout)
			err := tconn.HandshakeContext(hctx)
			hcancel()
			if err != nil {
				_ = c.Close()
				last = newErr(ErrTLS, err, "the TLS handshake failed or timed out: the server may not offer TLS on this port, or its certificate was not accepted; check tls_mode, tls_ca and the certificate")
				continue
			}
			c = tconn
		}
		w := newWire(c)
		auth := []string{"AUTH", s.password}
		if s.st.user != "" {
			auth = []string{"AUTH", s.st.user, s.password}
		}
		var cmds [][]string
		if s.password != "" || s.st.user != "" {
			cmds = append(cmds, auth)
		}
		cmds = append(cmds, []string{"CLIENT", "SETNAME", "datactl"})
		actx, acancel := context.WithTimeout(ctx, s.timeout)
		rs, err := w.do(actx, cmds...)
		acancel()
		if err != nil {
			_ = w.close()
			last = err
			continue
		}
		if err := rs[0].err(); err != nil {
			_ = w.close()
			return classify(err)
		}
		s.w, s.db = w, 0
		return nil
	}
	return classify(last)
}

// do sends commands in one write on the given database, reconnecting and
// asking again when the connection is lost. Commands are idempotent reads.
func (s *session) do(ctx context.Context, db int, cmds ...[]string) ([]reply, error) {
	for _, c := range cmds {
		if err := guard(c); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	wait := retryBackoff
	var err error
	for attempt := 1; ; attempt++ {
		var rs []reply
		rs, err = s.doOnce(ctx, db, cmds)
		err = classify(err)
		if err == nil {
			return rs, nil
		}
		if !retryable(err) || attempt >= maxAttempts || ctx.Err() != nil {
			return rs, err
		}
		if s.w != nil {
			_ = s.w.close()
			s.w = nil
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return rs, err
		case <-t.C:
		}
		wait = min(wait*2, retryMax)
	}
}

func (s *session) doOnce(ctx context.Context, db int, cmds [][]string) ([]reply, error) {
	if s.w == nil {
		if err := s.connect(ctx); err != nil {
			return nil, err
		}
	}
	if s.db != db {
		cctx, cancel := context.WithTimeout(ctx, s.timeout)
		rs, err := s.w.do(cctx, []string{"SELECT", strconv.Itoa(db)})
		cancel()
		if err != nil {
			return nil, err
		}
		if err := rs[0].err(); err != nil {
			return nil, err
		}
		s.db = db
	}
	if commandObserver != nil {
		for _, c := range cmds {
			commandObserver(c)
		}
	}
	cctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	return s.w.do(cctx, cmds...)
}

// one sends a single command and returns its reply, an error reply as an error.
func (s *session) one(ctx context.Context, db int, args ...string) (reply, error) {
	rs, err := s.do(ctx, db, args)
	if err != nil {
		return reply{}, err
	}
	return rs[0], rs[0].err()
}

func (s *session) loadInfo(ctx context.Context) (info, error) {
	if s.have {
		return s.hello, nil
	}
	r, err := s.one(ctx, 0, "INFO", "server")
	if err != nil {
		return info{}, classify(err)
	}
	h := info{product: "redis", mode: "standalone"}
	for _, l := range strings.Split(r.str, "\r\n") {
		k, v, _ := strings.Cut(l, ":")
		switch k {
		case "redis_version":
			if h.version == "" {
				h.version = v
			}
		case "valkey_version":
			h.version, h.product = v, "valkey"
		case "redis_mode":
			h.mode = v
		}
	}
	h.major, _ = strconv.Atoi(strings.SplitN(h.version, ".", 2)[0])
	if rr, err := s.one(ctx, 0, "INFO", "replication"); err == nil {
		for _, l := range strings.Split(rr.str, "\r\n") {
			if v, ok := strings.CutPrefix(l, "role:"); ok {
				h.role = v
			}
		}
	}
	s.hello, s.have = h, true
	return h, nil
}
