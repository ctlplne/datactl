package mongodb

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/event"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"

	"github.com/ctlplne/datactl/internal/connector"
)

const (
	defaultConns         = 2
	maxConns             = 8
	defaultStatementWait = 60 * time.Second
	dialTimeout          = 10 * time.Second
	batchDocs            = 1000
)

// Retry behaviour when a member goes away or changes role. Variables so that
// tests can shorten them.
var (
	maxAttempts      = 8
	retryBackoff     = 250 * time.Millisecond
	retryBackoffMax  = 4 * time.Second
	selectionTimeout = 6 * time.Second
	// testMonitor, when set by a test, sees every command the driver sends.
	testMonitor *event.CommandMonitor
	// retryObserver, when set by a test, sees every failed attempt that is
	// asked again.
	retryObserver func(attempt int, err error)
)

// Open validates the settings and resolves the secret. It does not connect:
// Check is where an unreachable server is reported, so that it can be told
// apart from a refused identity.
func (source) Open(ctx context.Context, cfg connector.Config) (connector.Session, error) {
	st, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.Net == nil {
		return nil, errors.New("mongodb: a network policy is required")
	}
	pw := ""
	if st.user != "" && st.mechanism != "MONGODB-X509" && cfg.Secrets != nil {
		if pw, err = cfg.Secrets(ctx, "password"); err != nil {
			return nil, errors.New("mongodb: the password could not be resolved")
		}
	}
	tlsCfg, err := st.tlsConfig()
	if err != nil {
		return nil, err
	}
	n := cfg.Budget.MaxConcurrency
	if n <= 0 {
		n = defaultConns
	}
	stmt := cfg.Budget.StatementTimeout
	if stmt <= 0 {
		stmt = defaultStatementWait
	}
	return &session{st: st, cfg: cfg, password: pw, tlsCfg: tlsCfg, pool: uint64(min(n, maxConns)), stmt: stmt,
		pace: &pacer{rps: cfg.Budget.RequestsPerSecond, bps: cfg.Budget.BytesPerSecond}}, nil
}

// tlsConfig builds the client TLS configuration for the mode, or nil for disable.
func (st settings) tlsConfig() (*tls.Config, error) {
	if st.tlsMode == tlsDisable {
		return nil, nil
	}
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	var pool *x509.CertPool
	if st.tlsMode == tlsVerifyFull || st.tlsMode == tlsVerifyCA {
		if st.caFile != "" {
			pem, err := os.ReadFile(st.caFile)
			if err != nil {
				return nil, fmt.Errorf("mongodb: tls_ca could not be read: %w", pathError(err))
			}
			pool = x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, errors.New("mongodb: tls_ca contains no PEM certificate")
			}
		} else {
			sys, err := x509.SystemCertPool()
			if err != nil {
				return nil, errors.New("mongodb: the system certificate roots could not be loaded; set tls_ca")
			}
			pool = sys
		}
	}
	if st.certFile != "" {
		cert, err := tls.LoadX509KeyPair(st.certFile, st.keyFile)
		if err != nil {
			return nil, errors.New("mongodb: the client certificate and key could not be loaded; check tls_cert and tls_key")
		}
		c.Certificates = []tls.Certificate{cert}
	}
	switch st.tlsMode {
	case tlsVerifyFull:
		c.RootCAs = pool
	case tlsVerifyCA:
		c.InsecureSkipVerify = true //nolint:gosec // chain verification is done in VerifyConnection below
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
		c.InsecureSkipVerify = true //nolint:gosec // the mode is chosen explicitly and reported as a warning by every check
	}
	return c, nil
}

// pathError keeps the operating system's reason and only the file name the
// operator configured.
func pathError(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return fmt.Errorf("%s: %w", pe.Path, pe.Err)
	}
	return err
}

type session struct {
	st       settings
	cfg      connector.Config
	password string
	tlsCfg   *tls.Config
	pool     uint64
	stmt     time.Duration
	pace     *pacer

	mu     sync.Mutex
	client *mongo.Client
	bare   *mongo.Client // no credentials, for the unauthenticated probe
	seeds  seedList
	closed bool
	// checking is set while Check runs.
	checking bool

	// fake, when set by a test, answers commands instead of a server. It is
	// used only for replies that no real server can be made to give.
	fake func(ctx context.Context, db string, cmd bson.D) (bson.Raw, error)

	infoMu sync.Mutex
	loaded bool
	info   serverInfo
}

// serverInfo is what the first connection learned about the deployment.
type serverInfo struct {
	version  string // 8.0.40
	major    int
	minor    int
	topology string // standalone, replica_set or sharded
	setName  string
	member   string // primary, secondary, arbiter or mongos, of the member that answered
	host     string // the member that answered the last hello
	maxBSON  int64
}

type netxDialer struct{ s *session }

func (d netxDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return d.s.cfg.Net.DialContext(ctx, network, addr)
}

// hostsAndOptions resolves the seed list when there is one.
func (s *session) hostsAndOptions(ctx context.Context) (hosts []string, replicaSet, authSource string, err error) {
	replicaSet, authSource = s.st.replicaSet, s.st.authSource
	hp := s.st.hosts
	if s.st.srv != "" {
		sl, err := resolveSeedList(ctx, s.st.srv)
		if err != nil {
			return nil, "", "", err
		}
		s.seeds = sl
		hp = sl.hosts
		if replicaSet == "" {
			replicaSet = sl.replicaSet
		}
		if authSource == "" || (s.st.authSource == "admin" && sl.authSource != "") {
			authSource = sl.authSource
		}
	}
	for _, h := range hp {
		hosts = append(hosts, h.String())
	}
	return hosts, replicaSet, authSource, nil
}

func (s *session) readPref() *readpref.ReadPref {
	switch s.st.readPref {
	case "primary":
		return readpref.Primary()
	case "primary-preferred":
		return readpref.PrimaryPreferred()
	case "secondary":
		return readpref.Secondary()
	case "nearest":
		return readpref.Nearest()
	}
	return readpref.SecondaryPreferred()
}

func (s *session) options(ctx context.Context, withAuth bool) (*options.ClientOptions, error) {
	hosts, rs, authSource, err := s.hostsAndOptions(ctx)
	if err != nil {
		return nil, err
	}
	o := options.Client().SetHosts(hosts).SetDialer(netxDialer{s}).
		SetMaxPoolSize(s.pool).SetServerSelectionTimeout(selectionTimeout).SetConnectTimeout(dialTimeout).
		SetAppName("datactl").SetHeartbeatInterval(2 * time.Second).SetRetryReads(false).SetRetryWrites(false).SetReadPreference(s.readPref())
	if s.tlsCfg != nil {
		o.SetTLSConfig(s.tlsCfg.Clone())
	}
	if rs != "" {
		o.SetReplicaSet(rs)
	} else if len(hosts) == 1 && s.st.srv == "" {
		o.SetDirect(true)
	}
	if withAuth && s.st.user != "" {
		o.SetAuth(options.Credential{AuthMechanism: s.st.mechanism, AuthSource: authSource, Username: s.st.user, Password: s.password, PasswordSet: s.password != ""})
	}
	if testMonitor != nil {
		o.SetMonitor(testMonitor)
	}
	return o, nil
}

// connect creates the client on first use. The driver connects lazily, so a
// wrong address surfaces at the first command.
func (s *session) connect(ctx context.Context) (*mongo.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errors.New("mongodb: the session is closed")
	}
	if s.client != nil {
		return s.client, nil
	}
	o, err := s.options(ctx, true)
	if err != nil {
		return nil, err
	}
	c, err := mongo.Connect(o)
	if err != nil {
		return nil, classify(err)
	}
	s.client = c
	return c, nil
}

func (s *session) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	var errs []error
	for _, c := range []*mongo.Client{s.client, s.bare} {
		if c != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			errs = append(errs, c.Disconnect(ctx))
			cancel()
		}
	}
	s.client, s.bare = nil, nil
	return errors.Join(errs...)
}

// pacer enforces the request and byte budgets.
type pacer struct {
	rps float64
	bps int64
	mu  sync.Mutex
	at  time.Time
}

func (p *pacer) request(ctx context.Context) error {
	if p == nil || p.rps <= 0 {
		return nil
	}
	p.mu.Lock()
	now := time.Now()
	start := p.at
	if start.Before(now) {
		start = now
	}
	p.at = start.Add(time.Duration(float64(time.Second) / p.rps))
	p.mu.Unlock()
	return sleep(ctx, time.Until(start))
}

// bytes waits as long as n bytes take at the configured rate.
func (p *pacer) bytes(ctx context.Context, n int64) error {
	if p == nil || p.bps <= 0 || n <= 0 {
		return nil
	}
	return sleep(ctx, time.Duration(float64(n)/float64(p.bps)*float64(time.Second)))
}

func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// withLimits adds the read concern. The statement time limit is the deadline
// of the context, which the driver sends as maxTimeMS.
func (s *session) withLimits(cmd bson.D) bson.D {
	out := append(bson.D{}, cmd...)
	has := func(k string) bool {
		for _, e := range out {
			if e.Key == k {
				return true
			}
		}
		return false
	}
	if (cmd[0].Key == "find" || cmd[0].Key == "aggregate") && s.st.readConcern != "local" && !has("readConcern") {
		out = append(out, bson.E{Key: "readConcern", Value: bson.D{{Key: "level", Value: s.st.readConcern}}})
	}
	return out
}

// retry runs fn again while the failure is one that a member coming back
// fixes, with growing waits, and stops at the context or the attempt limit.
func (s *session) retry(ctx context.Context, fn func() error) error {
	wait := retryBackoff
	var err error
	for attempt := 1; ; attempt++ {
		err = classify(fn())
		if err == nil || !retryable(err) || attempt >= s.attemptLimit(err) || ctx.Err() != nil {
			return err
		}
		if retryObserver != nil {
			retryObserver(attempt, err)
		}
		if e := sleep(ctx, wait); e != nil {
			return err
		}
		wait = min(wait*2, retryBackoffMax)
	}
}

// attemptLimit is how often a failed command is tried. A check gives up after
// two tries so that a wrong address is reported in seconds; a read waits for a
// restarting server; and "no member matches" is not a failure that waiting
// fixes except through an election, which takes seconds.
func (s *session) attemptLimit(err error) int {
	limit := maxAttempts
	if s.checking {
		limit = 2
	}
	if KindOf(err) == ErrNoMember {
		limit = min(limit, 3)
	}
	return limit
}

// run sends one command and returns its reply.
func (s *session) run(ctx context.Context, db string, cmd bson.D) (bson.Raw, error) {
	if err := guard(cmd); err != nil {
		return nil, err
	}
	cmd = s.withLimits(cmd)
	if s.fake != nil {
		return s.fake(ctx, db, cmd)
	}
	var out bson.Raw
	err := s.retry(ctx, func() error {
		c, err := s.connect(ctx)
		if err != nil {
			return err
		}
		if err := s.pace.request(ctx); err != nil {
			return err
		}
		rctx, cancel := context.WithTimeout(ctx, s.stmt)
		defer cancel()
		raw, err := c.Database(db).RunCommand(rctx, cmd, options.RunCmd().SetReadPreference(s.readPref())).Raw()
		if err != nil {
			return err
		}
		out = raw
		return s.pace.bytes(ctx, int64(len(raw)))
	})
	return out, err
}

// each runs a command that returns a cursor and calls fn for every document.
// It is retried from the start when the connection fails, so fn must tolerate
// seeing a document again.
func (s *session) each(ctx context.Context, db string, cmd bson.D, fn func(bson.Raw) error) error {
	return s.cursor(ctx, db, cmd, fn, true)
}

// once is each without a retry, for callers that keep their own position.
func (s *session) once(ctx context.Context, db string, cmd bson.D, fn func(bson.Raw) error) error {
	return s.cursor(ctx, db, cmd, fn, false)
}

func (s *session) cursor(ctx context.Context, db string, cmd bson.D, fn func(bson.Raw) error, again bool) error {
	if err := guard(cmd); err != nil {
		return err
	}
	cmd = s.withLimits(cmd)
	if s.fake != nil {
		raw, err := s.fake(ctx, db, cmd)
		if err != nil {
			return err
		}
		batch, lerr := raw.LookupErr("cursor", "firstBatch")
		if lerr != nil {
			return nil //nolint:nilerr // a made-up reply without a batch is an empty listing
		}
		vals, _ := batch.Array().Values()
		for _, v := range vals {
			if err := fn(v.Document()); err != nil {
				return &callbackError{err}
			}
		}
		return nil
	}
	var done bool
	run := func(f func() error) error {
		if again {
			return s.retry(ctx, f)
		}
		return classify(f())
	}
	return run(func() error {
		if done {
			return nil
		}
		c, err := s.connect(ctx)
		if err != nil {
			return err
		}
		if err := s.pace.request(ctx); err != nil {
			return err
		}
		rctx, cancel := context.WithTimeout(ctx, s.stmt)
		defer cancel()
		cur, err := c.Database(db).RunCommandCursor(rctx, cmd, options.RunCmd().SetReadPreference(s.readPref()))
		if err != nil {
			return err
		}
		defer func() {
			cctx, cc := context.WithTimeout(context.Background(), 5*time.Second)
			defer cc()
			_ = cur.Close(cctx)
		}()
		for cur.Next(rctx) {
			cp := cur.Current
			if again {
				// A retried listing keeps the documents it collects, and the driver reuses its buffer.
				cp = make(bson.Raw, len(cur.Current))
				copy(cp, cur.Current)
			}
			if err := s.pace.bytes(ctx, int64(len(cp))); err != nil {
				return err
			}
			if err := fn(cp); err != nil {
				done = true // the caller's own error ends the run and is not a server failure
				return &callbackError{err}
			}
		}
		return cur.Err()
	})
}

// callbackError carries an error from the caller's function past classify.
type callbackError struct{ err error }

func (e *callbackError) Error() string { return e.err.Error() }
func (e *callbackError) Unwrap() error { return e.err }

// unwrapCallback returns the caller's error when it came from fn.
func unwrapCallback(err error) error {
	var ce *callbackError
	if errors.As(err, &ce) {
		return ce.err
	}
	return err
}

func (s *session) serverInfo(ctx context.Context) (serverInfo, error) {
	s.infoMu.Lock()
	defer s.infoMu.Unlock()
	if !s.loaded {
		if err := s.loadInfo(ctx); err != nil {
			return serverInfo{}, err
		}
		s.loaded = true
	}
	return s.info, nil
}

func (s *session) loadInfo(ctx context.Context) error {
	h, err := s.run(ctx, "admin", bson.D{{Key: "hello", Value: 1}})
	if err != nil {
		return err
	}
	info := serverInfo{host: str(h, "me"), setName: str(h, "setName"), maxBSON: i64(h, "maxBsonObjectSize")}
	switch {
	case str(h, "msg") == "isdbgrid":
		info.topology, info.member = "sharded", "mongos"
	case info.setName != "":
		info.topology = "replica_set"
		switch {
		case b(h, "isWritablePrimary"):
			info.member = "primary"
		case b(h, "secondary"):
			info.member = "secondary"
		case b(h, "arbiterOnly"):
			info.member = "arbiter"
		default:
			info.member = "other"
		}
	default:
		info.topology, info.member = "standalone", "standalone"
	}
	bi, err := s.run(ctx, "admin", bson.D{{Key: "buildInfo", Value: 1}})
	if err != nil {
		return err
	}
	info.version = str(bi, "version")
	if arr, err := bi.LookupErr("versionArray"); err == nil {
		if vals, err := arr.Array().Values(); err == nil && len(vals) >= 2 {
			info.major, info.minor = int(vals[0].Int32()), int(vals[1].Int32())
		}
	}
	if info.major != 0 && info.major < 6 {
		return newErr(ErrServer, 0, nil, "MongoDB %s is older than the supported 6.0", info.version)
	}
	s.info = info
	return nil
}

func str(d bson.Raw, key string) string {
	v, err := d.LookupErr(key)
	if err != nil {
		return ""
	}
	s, _ := v.StringValueOK()
	return s
}

func b(d bson.Raw, key string) bool {
	v, err := d.LookupErr(key)
	if err != nil {
		return false
	}
	x, _ := v.BooleanOK()
	return x
}

func i64(d bson.Raw, key string) int64 {
	v, err := d.LookupErr(key)
	if err != nil {
		return 0
	}
	switch v.Type {
	case bson.TypeInt32:
		return int64(v.Int32())
	case bson.TypeInt64:
		return v.Int64()
	case bson.TypeDouble:
		return int64(v.Double())
	}
	return 0
}

func newClient(o *options.ClientOptions) (*mongo.Client, error) { return mongo.Connect(o) }
