package postgres

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/ctlplne/datactl/internal/connector"
)

const (
	defaultConns         = 2
	maxConns             = 4
	defaultStatementWait = 60 * time.Second
	defaultLockWait      = 5 * time.Second
	idleInTransaction    = 5 * time.Minute
	idleSession          = 10 * time.Minute
)

// serverInfo is what one connection learned about its server.
type serverInfo struct {
	versionNum int // server_version_num, for example 160004
	version    string
	product    string // postgresql, cockroachdb, yugabytedb, aurora or similar
	standby    bool
}

// pconn is a pooled connection bound to one database.
type pconn struct {
	db   string
	conn *pgx.Conn
	info serverInfo
}

// Open validates the settings and resolves the secret. It does not connect:
// Check is where an unreachable server is reported, so that it can be told
// apart from a refused identity.
func (driver) Open(ctx context.Context, cfg connector.Config) (connector.Session, error) {
	st, err := parseSettings(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.Net == nil {
		return nil, errors.New("postgres: a network policy is required")
	}
	pw := ""
	if cfg.Secrets != nil {
		if pw, err = cfg.Secrets(ctx, "password"); err != nil {
			return nil, fmt.Errorf("postgres: resolve password: %w", err)
		}
	}
	n := cfg.Budget.MaxConcurrency
	if n <= 0 {
		n = defaultConns
	}
	n = min(n, maxConns)
	stmt := cfg.Budget.StatementTimeout
	if stmt <= 0 {
		stmt = defaultStatementWait
	}
	s := &session{st: st, cfg: cfg, password: pw, stmtTimeout: stmt, lockTimeout: min(defaultLockWait, stmt), slots: make(chan struct{}, n)}
	if st.rootCert != "" {
		if s.roots, err = cfg.Authorities(ctx, st.rootCert); err != nil {
			return nil, fmt.Errorf("postgres: sslrootcert %s: %w", st.rootCert, err)
		}
	}
	return s, nil
}

type session struct {
	st          settings
	cfg         connector.Config
	password    string
	roots       *x509.CertPool // nil for the system roots
	stmtTimeout time.Duration
	lockTimeout time.Duration
	slots       chan struct{}

	mu       sync.Mutex
	idle     []*pconn
	closed   bool
	sysID    string
	next     time.Time // earliest start of the next statement, for RequestsPerSecond
	lastInfo serverInfo

	// onStatement observes every statement text this session sends. Tests use
	// it to prove that nothing writes.
	onStatement func(sql string)
}

// connConfig builds the connection settings. Everything that matters is set
// explicitly so that PG* environment variables cannot change behaviour.
func (s *session) connConfig(database string) (*pgx.ConnConfig, error) {
	var hosts []string
	for _, h := range s.st.hosts {
		hosts = append(hosts, h.String())
	}
	q := url.Values{}
	mode := s.st.sslmode
	if mode == "require" && s.roots != nil {
		mode = "verify-ca" // what every client of PostgreSQL does when it has an authority
	}
	q.Set("sslmode", mode)
	// Empty, or a file in the home directory of the process or a variable would
	// decide whom to trust. The roots are set below.
	q.Set("sslrootcert", "")
	q.Set("target_session_attrs", s.st.attrs)
	q.Set("connect_timeout", "15")
	u := url.URL{Scheme: "postgres", Host: strings.Join(hosts, ","), Path: "/" + database, RawQuery: q.Encode()}
	u.User = url.UserPassword(s.st.user, s.password)
	cc, err := pgx.ParseConfig(u.String())
	if err != nil {
		// The text of a parse error can quote the connection string.
		return nil, errors.New("postgres: the connection settings are not valid")
	}
	cc.Password = s.password
	cc.RuntimeParams = map[string]string{
		"application_name":                    s.st.appName,
		"default_transaction_read_only":       "on",
		"statement_timeout":                   strconv.FormatInt(s.stmtTimeout.Milliseconds(), 10),
		"lock_timeout":                        strconv.FormatInt(s.lockTimeout.Milliseconds(), 10),
		"idle_in_transaction_session_timeout": strconv.FormatInt(idleInTransaction.Milliseconds(), 10),
		"row_security":                        "on",
		"search_path":                         "pg_catalog",
		"client_encoding":                     "UTF8",
		// Fixed output formats make a value render the same on every scan.
		"timezone": "UTC", "datestyle": "ISO, MDY", "intervalstyle": "postgres", "extra_float_digits": "1", "bytea_output": "hex",
	}
	// Dial through the policy by name: pgx would otherwise resolve first and
	// the policy would see an address that no operator configured.
	cc.LookupFunc = func(_ context.Context, host string) ([]string, error) { return []string{host}, nil }
	pol := s.cfg.Net
	cc.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return pol.DialContext(ctx, network, addr)
	}
	cc.DefaultQueryExecMode = pgx.QueryExecModeExec
	if s.onStatement != nil {
		cc.Tracer = stmtTracer{s}
	}
	s.trust(cc.TLSConfig)
	for _, fb := range cc.Fallbacks {
		s.trust(fb.TLSConfig)
	}
	return cc, nil
}

// trust sets the authorities and drops client certificates that the driver
// found in the home directory of the process.
func (s *session) trust(c *tls.Config) {
	if c != nil {
		c.RootCAs = s.roots
		c.Certificates, c.GetClientCertificate = nil, nil
	}
}

// acquire returns a connection to a database, waiting for a free slot.
func (s *session) acquire(ctx context.Context, database string) (*pconn, error) {
	select {
	case s.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		<-s.slots
		return nil, errors.New("postgres: session is closed")
	}
	var pc *pconn
	var stale []*pconn
	for i := len(s.idle) - 1; i >= 0; i-- {
		c := s.idle[i]
		switch {
		case c.conn.IsClosed():
			stale = append(stale, c)
			s.idle = append(s.idle[:i], s.idle[i+1:]...)
		case pc == nil && c.db == database:
			pc = c
			s.idle = append(s.idle[:i], s.idle[i+1:]...)
		}
	}
	s.mu.Unlock()
	for _, c := range stale {
		_ = c.conn.Close(context.Background())
	}
	if pc != nil {
		return pc, nil
	}
	pc, err := s.connect(ctx, database)
	if err != nil {
		<-s.slots
		return nil, err
	}
	return pc, nil
}

func (s *session) release(pc *pconn) {
	defer func() { <-s.slots }()
	s.mu.Lock()
	if s.closed || pc.conn.IsClosed() {
		s.mu.Unlock()
		_ = pc.conn.Close(context.Background())
		return
	}
	s.idle = append(s.idle, pc)
	// Keep at most one idle connection per slot.
	var drop *pconn
	if len(s.idle) > cap(s.slots) {
		drop, s.idle = s.idle[0], s.idle[1:]
	}
	s.mu.Unlock()
	if drop != nil {
		_ = drop.conn.Close(context.Background())
	}
}

func (s *session) connect(ctx context.Context, database string) (*pconn, error) {
	cc, err := s.connConfig(database)
	if err != nil {
		return nil, err
	}
	conn, err := pgx.ConnectConfig(ctx, cc)
	if err != nil {
		return nil, wrapConnect(err)
	}
	pc := &pconn{db: database, conn: conn}
	if err := s.prepare(ctx, pc); err != nil {
		_ = conn.Close(context.Background())
		return nil, err
	}
	return pc, nil
}

// prepare proves the session is read-only and learns the server.
func (s *session) prepare(ctx context.Context, pc *pconn) error {
	pg := pc.conn.PgConn()
	pc.info.version = pg.ParameterStatus("server_version")
	pc.info.versionNum = parseVersion(pc.info.version)
	var ro, ver string
	if err := pc.conn.QueryRow(ctx, "SHOW default_transaction_read_only").Scan(&ro); err != nil {
		return fmt.Errorf("postgres: read session mode: %w", err)
	}
	if ro != "on" {
		return errors.New("postgres: the server did not accept default_transaction_read_only=on; refusing to read")
	}
	if err := pc.conn.QueryRow(ctx, "SELECT pg_catalog.version()").Scan(&ver); err != nil {
		return fmt.Errorf("postgres: read server version: %w", err)
	}
	pc.info.product = productOf(ver, pc.info.version)
	if pc.info.versionNum == 0 {
		pc.info.versionNum = parseVersion(strings.Fields(ver + " 0")[1])
	}
	pc.info.standby = pg.ParameterStatus("in_hot_standby") == "on"
	if pc.info.product == "postgresql" && pc.info.versionNum >= 140000 {
		// Older servers reject the parameter, so it cannot ride in the startup packet.
		if _, err := pc.conn.Exec(ctx, "SET idle_session_timeout = "+strconv.FormatInt(idleSession.Milliseconds(), 10)); err != nil {
			return fmt.Errorf("postgres: set idle timeout: %w", err)
		}
	}
	s.mu.Lock()
	s.lastInfo = pc.info
	s.mu.Unlock()
	return nil
}

func productOf(full, short string) string {
	l := strings.ToLower(full)
	switch {
	case strings.Contains(l, "cockroachdb"):
		return "cockroachdb"
	case strings.Contains(l, "yugabytedb"), strings.Contains(strings.ToLower(short), "-yb-"):
		return "yugabytedb"
	}
	return "postgresql"
}

// parseVersion turns "16.4 (Debian ...)" or "13.15" into 160004 style numbers.
func parseVersion(v string) int {
	v = strings.Fields(v + " ")[0]
	parts := strings.SplitN(v, ".", 3)
	major, err := strconv.Atoi(strings.TrimLeft(parts[0], "v"))
	if err != nil {
		return 0
	}
	minor := 0
	if len(parts) > 1 {
		minor, _ = strconv.Atoi(strings.TrimRightFunc(parts[1], func(r rune) bool { return r < '0' || r > '9' }))
	}
	if major >= 10 {
		return major*10000 + minor
	}
	return 0
}

func wrapConnect(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		switch pe.Code {
		case "28000", "28P01", "42501":
			return fmt.Errorf("%w: %s (SQLSTATE %s)", connector.ErrDenied, pe.Message, pe.Code)
		}
	}
	return fmt.Errorf("postgres: connect: %w", err)
}

// throttle spaces statements to the configured rate.
func (s *session) throttle(ctx context.Context) error {
	rps := s.cfg.Budget.RequestsPerSecond
	if rps <= 0 {
		return nil
	}
	gap := time.Duration(float64(time.Second) / rps)
	s.mu.Lock()
	now := time.Now()
	at := s.next
	if at.Before(now) {
		at = now
	}
	s.next = at.Add(gap)
	s.mu.Unlock()
	return sleep(ctx, time.Until(at))
}

func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

// inTx runs fn in a read-only repeatable-read transaction and always rolls
// it back: nothing here has anything to commit.
func (s *session) inTx(ctx context.Context, database string, fn func(tx pgx.Tx, pc *pconn) error) error {
	if err := s.throttle(ctx); err != nil {
		return err
	}
	pc, err := s.acquire(ctx, database)
	if err != nil {
		return err
	}
	defer s.release(pc)
	opts := pgx.TxOptions{AccessMode: pgx.ReadOnly}
	if pc.info.product == "postgresql" {
		opts.IsoLevel = pgx.RepeatableRead
	}
	tx, err := pc.conn.BeginTx(ctx, opts)
	if err != nil {
		return wrapQuery(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := tx.Exec(ctx, "SET TRANSACTION READ ONLY"); err != nil {
		return wrapQuery(err)
	}
	return fn(tx, pc)
}

// wrapQuery marks permission errors as ErrDenied so that callers can tell a
// refusal from a failure.
func wrapQuery(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "42501" {
		return fmt.Errorf("%w: %s", connector.ErrDenied, pe.Message)
	}
	return err
}

func (s *session) Close() error {
	s.mu.Lock()
	s.closed = true
	idle := s.idle
	s.idle = nil
	s.mu.Unlock()
	for _, c := range idle {
		_ = c.conn.Close(context.Background())
	}
	return nil
}

// primaryDB is the database used for cluster-wide reads.
func (s *session) primaryDB() string {
	if s.st.all {
		return s.st.maintenance
	}
	return s.st.database
}

// systemID returns the cluster identity used in stable object IDs.
func (s *session) systemID(ctx context.Context, tx pgx.Tx) (string, error) {
	s.mu.Lock()
	id := s.sysID
	s.mu.Unlock()
	if id != "" {
		return id, nil
	}
	var sys *string
	// pg_control_system is not available everywhere; savepoint so that a refusal
	// does not abort the transaction.
	sp, err := tx.Begin(ctx)
	if err != nil {
		return "", err
	}
	if err := sp.QueryRow(ctx, "SELECT system_identifier::text FROM pg_catalog.pg_control_system()").Scan(&sys); err != nil {
		_ = sp.Rollback(ctx)
		sys = nil
	} else {
		_ = sp.Commit(ctx)
	}
	if sys != nil && *sys != "" {
		id = *sys
	} else {
		id = "h-" + s.st.hosts[0].String()
	}
	s.mu.Lock()
	s.sysID = id
	s.mu.Unlock()
	return id, nil
}
