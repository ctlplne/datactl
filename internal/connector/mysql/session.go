package mysql

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	gomysql "github.com/go-sql-driver/mysql"

	"github.com/ctlplne/datactl/internal/connector"
)

const (
	defaultConns         = 2
	maxConns             = 4
	defaultStatementWait = 60 * time.Second
	defaultLockWait      = 5 * time.Second
	idleSession          = 15 * time.Minute
	dialTimeout          = 15 * time.Second
	maxAttempts          = 6 // with the back-off below, about 12 seconds of waiting for a server to come back
)

// serverInfo is what one connection learned about its server.
type serverInfo struct {
	fam        family
	product    string // mysql, mariadb, percona, tidb and similar
	version    string // as the server reports it
	versionNum int    // 80413, 110805
	comment    string
	readOnly   bool
}

// Open validates the settings and resolves the secret. It does not connect:
// Check is where an unreachable server is reported, so that it can be told
// apart from a refused identity.
func (d source) Open(ctx context.Context, cfg connector.Config) (connector.Session, error) {
	st, err := parseSettings(d.desc, cfg)
	if err != nil {
		return nil, err
	}
	if cfg.Net == nil {
		return nil, errors.New("mysql: a network policy is required")
	}
	pw := ""
	if cfg.Secrets != nil {
		if pw, err = cfg.Secrets(ctx, "password"); err != nil {
			return nil, errors.New("mysql: the password could not be resolved")
		}
	}
	tlsBase, err := st.tlsConfig()
	if err != nil {
		return nil, err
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
	return &session{kind: d.desc.Kind, st: st, cfg: cfg, password: pw, tlsBase: tlsBase, conns: n,
		stmtTimeout: stmt, lockTimeout: min(defaultLockWait, stmt)}, nil
}

// tlsConfig builds the client TLS configuration for the mode, or nil for
// disable. Host name verification is left to the driver, which fills in the
// server name per host.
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
				return nil, fmt.Errorf("mysql: tls_ca could not be read: %w", pathError(err))
			}
			pool = x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, errors.New("mysql: tls_ca contains no PEM certificate")
			}
		} else {
			sys, err := x509.SystemCertPool()
			if err != nil {
				return nil, errors.New("mysql: the system certificate roots could not be loaded; set tls_ca")
			}
			pool = sys
		}
	}
	if st.certFile != "" {
		cert, err := tls.LoadX509KeyPair(st.certFile, st.keyFile)
		if err != nil {
			return nil, errors.New("mysql: the client certificate and key could not be loaded; check tls_cert and tls_key")
		}
		c.Certificates = []tls.Certificate{cert}
	}
	switch st.tlsMode {
	case tlsVerifyFull:
		c.RootCAs = pool
	case tlsVerifyCA:
		// Verify the chain ourselves and skip only the name check.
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

// pathError keeps the operating system's reason but drops nothing sensitive:
// only the file name the operator configured appears.
func pathError(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return fmt.Errorf("%s: %w", pe.Path, pe.Err)
	}
	return err
}

type session struct {
	kind        string
	st          settings
	cfg         connector.Config
	password    string
	tlsBase     *tls.Config
	conns       int
	stmtTimeout time.Duration
	lockTimeout time.Duration

	mu     sync.Mutex // guards the fields below
	pool   *sql.DB
	host   hostPort
	info   serverInfo
	closed bool
	next   time.Time // earliest start of the next statement, for RequestsPerSecond
	grants *ownGrantSet

	connMu sync.Mutex // serialises host selection
}

// config builds the driver configuration for one host. Everything that matters
// is set explicitly so that nothing in the environment changes behaviour.
func (s *session) config(h hostPort) *gomysql.Config {
	c := gomysql.NewConfig()
	c.User, c.Passwd = s.st.user, s.password
	c.Net, c.Addr = "tcp", h.String()
	c.Collation = "utf8mb4_general_ci"
	if s.tlsBase != nil {
		c.TLS = s.tlsBase.Clone()
	}
	// The driver must never send a file the server asks for, fall back to an
	// unencrypted connection or send the password in clear text.
	c.AllowAllFiles = false
	c.AllowCleartextPasswords = false
	c.AllowFallbackToPlaintext = false
	c.AllowOldPasswords = false
	c.AllowNativePasswords = true // the default plug-in of MariaDB; a challenge-response, never the password
	c.InterpolateParams = true    // text protocol: no server-side prepared statements, and statements appear in server logs
	c.ParseTime = false
	c.Timeout = dialTimeout
	c.ReadTimeout = s.stmtTimeout + 15*time.Second
	c.WriteTimeout = 30 * time.Second
	c.CheckConnLiveness = true
	c.ConnectionAttributes = "program_name:datactl"
	c.Logger = discardLogger{}
	pol := s.cfg.Net
	c.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return pol.DialContext(ctx, network, addr)
	}
	return c
}

// openPool opens a pool for one host. No connection is made yet.
func (s *session) openPool(h hostPort) (*sql.DB, error) {
	base, err := gomysql.NewConnector(s.config(h))
	if err != nil {
		return nil, errors.New("mysql: the connection settings are not valid")
	}
	db := sql.OpenDB(&initConnector{base: base, s: s})
	db.SetMaxOpenConns(s.conns)
	db.SetMaxIdleConns(s.conns)
	db.SetConnMaxIdleTime(2 * time.Minute)
	db.SetConnMaxLifetime(30 * time.Minute)
	return db, nil
}

// initConnector wraps the driver's connector to make every new connection
// read-only and bounded before anything else is sent through it.
type initConnector struct {
	base driver.Connector
	s    *session
}

func (c *initConnector) Driver() driver.Driver { return c.base.Driver() }

func (c *initConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.base.Connect(ctx)
	if err != nil {
		return nil, classify(err)
	}
	info, err := c.s.initConn(ctx, conn)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	c.s.mu.Lock()
	c.s.info = info
	c.s.mu.Unlock()
	return conn, nil
}

// rawQuery runs one statement on a driver connection and returns its first row.
func rawQuery(ctx context.Context, conn driver.Conn, q string, n int) ([]driver.Value, error) {
	qc, ok := conn.(driver.QueryerContext)
	if !ok {
		return nil, errors.New("mysql: the driver connection cannot run queries")
	}
	rows, err := qc.QueryContext(ctx, q, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	dest := make([]driver.Value, n)
	if err := rows.Next(dest); err != nil {
		return nil, err
	}
	out := make([]driver.Value, n)
	for i, v := range dest {
		if b, ok := v.([]byte); ok {
			v = string(b)
		}
		out[i] = v
	}
	return out, nil
}

func rawExec(ctx context.Context, conn driver.Conn, q string) error {
	ec, ok := conn.(driver.ExecerContext)
	if !ok {
		return errors.New("mysql: the driver connection cannot run statements")
	}
	_, err := ec.ExecContext(ctx, q, nil)
	return err
}

func asString(v driver.Value) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case []byte:
		return string(x)
	case int64:
		return strconv.FormatInt(x, 10)
	}
	return fmt.Sprint(v)
}

// initConn learns the server and makes the session read-only. A failure here
// is fatal for the connection: nothing is read from a session that cannot be
// proven read-only.
func (s *session) initConn(ctx context.Context, conn driver.Conn) (serverInfo, error) {
	var info serverInfo
	row, err := rawQuery(ctx, conn, "SELECT VERSION(), @@version_comment, @@global.read_only", 3)
	if err != nil {
		return info, classify(err)
	}
	info.version, info.comment = asString(row[0]), asString(row[1])
	info.readOnly = asString(row[2]) == "1"
	info.fam, info.product, info.versionNum = detectProduct(info.version, info.comment)
	stmts := s.initStatements(info.fam)
	for _, q := range stmts {
		if err := rawExec(ctx, conn, q); err != nil {
			ce := classify(err)
			// An expired password, a lock or a lost connection is what the operator
			// must hear; only a refusal of the read-only setting itself is reported as such.
			if q == stmts[0] && (KindOf(ce) == ErrServer || KindOf(ce) == ErrReadOnlyRefused) {
				return info, newErr(ErrReadOnlyRefused, 0, nil, "the server did not accept a read-only session, so nothing is read")
			}
			return info, ce
		}
	}
	// Prove it: the session must now report read-only.
	got, err := rawQuery(ctx, conn, "SELECT @@session.transaction_read_only", 1)
	if err != nil || asString(got[0]) != "1" {
		return info, newErr(ErrReadOnlyRefused, 0, nil, "the session did not report read-only after it was set, so nothing is read")
	}
	return info, nil
}

// initStatements are sent on every new connection. The first makes the session
// read-only. They fix the formats a value is rendered in, so that a scan of
// the same data produces the same text whatever the account's defaults are.
func (s *session) initStatements(fam family) []string {
	stmtMS := s.stmtTimeout.Milliseconds()
	lock := max(1, int(s.lockTimeout.Seconds()))
	out := []string{
		"SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY",
		"SET NAMES utf8mb4 COLLATE utf8mb4_general_ci",
		"SET SESSION sql_mode = 'NO_ENGINE_SUBSTITUTION'",
		"SET SESSION time_zone = '+00:00'",
		"SET SESSION autocommit = 1",
		"SET SESSION sql_select_limit = DEFAULT",
		"SET SESSION lock_wait_timeout = " + strconv.Itoa(lock),
		"SET SESSION innodb_lock_wait_timeout = " + strconv.Itoa(lock),
		"SET SESSION wait_timeout = " + strconv.Itoa(int(idleSession.Seconds())),
		"SET SESSION net_write_timeout = 120",
		"SET SESSION net_read_timeout = 120",
	}
	if fam == famMariaDB {
		out = append(out, "SET SESSION max_statement_time = "+strconv.FormatFloat(float64(stmtMS)/1000, 'f', 3, 64))
	} else {
		out = append(out, "SET SESSION max_execution_time = "+strconv.FormatInt(stmtMS, 10))
		if !s.st.cached {
			// Fresh table statistics for the 500 tables of a page; the catalog queries
			// are written so that they never ask for statistics of more than a page.
			out = append(out, "SET SESSION information_schema_stats_expiry = 0")
		}
	}
	return out
}

// detectProduct classifies the server from VERSION() and @@version_comment.
func detectProduct(version, comment string) (fam family, product string, num int) {
	v := strings.TrimPrefix(version, "5.5.5-") // MariaDB's replication-compatible prefix
	lv, lc := strings.ToLower(version), strings.ToLower(comment)
	num = parseVersion(v)
	switch {
	case strings.Contains(lv, "mariadb"), strings.Contains(lc, "mariadb"):
		return famMariaDB, "mariadb", num
	case strings.Contains(lv, "tidb"), strings.Contains(lc, "tidb"):
		return famMySQL, "tidb", num
	case strings.Contains(lc, "percona"):
		return famMySQL, "percona", num
	case strings.Contains(lc, "doris"), strings.Contains(lv, "doris"):
		return famMySQL, "doris", num
	case strings.Contains(lc, "oceanbase"), strings.Contains(lv, "oceanbase"):
		return famMySQL, "oceanbase", num
	case strings.Contains(lc, "singlestore"), strings.Contains(lc, "memsql"):
		return famMySQL, "singlestore", num
	}
	return famMySQL, "mysql", num
}

func isStandardProduct(p string) bool { return p == "mysql" || p == "mariadb" || p == "percona" }

// parseVersion turns "8.4.13-log" or "11.8.5-MariaDB-ubu2404" into 80413 or 110805.
func parseVersion(v string) int {
	v = strings.Fields(v + " ")[0]
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 3 {
		return 0
	}
	num := func(s string) int {
		end := 0
		for end < len(s) && s[end] >= '0' && s[end] <= '9' {
			end++
		}
		n, _ := strconv.Atoi(s[:end])
		return n
	}
	return num(parts[0])*10000 + num(parts[1])*100 + num(parts[2])
}

// ensurePool returns the pool of the chosen host, choosing a host by the
// replica preference when there is none yet.
func (s *session) ensurePool(ctx context.Context) (*sql.DB, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, errors.New("mysql: session is closed")
	}
	if s.pool != nil {
		p := s.pool
		s.mu.Unlock()
		return p, nil
	}
	s.mu.Unlock()
	s.connMu.Lock()
	defer s.connMu.Unlock()
	s.mu.Lock()
	if s.pool != nil {
		p := s.pool
		s.mu.Unlock()
		return p, nil
	}
	s.mu.Unlock()
	pool, host, err := s.choose(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = pool.Close()
		return nil, errors.New("mysql: session is closed")
	}
	s.pool, s.host = pool, host
	s.mu.Unlock()
	return pool, nil
}

// dropPool forgets the chosen host after a failure that a restart or a
// failover can explain, so that the next unit selects again.
func (s *session) dropPool(p *sql.DB) {
	s.mu.Lock()
	if s.pool == p {
		s.pool = nil
	}
	s.mu.Unlock()
	_ = p.Close()
}

type candidate struct {
	pool *sql.DB
	host hostPort
}

// choose connects to the hosts in order and applies replica_preference.
func (s *session) choose(ctx context.Context) (*sql.DB, hostPort, error) {
	var keep *candidate // first reachable host, the fallback
	var firstErr error
	reached := 0
	var chosen *candidate
	closeCand := func(c *candidate) {
		if c != nil {
			_ = c.pool.Close()
		}
	}
	for _, h := range s.st.hosts {
		pool, err := s.openPool(h)
		if err != nil {
			return nil, hostPort{}, err
		}
		conn, err := pool.Conn(ctx)
		if err != nil {
			_ = pool.Close()
			err = classify(err)
			if firstErr == nil || (KindOf(firstErr) == ErrUnreachable && KindOf(err) != ErrUnreachable) {
				firstErr = err
			}
			if ctx.Err() != nil {
				break
			}
			continue
		}
		isReplica := s.probeReplica(ctx, conn)
		_ = conn.Close()
		reached++
		c := &candidate{pool: pool, host: h}
		switch s.st.prefer {
		case prefAny:
			chosen = c
		case prefPrimary:
			if !isReplica {
				chosen = c
			}
		case prefReplica:
			if isReplica {
				chosen = c
			}
		case prefPreferReplica:
			if isReplica {
				chosen = c
			}
		}
		if chosen != nil {
			closeCand(keep)
			return chosen.pool, chosen.host, nil
		}
		if keep == nil && s.st.prefer == prefPreferReplica {
			keep = c
		} else {
			closeCand(c)
		}
	}
	if keep != nil {
		return keep.pool, keep.host, nil
	}
	if reached > 0 {
		unreachable := len(s.st.hosts) - reached
		switch s.st.prefer {
		case prefReplica:
			return nil, hostPort{}, newErr(ErrUnsuitable, 0, nil, "none of the %d reachable hosts is a replica (read-only or replicating), and replica_preference is replica; %d hosts were unreachable", reached, unreachable)
		case prefPrimary:
			return nil, hostPort{}, newErr(ErrUnsuitable, 0, nil, "none of the %d reachable hosts is writable, and replica_preference is primary; %d hosts were unreachable", reached, unreachable)
		}
	}
	if firstErr != nil {
		return nil, hostPort{}, firstErr
	}
	if err := ctx.Err(); err != nil {
		return nil, hostPort{}, err
	}
	return nil, hostPort{}, newErr(ErrUnreachable, 0, nil, "no configured host could be used")
}

// probeReplica says whether the connected server is a replica: read-only, or
// replicating from a source.
func (s *session) probeReplica(ctx context.Context, conn *sql.Conn) bool {
	s.mu.Lock()
	ro := s.info.readOnly
	s.mu.Unlock()
	if ro {
		return true
	}
	st, err := replicaStatus(ctx, conn)
	if err != nil {
		return false // without REPLICATION CLIENT the status is unknown; read_only decided above
	}
	return st != nil && st.sourceHost != ""
}

// retryBase is the first back-off of retry; tests shorten it.
var retryBase = 500 * time.Millisecond

// retry repeats an idempotent read after a connection failure, with a bounded
// back-off. fn must not have side effects that a repeat would duplicate.
func (s *session) retry(ctx context.Context, fn func() error) error {
	delay := retryBase
	var err error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		err = fn()
		if err == nil || !transient(err) || ctx.Err() != nil {
			return err
		}
		if KindOf(err) == ErrConnectionLost || KindOf(err) == ErrUnreachable {
			s.mu.Lock()
			p := s.pool
			s.mu.Unlock()
			if p != nil {
				s.dropPool(p)
			}
		}
		if attempt < maxAttempts {
			if serr := sleep(ctx, delay); serr != nil {
				return serr
			}
			delay = min(delay*2, 5*time.Second)
		}
	}
	return err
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

// unit runs fn on one connection inside a read-only transaction and always
// rolls it back: nothing here has anything to commit. With snapshot it asks
// InnoDB for a consistent snapshot, which costs nothing on a table that is not
// being written and keeps the blocks of a sample consistent with one another.
func (s *session) unit(ctx context.Context, snapshot bool, fn func(ctx context.Context, c *sql.Conn) error) error {
	if err := s.throttle(ctx); err != nil {
		return err
	}
	pool, err := s.ensurePool(ctx)
	if err != nil {
		return err
	}
	c, err := pool.Conn(ctx)
	if err != nil {
		return classify(err)
	}
	begin := "START TRANSACTION READ ONLY"
	if snapshot {
		begin = "START TRANSACTION READ ONLY, WITH CONSISTENT SNAPSHOT"
	}
	if _, err := c.ExecContext(ctx, begin); err != nil {
		_ = c.Close()
		return classify(err)
	}
	ferr := fn(ctx, c)
	// The rollback must happen even when the caller's context is done.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if _, rerr := c.ExecContext(rctx, "ROLLBACK"); rerr != nil {
		// A connection that cannot roll back must not return to the pool.
		_ = c.Raw(func(any) error { return driver.ErrBadConn })
	}
	_ = c.Close()
	return classify(ferr)
}

func (s *session) Close() error {
	s.mu.Lock()
	s.closed = true
	p := s.pool
	s.pool = nil
	s.mu.Unlock()
	if p != nil {
		return p.Close()
	}
	return nil
}

// serverInfoNow returns what the last connection learned.
func (s *session) serverInfoNow() serverInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.info
}

// each runs a query on a connection and calls fn for every row.
func each(ctx context.Context, c *sql.Conn, q string, args []any, fn func(rows *sql.Rows) error) error {
	rows, err := c.QueryContext(ctx, q, args...) //nolint:gosec // callers quote identifiers and pass values as arguments
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := fn(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// probe runs a statement that returns no rows to learn whether it is allowed.
func probe(ctx context.Context, c *sql.Conn, q string) error {
	return each(ctx, c, q, nil, func(*sql.Rows) error { return nil })
}

// quoteIdent quotes an identifier for a statement.
func quoteIdent(s string) string { return "`" + strings.ReplaceAll(s, "`", "``") + "`" }

// qualified quotes schema.table.
func qualified(schema, table string) string { return quoteIdent(schema) + "." + quoteIdent(table) }
