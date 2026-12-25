// Package testpg gives tests a real PostgreSQL server.
//
// With DATACTL_TEST_PG_DSN set, tests use that server and need permission to
// create databases and roles. Otherwise the package finds initdb and postgres
// on PATH and starts one private server per test binary, reachable only
// through a Unix socket in a temporary directory. A watchdog stops the server
// and removes its directory when the test process ends for any reason.
//
// A missing prerequisite fails the test. It never skips, because a skipped
// isolation test looks the same as a passing one.
package testpg

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Server is a running PostgreSQL reachable as a superuser.
type Server struct {
	host     string // socket directory or host name
	port     string
	user     string
	password string
	params   url.Values
	version  string
	watchdog io.WriteCloser // held open for the life of the process; see start
}

var (
	once     sync.Once
	shared   *Server
	startErr error
	counter  atomic.Int64
)

// Start returns the shared server for this test binary.
func Start(t testing.TB) *Server {
	t.Helper()
	once.Do(func() { shared, startErr = start() })
	if startErr != nil {
		t.Fatalf("PostgreSQL is required for this test: %v", startErr)
	}
	return shared
}

// StartOwn returns a server for one test, for things that a whole server
// shares, such as roles. It needs initdb on PATH also when
// DATACTL_TEST_PG_DSN is set.
func StartOwn(t testing.TB) *Server {
	t.Helper()
	srv, err := local()
	if err != nil {
		t.Fatalf("a PostgreSQL server of its own is required for this test: %v", err)
	}
	t.Cleanup(func() { _ = srv.watchdog.Close() })
	return srv
}

// NewDatabase creates an empty database and returns its superuser DSN. The
// database is dropped when the test ends.
func NewDatabase(t testing.TB) string {
	t.Helper()
	return Start(t).NewDatabase(t)
}

// NewDatabase creates an empty database on this server.
func (s *Server) NewDatabase(t testing.TB) string {
	t.Helper()
	srv := s
	name := fmt.Sprintf("t%d_%d", os.Getpid(), counter.Add(1))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin, err := pgx.Connect(ctx, srv.DSN("postgres", "", ""))
	if err != nil {
		t.Fatalf("connect to test server: %v", err)
	}
	defer admin.Close(ctx)
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()+" TEMPLATE template0 ENCODING 'UTF8' LOCALE 'C'"); err != nil {
		t.Fatalf("create test database: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		conn, err := pgx.Connect(ctx, srv.DSN("postgres", "", ""))
		if err != nil {
			t.Logf("could not drop %s: %v", name, err)
			return
		}
		defer conn.Close(ctx)
		if _, err := conn.Exec(ctx, "DROP DATABASE IF EXISTS "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)"); err != nil {
			t.Logf("could not drop %s: %v", name, err)
		}
	})
	return srv.DSN(name, "", "")
}

// DSN returns a connection string for a database. Empty user and password mean
// the server's own superuser.
func (s *Server) DSN(database, user, password string) string {
	if user == "" {
		user, password = s.user, s.password
	}
	u := url.URL{Scheme: "postgres", Path: "/" + database}
	if password != "" {
		u.User = url.UserPassword(user, password)
	} else {
		u.User = url.User(user)
	}
	q := url.Values{}
	for k, v := range s.params {
		q[k] = v
	}
	if strings.HasPrefix(s.host, "/") {
		q.Set("host", s.host)
		q.Set("port", s.port)
	} else {
		u.Host = s.host
		if s.port != "" {
			u.Host += ":" + s.port
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// Version returns the server version string.
func (s *Server) Version() string { return s.version }

func start() (*Server, error) {
	if dsn := os.Getenv("DATACTL_TEST_PG_DSN"); dsn != "" {
		return external(dsn)
	}
	return local()
}

func local() (*Server, error) {
	initdb, err := exec.LookPath("initdb")
	if err != nil {
		return nil, fmt.Errorf("initdb is not on PATH and DATACTL_TEST_PG_DSN is not set: %w", err)
	}
	postgres := filepath.Join(filepath.Dir(initdb), "postgres")
	if _, err := os.Stat(postgres); err != nil {
		return nil, fmt.Errorf("postgres next to initdb: %w", err)
	}
	// Unix socket paths are limited to about 100 bytes, so use a short parent.
	parent := os.TempDir()
	if len(parent) > 40 {
		parent = "/tmp"
	}
	dir, err := os.MkdirTemp(parent, "dctlpg-")
	if err != nil {
		return nil, err
	}
	data := filepath.Join(dir, "data")
	// macOS builds refuse to start under some inherited locales.
	env := append(os.Environ(), "LC_ALL=C", "LANG=C")
	ini := exec.Command(initdb, //nolint:gosec // initdb was found on PATH by this test helper
		"-D", data, "-U", "postgres", "--auth=trust", "--encoding=UTF8", "--no-sync", "--locale=C")
	ini.Env = env
	out, err := ini.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("initdb: %w: %s", err, out)
	}
	// The watchdog holds a pipe to this process. When the pipe closes, for any
	// reason including a crash, it stops PostgreSQL and removes the directory
	// that MkdirTemp created above.
	script := `"$1" -D "$2/data" -k "$2" -p 5432 -c listen_addresses='' -c fsync=off -c synchronous_commit=off -c full_page_writes=off -c max_connections=200 -c log_min_messages=error >"$2/log" 2>&1 &
pid=$!
cat >/dev/null
kill -INT "$pid" 2>/dev/null
wait "$pid"
case "$2" in */dctlpg-*) rm -r -- "$2" ;; esac`
	cmd := exec.Command("sh", "-c", script, "sh", postgres, dir) //nolint:gosec // fixed script; arguments are paths created here
	cmd.Env = env
	// Keep the write end reachable. If it were collected, its finalizer would
	// close the pipe and the watchdog would stop the server mid-test.
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start watchdog: %w", err)
	}
	srv := &Server{host: dir, port: "5432", user: "postgres", params: url.Values{"sslmode": {"disable"}}, watchdog: stdin}
	deadline := time.Now().Add(30 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		conn, err := pgx.Connect(ctx, srv.DSN("postgres", "", ""))
		if err == nil {
			err = conn.QueryRow(ctx, "SHOW server_version").Scan(&srv.version)
			conn.Close(ctx)
		}
		cancel()
		if err == nil {
			return srv, nil
		}
		if time.Now().After(deadline) {
			log, _ := os.ReadFile(filepath.Join(dir, "log"))
			return nil, fmt.Errorf("PostgreSQL did not become ready: %w: %s", err, log)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func external(dsn string) (*Server, error) {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("DATACTL_TEST_PG_DSN: %w", err)
	}
	u, err := url.Parse(dsn)
	if err != nil {
		return nil, fmt.Errorf("DATACTL_TEST_PG_DSN must be a URL: %w", err)
	}
	q := u.Query()
	q.Del("host")
	q.Del("port")
	srv := &Server{host: cfg.Host, port: fmt.Sprint(cfg.Port), user: cfg.User, password: cfg.Password, params: q}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer conn.Close(ctx)
	if err := conn.QueryRow(ctx, "SHOW server_version").Scan(&srv.version); err != nil {
		return nil, err
	}
	return srv, nil
}

// Address returns the host and port that lead to the server of a DSN from
// NewDatabase. Connectors speak TCP and the private server listens on a socket,
// so a relay on the loopback interface passes connections on until the test ends.
func Address(t testing.TB, dsn string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dir := u.Query().Get("host")
	if !strings.HasPrefix(dir, "/") {
		return u.Host
	}
	socket := filepath.Join(dir, ".s.PGSQL."+u.Query().Get("port"))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				up, err := net.Dial("unix", socket)
				if err != nil {
					return
				}
				defer func() { _ = up.Close() }()
				// Either end closes both, so that no copy outlives its connection.
				go func() { _, _ = io.Copy(up, c); _ = up.Close() }()
				_, _ = io.Copy(c, up)
			}()
		}
	}()
	return ln.Addr().String()
}

// AsUser rewrites a DSN from NewDatabase to connect as another role. The
// private server trusts local connections; an external server needs the role's
// password in DATACTL_TEST_PG_ROLE_PASSWORD.
func AsUser(t testing.TB, dsn, user string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	if pw := os.Getenv("DATACTL_TEST_PG_ROLE_PASSWORD"); pw != "" {
		u.User = url.UserPassword(user, pw)
	} else {
		u.User = url.User(user)
	}
	return u.String()
}
