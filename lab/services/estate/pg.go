package estate

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// cluster is one private PostgreSQL cluster: loopback only, its own data
// directory under the state directory, no unix socket.
type cluster struct {
	Dir      string
	Port     int
	User     string
	Password string
}

func (c cluster) dsn(db string) string {
	u := url.URL{Scheme: "postgres", User: url.UserPassword(c.User, c.Password), Host: "127.0.0.1:" + strconv.Itoa(c.Port), Path: "/" + db}
	q := u.Query()
	q.Set("sslmode", "disable")
	u.RawQuery = q.Encode()
	return u.String()
}

func (c cluster) pidFile() string { return filepath.Join(c.Dir, "postmaster.pid") }

// postmasterPID returns the pid in postmaster.pid, 0 when absent.
func (c cluster) postmasterPID() int {
	f, err := os.Open(c.pidFile())
	if err != nil {
		return 0
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	if sc.Scan() {
		n, _ := strconv.Atoi(strings.TrimSpace(sc.Text()))
		return n
	}
	return 0
}

func (c cluster) proc(name string) Proc {
	return Proc{Name: name, Kind: "postgres", PID: c.postmasterPID(), Marker: c.Dir, DataDir: c.Dir, Port: c.Port}
}

func (c cluster) running(ctx context.Context) bool {
	pid := c.postmasterPID()
	return pid > 0 && Proc{PID: pid, Marker: c.Dir}.ours(ctx)
}

// pgEnv is the environment of PostgreSQL programs. macOS refuses to start a
// postmaster without a valid locale in the environment.
func pgEnv() []string { return append(cleanEnv(), "LC_ALL=C", "LANG=C") }

func run(ctx context.Context, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // pg binaries resolved from PATH; arguments are internal
	cmd.Env = pgEnv()
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %w: %s", filepath.Base(name), err, lastLines(string(out), 6))
	}
	return nil
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, " | ")
}

// init creates the data directory once.
func (c cluster) initdb(ctx context.Context) error {
	if _, err := os.Stat(filepath.Join(c.Dir, "PG_VERSION")); err == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(c.Dir), 0o750); err != nil {
		return err
	}
	initdb, err := exec.LookPath("initdb")
	if err != nil {
		return fmt.Errorf("initdb is not on PATH: the estate needs PostgreSQL server binaries")
	}
	pw := c.Dir + ".pw"
	if err := os.WriteFile(pw, []byte(c.Password+"\n"), 0o600); err != nil {
		return err
	}
	defer func() { _ = os.Remove(pw) }()
	if err := run(ctx, initdb, "-D", c.Dir, "-U", c.User, "--pwfile", pw, "--auth", "scram-sha-256",
		"-E", "UTF8", "--locale", "C", "--no-sync", "--no-instructions"); err != nil {
		return err
	}
	conf := fmt.Sprintf(`
# datactl-lab estate: private cluster, loopback only, no unix socket, durability traded for speed
listen_addresses = '127.0.0.1'
port = %d
unix_socket_directories = ''
fsync = off
synchronous_commit = off
full_page_writes = off
shared_buffers = 32MB
max_connections = 40
log_min_messages = warning
`, c.Port)
	f, err := os.OpenFile(filepath.Join(c.Dir, "postgresql.conf"), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	_, err = f.WriteString(conf)
	return err
}

func (c cluster) start(ctx context.Context, logPath string) error {
	if c.running(ctx) {
		return nil
	}
	pgctl, err := exec.LookPath("pg_ctl")
	if err != nil {
		return fmt.Errorf("pg_ctl is not on PATH")
	}
	if !portFree(c.Port) {
		return fmt.Errorf("port %d is in use by another process; choose another --base-port", c.Port)
	}
	cmd := exec.CommandContext(ctx, pgctl, "-D", c.Dir, "-l", logPath, "-s", "start") //nolint:gosec // pg binaries resolved from PATH; arguments are internal
	cmd.Env = pgEnv()
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("pg_ctl start: %w: %s", err, lastLines(string(out), 4))
	}
	return c.waitReady(ctx, 90*time.Second)
}

func (c cluster) waitReady(ctx context.Context, d time.Duration) error {
	deadline := time.Now().Add(d)
	var last error
	for time.Now().Before(deadline) {
		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		conn, err := pgx.Connect(cctx, c.dsn("postgres"))
		cancel()
		if err == nil {
			_ = conn.Close(ctx)
			return nil
		}
		last = err
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return fmt.Errorf("postgres on port %d did not become ready: %w", c.Port, last)
}

func (c cluster) stop(ctx context.Context) error {
	if !c.running(ctx) {
		return nil
	}
	pgctl, err := exec.LookPath("pg_ctl")
	if err != nil {
		return err
	}
	return run(ctx, pgctl, "-D", c.Dir, "-m", "fast", "-w", "-t", "60", "-s", "stop")
}

// ensureLoaded creates database appdb and loads the dataset files in order,
// unless it is already loaded.
func (c cluster) ensureLoaded(ctx context.Context, db, sqlDir string) error {
	admin, err := pgx.Connect(ctx, c.dsn("postgres"))
	if err != nil {
		return err
	}
	var exists bool
	if err := admin.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)`, db).Scan(&exists); err != nil {
		_ = admin.Close(ctx)
		return err
	}
	if !exists {
		if _, err := admin.Exec(ctx, `CREATE DATABASE `+pgx.Identifier{db}.Sanitize()); err != nil {
			_ = admin.Close(ctx)
			return err
		}
	}
	_ = admin.Close(ctx)
	conn, err := pgx.Connect(ctx, c.dsn(db))
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(ctx) }()
	var ready bool
	if err := conn.QueryRow(ctx, `SELECT to_regclass('public.orders') IS NOT NULL AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname='scanner_ro' AND rolconnlimit = 4)`).Scan(&ready); err != nil {
		return err
	}
	if ready {
		return nil
	}
	if err := loadSQLDir(ctx, conn, sqlDir); err != nil {
		return err
	}
	return nil
}

func loadSQLDir(ctx context.Context, conn *pgx.Conn, dir string) error {
	for _, f := range []string{"01_roles", "02_schema", "03_data", "04_grants", "05_scanner"} {
		b, err := os.ReadFile(filepath.Join(dir, f+".sql"))
		if err != nil {
			return err
		}
		if err := execSQLFile(ctx, conn, b); err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
	}
	return nil
}

// execSQLFile runs a dataset SQL file: plain statements through the simple
// protocol, and COPY ... FROM stdin blocks through the copy protocol.
func execSQLFile(ctx context.Context, conn *pgx.Conn, b []byte) error {
	var text, data bytes.Buffer
	var copySQL string
	flush := func() error {
		if strings.TrimSpace(text.String()) == "" {
			text.Reset()
			return nil
		}
		_, err := conn.PgConn().Exec(ctx, text.String()).ReadAll()
		text.Reset()
		return err
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(nil, 16<<20)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case copySQL != "":
			if line == `\.` {
				if _, err := conn.PgConn().CopyFrom(ctx, bytes.NewReader(data.Bytes()), copySQL); err != nil {
					return fmt.Errorf("copy: %w", err)
				}
				copySQL = ""
				data.Reset()
				continue
			}
			data.WriteString(line)
			data.WriteByte('\n')
		case strings.HasPrefix(line, "COPY ") && strings.HasSuffix(line, "FROM stdin;"):
			if err := flush(); err != nil {
				return err
			}
			copySQL = line
		default:
			text.WriteString(line)
			text.WriteByte('\n')
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if copySQL != "" {
		return fmt.Errorf("COPY block is not terminated")
	}
	return flush()
}
