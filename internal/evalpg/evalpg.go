// Package evalpg runs a private PostgreSQL server for single-host
// installations. The server listens only on a Unix socket below the data
// directory. Its programs come from an archive with a pinned digest that ships
// next to the datactl binary, or from an operator-chosen directory. Nothing is
// downloaded unless the operator asks for it.
package evalpg

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/ulikunitz/xz"

	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
)

// Version is the bundled PostgreSQL release.
const Version = "16.16.0"

// archive pins one platform build. The archives are the Zonky builds of
// PostgreSQL published on Maven Central as JAR files that contain one TXZ.
type archive struct {
	name      string // TXZ file name
	artifact  string // Maven artifact suffix
	txzDigest string
}

var archives = map[string]archive{
	"linux/amd64":  {"postgres-linux-x86_64.txz", "linux-amd64", "sha256:5249931b61bf525f65bc79c5e108f83393351c40bd9e1a2f7fd0608f1ef553e5"},
	"linux/arm64":  {"postgres-linux-arm_64.txz", "linux-arm64v8", "sha256:b62bf0b4094df8e6bedb66b7aaaf81526f7f9cec227542ac99ce64ec836be784"},
	"darwin/amd64": {"postgres-darwin-x86_64.txz", "darwin-amd64", "sha256:4b1a2377d4d647bde3ff5581c9d1af48aae3a57f5cd4e00171007555c47bcba3"},
	"darwin/arm64": {"postgres-darwin-arm_64.txz", "darwin-arm64v8", "sha256:4b1a2377d4d647bde3ff5581c9d1af48aae3a57f5cd4e00171007555c47bcba3"},
}

// Options choose where programs and data live.
type Options struct {
	Dir      string // data directory, created with mode 0700
	Archive  string // TXZ archive; empty looks next to the executable
	Bin      string // directory with initdb and postgres, used instead of an archive
	Download bool   // allow fetching the pinned archive from Maven Central
	Empty    bool   // leave the database without a schema, for a restore
	Scratch  bool   // the directory goes away afterwards, so messages do not point into it
	Log      *slog.Logger
}

// Instance is a running server.
type Instance struct {
	OwnerDSN string // schema owner, for migrations
	AppDSN   string // runtime role
	process  *os.Process
	done     chan struct{}
	log      *slog.Logger
	bin      string
	password string // of the runtime role
	logPath  string // where PostgreSQL writes
	scratch  bool
}

// patience is how long a server may give no sign of life at start, and tryFor
// how long one attempt to connect may take. A server that says that it starts
// or recovers is alive and gets all the time it needs: after a crash it first
// repeats what was not yet in its files, and somebody who interrupts that makes
// the next start begin from the same place.
var patience, tryFor = time.Minute, 5 * time.Second

// Start initialises the data directory on first use and runs the server until
// Stop. The caller must not be root; PostgreSQL refuses that.
func Start(ctx context.Context, o Options) (*Instance, error) {
	if os.Geteuid() == 0 {
		return nil, errors.New("run datactl as a normal user; the bundled PostgreSQL refuses to run as root")
	}
	dir, err := filepath.Abs(o.Dir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	bin, err := programs(ctx, dir, o)
	if err != nil {
		return nil, err
	}
	data := filepath.Join(dir, "data")
	ownerPW, err := secret(filepath.Join(dir, "owner.password"))
	if err != nil {
		return nil, err
	}
	appPW, err := secret(filepath.Join(dir, "app.password"))
	if err != nil {
		return nil, err
	}
	env := environment()
	if _, err := os.Stat(filepath.Join(data, "PG_VERSION")); errors.Is(err, os.ErrNotExist) {
		o.Log.Info("initialising the private database", "dir", data)
		args := []string{"-D", data, "-U", "datactl_owner", "--pwfile", filepath.Join(dir, "owner.password"),
			"--auth=scram-sha-256", "--encoding=UTF8", "--locale=C", "--data-checksums"}
		cmd := exec.CommandContext(ctx, filepath.Join(bin, "initdb"), args...) //nolint:gosec // the program was verified or chosen by the operator
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("initdb: %w: %s", err, bytes.TrimSpace(out))
		}
	} else if err != nil {
		return nil, err
	}
	sock, err := socketDir(dir)
	if err != nil {
		return nil, err
	}
	in := &Instance{done: make(chan struct{}), log: o.Log, bin: bin, password: appPW, logPath: filepath.Join(dir, "postgres.log"), scratch: o.Scratch,
		OwnerDSN: dsn(sock, "datactl", "datactl_owner", ownerPW), AppDSN: dsn(sock, "datactl", db.AppRole, appPW)}
	admin := dsn(sock, "postgres", "datactl_owner", ownerPW)
	adopted, err := in.adopt(ctx, data, admin)
	if err != nil {
		return nil, err
	}
	if !adopted {
		if err := in.launch(data, sock, env); err != nil {
			return nil, err
		}
	}
	if err := in.prepare(ctx, admin); err != nil {
		in.Stop()
		return nil, err
	}
	if o.Empty {
		return in, nil
	}
	if _, err := db.Migrate(ctx, in.OwnerDSN, func(m db.Migration) { o.Log.Info("applying schema step", "step", m.Version, "name", m.Name) }); err != nil {
		in.Stop()
		return nil, err
	}
	if err := in.OpenForServer(ctx); err != nil {
		in.Stop()
		return nil, err
	}
	return in, nil
}

// OpenForServer gives the runtime role its password, once there is a schema.
func (in *Instance) OpenForServer(ctx context.Context) error {
	return db.SetAppPassword(ctx, in.OwnerDSN, in.password)
}

func (in *Instance) launch(data, sock string, env []string) error {
	if st, err := os.Stat(in.logPath); err == nil && st.Size() > maxLog {
		if err := os.Rename(in.logPath, in.logPath+".1"); err != nil {
			return err
		}
	}
	logFile, err := os.OpenFile(in.logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = logFile.Close() }()
	args := []string{"-D", data, "-k", sock, "-c", "listen_addresses=", "-c", "unix_socket_permissions=0700",
		"-c", "log_min_messages=warning", "-c", "shared_buffers=256MB", "-c", "max_connections=60", "-c", "password_encryption=scram-sha-256",
		// The details of an error quote values, such as the address that is
		// already in use, and so does the statement that failed.
		"-c", "log_error_verbosity=terse", "-c", "log_min_error_statement=panic"}
	cmd := exec.Command(filepath.Join(in.bin, "postgres"), args...) //nolint:gosec // the program was verified or chosen by the operator
	cmd.Env, cmd.Stdout, cmd.Stderr = env, logFile, logFile
	// A signal to datactl's terminal must not stop the database first.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start PostgreSQL: %w", err)
	}
	in.process = cmd.Process
	go func() { _ = cmd.Wait(); close(in.done) }()
	return nil
}

// adopt takes over a server that an earlier datactl left running when it was
// killed. It proves that the server uses this data directory by signing in and
// asking.
func (in *Instance) adopt(ctx context.Context, data, admin string) (bool, error) {
	file := filepath.Join(data, "postmaster.pid")
	b, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	first, _, _ := strings.Cut(string(b), "\n")
	pid, err := strconv.Atoi(strings.TrimSpace(first))
	if err != nil || pid <= 1 || !alive(pid) {
		return false, nil //nolint:nilerr // PostgreSQL replaces a stale or unreadable file itself
	}
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		c, cancel := context.WithTimeout(ctx, 3*time.Second)
		conn, cerr := pgx.Connect(c, admin)
		var where string
		if cerr == nil {
			cerr = conn.QueryRow(c, "SHOW data_directory").Scan(&where)
			_ = conn.Close(c)
		}
		cancel()
		if cerr == nil {
			if real, err := filepath.EvalSymlinks(data); err != nil || where != data && where != real {
				return false, fmt.Errorf("another PostgreSQL answers on the socket of %s", data)
			}
			break
		}
		if !alive(pid) {
			return false, nil
		}
		if starting(cerr) {
			end = time.Now().Add(30 * time.Second)
		}
		if ctx.Err() != nil || time.Now().After(end) {
			return false, fmt.Errorf("%s names process %d, which runs but does not answer. If it is not PostgreSQL, remove that file and start again", file, pid)
		}
	}
	if in.process, err = os.FindProcess(pid); err != nil {
		return false, err
	}
	in.log.Info("continuing with the private database that is already running", "pid", pid)
	go func() {
		for alive(pid) {
			time.Sleep(250 * time.Millisecond)
		}
		close(in.done)
	}()
	return true, nil
}

func alive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func dsn(sock, database, user, password string) string {
	u := url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Path: "/" + database}
	q := url.Values{"host": {sock}, "sslmode": {"disable"}}
	u.RawQuery = q.Encode()
	return u.String()
}

// prepare waits until the server answers and creates the product database.
func (in *Instance) prepare(ctx context.Context, admin string) error {
	conn, err := in.connect(ctx, admin)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	var ok bool
	if err := conn.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'datactl')").Scan(&ok); err != nil {
		return fmt.Errorf("ask PostgreSQL for its databases: %w", err)
	}
	if ok {
		return nil
	}
	// This copies a few megabytes. A slow disk takes as long as it takes.
	if _, err := conn.Exec(ctx, "CREATE DATABASE datactl"); err != nil {
		return fmt.Errorf("create the database: %w", err)
	}
	return nil
}

// starting reports whether PostgreSQL itself says that it cannot be used yet.
func starting(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "57P03" // cannot_connect_now
}

func (in *Instance) connect(ctx context.Context, admin string) (*pgx.Conn, error) {
	began := time.Now()
	sign, told := began, began
	for {
		c, cancel := context.WithTimeout(ctx, tryFor)
		conn, err := pgx.Connect(c, admin)
		cancel()
		if err == nil {
			return conn, nil
		}
		now := time.Now()
		if starting(err) {
			if sign = now; now.Sub(told) >= 10*time.Second {
				told = now
				in.log.Info("the private database is still starting; after a crash it first repeats what was not yet in its files", "seconds", int(now.Sub(began).Seconds()))
			}
		}
		pause := 100 * time.Millisecond
		if now.Sub(began) > 10*time.Second {
			pause = time.Second
		}
		select {
		case <-in.done:
			return nil, in.failed("PostgreSQL stopped during start")
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(pause):
		}
		if time.Since(sign) > patience {
			return nil, in.failed(fmt.Sprintf("PostgreSQL did not answer within %s", patience))
		}
	}
}

// failed says why the server does not run, in the words of PostgreSQL.
func (in *Instance) failed(what string) error {
	if why := lastWords(in.logPath); why != "" {
		what += ": " + why
	}
	if in.scratch || in.logPath == "" {
		return errors.New(what)
	}
	return fmt.Errorf("%s; see %s", what, in.logPath)
}

const maxLog = 10 << 20

// lastWords returns the last fatal message of PostgreSQL's log. Such a message
// speaks about the host: memory, ports, permissions, damaged files.
func lastWords(path string) string {
	f, err := os.Open(path) //nolint:gosec // the log below the data directory
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	const tail = 16 << 10
	if st, err := f.Stat(); err == nil && st.Size() > tail {
		if _, err := f.Seek(-tail, io.SeekEnd); err != nil {
			return ""
		}
	}
	b, err := io.ReadAll(io.LimitReader(f, tail))
	if err != nil {
		return ""
	}
	lines := strings.Split(string(b), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		for _, level := range []string{"FATAL:", "PANIC:"} {
			_, text, ok := strings.Cut(lines[i], level)
			if !ok || strings.Contains(text, "the database system is") { // an answer to an early visitor, not a cause
				continue
			}
			if text = strings.TrimSpace(text); len(text) > 300 {
				text = text[:300]
			}
			return text
		}
	}
	return ""
}

// Stop ends the server cleanly.
func (in *Instance) Stop() {
	select {
	case <-in.done:
		return
	default:
	}
	_ = in.process.Signal(syscall.SIGINT) // fast shutdown
	select {
	case <-in.done:
	case <-time.After(30 * time.Second):
		in.log.Warn("PostgreSQL did not stop in time; it recovers at the next start")
		_ = in.process.Signal(syscall.SIGQUIT)
		<-in.done
	}
}

// Done is closed when the server exits, on purpose or not.
func (in *Instance) Done() <-chan struct{} { return in.done }

// Bin returns the directory with the server programs, for backup tools.
func (in *Instance) Bin() string { return in.bin }

func environment() []string {
	env := []string{"LC_ALL=C", "LANG=C", "TZ=UTC", "PATH=/usr/bin:/bin"}
	if v := os.Getenv("HOME"); v != "" {
		env = append(env, "HOME="+v)
	}
	return env
}

// socketDir keeps the socket path below the limit of about 100 bytes.
func socketDir(dir string) (string, error) {
	s := filepath.Join(dir, "run")
	if len(s) > 85 {
		s = filepath.Join(os.TempDir(), "datactl-"+strings.TrimPrefix(crypto.Digest([]byte(dir)), "sha256:")[:16])
	}
	if err := os.MkdirAll(s, 0o700); err != nil {
		return "", err
	}
	st, err := os.Stat(s)
	if err != nil {
		return "", err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s must be readable by you only", s)
	}
	return s, nil
}

// secret reads a generated password or creates it.
func secret(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err == nil && len(bytes.TrimSpace(b)) >= 32 {
		return string(bytes.TrimSpace(b)), nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	_, text := crypto.GenerateKey()
	pw := strings.TrimRight(base64.RawURLEncoding.EncodeToString([]byte(text)), "=")
	return pw, os.WriteFile(path, []byte(pw+"\n"), 0o600)
}

// programs finds a verified directory with initdb and postgres.
func programs(ctx context.Context, dir string, o Options) (string, error) {
	if o.Bin != "" {
		for _, p := range []string{"initdb", "postgres"} {
			if _, err := os.Stat(filepath.Join(o.Bin, p)); err != nil {
				return "", fmt.Errorf("the PostgreSQL directory %s has no %s", o.Bin, p)
			}
		}
		return o.Bin, nil
	}
	a, ok := archives[runtime.GOOS+"/"+runtime.GOARCH]
	if !ok {
		return "", fmt.Errorf("no bundled PostgreSQL for %s/%s; give --postgres-bin", runtime.GOOS, runtime.GOARCH)
	}
	home := filepath.Join(dir, "postgres-"+Version)
	marker := filepath.Join(home, ".verified")
	if b, err := os.ReadFile(marker); err == nil && string(b) == a.txzDigest {
		return filepath.Join(home, "bin"), nil
	}
	raw, err := readArchive(ctx, a, o)
	if err != nil {
		return "", err
	}
	if got := crypto.Digest(raw); got != a.txzDigest {
		return "", fmt.Errorf("the PostgreSQL archive %s has digest %s, expected %s; it was not used", a.name, got, a.txzDigest)
	}
	tmp, err := os.MkdirTemp(dir, "postgres-unpack-")
	if err != nil {
		return "", err
	}
	if err := unpack(raw, tmp); err != nil {
		return "", fmt.Errorf("unpack PostgreSQL: %w", err)
	}
	if err := os.WriteFile(filepath.Join(tmp, ".verified"), []byte(a.txzDigest), 0o600); err != nil {
		return "", err
	}
	if err := os.RemoveAll(home); err != nil { // an incomplete earlier unpack
		return "", err
	}
	if err := os.Rename(tmp, home); err != nil {
		return "", err
	}
	return filepath.Join(home, "bin"), nil
}

func readArchive(ctx context.Context, a archive, o Options) ([]byte, error) {
	candidates := []string{o.Archive}
	if o.Archive == "" {
		if exe, err := os.Executable(); err == nil {
			if exe, err = filepath.EvalSymlinks(exe); err == nil {
				d := filepath.Dir(exe)
				candidates = []string{filepath.Join(d, a.name), filepath.Join(d, "..", "share", "datactl", a.name)}
			}
		}
	}
	for _, c := range candidates {
		if c == "" {
			continue
		}
		b, err := os.ReadFile(c)
		if err == nil {
			return b, nil
		}
		if o.Archive != "" {
			return nil, err
		}
	}
	if !o.Download {
		return nil, fmt.Errorf("the PostgreSQL archive %s is not next to datactl. Use the full package, give --postgres-archive or --postgres-bin, or allow the pinned download with --download-postgres", a.name)
	}
	return download(ctx, a, o.Log)
}

// download fetches the pinned JAR from Maven Central and extracts the TXZ. The
// digest check that follows decides whether it is used.
func download(ctx context.Context, a archive, log *slog.Logger) ([]byte, error) {
	name := "embedded-postgres-binaries-" + a.artifact
	addr := "https://repo1.maven.org/maven2/io/zonky/test/postgres/" + name + "/" + Version + "/" + name + "-" + Version + ".jar"
	log.Info("downloading the pinned PostgreSQL archive", "from", addr)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, addr, nil)
	if err != nil {
		return nil, err
	}
	resp, err := (&http.Client{Timeout: 10 * time.Minute}).Do(req)
	if err != nil {
		return nil, fmt.Errorf("download PostgreSQL: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download PostgreSQL: %s", resp.Status)
	}
	jar, err := io.ReadAll(io.LimitReader(resp.Body, 200<<20))
	if err != nil {
		return nil, err
	}
	return fromJAR(jar, a.name)
}

const maxUnpacked = 1 << 30

func unpack(raw []byte, dir string) error {
	xr, err := xz.NewReader(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	tr := tar.NewReader(io.LimitReader(xr, maxUnpacked))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		name := filepath.Clean(h.Name)
		if name == "." {
			continue
		}
		if filepath.IsAbs(name) || strings.HasPrefix(name, "..") {
			return fmt.Errorf("archive entry %q leaves its directory", h.Name)
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := root.MkdirAll(name, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := root.MkdirAll(filepath.Dir(name), 0o755); err != nil {
				return err
			}
			f, err := root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(h.Mode)&0o755|0o600)
			if err != nil {
				return err
			}
			_, err = io.Copy(f, tr) //nolint:gosec // the whole archive is limited to maxUnpacked
			if err := errors.Join(err, f.Close()); err != nil {
				return err
			}
		case tar.TypeSymlink:
			to := filepath.Join(filepath.Dir(name), h.Linkname) //nolint:gosec // checked here, and os.Root refuses to leave the directory
			if filepath.IsAbs(h.Linkname) || strings.HasPrefix(to, "..") {
				return fmt.Errorf("archive link %q leaves its directory", h.Name)
			}
			if err := root.MkdirAll(filepath.Dir(name), 0o755); err != nil {
				return err
			}
			if err := root.Symlink(h.Linkname, name); err != nil && !errors.Is(err, os.ErrExist) {
				return err
			}
		}
	}
}

// RunningDSN returns the runtime address of a private database that another
// process already runs.
func RunningDSN(dir string) (string, error) { return running(dir, db.AppRole, "app.password") }

// RunningOwnerDSN returns the owner's address of a private database that
// another process already runs, for backups.
func RunningOwnerDSN(dir string) (string, error) {
	return running(dir, "datactl_owner", "owner.password")
}

func running(dir, role, password string) (string, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(filepath.Join(dir, password))
	if err != nil {
		return "", err
	}
	sock, err := socketDir(dir)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(filepath.Join(sock, ".s.PGSQL.5432")); err != nil {
		return "", errors.New("the private database is not running")
	}
	return dsn(sock, "datactl", role, string(bytes.TrimSpace(b))), nil
}
