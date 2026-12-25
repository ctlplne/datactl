// Package servers gives connector tests a real database server to talk to.
//
// A test asks for a server by kind. If an environment variable names one
// (DATACTL_TEST_<KIND>_DSN, written user:password@host:port) that server is
// used and left alone. Otherwise the package starts a container from an image
// that is already on the machine, on a random loopback port with a memory
// limit and tmpfs data, and stops exactly that container when the tests end.
// If neither is possible the test fails with an explanation; it never skips,
// because a skipped connector test looks the same as a passing one.
//
// Images are never pulled. Tests that need a server run only under the
// "connectors" build tag, so the default test run does not need Docker.
package servers

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// Spec describes a server a test needs.
type Spec struct {
	// Kind names the product, for example "mysql" or "mariadb". It selects the
	// environment variables, the default images and the container name.
	Kind string
	// Images are candidates, tried in order. The first one already present
	// locally is used. Empty uses the defaults for Kind, and the environment
	// variable DATACTL_TEST_<KIND>_IMAGE overrides both.
	Images []string
	// Env is passed to the container in addition to the defaults for Kind.
	Env map[string]string
	// Args are passed to the container's command.
	Args []string
	// Port is the port inside the container. Zero uses the default for Kind.
	Port int
	// Memory is the container memory limit. Empty means 2g.
	Memory string
	// DataDir is mounted as tmpfs. Empty uses the default for Kind; "-" mounts nothing.
	DataDir string
	// TmpfsSize bounds the tmpfs. Empty means 1536m.
	TmpfsSize string
}

// Server is a reachable database server.
type Server struct {
	Kind     string
	Host     string
	Port     int
	User     string
	Password string
	// Container is the name of the container this package started, or empty
	// for a server named by an environment variable.
	Container string
	// Image is the image reference the container runs.
	Image string

	stop func()
}

// Addr returns host:port.
func (s *Server) Addr() string { return net.JoinHostPort(s.Host, strconv.Itoa(s.Port)) }

// External reports whether the server was named by an environment variable.
func (s *Server) External() bool { return s.Container == "" }

// Exec runs a command inside the container, for example to read a certificate
// the server generated. It fails for an external server.
func (s *Server) Exec(ctx context.Context, args ...string) ([]byte, error) {
	if s.External() {
		return nil, errors.New("the server was not started by this test run, so there is no container to run a command in")
	}
	cmd := exec.CommandContext(ctx, "docker", append([]string{"exec", s.Container}, args...)...) //nolint:gosec // test helper: the arguments are chosen by the test
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("docker exec %s: %w: %s", s.Container, err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

type defaults struct {
	images []string
	port   int
	data   string
	env    func(password string) map[string]string
}

var kinds = map[string]defaults{
	"mysql": {
		images: []string{"mysql:8.4", "mysql@sha256:d36d39a64cd12a5c1cc9e6aa2bfb5f8d4c81a2f6586e0a04a9ae13939db02209"},
		port:   3306, data: "/var/lib/mysql",
		env: func(pw string) map[string]string {
			return map[string]string{"MYSQL_ROOT_PASSWORD": pw, "MYSQL_ROOT_HOST": "%"}
		},
	},
	"mariadb": {
		images: []string{"mariadb:11.8", "mariadb:lts", "mariadb@sha256:345fa26d595e8c7fe298e0c4098ed400356f502458769c8902229b3437d6da2b"},
		port:   3306, data: "/var/lib/mysql",
		env: func(pw string) map[string]string {
			return map[string]string{"MARIADB_ROOT_PASSWORD": pw, "MARIADB_ROOT_HOST": "%"}
		},
	},
}

// Start returns a server for one test and stops it when the test ends.
func Start(tb testing.TB, spec Spec) *Server {
	tb.Helper()
	s, err := start(spec)
	if err != nil {
		tb.Fatalf("%v", err)
	}
	tb.Cleanup(s.close)
	return s
}

var (
	sharedMu sync.Mutex
	shared   = map[string]*Server{}
	started  []*Server
)

// Shared returns one server per spec for the whole test process. Call Main
// from TestMain so that it is stopped at the end.
func Shared(tb testing.TB, spec Spec) *Server {
	tb.Helper()
	key := spec.Kind + "|" + strings.Join(spec.Args, " ")
	sharedMu.Lock()
	defer sharedMu.Unlock()
	if s, ok := shared[key]; ok {
		return s
	}
	s, err := start(spec)
	if err != nil {
		tb.Fatalf("%v", err)
	}
	shared[key] = s
	started = append(started, s)
	return s
}

// Main runs the tests and stops every shared server, also on SIGINT and SIGTERM.
// Use it as: func TestMain(m *testing.M) { os.Exit(servers.Main(m)) }
func Main(m *testing.M) int {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		stopAll()
		os.Exit(130)
	}()
	code := m.Run()
	stopAll()
	return code
}

func stopAll() {
	sharedMu.Lock()
	defer sharedMu.Unlock()
	for _, s := range started {
		s.close()
	}
	started = nil
}

func (s *Server) close() {
	if s.stop != nil {
		s.stop()
		s.stop = nil
	}
}

func envName(kind, what string) string {
	return "DATACTL_TEST_" + strings.ToUpper(kind) + "_" + what
}

func start(spec Spec) (*Server, error) {
	if spec.Kind == "" {
		return nil, errors.New("servers: Spec.Kind is required")
	}
	if dsn := os.Getenv(envName(spec.Kind, "DSN")); dsn != "" {
		return fromEnv(spec.Kind, dsn)
	}
	def := kinds[spec.Kind]
	if spec.Port == 0 {
		spec.Port = def.port
	}
	if spec.Port == 0 {
		return nil, fmt.Errorf("servers: no default port for kind %q; set Spec.Port", spec.Kind)
	}
	if _, err := exec.LookPath("docker"); err != nil {
		return nil, fmt.Errorf("no %s server is available for this test: %s is not set and the docker command was not found. "+
			"Set %s=user:password@host:port to use a server you started, or install Docker with a local %s image",
			spec.Kind, envName(spec.Kind, "DSN"), envName(spec.Kind, "DSN"), spec.Kind)
	}
	image, err := pickImage(spec, def)
	if err != nil {
		return nil, err
	}
	pw, err := randomHex(12)
	if err != nil {
		return nil, err
	}
	suffix, err := randomHex(4)
	if err != nil {
		return nil, err
	}
	name := "datactl-test-" + spec.Kind + "-" + suffix
	reapStale(spec.Kind)

	env := map[string]string{}
	if def.env != nil {
		for k, v := range def.env(pw) {
			env[k] = v
		}
	}
	for k, v := range spec.Env {
		env[k] = v
	}
	mem := spec.Memory
	if mem == "" {
		mem = "2g"
	}
	args := []string{"run", "-d", "--rm", "--name", name,
		"--label", "datactl.test=1", "--label", "datactl.test.owner=" + strconv.Itoa(os.Getpid()),
		"-p", "127.0.0.1::" + strconv.Itoa(spec.Port), "--memory", mem, "--memory-swap", mem}
	data := spec.DataDir
	if data == "" {
		data = def.data
	}
	if data != "" && data != "-" {
		size := spec.TmpfsSize
		if size == "" {
			size = "1536m"
		}
		args = append(args, "--tmpfs", data+":rw,size="+size)
	}
	for k, v := range env {
		args = append(args, "-e", k+"="+v)
	}
	args = append(args, image)
	args = append(args, spec.Args...)
	out, err := dockerOut(30*time.Second, args...)
	if err != nil {
		return nil, fmt.Errorf("could not start a %s container from image %s: %w", spec.Kind, image, err)
	}
	_ = out
	s := &Server{Kind: spec.Kind, Host: "127.0.0.1", User: "root", Password: pw, Container: name, Image: image}
	s.stop = func() {
		_, _ = dockerOut(60*time.Second, "stop", "-t", "5", name)
		_, _ = dockerOut(30*time.Second, "rm", "-f", name)
	}
	portOut, err := dockerOut(15*time.Second, "port", name, strconv.Itoa(spec.Port)+"/tcp")
	if err != nil {
		s.close()
		return nil, fmt.Errorf("could not find the port of container %s: %w", name, err)
	}
	line := strings.TrimSpace(strings.SplitN(portOut, "\n", 2)[0])
	_, p, err := net.SplitHostPort(line)
	if err != nil {
		s.close()
		return nil, fmt.Errorf("unexpected docker port output %q", line)
	}
	s.Port, _ = strconv.Atoi(p)
	if err := waitReady(s, 3*time.Minute); err != nil {
		logs, _ := dockerOut(15*time.Second, "logs", "--tail", "15", name)
		s.close()
		return nil, fmt.Errorf("the %s container %s did not become ready: %w\nlast log lines:\n%s", spec.Kind, name, err, logs)
	}
	return s, nil
}

func fromEnv(kind, dsn string) (*Server, error) {
	i := strings.LastIndex(dsn, "@")
	if i < 0 {
		return nil, fmt.Errorf("%s must look like user:password@host:port", envName(kind, "DSN"))
	}
	cred, addr := dsn[:i], dsn[i+1:]
	user, pw, _ := strings.Cut(cred, ":")
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("%s must end in host:port: %w", envName(kind, "DSN"), err)
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return nil, fmt.Errorf("%s has an invalid port", envName(kind, "DSN"))
	}
	s := &Server{Kind: kind, Host: host, Port: n, User: user, Password: pw}
	if err := waitReady(s, 2*time.Minute); err != nil {
		return nil, fmt.Errorf("the server named by %s is not reachable: %w", envName(kind, "DSN"), err)
	}
	return s, nil
}

func pickImage(spec Spec, def defaults) (string, error) {
	cands := spec.Images
	if len(cands) == 0 {
		cands = def.images
	}
	if v := os.Getenv(envName(spec.Kind, "IMAGE")); v != "" {
		cands = []string{v}
	}
	for _, c := range cands {
		if _, err := dockerOut(20*time.Second, "image", "inspect", "--format", "{{.Id}}", c); err == nil {
			return c, nil
		}
	}
	return "", fmt.Errorf("no %s server is available for this test: %s is not set and none of the images %v is present locally "+
		"(images are never pulled; run docker pull yourself, set %s to a local image, or set %s)",
		spec.Kind, envName(spec.Kind, "DSN"), cands, envName(spec.Kind, "IMAGE"), envName(spec.Kind, "DSN"))
}

// waitReady waits until the server sends its greeting. MySQL and MariaDB speak
// first, and the temporary server of the image's init phase does not listen on
// TCP, so a greeting means the final server is up.
func waitReady(s *Server, limit time.Duration) error {
	deadline := time.Now().Add(limit)
	var last error
	for time.Now().Before(deadline) {
		if s.Container != "" {
			if out, err := dockerOut(10*time.Second, "inspect", "--format", "{{.State.Running}}", s.Container); err != nil || strings.TrimSpace(out) != "true" {
				return errors.New("the container stopped")
			}
		}
		c, err := net.DialTimeout("tcp", s.Addr(), 2*time.Second)
		if err == nil {
			_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
			buf := make([]byte, 5)
			n, rerr := c.Read(buf)
			_ = c.Close()
			if n > 0 {
				return nil
			}
			last = rerr
		} else {
			last = err
		}
		time.Sleep(500 * time.Millisecond)
	}
	if last == nil {
		last = errors.New("timed out")
	}
	return fmt.Errorf("no greeting within %s: %w", limit, last)
}

// reapStale stops containers that an earlier test process of this package
// started and could not stop, for example because it was killed. It only
// touches containers carrying this package's label whose owner process no
// longer exists.
func reapStale(kind string) {
	out, err := dockerOut(15*time.Second, "ps", "--filter", "label=datactl.test=1", "--filter", "name=datactl-test-"+kind+"-",
		"--format", `{{.Names}} {{.Label "datactl.test.owner"}}`)
	if err != nil {
		return
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		pid, err := strconv.Atoi(f[1])
		if err != nil || pid <= 0 || processAlive(pid) {
			continue
		}
		_, _ = dockerOut(60*time.Second, "stop", "-t", "5", f[0])
	}
}

func processAlive(pid int) bool {
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	err = p.Signal(syscall.Signal(0))
	return err == nil || errors.Is(err, syscall.EPERM)
}

func dockerOut(limit time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", args...) //nolint:gosec // test helper: the arguments are built here from the spec
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("docker %s: %w: %s", args[0], err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
