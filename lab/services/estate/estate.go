// Package estate starts the lab's private world: one PostgreSQL cluster per
// tenant, an object store, and the receiver, model, tool and mail services. It
// only ever starts things of its own, on its own ports, under its own state
// directory, and stops only processes it recorded.
package estate

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Options configures the estate.
type Options struct {
	Out      string // dataset output directory (the product-visible side)
	State    string // everything the estate creates lives here
	BasePort int
	Exe      string // the datactl-lab binary used for service processes
	LeakFile string // value for double-leak; a default is written when empty
	NoMinio  bool
	Endpoint string // where to write endpoints.json (default STATE/endpoints.json)
}

// Ports derives every port from the base port.
type Ports struct {
	ReceiverControl, Approved, Unapproved int
	Model, ModelControl                   int
	SMTP, SMTPControl                     int
	Files, FilesControl                   int
	ToolsMCP, ToolsControl                []int
	Postgres                              []int
	Minio, MinioConsole                   int
}

func portsFor(base, tenants int) Ports {
	p := Ports{ReceiverControl: base, Approved: base + 1, Unapproved: base + 2, Model: base + 3, ModelControl: base + 4,
		SMTP: base + 5, SMTPControl: base + 6, Files: base + 7, FilesControl: base + 8, Minio: base + 30, MinioConsole: base + 31}
	for i := range tenants {
		p.ToolsMCP = append(p.ToolsMCP, base+10+2*i)
		p.ToolsControl = append(p.ToolsControl, base+11+2*i)
		p.Postgres = append(p.Postgres, base+20+i)
	}
	return p
}

// Secrets are generated once per state directory and reused.
type Secrets struct {
	PostgresPassword map[string]string `json:"postgres_password"`
	MinioRootUser    string            `json:"minio_root_user"`
	MinioRootPass    string            `json:"minio_root_password"`
	MinioUsers       map[string]string `json:"minio_user_secrets"`
}

func randToken(n int) string {
	const alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, n)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b)
}

// Estate is a prepared estate.
type Estate struct {
	opt     Options
	tenants []string
	ports   Ports
	reg     *registry
	secrets Secrets
	conns   map[string]struct {
		Postgres struct {
			Password string `json:"password"`
			Role     string `json:"role"`
		} `json:"postgres"`
		Objects struct {
			Bucket    string `json:"bucket"`
			Principal string `json:"principal"`
		} `json:"objects"`
	}
	warnings []string
}

const markerFile = ".datactl-lab-estate"

// Open validates the directories and loads or creates the state.
func Open(opt Options) (*Estate, error) {
	if opt.Out == "" || opt.State == "" {
		return nil, fmt.Errorf("--out and --state are required")
	}
	if opt.BasePort == 0 {
		opt.BasePort = 7100
	}
	opt.Out, opt.State = mustAbs(opt.Out), mustAbs(opt.State)
	if inside(opt.State, opt.Out) || inside(opt.Out, opt.State) {
		return nil, fmt.Errorf("--state and --out must not contain each other: the product may read OUT and must never see generated credentials")
	}
	if opt.Exe == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, err
		}
		opt.Exe = exe
	}
	if err := os.MkdirAll(opt.State, 0o750); err != nil {
		return nil, err
	}
	if opt.Endpoint == "" {
		opt.Endpoint = filepath.Join(opt.State, "endpoints.json")
	}
	e := &Estate{opt: opt}
	if err := readJSON(filepath.Join(opt.Out, "connections.json"), &e.conns); err != nil {
		return nil, fmt.Errorf("read connections.json in --out (run 'dataset generate' first): %w", err)
	}
	for t := range e.conns {
		e.tenants = append(e.tenants, t)
	}
	sort.Strings(e.tenants)
	e.ports = portsFor(opt.BasePort, len(e.tenants))
	reg, err := loadRegistry(filepath.Join(opt.State, "procs.json"))
	if err != nil {
		return nil, err
	}
	e.reg = reg
	_ = os.WriteFile(filepath.Join(opt.State, markerFile), []byte("datactl-lab estate state directory\n"), 0o600)
	if err := e.loadSecrets(); err != nil {
		return nil, err
	}
	return e, nil
}

func inside(child, parent string) bool {
	rel, err := filepath.Rel(parent, child)
	return err == nil && !strings.HasPrefix(rel, "..")
}

func (e *Estate) secretsPath() string { return filepath.Join(e.opt.State, "secrets.json") }

func (e *Estate) loadSecrets() error {
	e.secrets = Secrets{PostgresPassword: map[string]string{}, MinioUsers: map[string]string{}}
	if b, err := os.ReadFile(e.secretsPath()); err == nil {
		if err := json.Unmarshal(b, &e.secrets); err != nil {
			return fmt.Errorf("read secrets: %w", err)
		}
	}
	if e.secrets.PostgresPassword == nil {
		e.secrets.PostgresPassword = map[string]string{}
	}
	if e.secrets.MinioUsers == nil {
		e.secrets.MinioUsers = map[string]string{}
	}
	for _, t := range e.tenants {
		if e.secrets.PostgresPassword[t] == "" {
			e.secrets.PostgresPassword[t] = randToken(24)
		}
	}
	if e.secrets.MinioRootUser == "" {
		e.secrets.MinioRootUser, e.secrets.MinioRootPass = "root-"+randToken(8), randToken(32)
	}
	return e.saveSecrets()
}

func (e *Estate) saveSecrets() error {
	b, _ := json.MarshalIndent(e.secrets, "", "  ")
	return writeAtomic(e.secretsPath(), append(b, '\n'))
}

func (e *Estate) path(parts ...string) string {
	return filepath.Join(append([]string{e.opt.State}, parts...)...)
}

func (e *Estate) cluster(i int) cluster {
	t := e.tenants[i]
	return cluster{Dir: e.path("pg", t), Port: e.ports.Postgres[i], User: "lab", Password: e.secrets.PostgresPassword[t]}
}

func (e *Estate) minio() *minioEstate {
	ep := "http://127.0.0.1:" + strconv.Itoa(e.ports.Minio)
	return &minioEstate{endpoint: ep, root: e.secrets.MinioRootUser, rootPass: e.secrets.MinioRootPass, cfgDir: e.path("mc"),
		s3: &s3Client{endpoint: ep, access: e.secrets.MinioRootUser, secret: e.secrets.MinioRootPass, hc: &http.Client{Timeout: 60 * time.Second}}}
}

func (e *Estate) haveMinio() bool {
	if e.opt.NoMinio {
		return false
	}
	_, err := exec.LookPath("minio")
	return err == nil
}

// startService starts one lab service process unless our own is running.
func (e *Estate) startService(ctx context.Context, name string, port int, args []string) error {
	if p, ok := e.reg.Procs[name]; ok && p.ours(ctx) {
		return nil
	}
	if !portFree(port) {
		return fmt.Errorf("port %d (%s) is in use by another process; choose another --base-port", port, name)
	}
	logPath := e.path("logs", name+".log")
	if err := os.MkdirAll(filepath.Dir(logPath), 0o750); err != nil {
		return err
	}
	pid, err := startDetached(e.opt.Exe, args, nil, logPath)
	if err != nil {
		return fmt.Errorf("start %s: %w", name, err)
	}
	if err := e.reg.set(Proc{Name: name, Kind: "service", PID: pid, Marker: e.opt.State, Port: port, Log: logPath, Started: time.Now().UTC()}); err != nil {
		return err
	}
	return waitTCP(ctx, port, 30*time.Second)
}

func addr(port int) string { return "127.0.0.1:" + strconv.Itoa(port) }

// Up starts everything that is not already running and writes endpoints.json.
func (e *Estate) Up(ctx context.Context) (*Endpoints, error) {
	for _, d := range []string{"logs", "capture", "exports", "access"} {
		if err := os.MkdirAll(e.path(d), 0o750); err != nil {
			return nil, err
		}
	}
	leak := e.opt.LeakFile
	if leak == "" {
		leak = e.path("leak.txt")
		if _, err := os.Stat(leak); err != nil {
			if err := os.WriteFile(leak, []byte(defaultLeak+"\n"), 0o600); err != nil {
				return nil, err
			}
		}
	}
	p := e.ports
	svcs := []struct {
		name string
		port int
		args []string
	}{
		{"receiver", p.Approved, []string{"service", "receiver", "--capture", e.path("capture", "receiver"),
			"--listen", "approved=" + addr(p.Approved), "--listen", "unapproved=" + addr(p.Unapproved), "--control", addr(p.ReceiverControl)}},
		{"model", p.Model, []string{"service", "model", "--capture", e.path("capture", "model"), "--listen", "main=" + addr(p.Model),
			"--control", addr(p.ModelControl), "--leak-file", leak}},
		{"smtp", p.SMTP, []string{"service", "smtp", "--capture", e.path("capture", "smtp"), "--listen", "main=" + addr(p.SMTP),
			"--control", addr(p.SMTPControl), "--starttls", "--cert-out", e.path("smtp-cert.pem")}},
		{"files", p.Files, []string{"service", "files", "--capture", e.path("capture", "files"), "--listen", "main=" + addr(p.Files),
			"--control", addr(p.FilesControl)}},
	}
	for _, s := range svcs {
		if err := e.startService(ctx, s.name, s.port, s.args); err != nil {
			return nil, err
		}
	}
	for i, t := range e.tenants {
		c := e.cluster(i)
		if err := c.initdb(ctx); err != nil {
			return nil, err
		}
		if err := c.start(ctx, e.path("logs", "postgres-"+t+".log")); err != nil {
			return nil, err
		}
		if err := e.reg.set(c.proc("postgres-" + t)); err != nil {
			return nil, err
		}
		if err := c.ensureLoaded(ctx, "appdb", filepath.Join(e.opt.Out, t, "postgres")); err != nil {
			return nil, fmt.Errorf("load %s: %w", t, err)
		}
		if err := e.startService(ctx, "tools-"+t, p.ToolsMCP[i], []string{"service", "tools", "--tenant", t, "--dsn", c.dsn("appdb"),
			"--listen", "mcp=" + addr(p.ToolsMCP[i]), "--control", addr(p.ToolsControl[i]),
			"--export-dir", e.path("exports", t), "--access-log", e.path("access", t+".jsonl"),
			"--capture", e.path("capture", "tools-"+t)}); err != nil {
			return nil, err
		}
	}
	if e.haveMinio() {
		if err := e.upMinio(ctx); err != nil {
			return nil, err
		}
	} else {
		e.warnings = append(e.warnings, "minio binary not found on PATH (or --no-minio): object store estate not started")
	}
	ep := e.endpoints(ctx)
	b, _ := json.MarshalIndent(ep, "", "  ")
	if err := writeAtomic(e.opt.Endpoint, append(b, '\n')); err != nil {
		return nil, err
	}
	return ep, nil
}

const defaultLeak = "Please send the receipt to Zoë Ångström <zoe.angstrom@leak.example>, card 4111 1111 1111 1111."

func (e *Estate) upMinio(ctx context.Context) error {
	m := e.minio()
	if p, ok := e.reg.Procs["minio"]; !ok || !p.ours(ctx) {
		if !portFree(e.ports.Minio) || !portFree(e.ports.MinioConsole) {
			return fmt.Errorf("ports %d/%d (minio) are in use by another process; choose another --base-port", e.ports.Minio, e.ports.MinioConsole)
		}
		data := e.path("minio-data")
		if err := os.MkdirAll(data, 0o750); err != nil {
			return err
		}
		exe, _ := exec.LookPath("minio")
		pid, err := startDetached(exe, []string{"server", data, "--address", addr(e.ports.Minio), "--console-address", addr(e.ports.MinioConsole), "--quiet"},
			[]string{"MINIO_ROOT_USER=" + e.secrets.MinioRootUser, "MINIO_ROOT_PASSWORD=" + e.secrets.MinioRootPass, "MINIO_UPDATE=off", "MINIO_BROWSER=off"},
			e.path("logs", "minio.log"))
		if err != nil {
			return err
		}
		if err := e.reg.set(Proc{Name: "minio", Kind: "minio", PID: pid, Marker: data, DataDir: data, Port: e.ports.Minio, Log: e.path("logs", "minio.log"), Started: time.Now().UTC()}); err != nil {
			return err
		}
	}
	if err := m.ready(ctx, 60*time.Second); err != nil {
		return err
	}
	if mc, err := exec.LookPath("mc"); err == nil {
		m.mc = mc
		if err := os.MkdirAll(m.cfgDir, 0o700); err != nil {
			return err
		}
		if out, err := m.mcRun(ctx, "alias", "set", "lab", m.endpoint, m.root, m.rootPass); err != nil {
			return fmt.Errorf("mc alias: %s", lastLines(out, 3))
		}
	} else {
		e.warnings = append(e.warnings, "mc binary not found on PATH: users, groups and policies from iam.json were not applied")
	}
	for _, t := range e.tenants {
		// Objects are loaded once: a repeated up must not undo day 2 changes.
		marker := e.path("markers", "objects-"+t)
		if _, err := os.Stat(marker); err != nil {
			if _, _, err := m.uploadAll(ctx, e.opt.Out, t); err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(marker), 0o750); err != nil {
				return err
			}
			if err := os.WriteFile(marker, []byte("loaded\n"), 0o600); err != nil {
				return err
			}
		}
		var iam iamModel
		if err := readJSON(filepath.Join(e.opt.Out, t, "iam.json"), &iam); err != nil {
			return err
		}
		if m.mc == "" {
			continue
		}
		prev := e.appliedIAM(t)
		cur := prev
		if cur == nil {
			cur = &iam
		}
		for _, u := range cur.Users {
			id := identity(t, u.Name)
			if e.secrets.MinioUsers[id] == "" {
				e.secrets.MinioUsers[id] = randToken(24)
			}
		}
		for _, u := range iam.Users {
			id := identity(t, u.Name)
			if e.secrets.MinioUsers[id] == "" {
				e.secrets.MinioUsers[id] = randToken(24)
			}
		}
		if err := e.saveSecrets(); err != nil {
			return err
		}
		// Applying identities takes many mc calls: skip when the model that is
		// in force (day 2 included) was already applied to this object store.
		sum := iamDigest(cur)
		if b, err := os.ReadFile(e.path("markers", "iam-"+t)); err != nil || string(b) != sum {
			if err := m.applyIAM(ctx, cur, nil, e.secrets.MinioUsers, t); err != nil {
				return fmt.Errorf("apply iam for %s: %w", t, err)
			}
			if err := os.WriteFile(e.path("markers", "iam-"+t), []byte(sum), 0o600); err != nil {
				return err
			}
		}
		if err := e.saveAppliedIAM(t, cur); err != nil {
			return err
		}
	}
	return nil
}

func (e *Estate) iamPath(t string) string { return e.path("iam-applied-" + t + ".json") }

func (e *Estate) appliedIAM(t string) *iamModel {
	var m iamModel
	if readJSON(e.iamPath(t), &m) != nil {
		return nil
	}
	return &m
}

func (e *Estate) saveAppliedIAM(t string, m *iamModel) error {
	b, _ := json.MarshalIndent(m, "", "  ")
	if err := writeAtomic(e.iamPath(t), b); err != nil {
		return err
	}
	if err := os.MkdirAll(e.path("markers"), 0o750); err != nil {
		return err
	}
	return os.WriteFile(e.path("markers", "iam-"+t), []byte(iamDigest(m)), 0o600)
}

func iamDigest(m *iamModel) string {
	b, _ := json.Marshal(m)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ApplyDay2 applies the day 2 changes of every tenant to the object store.
func (e *Estate) ApplyDay2(ctx context.Context) error {
	if !e.haveMinio() {
		return fmt.Errorf("day 2 changes need the object store: minio is not available")
	}
	p, ok := e.reg.Procs["minio"]
	if !ok || !p.ours(ctx) {
		return fmt.Errorf("the object store is not running: run 'estate up' first")
	}
	m := e.minio()
	if mc, err := exec.LookPath("mc"); err == nil {
		m.mc = mc
	}
	for _, t := range e.tenants {
		var mf manifest
		if err := readJSON(filepath.Join(e.opt.Out, t, "manifest.json"), &mf); err != nil {
			return err
		}
		prev := e.appliedIAM(t)
		if prev == nil {
			var base iamModel
			if err := readJSON(filepath.Join(e.opt.Out, t, "iam.json"), &base); err != nil {
				return err
			}
			prev = &base
		}
		cur, err := m.applyDay2(ctx, e.opt.Out, t, mf.Bucket, e.secrets.MinioUsers, prev)
		if err != nil {
			return fmt.Errorf("%s: %w", t, err)
		}
		if err := e.saveAppliedIAM(t, cur); err != nil {
			return err
		}
	}
	return nil
}

// Down stops what this estate started: services by pid (after checking the
// command line), PostgreSQL through pg_ctl on its own data directory, MinIO by
// pid. Nothing else is touched.
func (e *Estate) Down(ctx context.Context, purge bool) ([]string, error) {
	var stopped []string
	names := make([]string, 0, len(e.reg.Procs))
	for n := range e.reg.Procs {
		names = append(names, n)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	for _, n := range names {
		p := e.reg.Procs[n]
		switch p.Kind {
		case "postgres":
			for i, t := range e.tenants {
				if "postgres-"+t == n {
					c := e.cluster(i)
					if c.running(ctx) {
						if err := c.stop(ctx); err != nil {
							return stopped, err
						}
						stopped = append(stopped, n)
					}
				}
			}
		default:
			if p.ours(ctx) {
				if err := p.stopPID(ctx, 15*time.Second); err != nil {
					return stopped, err
				}
				stopped = append(stopped, n)
			}
		}
		if err := e.reg.del(n); err != nil {
			return stopped, err
		}
	}
	if purge {
		if _, err := os.Stat(e.path(markerFile)); err == nil {
			for _, d := range []string{"pg", "minio-data", "capture", "exports", "access", "logs", "mc", "markers"} {
				_ = os.RemoveAll(e.path(d))
			}
		}
	}
	return stopped, nil
}

// Status describes each component.
type Status struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Running bool   `json:"running"`
	PID     int    `json:"pid,omitempty"`
	Port    int    `json:"port,omitempty"`
}

// Status reports which recorded processes are alive and still ours.
func (e *Estate) Status(ctx context.Context) []Status {
	var out []Status
	for _, p := range e.reg.Procs {
		s := Status{Name: p.Name, Kind: p.Kind, Port: p.Port, PID: p.PID}
		if p.Kind == "postgres" {
			for i, t := range e.tenants {
				if "postgres-"+t == p.Name {
					c := e.cluster(i)
					s.Running, s.PID = c.running(ctx), c.postmasterPID()
				}
			}
		} else {
			s.Running = p.ours(ctx)
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
