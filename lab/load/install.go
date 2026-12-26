package load

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ctlplne/datactl/lab/dataset/synth"
	"github.com/ctlplne/datactl/lab/services/estate"
	"github.com/ctlplne/datactl/lab/trial"
)

// site is the company and the installation that a run drives.
type site struct {
	opt     Options
	runs    map[string]bool // the optional phases
	res     *Result
	data    Data
	truth   []Object // of the first state, by number
	tables  []Table
	store   *estate.ObjectStore
	meter   *meter
	source  *estate.Database
	scan    scanAccount
	scanDB  string // password of the database login
	product *trial.Product
	gateway *trial.Product
	url     string
	admin   *trial.Person
	adminID string
	users   []*trial.Person
	owner   *pgxpool.Pool // the product's database, read by the harness to judge
	files   string        // source IDs
	db      string
	procs   *sampler

	agentToken string
}

func (s *site) path(p ...string) string {
	return filepath.Join(append([]string{s.opt.Work}, p...)...)
}

func (s *site) logf(format string, a ...any) {
	fmt.Fprintf(s.opt.Log, "%s "+format+"\n", append([]any{time.Now().UTC().Format("15:04:05")}, a...)...)
}

func freePort() int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0
	}
	defer func() { _ = l.Close() }()
	return l.Addr().(*net.TCPAddr).Port
}

func (s *site) close() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	say := func(what string, err error) {
		if err != nil {
			s.logf("stopping %s: %v", what, err)
		}
	}
	if s.procs != nil {
		s.procs.close()
	}
	if s.owner != nil {
		s.owner.Close()
	}
	if s.gateway != nil {
		say("the gateway", s.gateway.Stop(30*time.Second))
	}
	if s.product != nil {
		say("datactl", s.product.Stop(time.Minute))
	}
	if s.meter != nil {
		s.meter.close()
	}
	if s.store != nil {
		say("the object store", s.store.Stop(ctx))
	}
	if s.source != nil {
		say("the source database", s.source.Stop(ctx))
	}
}

// company writes the objects and rows into the company's systems.
func (s *site) company(ctx context.Context) error {
	var err error
	if s.store, err = estate.StartObjectStore(ctx, s.path("store"), freePort(), freePort()); err != nil {
		return fmt.Errorf("object store (minio and mc must be on PATH): %w", err)
	}
	if err := os.MkdirAll(s.path("truth"), 0o700); err != nil {
		return err
	}
	if s.scan, err = prepareStore(ctx, s.store, s.path("truth"), s.data.Seed, storeUsers(s.data.Objects)); err != nil {
		return fmt.Errorf("accounts of the object store: %w", err)
	}
	f, err := os.Create(s.path("truth", "objects.jsonl"))
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	w := bufio.NewWriter(f)
	up := newUploader(ctx, s.store)
	totals, err := s.data.Truth(w, func(o Object, body []byte, contentType string) error {
		s.truth = append(s.truth, o)
		if o.Index%10_000 == 9_999 {
			s.logf("wrote %d objects", o.Index+1)
		}
		return up.put(o, body, contentType)
	})
	if err := errors.Join(err, up.close(), w.Flush()); err != nil {
		return fmt.Errorf("objects: %w", err)
	}
	s.res.Data = totals
	if s.meter, err = startMeter(s.store.Endpoint); err != nil {
		return err
	}
	if s.source, err = estate.StartDatabase(ctx, s.path("sourcedb"), freePort()); err != nil {
		return fmt.Errorf("source database: %w", err)
	}
	conn, err := pgx.Connect(ctx, s.source.DSN("postgres"))
	if err != nil {
		return err
	}
	_, err = conn.Exec(ctx, "CREATE DATABASE shop")
	_ = conn.Close(ctx)
	if err != nil {
		return err
	}
	if conn, err = pgx.Connect(ctx, s.source.DSN("shop")); err != nil {
		return err
	}
	defer func() { _ = conn.Close(ctx) }()
	s.scanDB = synth.New(s.data.Seed, "load/scan").Chars(32, synth.Base62)
	s.tables = Tables(s.opt.Rows)
	s.res.Database = s.tables
	return loadDatabase(ctx, conn, s.data.Seed, s.opt.Rows, s.scanDB)
}

// install starts datactl, brings the people in and connects both sources.
func (s *site) install(ctx context.Context) error {
	addr := "127.0.0.1:" + strconv.Itoa(freePort())
	s.url = "http://" + addr
	dir := s.path("datactl")
	args := []string{"start", "--data", dir, "--listen", addr, "--gateway-listen", "127.0.0.1:" + strconv.Itoa(freePort())}
	if s.opt.PostgresBin != "" {
		args = append(args, "--postgres-bin", s.opt.PostgresBin)
	}
	s.product = trial.NewProduct(s.opt.Product, dir, s.path("datactl.log"), s.url, args)
	if _, err := s.product.Start(ctx); err != nil {
		return err
	}
	s.procs.watch("server", s.product.PID)
	s.procs.watch("postgres", func() int { n, _ := postmaster(dir); return n })
	if err := s.connectOwner(ctx, dir); err != nil {
		return err
	}
	var err error
	if s.admin, err = s.product.Claim(ctx, "Load Company", "Mira Voss", "mira.voss@company.example"); err != nil {
		return err
	}
	var me struct{ User struct{ ID string } }
	if err := s.admin.Call(ctx, "GET", "/api/v1/session", nil, &me); err != nil {
		return err
	}
	s.adminID = me.User.ID
	// The people who use the console: the roles that look at things.
	roles := []string{"security_analyst", "auditor", "responder", "policy_author", "approver"}
	for i := range s.opt.Users {
		u, err := s.admin.Invite(ctx, fmt.Sprintf("Person %02d", i), fmt.Sprintf("person%02d@company.example", i), roles[i%len(roles)])
		if err != nil {
			return err
		}
		s.users = append(s.users, u)
	}
	if s.files, err = s.addStore(ctx, "Company files"); err != nil {
		return err
	}
	host, port, err := net.SplitHostPort(s.source.Address())
	if err != nil {
		return err
	}
	s.db, err = s.addSource(ctx, "postgres", "Shop database",
		map[string]string{"hosts": host + ":" + port, "database": "shop", "user": scanLogin, "sslmode": "disable"}, map[string]string{"password": s.scanDB})
	return err
}

func (s *site) addStore(ctx context.Context, name string) (string, error) {
	return s.addSource(ctx, "s3", name, map[string]string{"flavor": "minio", "endpoint": s.meter.URL, "buckets": bucket, "credential_mode": "static",
		"access_key_id": s.scan.key, "admin_access_key_id": s.store.RootUser},
		map[string]string{"secret_access_key": s.scan.secret, "admin_secret_key": s.store.RootPassword})
}

func (s *site) addSource(ctx context.Context, kind, name string, settings, secrets map[string]string) (string, error) {
	mode := "sample" // the product's default
	if s.opt.MetadataOnly {
		mode = "metadata"
	}
	var src struct{ ID string }
	in := map[string]any{"kind": kind, "name": name, "description": "", "environment": "production", "settings": settings, "secrets": secrets,
		"scope": map[string]any{"include": []string{}, "exclude": []string{}}, "budget": map[string]any{}, "read_mode": mode, "schedule": "manual", "quiet_hours": []any{}, "site_id": "", "version": 0}
	if err := s.admin.Call(ctx, "POST", "/api/v1/sources", in, &src); err != nil {
		return "", err
	}
	var check struct {
		OK    bool `json:"ok"`
		Error any  `json:"error"`
	}
	if err := s.admin.Call(ctx, "POST", "/api/v1/sources/"+src.ID+"/check", map[string]any{}, &check); err != nil {
		return "", err
	}
	if !check.OK {
		return "", fmt.Errorf("the check of %s failed: %v", name, check.Error)
	}
	return src.ID, nil
}

// postmaster reads the process and the socket directory of the database that
// datactl runs in its data directory.
func postmaster(dir string) (pid int, socket string) {
	b, err := os.ReadFile(filepath.Join(dir, "postgres", "data", "postmaster.pid"))
	if err != nil {
		return 0, ""
	}
	lines := strings.Split(string(b), "\n")
	if len(lines) < 5 {
		return 0, ""
	}
	pid, _ = strconv.Atoi(strings.TrimSpace(lines[0]))
	return pid, strings.TrimSpace(lines[4])
}

// connectOwner opens the product's database as its owner, the way the operator
// of the host could. The harness reads what is stored and changes nothing.
func (s *site) connectOwner(ctx context.Context, dir string) error {
	_, socket := postmaster(dir)
	pw, err := os.ReadFile(filepath.Join(dir, "postgres", "owner.password"))
	if err != nil {
		return err
	}
	q := url.Values{"host": {socket}, "sslmode": {"disable"}, "default_transaction_read_only": {"on"}, "pool_max_conns": {"2"}}
	u := url.URL{Scheme: "postgres", User: url.UserPassword("datactl_owner", strings.TrimSpace(string(pw))), Path: "/datactl", RawQuery: q.Encode()}
	s.owner, err = pgxpool.New(ctx, u.String())
	return err
}

func (s *site) number(ctx context.Context, sql string, a ...any) (float64, error) {
	var v float64
	err := s.owner.QueryRow(ctx, sql, a...).Scan(&v)
	return v, err
}

func (s *site) databaseBytes(ctx context.Context) (float64, error) {
	return s.number(ctx, "SELECT pg_database_size(current_database())::float8")
}

// uuid turns an identifier of the API into the value of the database.
const uuid = "datactl.id_from_text($1)"

// largest lists the tables of the product that take the most disk.
func (s *site) largest(ctx context.Context) (map[string]int64, error) {
	rows, err := s.owner.Query(ctx, `SELECT relname, pg_total_relation_size(oid) FROM pg_class WHERE relnamespace = 'datactl'::regnamespace AND relkind = 'r' ORDER BY 2 DESC LIMIT 12`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var name string
		var n int64
		if err := rows.Scan(&name, &n); err != nil {
			return nil, err
		}
		out[name] = n
	}
	return out, rows.Err()
}

// signInAgain gives people new sessions before a part of the run that comes
// long after they signed in.
func signInAgain(ctx context.Context, people ...*trial.Person) error {
	for _, u := range people {
		if err := u.SignInAgain(ctx); err != nil {
			return fmt.Errorf("signing in again: %w", err)
		}
	}
	return nil
}

// startGateway registers the model stand-in, deploys the first policy and
// starts a gateway of its own.
func (s *site) startGateway(ctx context.Context, model string) (string, error) {
	author, approver := s.users[3], s.users[4] // a policy author and an approver
	if err := signInAgain(ctx, s.admin, author, approver); err != nil {
		return "", err
	}
	u, err := url.Parse(model)
	if err != nil {
		return "", err
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return "", err
	}
	var dst struct{ ID string }
	if err := s.admin.Call(ctx, "POST", "/api/v1/destinations", map[string]any{"name": "house-model", "kind": "model", "trust": "approved", "locality": "local", "provider": "", "account": "",
		"account_type": "business", "region": "", "hosts": []any{map[string]any{"host": u.Hostname(), "port": port}}, "notes": ""}, &dst); err != nil {
		return "", err
	}
	if err := s.admin.Call(ctx, "POST", "/api/v1/gateway-routes", map[string]any{"name": "house-model", "kind": "model", "protocol": "openai", "upstream": model, "destination_id": dst.ID,
		"credential": "", "settings": map[string]any{}, "enabled": true}, nil); err != nil {
		return "", err
	}
	var agent struct{ ID, Token string }
	if err := s.admin.Call(ctx, "POST", "/api/v1/agents", map[string]any{"name": "Load application", "kind": "application", "purpose": "load_test", "description": "Sends the load",
		"routes": []string{"house-model"}, "owner_id": s.adminID}, &agent); err != nil {
		return "", err
	}
	if err := s.deployPolicy(ctx, author, approver); err != nil {
		return "", fmt.Errorf("policy: %w", err)
	}
	var svc struct{ Token string }
	if err := s.admin.Call(ctx, "POST", "/api/v1/services", map[string]any{"kind": "gateway", "name": "load-gateway"}, &svc); err != nil {
		return "", err
	}
	dir := s.path("gateway")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	token := filepath.Join(dir, "token")
	if err := os.WriteFile(token, []byte(svc.Token+"\n"), 0o600); err != nil {
		return "", err
	}
	addr := "127.0.0.1:" + strconv.Itoa(freePort())
	s.gateway = trial.NewProduct(s.opt.Product, dir, s.path("gateway.log"), "http://"+addr,
		[]string{"gateway", "--server", s.url, "--token-file", token, "--state", filepath.Join(dir, "state"), "--listen", addr})
	if _, err := s.gateway.Start(ctx); err != nil {
		return "", err
	}
	s.procs.watch("gateway", s.gateway.PID)
	endpoint := "http://" + addr + "/model/house-model/v1/chat/completions"
	// The gateway may be ready before the policy with the new agent arrived.
	for end := time.Now().Add(time.Minute); ; {
		_, body := prompt("w0", 0)
		var x Sent
		err := send(ctx, http.DefaultClient, endpoint, agent.Token, body, &x)
		if err == nil {
			break
		}
		if time.Now().After(end) {
			return "", fmt.Errorf("the gateway does not pass a request: %w", err)
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
	s.agentToken = agent.Token
	return endpoint, nil
}

func (s *site) deployPolicy(ctx context.Context, author, approver *trial.Person) error {
	var tpls struct {
		Items []struct{ Name, Source string }
	}
	if err := author.Call(ctx, "GET", "/api/v1/policy-templates", nil, &tpls); err != nil {
		return err
	}
	i := slices.IndexFunc(tpls.Items, func(t struct{ Name, Source string }) bool { return t.Name == "first-gateway" })
	if i < 0 {
		return errors.New("the product offers no first-gateway template")
	}
	var made struct {
		Policy   struct{ ID string }     `json:"policy"`
		Revision struct{ Digest string } `json:"revision"`
	}
	if err := author.Call(ctx, "POST", "/api/v1/policies", map[string]any{"name": "First gateway", "source": tpls.Items[i].Source, "note": "from the template"}, &made); err != nil {
		return err
	}
	base := "/api/v1/policies/" + made.Policy.ID + "/revisions/1/"
	if err := author.Call(ctx, "POST", base+"propose", map[string]any{}, nil); err != nil {
		return err
	}
	if err := approver.Call(ctx, "POST", base+"decision", map[string]any{"approve": true, "digest": made.Revision.Digest, "note": "reviewed"}, nil); err != nil {
		return err
	}
	return author.Call(ctx, "POST", "/api/v1/gateway-groups/default/deploy", map[string]any{"policy_id": made.Policy.ID, "revision": 1, "mode": "enforce", "reason": "load measurement", "rollback": false}, nil)
}

// get reads one page of the API with a person's session.
func get(ctx context.Context, u *trial.Person, url string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := u.Session().Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}
