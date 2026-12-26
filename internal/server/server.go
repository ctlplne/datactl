package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/datactl/internal/access"
	"github.com/ctlplne/datactl/internal/activity"
	"github.com/ctlplne/datactl/internal/ai"
	"github.com/ctlplne/datactl/internal/api"
	"github.com/ctlplne/datactl/internal/audit"
	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/backup"
	"github.com/ctlplne/datactl/internal/cases"
	"github.com/ctlplne/datactl/internal/changes"
	"github.com/ctlplne/datactl/internal/classifiers"
	"github.com/ctlplne/datactl/internal/classify/detect"
	"github.com/ctlplne/datactl/internal/cloud"
	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/atlassian"
	"github.com/ctlplne/datactl/internal/connector/awsaccount"
	"github.com/ctlplne/datactl/internal/connector/azureblob"
	"github.com/ctlplne/datactl/internal/connector/azuresubscription"
	"github.com/ctlplne/datactl/internal/connector/bigquery"
	"github.com/ctlplne/datactl/internal/connector/databricks"
	"github.com/ctlplne/datactl/internal/connector/dynamodb"
	"github.com/ctlplne/datactl/internal/connector/files"
	"github.com/ctlplne/datactl/internal/connector/gcpproject"
	"github.com/ctlplne/datactl/internal/connector/gcs"
	"github.com/ctlplne/datactl/internal/connector/github"
	"github.com/ctlplne/datactl/internal/connector/gitlab"
	"github.com/ctlplne/datactl/internal/connector/googleworkspace"
	"github.com/ctlplne/datactl/internal/connector/kafka"
	"github.com/ctlplne/datactl/internal/connector/ldap"
	"github.com/ctlplne/datactl/internal/connector/microsoft365"
	"github.com/ctlplne/datactl/internal/connector/mongodb"
	"github.com/ctlplne/datactl/internal/connector/mysql"
	"github.com/ctlplne/datactl/internal/connector/okta"
	"github.com/ctlplne/datactl/internal/connector/opensearch"
	"github.com/ctlplne/datactl/internal/connector/postgres"
	"github.com/ctlplne/datactl/internal/connector/redis"
	"github.com/ctlplne/datactl/internal/connector/redshift"
	"github.com/ctlplne/datactl/internal/connector/s3"
	"github.com/ctlplne/datactl/internal/connector/slack"
	"github.com/ctlplne/datactl/internal/connector/snowflake"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/evidence"
	"github.com/ctlplne/datactl/internal/explorer"
	"github.com/ctlplne/datactl/internal/export"
	"github.com/ctlplne/datactl/internal/exposure"
	"github.com/ctlplne/datactl/internal/gateway"
	"github.com/ctlplne/datactl/internal/gatewayctl"
	"github.com/ctlplne/datactl/internal/identity"
	"github.com/ctlplne/datactl/internal/ids"
	"github.com/ctlplne/datactl/internal/jobs"
	"github.com/ctlplne/datactl/internal/keys"
	"github.com/ctlplne/datactl/internal/leaving"
	"github.com/ctlplne/datactl/internal/messenger"
	"github.com/ctlplne/datactl/internal/metrics"
	"github.com/ctlplne/datactl/internal/netx"
	"github.com/ctlplne/datactl/internal/notify"
	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/internal/parse/sandbox"
	"github.com/ctlplne/datactl/internal/policies"
	"github.com/ctlplne/datactl/internal/privacy"
	"github.com/ctlplne/datactl/internal/reader"
	"github.com/ctlplne/datactl/internal/remote"
	"github.com/ctlplne/datactl/internal/reviews"
	"github.com/ctlplne/datactl/internal/scan"
	"github.com/ctlplne/datactl/internal/sources"
	"github.com/ctlplne/datactl/internal/stewards"
	"github.com/ctlplne/datactl/internal/version"
	"github.com/ctlplne/datactl/internal/webui"
)

// RegisterConnectors makes every built-in connector available. It is safe to
// call once per process.
var RegisterConnectors = sync.OnceFunc(func() {
	files.Register()
	ldap.Register()
	postgres.Register()
	mongodb.Register()
	mysql.Register()
	opensearch.Register()
	redis.Register()
	dynamodb.Register()
	kafka.Register()
	s3.Register()
	awsaccount.Register()
	azureblob.Register()
	azuresubscription.Register()
	gcs.Register()
	gcpproject.Register()
	microsoft365.Register()
	slack.Register()
	atlassian.Register()
	github.Register()
	gitlab.Register()
	okta.Register()
	googleworkspace.Register()
	snowflake.Register()
	bigquery.Register()
	redshift.Register()
	databricks.Register()
})

// App is the assembled product.
type App struct {
	cfg      Config
	log      *slog.Logger
	db       *db.DB
	keys     *keys.Manager
	auth     *authn.Service
	api      *api.API
	handler  http.Handler
	runner   *jobs.Runner
	sources  *sources.Service
	changes  *changes.Service
	owners   *stewards.Service
	identity *identity.Service
	cases    *cases.Service
	privacy  *privacy.Service
	ai       *ai.Service
	activity *activity.Service
	access   *access.Service
	exposure *exposure.Service
	export   *export.Service
	reviews  *reviews.Service
	notify   *notify.Service
	gwctl    *gatewayctl.Service
	bus      *gatewayctl.Bus
	remote   *remote.Hub
	away     *jobs.Runner // waits for workers of other sites
	inst     string
	node     string        // stays the same across restarts of this data directory
	claimed  chan struct{} // closed when the installation has an administrator
	evidence *evidence.Service
	leaving  *leaving.Service
	backups  *backup.Service
}

// New opens the database and wires the services. It serves nothing yet.
func New(ctx context.Context, cfg Config, root crypto.Key, log *slog.Logger) (*App, error) {
	RegisterConnectors()
	d, err := db.Open(ctx, cfg.Database.URL, db.Options{MaxConns: cfg.Database.MaxConns})
	if err != nil {
		return nil, err
	}
	old, others, err := besideRootKey(cfg.RootKeyFile)
	if err != nil {
		return nil, err
	}
	km, err := keys.New(root, others...)
	if err != nil {
		return nil, err
	}
	a := &App{cfg: cfg, log: log, db: d, keys: km, claimed: make(chan struct{})}
	a.auth = authn.New(d, km, authn.DefaultConfig(), nil)
	loader := &classifiers.Loader{DB: d, Keys: km, Detectors: detect.Builtin(), Bundle: detect.BundleEvidence}
	a.bus = gatewayctl.NewBus()
	a.gwctl = &gatewayctl.Service{DB: d, Keys: km, Loader: loader, Bus: a.bus, MailRetention: cfg.MailHolds.Retention}
	a.auth.OnServiceChange(a.gwctl.ServiceChanged)
	a.auth.OnAccessEnded(a.gwctl.PersonGone)
	a.auth.OnAccessEnded(func(ctx context.Context, tx db.Tx, tenant, user ids.UUID, departed bool) (map[string]any, error) {
		return a.notify.PersonGone(ctx, tx, tenant, user, departed)
	})
	host, _ := os.Hostname()
	exec := &scan.Executor{DB: d, Keys: km, Log: log, Engine: loader.Engine, Parse: sandbox.Parse, NewParser: parsers, Limits: parse.DefaultLimits(), Worker: host, Secrets: cfg.Place(),
		Observe: func(at netx.Attempt) {
			if !at.Allowed {
				log.Warn("outbound connection refused", "address", at.Address, "purpose", at.Purpose)
			}
		}}
	// Whatever changes what is known about a source has its cases looked at
	// and its objects ranked again.
	look := func(ctx context.Context, tx db.Tx, tenant, source ids.UUID) error {
		if err := exposure.Enqueue(ctx, tx, tenant, source); err != nil {
			return err
		}
		return cases.Enqueue(ctx, tx, tenant, source, false)
	}
	exec.AfterAccess = func(ctx context.Context, tx db.Tx, tenant, source ids.UUID) error {
		if _, err := access.LinkByEmail(ctx, tx, tenant, source); err != nil {
			return err
		}
		return look(ctx, tx, tenant, source)
	}
	a.privacy = &privacy.Service{DB: d, Keys: km, Exec: exec, Log: log, PublicURL: cfg.PublicURL}
	exec.AfterScan = func(ctx context.Context, tx db.Tx, tenant, source ids.UUID) error {
		if err := a.privacy.Scanned(ctx, tx, tenant, source); err != nil {
			return err
		}
		if err := cloud.AfterScan(ctx, tx, tenant, source); err != nil {
			return err
		}
		return look(ctx, tx, tenant, source)
	}
	a.remote = &remote.Hub{DB: d, Keys: km, Log: log, Bus: a.bus, Rules: loader.Export, Load: scan.LoadSource, Binding: scan.SecretBinding}
	exec.Sites = a.remote
	cls := &classifiers.Service{DB: d, Keys: km, Loader: loader, OnChange: a.gwctl.RulesChanged}
	a.sources = &sources.Service{DB: d, Keys: km, Exec: exec, Secrets: cfg.Place()}
	a.changes = &changes.Service{DB: d, Exec: exec, Log: log, Ended: look}
	a.evidence = &evidence.Service{DB: d, Keys: km, Log: log, Retention: cfg.Evidence.Retention, Sections: []evidence.Section{cases.Evidence{}, stewards.Evidence{}, access.Evidence{}, reviews.Evidence{}}}
	a.owners = &stewards.Service{DB: d, Changed: look}
	a.access = &access.Service{DB: d, Changed: look}
	a.notify = &notify.Service{DB: d, Keys: km, Log: log, PublicURL: cfg.PublicURL, Secrets: cfg.Place(),
		Observe: func(at netx.Attempt) {
			if !at.Allowed {
				log.Warn("outbound connection refused", "address", at.Address, "purpose", at.Purpose)
			}
		}}
	// An emergency account that signs in with a password is announced in the inbox of every administrator.
	a.auth.OnEmergencySignIn(func(ctx context.Context, tx db.Tx, tenant, admin ids.UUID, subject, text string) error {
		_, err := a.notify.Enqueue(ctx, tx, tenant, notify.Message{Recipient: admin, Key: "emergency-access/" + ids.New().String(), Subject: subject, Text: text, Severity: "high", Link: "/people"})
		return err
	})
	a.identity = &identity.Service{DB: d, Keys: km, Authn: a.auth, PublicURL: cfg.PublicURL, Secrets: cfg.Place(), Held: func() bool { return a.backups.Held() },
		Observe: func(at netx.Attempt) {
			if !at.Allowed {
				log.Warn("outbound connection refused", "address", at.Address, "purpose", at.Purpose)
			}
		}}
	post := messenger.New(a.notify)
	a.cases = &cases.Service{DB: d, Exec: exec, Stewards: a.owners, Messenger: post, Log: log}
	a.owners.Notify = post.Owner
	a.gwctl.Messenger = post
	a.notify.OnResult = post.Result(a.cases)
	reconsider := func(ctx context.Context, tx db.Tx, tenant ids.UUID) error { return cases.EnqueueAI(ctx, tx, tenant) }
	a.ai = &ai.Service{DB: d, Exec: exec, Log: log, Secrets: cfg.Place(), Engine: loader.Engine, Published: a.gwctl.DefinitionsChanged, Reconsider: reconsider,
		Observe: func(at netx.Attempt) {
			if !at.Allowed {
				log.Warn("outbound connection refused", "address", at.Address, "purpose", at.Purpose)
			}
		}}
	a.cases.AI = a.ai.Findings
	a.owners.ChangedAI = reconsider
	a.activity = &activity.Service{DB: d, Keys: km, Exec: exec, Cases: a.cases, Log: log}
	a.exposure = &exposure.Service{DB: d, Log: log, Cases: a.cases, Changes: a.changes}
	a.exposure.Usage = a.activity
	a.reviews = &reviews.Service{DB: d, Log: log, Stewards: a.owners, Changes: a.changes, Changed: look, Notify: post.Review, Usage: a.activity}
	a.leaving = &leaving.Service{DB: d, Keys: km}
	a.export = &export.Service{DB: d, Keys: km, Log: log, Secrets: cfg.Place(),
		Observe: func(at netx.Attempt) {
			if !at.Allowed {
				log.Warn("outbound connection refused", "address", at.Address, "purpose", at.Purpose)
			}
		}}
	a.backups = &backup.Service{DB: d, Released: func(ctx context.Context, tx db.Tx, tenant ids.UUID, gap time.Duration) error {
		if err := a.cases.Shift(ctx, tx, gap); err != nil {
			return err
		}
		if err := a.export.Restored(ctx, tx); err != nil {
			return err
		}
		return a.gwctl.Restored(ctx, tx, tenant)
	}}
	if st, err := a.backups.Refresh(ctx); err != nil {
		return nil, err
	} else if st.Held {
		log.Warn("this installation was restored from a backup and is held; sign in as a platform administrator to finish the restore", "backup_of", st.From)
	}
	exp := &explorer.Service{DB: d, Classifiers: cls, Attention: []explorer.AttentionSource{a.backups.Attention, a.remote.Attention, a.cases.Attention}}
	mux := http.NewServeMux()
	a.api = api.New(mux, api.Deps{DB: d, Keys: km, Authn: a.auth, Log: log, SecureCookies: cfg.Secure(), Held: a.backups.Held, KeysChanged: a.gwctl.KeysChanged,
		Extensions: []api.Extension{a.sources, a.remote, exp, a.access, a.exposure, a.reviews, a.export, a.changes, a.owners, a.cases, a.ai, a.activity, a.notify, a.privacy, a.evidence, a.backups, a.leaving, cls, &cloud.Service{DB: d}, &policies.Service{DB: d}, a.gwctl, a.identity}})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		c, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if err := d.Ping(c); err != nil {
			http.Error(w, "the database does not answer", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.Handle("/public/privacy/", a.privacy.Public())
	mux.Handle("/", webui.Handler())
	a.handler = api.WithRemote(cfg.proxies(), api.Middleware(log, cfg.Secure(), mux))
	if a.node, err = nodeID(cfg.DataDir); err != nil {
		return nil, err
	}
	a.runner = jobs.NewRunner(d, log, jobs.Options{Owner: a.node + "/" + ids.New().String(), Queues: []string{"default", "scan"}, Concurrency: cfg.Worker.Concurrency,
		Only: func() []string {
			if a.backups.Held() {
				return []string{"scan"} // reading sources is safe, and shows what changed
			}
			return nil
		}})
	a.runner.Handle(scan.JobKind, exec.Handle)
	// These wait for workers and do little here, so many fit side by side.
	a.away = jobs.NewRunner(d, log, jobs.Options{Owner: a.node + "/" + ids.New().String(), Queues: []string{scan.QueueAway}, Concurrency: 64})
	a.away.Handle(scan.JobKind, exec.Handle)
	for kind, h := range a.changes.Handlers() {
		a.runner.Handle(kind, h)
	}
	a.runner.Handle(cases.JobEvaluate, a.cases.Handle)
	a.runner.Handle(exposure.JobCompute, a.exposure.Handle)
	for kind, h := range a.reviews.Handlers() {
		a.runner.Handle(kind, h)
	}
	a.runner.Handle(cases.JobEvaluateAI, a.cases.HandleAI)
	for kind, h := range a.ai.Handlers() {
		a.runner.Handle(kind, h)
	}
	for kind, h := range a.activity.Handlers() {
		a.runner.Handle(kind, h)
	}
	for kind, h := range a.privacy.Handlers() {
		a.runner.Handle(kind, h)
	}
	for kind, h := range a.notify.Handlers() {
		a.runner.Handle(kind, h)
	}
	for kind, h := range a.evidence.Handlers() {
		a.runner.Handle(kind, h)
	}
	inst, err := a.auth.Installation(ctx)
	if err != nil {
		d.Close()
		return nil, err
	}
	a.inst = inst.InstanceID
	a.evidence.Instance, a.leaving.Instance, a.export.Instance = inst.InstanceID, inst.InstanceID, inst.InstanceID
	if err := a.adoptRootKey(ctx, old, root, others); err != nil {
		d.Close()
		return nil, err
	}
	return a, nil
}

// nodeID returns the lasting identity of this data directory.
func nodeID(dir string) (string, error) {
	if dir == "" {
		return ids.New().String(), nil
	}
	path := filepath.Join(dir, "node-id")
	b, err := os.ReadFile(path)
	if err == nil {
		if u, err := ids.ParseUUID(strings.TrimSpace(string(b))); err == nil {
			return u.String(), nil
		}
		return "", fmt.Errorf("%s does not hold a node identity; remove it to create a new one", path)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	id := ids.New().String()
	return id, os.WriteFile(path, []byte(id+"\n"), 0o600)
}

// API exposes the operation registry for documentation and tests.
func (a *App) API() *api.API { return a.api }

// Handler serves the console and API.
func (a *App) Handler() http.Handler { return a.handler }

// Close releases the database.
func (a *App) Close() { a.db.Close() }

// Authn exposes authentication for host commands.
func (a *App) Authn() *authn.Service { return a.auth }

// Run serves until ctx ends.
func (a *App) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	background := func(f func(context.Context)) {
		wg.Add(1)
		go func() { defer wg.Done(); f(ctx) }()
	}
	background(func(ctx context.Context) { a.bus.Listen(ctx, a.cfg.Database.URL, a.log) })
	background(a.housekeeping)
	background(func(ctx context.Context) {
		a.export.Run(ctx, 5*time.Second, func(ctx context.Context) []ids.UUID {
			if a.backups.Held() {
				return nil // nothing is sent until an administrator has looked
			}
			return a.tenants(ctx)
		})
	})
	if a.cfg.Worker.Enabled {
		if n, err := jobs.Resume(ctx, a.db, a.node); err != nil {
			return err
		} else if n > 0 {
			a.log.Warn("continuing work that was interrupted when this node stopped", "jobs", n)
		}
		background(a.runner.Run)
		background(a.away.Run)
	}
	if err := a.announceClaim(ctx); err != nil {
		return err
	}
	background(a.awaitClaim)
	srv := &http.Server{Addr: a.cfg.Listen, Handler: a.handler, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 2 * time.Minute, WriteTimeout: 2 * time.Minute, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10,
		ErrorLog: slog.NewLogLogger(a.log.Handler(), slog.LevelDebug)}
	errs := make(chan error, 2)
	ln, err := net.Listen("tcp", a.cfg.Listen)
	if err != nil {
		return fmt.Errorf("cannot listen on %s: %w", a.cfg.Listen, err)
	}
	go func() {
		if a.cfg.TLS.CertFile != "" {
			srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
			errs <- srv.ServeTLS(ln, a.cfg.TLS.CertFile, a.cfg.TLS.KeyFile)
			return
		}
		errs <- srv.Serve(ln)
	}()
	if a.cfg.Metrics.Listen != "" {
		serve, err := a.metricsServer()
		if err != nil {
			return err
		}
		background(serve)
	}
	a.log.Info("datactl is ready", "console", a.cfg.PublicURL, "version", version.Get().Version, "instance", a.inst)
	if a.cfg.Gateway.Listen != "" {
		background(func(ctx context.Context) {
			if err := a.localGateway(ctx); err != nil && ctx.Err() == nil {
				a.log.Error("the built-in gateway stopped", "error", err)
			}
		})
	}
	var out error
	select {
	case <-ctx.Done():
	case err := <-errs:
		if !errors.Is(err, http.ErrServerClosed) {
			out = err
		}
	}
	stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	_ = srv.Shutdown(stop)
	wg.Wait()
	return out
}

// metricsServer opens the separate listener of the metrics. It is opened before
// the server says that it is ready, so that a wrong address is an error at
// start.
func (a *App) metricsServer() (func(context.Context), error) {
	m := &metrics.Service{DB: a.db, Log: a.log, Version: version.Get().Version}
	if f := a.cfg.Metrics.TokenFile; f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("metrics token: %w", err)
		}
		if m.Token = strings.TrimSpace(string(b)); len(m.Token) < 16 {
			return nil, fmt.Errorf("the metrics token in %s is shorter than 16 characters", f)
		}
	}
	host, _, err := net.SplitHostPort(a.cfg.Metrics.Listen)
	if err != nil {
		return nil, fmt.Errorf("metrics address %s: %w", a.cfg.Metrics.Listen, err)
	}
	if ip := net.ParseIP(host); m.Token == "" && host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return nil, fmt.Errorf("metrics address %s can be reached from other hosts: set metrics.token_file", a.cfg.Metrics.Listen)
	}
	ln, err := net.Listen("tcp", a.cfg.Metrics.Listen)
	if err != nil {
		return nil, fmt.Errorf("cannot listen on %s: %w", a.cfg.Metrics.Listen, err)
	}
	srv := &http.Server{Handler: m.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10,
		ErrorLog: slog.NewLogLogger(a.log.Handler(), slog.LevelDebug)}
	return func(ctx context.Context) {
		done := make(chan struct{})
		go func() {
			defer close(done)
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				a.log.Error("the metrics listener stopped", "error", err)
			}
		}()
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(c)
		<-done
	}, nil
}

// awaitClaim closes claimed once somebody set the installation up, here or on
// another server of the same database, and removes the used code.
func (a *App) awaitClaim(ctx context.Context) {
	for {
		in, err := a.auth.Installation(ctx)
		if err == nil && in.Claimed {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
	if a.cfg.DataDir != "" {
		if err := os.Remove(a.codeFile()); err != nil && !errors.Is(err, os.ErrNotExist) {
			a.log.Warn("the used setup code file could not be removed", "error", err)
		}
	}
	close(a.claimed)
}

func (a *App) codeFile() string { return filepath.Join(a.cfg.DataDir, "setup-code") }

// The service manager may record both output streams. Only the private host
// file receives the code, including when an operator restarts during setup.
func (a *App) announceClaim(ctx context.Context) error {
	in, err := a.auth.Installation(ctx)
	if err != nil || in.Claimed {
		return err
	}
	if a.cfg.DataDir == "" {
		return errors.New("first setup requires a private data directory")
	}
	// Replace the old path atomically. Truncation would keep its previous
	// permissions and let a concurrent reader see a partially written code.
	f, err := os.CreateTemp(a.cfg.DataDir, ".setup-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	code, err := a.auth.OpenClaim(ctx)
	if err == nil {
		_, err = f.WriteString(code + "\n")
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), a.codeFile()); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "\n  Set up datactl at %s/setup\n  In a private terminal, run datactl setup-code with the server's data directory.\n\n", a.cfg.PublicURL)
	return nil
}

// housekeeping returns expired leases, schedules scans, ends changes that nobody
// acted on, signs audit
// checkpoints and prepares partitions.
func (a *App) housekeeping(ctx context.Context) {
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	last := time.Time{}
	for {
		if n, err := jobs.Sweep(ctx, a.db); err != nil && ctx.Err() == nil {
			a.log.Warn("lease sweep failed", "error", err)
		} else if n > 0 {
			a.log.Warn("work was taken back from workers that stopped", "jobs", n)
		}
		signing := a.cfg.Checkpoints.Every > 0 && time.Since(last) >= a.cfg.Checkpoints.Every
		if _, err := a.backups.Refresh(ctx); err != nil && ctx.Err() == nil {
			a.log.Warn("the state of the installation could not be read", "error", err)
		}
		tenants := a.tenants(ctx)
		if !a.backups.Held() {
			if _, err := a.activity.Partitions(ctx, tenants, a.log); err != nil && ctx.Err() == nil {
				a.log.Warn("monthly partitions could not be maintained", "error", err)
			}
		}
		for _, tenant := range tenants {
			if a.backups.Held() {
				continue // nothing ends, starts or is sent until an administrator has looked
			}
			if _, err := a.sources.Schedule(ctx, tenant, a.log); err != nil && ctx.Err() == nil {
				a.log.Warn("scan schedule failed", "error", err)
			}
			if _, err := a.changes.Tidy(ctx, tenant); err != nil && ctx.Err() == nil {
				a.log.Warn("changes could not be tidied", "error", err)
			}
			if err := a.remote.Tidy(ctx, tenant); err != nil && ctx.Err() == nil {
				a.log.Warn("what is left of the steps of workers could not be tidied", "error", err)
			}
			if _, err := a.owners.Tidy(ctx, tenant); err != nil && ctx.Err() == nil {
				a.log.Warn("ownership could not be tidied", "error", err)
			}
			if _, err := a.activity.Schedule(ctx, tenant); err != nil && ctx.Err() == nil {
				a.log.Warn("activity feeds could not be scheduled", "error", err)
			}
			if _, err := a.activity.Expire(ctx, tenant); err != nil && ctx.Err() == nil {
				a.log.Warn("activity retention failed", "error", err)
			}
			if _, err := a.access.Expire(ctx, tenant); err != nil && ctx.Err() == nil {
				a.log.Warn("approvals could not be ended", "error", err)
			}
			if err := a.ai.Tidy(ctx, tenant); err != nil && ctx.Err() == nil {
				a.log.Warn("the AI inventory could not be brought up to date", "error", err)
			}
			if _, err := a.exposure.Tick(ctx, tenant); err != nil && ctx.Err() == nil {
				a.log.Warn("exposure could not be brought up to date", "error", err)
			}
			if err := a.reviews.Tick(ctx, tenant); err != nil && ctx.Err() == nil {
				a.log.Warn("access reviews could not be moved on", "error", err)
			}
			if _, err := a.cases.Tick(ctx, tenant); err != nil && ctx.Err() == nil {
				a.log.Error("cases could not be moved on; deadlines are not being watched", "error", err)
			}
			if err := a.privacy.Tick(ctx, tenant); err != nil && ctx.Err() == nil {
				a.log.Error("privacy requests could not be moved on; retries, holds and retention are not being watched", "error", err)
			}
			if _, err := a.notify.Tidy(ctx, tenant); err != nil && ctx.Err() == nil {
				a.log.Warn("notifications could not be tidied", "error", err)
			}
			if n, err := a.gwctl.Tidy(ctx, tenant); err != nil && ctx.Err() == nil {
				a.log.Warn("gateways could not be tidied", "error", err)
			} else if n > 0 {
				a.log.Warn("copies of a gateway fell silent without ending in order", "copies", n)
			}
			if _, err := a.evidence.Tidy(ctx, tenant); err != nil && ctx.Err() == nil {
				a.log.Warn("evidence bundles could not be tidied", "error", err)
			}
			if signing {
				if err := a.checkpoint(ctx, tenant); err != nil && ctx.Err() == nil {
					a.log.Error("audit checkpoint failed", "error", err)
				}
			}
		}
		if signing {
			last = time.Now()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (a *App) tenants(ctx context.Context) []ids.UUID {
	var out []ids.UUID
	err := a.db.Lookup(ctx, func(ctx context.Context, tx db.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id::text FROM datactl.tenant_list() WHERE status = 'active'")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				return err
			}
			u, err := ids.ParseUUID(s)
			if err != nil {
				return err
			}
			out = append(out, u)
		}
		return rows.Err()
	})
	if err != nil && ctx.Err() == nil {
		a.log.Warn("tenant list failed", "error", err)
	}
	return out
}

func (a *App) checkpoint(ctx context.Context, tenant ids.UUID) error {
	var cp *audit.Checkpoint
	var statement, sig string
	err := a.db.InTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) (err error) {
		if cp, err = audit.SignCheckpoint(ctx, tx, a.keys, tenant, a.inst); err != nil || cp == nil {
			return err
		}
		return tx.QueryRow(ctx, "SELECT statement, encode(signature, 'base64') FROM audit_checkpoints WHERE seq = $1", cp.Seq).Scan(&statement, &sig)
	})
	if err != nil || cp == nil || a.cfg.Checkpoints.Dir == "" {
		return err
	}
	name := filepath.Join(a.cfg.Checkpoints.Dir, fmt.Sprintf("%s-%012d.checkpoint", cp.Tenant, cp.Seq))
	return os.WriteFile(name, []byte(statement+"\n"+strings.ReplaceAll(sig, "\n", "")+"\n"), 0o600)
}

// localGateway runs an enforcement point in the same process for single-host
// installations. It is an ordinary gateway: it enrols, fetches signed bundles
// over HTTP and works from its own state.
func (a *App) localGateway(ctx context.Context) error {
	dir := filepath.Join(a.cfg.DataDir, "gateway")
	token, err := a.gatewayToken(ctx, dir)
	if err != nil || token == "" {
		return err
	}
	server := a.cfg.PublicURL
	if _, port, err := net.SplitHostPort(a.cfg.Listen); err == nil && a.cfg.TLS.CertFile == "" {
		server = "http://127.0.0.1:" + port
	}
	g, err := gateway.New(gateway.Config{ServerURL: server, Token: token, StateDir: dir, PublicURL: "http://" + a.cfg.Gateway.Listen, Detectors: detect.Builtin(), BundleRule: detect.BundleEvidence, Parse: sandbox.Parse, Secrets: a.cfg.Place(), Log: a.log.With("role", "gateway")})
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: a.cfg.Gateway.Listen, Handler: g, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10, ErrorLog: slog.NewLogLogger(a.log.Handler(), slog.LevelDebug)}
	ln, err := net.Listen("tcp", a.cfg.Gateway.Listen)
	if err != nil {
		return err
	}
	done := make(chan struct{})
	go func() { defer close(done); g.Run(ctx) }()
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(c)
	}()
	a.log.Info("the built-in gateway listens", "address", "http://"+a.cfg.Gateway.Listen)
	err = srv.Serve(ln)
	<-done
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// gatewayToken enrols the built-in gateway in the platform tenant after the
// installation was claimed.
func (a *App) gatewayToken(ctx context.Context, dir string) (string, error) {
	path := filepath.Join(dir, "token")
	if b, err := os.ReadFile(path); err == nil {
		return strings.TrimSpace(string(b)), nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	select {
	case <-ctx.Done():
		return "", nil
	case <-a.claimed:
	}
	tenants := a.tenants(ctx)
	if len(tenants) == 0 {
		return "", errors.New("no tenant for the built-in gateway")
	}
	p := &authn.Principal{Kind: "user", Tenant: tenants[0], ID: ids.Nil}
	_, token, err := a.gwctl.CreateGateway(ctx, p, a.auth, "built-in", "default")
	if errors.Is(err, authn.ErrConflict) {
		// The database knows it, and this data directory is new: the
		// installation was restored or moved. The old token dies.
		var id ids.UUID
		if id, err = a.builtInGateway(ctx, tenants[0]); err == nil {
			token, err = a.auth.RotateServiceToken(ctx, p, id)
		}
	}
	if err != nil {
		return "", err
	}
	return token, os.WriteFile(path, []byte(token+"\n"), 0o600)
}

func (a *App) builtInGateway(ctx context.Context, tenant ids.UUID) (id ids.UUID, err error) {
	err = a.db.ReadTenant(ctx, tenant, func(ctx context.Context, tx db.Tx) error {
		var s string
		if err := tx.QueryRow(ctx, "SELECT id::text FROM service_identities WHERE kind = 'gateway' AND name = 'built-in' AND status = 'active'").Scan(&s); err != nil {
			return fmt.Errorf("the built-in gateway: %w", err)
		}
		var err error
		id, err = ids.ParseUUID(s)
		return err
	})
	return id, err
}

// Connectors lists the connectors of this build.
func Connectors() []connector.Descriptor {
	RegisterConnectors()
	return connector.Descriptors()
}

// parsers makes the parser of one scan: processes that small texts of that scan
// share.
func parsers() (reader.Parser, func()) {
	p := sandbox.NewPool(sandbox.Config{})
	return p.Parse, p.Close
}
