// Package cli implements the datactl command.
package cli

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/ctlplne/datactl/internal/backup"
	"github.com/ctlplne/datactl/internal/classify/detect"
	"github.com/ctlplne/datactl/internal/db"
	"github.com/ctlplne/datactl/internal/evalpg"
	"github.com/ctlplne/datactl/internal/gateway"
	"github.com/ctlplne/datactl/internal/netx"
	"github.com/ctlplne/datactl/internal/parse/sandbox"
	"github.com/ctlplne/datactl/internal/secretref"
	"github.com/ctlplne/datactl/internal/server"
	"github.com/ctlplne/datactl/internal/version"
)

type command struct {
	name    string
	summary string
	run     func(ctx context.Context, args []string) error
	hidden  bool
}

func commands() []command {
	return []command{
		{name: "start", summary: "Run everything on this host with a private database", run: start},
		{name: "setup-code", summary: "Read the one-time administrator setup code on this host", run: setupCode},
		{name: "server", summary: "Run the control plane against your own PostgreSQL", run: serve},
		{name: "gateway", summary: "Run an enforcement point next to your applications", run: runGateway},
		{name: "worker", summary: "Read the sources of another site from there", run: runWorker},
		{name: "names", summary: "Make the key of a site that keeps its names, and read sealed names there", run: namesCommand},
		{name: "scan", summary: "Classify files on this computer without a server", run: scanFiles},
		{name: "migrate", summary: "Apply or show database schema steps", run: migrate},
		{name: "backup", summary: "Write, list and check backups, and rehearse a restore", run: backupCommand},
		{name: "restore", summary: "Restore a backup into an empty database", run: restoreCommand},
		{name: "root-key", summary: "Create the root key file of a server", run: rootKey},
		{name: "recover-admin", summary: "Give an administrator who lost access a new invitation", run: recoverAdmin},
		{name: "healthcheck", summary: "Exit 0 when a server, gateway or worker is ready", run: healthcheck},
		{name: "version", summary: "Show the version", run: func(context.Context, []string) error {
			v := version.Get()
			fmt.Printf("datactl %s (commit %s, %s, %s/%s)\n", v.Version, v.Commit, v.Go, v.OS, v.Arch)
			return nil
		}},
		{name: sandbox.ChildCommand, hidden: true, run: func(context.Context, []string) error { sandbox.ChildMain(); return nil }},
	}
}

// Main runs the command line and returns the exit code.
func Main(args []string) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		usage(os.Stdout)
		return 0
	}
	for _, c := range commands() {
		if c.name != args[0] {
			continue
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		err := c.run(ctx, args[1:])
		switch {
		case err == nil, errors.Is(err, flag.ErrHelp):
			return 0
		case errors.Is(err, errUsage):
			return 2
		case errors.Is(err, errFound):
			return 3
		}
		fmt.Fprintln(os.Stderr, "datactl "+c.name+": "+err.Error())
		return 1
	}
	fmt.Fprintf(os.Stderr, "datactl: unknown command %q\n\n", args[0])
	usage(os.Stderr)
	return 2
}

var errUsage = errors.New("usage")

func usage(w io.Writer) {
	fmt.Fprint(w, "datactl finds sensitive data, explains who can reach it and controls where it goes.\n\nUsage: datactl <command> [flags]\n\n")
	for _, c := range commands() {
		if !c.hidden {
			fmt.Fprintf(w, "  %-14s %s\n", c.name, c.summary)
		}
	}
	fmt.Fprint(w, "\nRun \"datactl <command> --help\" for the flags of a command.\n")
}

func flags(name, about string) *flag.FlagSet { return flagsFor(name, "[flags]", about) }

func flagsFor(name, arguments, about string) *flag.FlagSet {
	fs := flag.NewFlagSet("datactl "+name, flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "%s\n\nUsage: datactl %s %s\n\n", about, name, arguments)
		fs.PrintDefaults()
	}
	return fs
}

func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return parseError(err)
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "unexpected argument %q\n", fs.Arg(0))
		return errUsage
	}
	return nil
}

func dataHome() string {
	if v := os.Getenv("XDG_DATA_HOME"); v != "" {
		return filepath.Join(v, "datactl")
	}
	if h, err := os.UserHomeDir(); err == nil {
		return filepath.Join(h, ".local", "share", "datactl")
	}
	return "datactl-data"
}

// start runs the single-host layout.
func start(ctx context.Context, args []string) error {
	fs := flags("start", "Runs the console, API, worker, gateway and a private PostgreSQL as your user on this host.\nNothing is sent anywhere. Stop it with Ctrl-C; your data stays in the data directory.")
	dir := fs.String("data", dataHome(), "directory for the database, keys and state")
	listen := fs.String("listen", "", "console and API address (default 127.0.0.1:8470)")
	gw := fs.String("gateway-listen", "", "gateway address (default 127.0.0.1:8480)")
	bin := fs.String("postgres-bin", "", "use initdb and postgres from this directory instead of the bundled archive")
	archive := fs.String("postgres-archive", "", "bundled PostgreSQL archive (default: next to the datactl program)")
	download := fs.Bool("download-postgres", false, "allow downloading the pinned PostgreSQL archive from Maven Central")
	backups := fs.String("backup-to", "", "write a backup there regularly, ideally on another disk or system: "+placeHelp)
	at := addStoreFlags(fs)
	var recipients many
	fs.Var(&recipients, "recovery-key", "file with a public recovery key for the backups (see \"datactl backup new-key\")")
	every := fs.Duration("backup-every", time.Hour, "how often to write a backup")
	level := fs.String("log-level", "info", "debug, info, warn or error")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if (*backups == "") != (len(recipients) == 0) {
		return errors.New("give --backup-to and --recovery-key together")
	}
	keys, err := recipientKeys(recipients)
	if err != nil {
		return err
	}
	var store backup.Store
	if *backups != "" {
		if store, err = at.open(*backups); err != nil {
			return err
		}
	}
	cfg, err := server.Load("")
	if err != nil {
		return err
	}
	cfg.Log.Level = *level
	if cfg.DataDir, err = filepath.Abs(*dir); err != nil {
		return err
	}
	if *listen != "" {
		cfg.Listen = *listen
	}
	if *gw != "" {
		cfg.Gateway.Listen = *gw
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	unlock, err := lock(filepath.Join(cfg.DataDir, "lock"))
	if err != nil {
		return err
	}
	defer unlock()
	log := cfg.Logger()
	pg, err := evalpg.Start(ctx, evalpg.Options{Dir: filepath.Join(cfg.DataDir, "postgres"), Bin: *bin, Archive: *archive, Download: *download, Log: log})
	if err != nil {
		return err
	}
	defer pg.Stop()
	cfg.Database.URL, cfg.Database.OwnerURL, cfg.Database.Migrate = pg.AppDSN, pg.OwnerDSN, false
	if cfg.RootKeyFile == "" {
		cfg.RootKeyFile = filepath.Join(cfg.DataDir, "root.key")
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	go func() {
		<-pg.Done()
		cancel(errors.New("the private database stopped; see postgres/postgres.log in the data directory"))
	}()
	if *backups != "" {
		w := writer{to: store, keys: keys, keep: 30 * 24 * time.Hour, log: log}
		go func() {
			// The root key exists as soon as the server has started once.
			for ctx.Err() == nil {
				if _, err := os.Stat(cfg.RootKeyFile); err == nil {
					break
				}
				select {
				case <-ctx.Done():
				case <-time.After(time.Second):
				}
			}
			if err := repeat(ctx, *every, log, func() error { return w.write(ctx, pg.OwnerDSN, cfg.RootKeyFile, "") }); err != nil {
				log.Error("no backups are written", "error", err)
			}
		}()
	}
	err = run(ctx, cfg, true, log)
	if cause := context.Cause(ctx); err == nil && cause != nil && !errors.Is(cause, context.Canceled) {
		return cause
	}
	return err
}

func serve(ctx context.Context, args []string) error {
	fs := flags("server", "Runs the control plane with an external PostgreSQL. Settings come from --config and DATACTL_ variables.")
	path := fs.String("config", "", "YAML configuration file")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	cfg, err := server.Load(*path)
	if err != nil {
		return err
	}
	if cfg.Database.URL == "" || cfg.RootKeyFile == "" || cfg.DataDir == "" {
		return errors.New("set database.url, root_key_file and data_dir")
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	unlock, err := lock(filepath.Join(cfg.DataDir, "lock"))
	if err != nil {
		return err
	}
	defer unlock()
	return run(ctx, cfg, false, cfg.Logger())
}

func run(ctx context.Context, cfg server.Config, createKey bool, log *slog.Logger) error {
	warnings, err := cfg.Check()
	if err != nil {
		return err
	}
	for _, w := range warnings {
		log.Warn(w)
	}
	key, created, err := server.RootKey(cfg.RootKeyFile, createKey)
	if err != nil {
		return err
	}
	if created {
		log.Warn("created a root key; keep a copy in a safe place, because backups cannot be read without it", "file", cfg.RootKeyFile)
	}
	if cfg.Database.Migrate {
		if _, err := db.Migrate(ctx, cfg.Database.OwnerURL, func(m db.Migration) { log.Info("applying schema step", "step", m.Version, "name", m.Name) }); err != nil {
			return err
		}
	}
	app, err := server.New(ctx, cfg, key, log)
	if err != nil {
		return err
	}
	defer app.Close()
	return app.Run(ctx)
}

func runGateway(ctx context.Context, args []string) error {
	fs := flags("gateway", "Runs an enforcement point. It decides locally and keeps working when the control plane is away.")
	srv := fs.String("server", os.Getenv("DATACTL_SERVER_URL"), "control plane address")
	tokenFile := fs.String("token-file", "", "file with the gateway token (or DATACTL_GATEWAY_TOKEN)")
	dir := fs.String("state", "/var/lib/datactl-gateway", "state directory")
	listen := fs.String("listen", "127.0.0.1:8480", "address for agents and applications")
	public := fs.String("public-url", "", "address agents use, shown to operators")
	ca := fs.String("ca", "", "file with the certificate authority that signed the control plane's certificate (added to the system and built-in roots)")
	trust := fs.String("trust", "", "file with bundle keys, one per line; empty trusts the keys seen on first contact")
	var secrets many
	fs.Var(&secrets, "secrets", "directory with credentials that routes may name as file:/…; repeat it for more (default "+secretref.SystemDir+" and secrets/ in the state directory)")
	level := fs.String("log-level", "info", "debug, info, warn or error")
	icap := fs.String("icap-listen", "", "address for ICAP (RFC 3507) from a web proxy such as Squid; empty turns it off")
	icapCert := fs.String("icap-cert", "", "certificate file (PEM, below a --secrets directory) for ICAP over TLS; empty serves ICAP in the clear")
	icapKey := fs.String("icap-key", "", "private key file for ICAP over TLS")
	mailListen := fs.String("mail-listen", "", "address for the mail relay (SMTP); empty turns it off")
	mailRoute := fs.String("mail-route", "", "name of the mail route that this listener serves; the only mail route when empty")
	mailName := fs.String("mail-hostname", "", "name that the mail relay uses in its greeting")
	mailCert := fs.String("mail-cert", "", "certificate file for STARTTLS of the mail relay (PEM, below a --secrets directory, with --mail-key)")
	mailKey := fs.String("mail-key", "", "private key file for STARTTLS of the mail relay")
	mailClientCA := fs.String("mail-client-ca", "", "CA file (PEM) that verifies client certificates of mail systems")
	mailNextCA := fs.String("mail-next-hop-ca", "", "CA file (PEM) that verifies the next hop; the system roots when empty")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	token := os.Getenv("DATACTL_GATEWAY_TOKEN")
	if *tokenFile != "" {
		b, err := os.ReadFile(*tokenFile)
		if err != nil {
			return err
		}
		token = strings.TrimSpace(string(b))
	}
	place := secretref.Place{Dirs: secrets}
	if len(secrets) == 0 {
		place.Dirs = []string{secretref.SystemDir, filepath.Join(*dir, "secrets")}
	}
	if err := place.Exposes(*tokenFile, filepath.Join(*dir, "bundle")); err != nil {
		return err
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}
	unlock, err := lock(filepath.Join(*dir, "lock"))
	if err != nil {
		return err
	}
	defer unlock()
	cfg := server.Defaults()
	cfg.Log.Level = *level
	log := cfg.Logger()
	var keys []string
	if *trust != "" {
		b, err := os.ReadFile(*trust)
		if err != nil {
			return err
		}
		for l := range strings.Lines(string(b)) {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				keys = append(keys, l)
			}
		}
	}
	if *public == "" {
		*public = "http://" + *listen
	}
	var caPEM []byte
	if *ca != "" {
		var err error
		if caPEM, err = os.ReadFile(*ca); err != nil {
			return err
		}
	}
	g, err := gateway.New(gateway.Config{ServerURL: strings.TrimRight(*srv, "/"), Token: token, StateDir: *dir, PublicURL: *public, TrustedKeys: keys, ControlCA: caPEM, Detectors: detect.Builtin(), BundleRule: detect.BundleEvidence, Parse: sandbox.Parse, Secrets: place, Log: log})
	if err != nil {
		return err
	}
	h := &http.Server{Addr: *listen, Handler: g, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}
	done := make(chan struct{})
	go func() { defer close(done); g.Run(ctx) }()
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		_ = h.Shutdown(c)
	}()
	log.Info("gateway listens", "address", *listen)
	if *icap != "" {
		ln, err := net.Listen("tcp", *icap)
		if err != nil {
			return err
		}
		var opt gateway.ICAPOptions
		if opt.TLS, err = serverTLS(place, *icapCert, *icapKey); err != nil {
			return err
		}
		log.Info("icap listens", "address", *icap, "tls", opt.TLS != nil)
		go func() {
			if err := g.ServeICAP(ctx, ln, opt); err != nil {
				log.Error("icap stopped", "error", err)
			}
		}()
	}
	if *mailListen != "" {
		opt := gateway.MailOptions{Route: *mailRoute, Hostname: *mailName}
		var err error
		if opt.ServerTLS, opt.ClientTLS, err = mailTLS(place, *mailCert, *mailKey, *mailClientCA, *mailNextCA); err != nil {
			return err
		}
		if err := g.CheckMailQueue(); err != nil {
			return err
		}
		ln, err := net.Listen("tcp", *mailListen)
		if err != nil {
			return err
		}
		log.Info("mail relay listens", "address", *mailListen, "starttls", opt.ServerTLS != nil)
		go func() {
			if err := g.ServeMail(ctx, ln, opt); err != nil {
				log.Error("mail relay stopped", "error", err)
			}
		}()
	}
	if err := h.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-done
	return nil
}

func migrate(ctx context.Context, args []string) error {
	fs := flags("migrate", "Applies pending schema steps as the database owner. Take a backup first.")
	owner := fs.String("database", os.Getenv("DATACTL_DATABASE_OWNER_URL"), "PostgreSQL address of the schema owner")
	status := fs.Bool("status", false, "only show applied and pending steps")
	pw := fs.String("app-password-file", "", "set the password of the runtime role from this file")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *owner == "" {
		return errors.New("give --database or DATACTL_DATABASE_OWNER_URL")
	}
	if *status {
		applied, pending, err := db.Status(ctx, *owner)
		if err != nil {
			return err
		}
		for _, m := range applied {
			fmt.Printf("applied  %04d %-20s %s by %s\n", m.Version, m.Name, m.At.UTC().Format(time.RFC3339), m.By)
		}
		for _, m := range pending {
			fmt.Printf("pending  %04d %s\n", m.Version, m.Name)
		}
		return nil
	}
	n, err := db.Migrate(ctx, *owner, func(m db.Migration) { fmt.Printf("applying %04d %s\n", m.Version, m.Name) })
	if err != nil {
		return err
	}
	fmt.Printf("%d step(s) applied\n", n)
	if *pw != "" {
		b, err := os.ReadFile(*pw)
		if err != nil {
			return err
		}
		return db.SetAppPassword(ctx, *owner, strings.TrimSpace(string(b)))
	}
	return nil
}

func recoverAdmin(ctx context.Context, args []string) error {
	fs := flags("recover-admin", "Creates a one-hour invitation for an existing administrator who lost the password or second factor.\nIt ends that person's sessions and is recorded in the audit log. It works only on the host that has the root key.")
	path := fs.String("config", "", "YAML configuration file of the server")
	dir := fs.String("data", dataHome(), "data directory of a \"datactl start\" installation")
	tenant := fs.String("tenant", "", "tenant short name")
	email := fs.String("email", "", "email of the administrator")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	cfg, err := server.Load(*path)
	if err != nil {
		return err
	}
	if *path == "" {
		cfg.DataDir = *dir
		cfg.RootKeyFile = filepath.Join(*dir, "root.key")
		if cfg.Database.URL, err = evalpg.RunningDSN(filepath.Join(*dir, "postgres")); err != nil {
			return fmt.Errorf("start datactl first, then run this command in another terminal: %w", err)
		}
	}
	key, _, err := server.RootKey(cfg.RootKeyFile, false)
	if err != nil {
		return err
	}
	cfg.Gateway.Listen, cfg.Worker.Enabled = "", false
	app, err := server.New(ctx, cfg, key, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		return err
	}
	defer app.Close()
	token, exp, err := app.Authn().RecoverAdministrator(ctx, *tenant, *email)
	if err != nil {
		return err
	}
	fmt.Printf("Open this link within the hour (until %s):\n\n  %s/invite#%s\n\nEvery earlier session of this person has ended.\n", exp.Local().Format("15:04"), strings.TrimRight(cfg.PublicURL, "/"), token)
	return nil
}

func healthcheck(ctx context.Context, args []string) error {
	fs := flags("healthcheck", "Asks a server, gateway or worker whether it is ready.")
	addr := fs.String("url", "http://127.0.0.1:8470/readyz", "readiness address")
	ca := fs.String("ca", "", "file with one more certificate authority to trust for an https address (added to the system and built-in roots)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	client := http.DefaultClient
	if *ca != "" {
		pool, err := caPool(*ca)
		if err != nil {
			return err
		}
		client = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	}
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(c, http.MethodGet, *addr, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return fmt.Errorf("not ready: %s", strings.TrimSpace(string(b)))
	}
	return nil
}

// caPool reads one more authority and adds it to the roots a client trusts.
func caPool(path string) (*x509.CertPool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return netx.RootsWith(b)
}
