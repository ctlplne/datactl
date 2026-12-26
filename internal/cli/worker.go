package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/classify/detect"
	"github.com/ctlplne/datactl/internal/netx"
	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/internal/parse/sandbox"
	"github.com/ctlplne/datactl/internal/reader"
	"github.com/ctlplne/datactl/internal/remote"
	"github.com/ctlplne/datactl/internal/secretref"
	"github.com/ctlplne/datactl/internal/server"
	"github.com/ctlplne/datactl/internal/worker"
)

func runWorker(ctx context.Context, args []string) error {
	fs := flags("worker", "Reads the sources of a site where they are. It asks the server for work over HTTPS, so nothing has to be open towards this host.\nContent stays here: only names, permissions and what was found are sent. What the server may ask for is limited by the options below.")
	// Every option can come from the environment, so that a unit or a container
	// is set up by its settings alone. An option that is given wins.
	set := settings{prefix: "DATACTL_WORKER_"}
	srv := fs.String("server", os.Getenv("DATACTL_SERVER_URL"), "address of the server, such as https://datactl.example.com (or DATACTL_SERVER_URL)")
	tokenFile := fs.String("token-file", set.text("TOKEN_FILE", ""), "file with the token of the worker (or DATACTL_WORKER_TOKEN)")
	ca := fs.String("ca", set.text("CA", ""), "file with the certificate authority that signed the server's certificate (added to the system and built-in roots)")
	slots := fs.Int("slots", set.number("SLOTS", 4), "steps at the same time")
	changes := fs.Bool("allow-changes", set.yes("ALLOW_CHANGES"), "carry out changes of permissions that were reviewed and approved in datactl")
	namesKey := fs.String("names-key", set.text("NAMES_KEY", ""), "file with the key of a site that keeps its names (datactl names new-key): the server then gets seals instead of the names of objects, columns and people")
	sent := fs.String("sent", set.text("SENT", ""), "file that gets a copy of every message to the server with something in it, to see what leaves this host; at most 128 MiB with FILE.old")
	health := fs.String("health", set.text("HEALTH", ""), "address on this host that answers datactl healthcheck, such as 127.0.0.1:8471; none by default")
	var secrets, folders, allow, services many
	fs.Var(&secrets, "secrets", "directory with credentials that sources may name as file:/…; repeat it for more (default "+secretref.SystemDir+")")
	fs.Var(&folders, "folders", "folder that sources may read; repeat it for more. Without one, sources may read every folder that this user can")
	fs.Var(&allow, "allow", "where sources may lead, as HOST:PORT; HOST may be *.example.com or 10.1.0.0/16, and PORT may be *. Repeat it for more. Without one, a source leads where its settings say")
	fs.Var(&services, "token-service", "HOST:PORT that a source may send a token file of this host to, besides the hosts of the cloud providers; repeat it for more")
	level := fs.String("log-level", set.text("LOG_LEVEL", "info"), "debug, info, warn or error")
	fs.Usage = usageWith(fs.Usage, fs.Output, "Each option can also be set in the environment: DATACTL_WORKER_ and its name, such as DATACTL_WORKER_ALLOW_CHANGES=true. Lists are separated by commas.")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	for name, list := range map[string]*many{"SECRETS": &secrets, "FOLDERS": &folders, "ALLOW": &allow, "TOKEN_SERVICE": &services} {
		if len(*list) == 0 {
			*list = set.list(name)
		}
	}
	if set.wrong != nil {
		return set.wrong
	}
	token := os.Getenv("DATACTL_WORKER_TOKEN")
	if *tokenFile != "" {
		b, err := os.ReadFile(*tokenFile)
		if err != nil {
			return err
		}
		token = strings.TrimSpace(string(b))
	}
	if *srv == "" || token == "" {
		return errors.New("--server and --token-file are needed; make the token in the console under People, Service identities, with the kind worker and the site")
	}
	if *slots < 1 || *slots > 256 {
		return errors.New("--slots has to be between 1 and 256")
	}
	place := secretref.Place{Dirs: secrets, Folders: folders, TokenServices: services}
	if len(secrets) == 0 {
		place.Dirs = []string{secretref.SystemDir}
	}
	if *tokenFile != "" {
		place.Own = append(place.Own, *tokenFile)
	}
	if err := place.Exposes(*tokenFile); err != nil {
		return err
	}
	rules, err := destinations(allow)
	if err != nil {
		return err
	}
	var caPEM []byte
	if *ca != "" {
		if caPEM, err = os.ReadFile(*ca); err != nil {
			return err
		}
	}
	var names *remote.Veil
	if *namesKey != "" {
		if err := place.Exposes(*namesKey); err != nil {
			return err
		}
		place.Own = append(place.Own, *namesKey)
		if names, err = veilFrom(*namesKey); err != nil {
			return err
		}
	}
	var record io.Writer
	if *sent != "" {
		f, err := openSent(*sent, 64<<20)
		if err != nil {
			return fmt.Errorf("--sent: %w", err)
		}
		defer func() { _ = f.Close() }()
		place.Own = append(place.Own, *sent, *sent+".old")
		record = f
	}
	server.RegisterConnectors()
	cfg := server.Defaults()
	cfg.Log.Level = *level
	log := cfg.Logger()
	w, err := worker.New(worker.Config{ServerURL: strings.TrimRight(*srv, "/"), Token: token, ServerCA: caPEM, Slots: *slots, Changes: *changes, Place: place, Allow: rules,
		Detectors: detect.Builtin(), Bundle: detect.BundleEvidence, Parse: sandbox.Parse, Limits: parse.DefaultLimits(), Log: log, Names: names, Sent: record,
		NewParser: func() (reader.Parser, func()) {
			p := sandbox.NewPool(sandbox.Config{})
			return p.Parse, p.Close
		}})
	if err != nil {
		return err
	}
	if strings.HasPrefix(*srv, "http://") && !loopback(*srv) {
		log.Warn("the connection to the server is not encrypted; credentials of sources travel over it")
	}
	if *health != "" {
		stop, err := listenHealth(ctx, *health, w.Health(), log)
		if err != nil {
			return err
		}
		defer stop()
	}
	log.Info("worker started", "worker", w.ID(), "server", *srv, "slots", *slots, "changes", *changes, "names", map[bool]string{true: "stay here", false: "are sent"}[names != nil])
	w.Run(ctx)
	log.Info("worker stopped")
	return nil
}

// listenHealth answers probes of this host. Nothing has to reach a worker from
// outside, so it listens on the loopback interface only.
func listenHealth(ctx context.Context, address string, h http.Handler, log *slog.Logger) (func(), error) {
	a, err := netip.ParseAddrPort(address)
	if err != nil || !a.Addr().IsLoopback() {
		return nil, errors.New("--health has to be a loopback address with a port, such as 127.0.0.1:8471: nothing needs to reach a worker from outside")
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelDebug)}
	go func() { _ = srv.Serve(ln) }()
	return func() { _ = srv.Close() }, nil
}

// settings reads options from the environment. The first that cannot be read is
// kept in wrong.
type settings struct {
	prefix string
	wrong  error
}

func (s *settings) text(name, otherwise string) string {
	if v := strings.TrimSpace(os.Getenv(s.prefix + name)); v != "" {
		return v
	}
	return otherwise
}

func (s *settings) number(name string, otherwise int) int {
	v := s.text(name, "")
	if v == "" {
		return otherwise
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		s.fail(name, "a number")
	}
	return n
}

func (s *settings) yes(name string) bool {
	v := s.text(name, "")
	if v == "" {
		return false
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		s.fail(name, "true or false")
	}
	return b
}

// list reads names that are separated by commas or line breaks.
func (s *settings) list(name string) []string {
	return strings.FieldsFunc(s.text(name, ""), func(r rune) bool { return r == ',' || r == '\n' || r == ' ' })
}

func (s *settings) fail(name, want string) {
	if s.wrong == nil {
		s.wrong = fmt.Errorf("%s%s has to be %s", s.prefix, name, want)
	}
}

func usageWith(usage func(), out func() io.Writer, more string) func() {
	return func() {
		usage()
		fmt.Fprintf(out(), "\n%s\n", more)
	}
}

// destinations reads where sources may lead. Nil means anywhere.
func destinations(list []string) ([]netx.Rule, error) {
	var out []netx.Rule
	for _, x := range list {
		i := strings.LastIndex(x, ":")
		if i <= 0 {
			return nil, fmt.Errorf("--allow %s: write HOST:PORT", x)
		}
		host, port := strings.Trim(x[:i], "[]"), 0
		if p := x[i+1:]; p != "*" {
			n, err := strconv.Atoi(p)
			if err != nil || n < 1 || n > 65535 {
				return nil, fmt.Errorf("--allow %s: the port is a number or *", x)
			}
			port = n
		}
		if strings.Contains(host, "/") {
			if _, err := netip.ParsePrefix(host); err != nil {
				return nil, fmt.Errorf("--allow %s: %s is no network", x, host)
			}
		}
		out = append(out, netx.Rule{Host: host, Port: port})
	}
	return out, nil
}

func loopback(address string) bool {
	u, err := url.Parse(address)
	if err != nil {
		return false
	}
	if u.Hostname() == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(u.Hostname())
	return err == nil && a.IsLoopback()
}
