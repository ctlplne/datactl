package cli

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/ctlplne/datactl/internal/classify/detect"
	"github.com/ctlplne/datactl/internal/netx"
	"github.com/ctlplne/datactl/internal/parse"
	"github.com/ctlplne/datactl/internal/parse/sandbox"
	"github.com/ctlplne/datactl/internal/reader"
	"github.com/ctlplne/datactl/internal/secretref"
	"github.com/ctlplne/datactl/internal/server"
	"github.com/ctlplne/datactl/internal/worker"
)

func runWorker(ctx context.Context, args []string) error {
	fs := flags("worker", "Reads the sources of a site where they are. It asks the server for work over HTTPS, so nothing has to be open towards this host.\nContent stays here: only names, permissions and what was found are sent. What the server may ask for is limited by the options below.")
	srv := fs.String("server", os.Getenv("DATACTL_SERVER_URL"), "address of the server, such as https://datactl.example.com")
	tokenFile := fs.String("token-file", "", "file with the token of the worker (or DATACTL_WORKER_TOKEN)")
	ca := fs.String("ca", "", "file with the certificate authority that signed the server's certificate (added to the system and built-in roots)")
	slots := fs.Int("slots", 4, "steps at the same time")
	changes := fs.Bool("allow-changes", false, "carry out changes of permissions that were reviewed and approved in datactl")
	var secrets, folders, allow, services many
	fs.Var(&secrets, "secrets", "directory with credentials that sources may name as file:/…; repeat it for more (default "+secretref.SystemDir+")")
	fs.Var(&folders, "folders", "folder that sources may read; repeat it for more. Without one, sources may read every folder that this user can")
	fs.Var(&allow, "allow", "where sources may lead, as HOST:PORT; HOST may be *.example.com or 10.1.0.0/16, and PORT may be *. Repeat it for more. Without one, a source leads where its settings say")
	fs.Var(&services, "token-service", "HOST:PORT that a source may send a token file of this host to, besides the hosts of the cloud providers; repeat it for more")
	level := fs.String("log-level", "info", "debug, info, warn or error")
	if err := parseFlags(fs, args); err != nil {
		return err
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
	server.RegisterConnectors()
	cfg := server.Defaults()
	cfg.Log.Level = *level
	log := cfg.Logger()
	w, err := worker.New(worker.Config{ServerURL: strings.TrimRight(*srv, "/"), Token: token, ServerCA: caPEM, Slots: *slots, Changes: *changes, Place: place, Allow: rules,
		Detectors: detect.Builtin(), Bundle: detect.BundleEvidence, Parse: sandbox.Parse, Limits: parse.DefaultLimits(), Log: log,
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
	log.Info("worker started", "worker", w.ID(), "server", *srv, "slots", *slots, "changes", *changes)
	w.Run(ctx)
	log.Info("worker stopped")
	return nil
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
