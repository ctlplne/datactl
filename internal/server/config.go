// Package server assembles the product: it reads the configuration, opens the
// database and keys, wires the domain services and runs the chosen roles.
package server

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/secretref"
)

// Config is the server configuration. Every field can come from the YAML file
// or an environment variable named DATACTL_ plus the upper-case path, for
// example DATACTL_DATABASE_URL.
type Config struct {
	DataDir        string   `yaml:"data_dir"`
	Listen         string   `yaml:"listen"`
	PublicURL      string   `yaml:"public_url"`
	TrustedProxies []string `yaml:"trusted_proxies"`
	RootKeyFile    string   `yaml:"root_key_file"`
	TLS            struct {
		CertFile string `yaml:"cert_file"`
		KeyFile  string `yaml:"key_file"`
	} `yaml:"tls"`
	Database struct {
		URL      string `yaml:"url"`       // runtime role
		OwnerURL string `yaml:"owner_url"` // schema owner, only for migrations and host recovery
		Migrate  bool   `yaml:"migrate"`   // apply pending steps at start; needs owner_url
		MaxConns int32  `yaml:"max_connections"`
	} `yaml:"database"`
	Worker struct {
		Enabled     bool `yaml:"enabled"`
		Concurrency int  `yaml:"concurrency"`
	} `yaml:"worker"`
	Gateway struct {
		Listen string `yaml:"listen"` // address of the built-in gateway; empty turns it off
	} `yaml:"gateway"`
	Log struct {
		Level  string `yaml:"level"`
		Format string `yaml:"format"` // text or json
	} `yaml:"log"`
	Checkpoints struct {
		Every time.Duration `yaml:"every"`
		Dir   string        `yaml:"dir"` // copies of signed audit checkpoints, ideally on another system
	} `yaml:"checkpoints"`
	Secrets struct {
		// Dirs hold secrets that sources, channels and routes may name as
		// file:/…; empty means /etc/datactl/secrets and secrets/ in the data
		// directory. Nothing else on the host can be named.
		Dirs []string `yaml:"dirs"`
		// TokenServices are hosts, as host:port, that a source may send a token
		// file of this server to, besides the cloud providers' own hosts.
		TokenServices []string `yaml:"token_services"`
	} `yaml:"secrets"`
	Files struct {
		// Roots hold the folders that sources may read as files. When empty, the
		// organisation that runs the server may read every folder that this
		// process can, and other organisations none. With roots, another
		// organisation reads the folder of its short name below them.
		Roots []string `yaml:"roots"`
	} `yaml:"files"`

	Metrics struct {
		// Listen is the address of a separate listener for /metrics; empty turns
		// it off. An address that other hosts can reach needs a token.
		Listen    string `yaml:"listen"`
		TokenFile string `yaml:"token_file"` // holds the bearer token that a scraper sends
	} `yaml:"metrics"`

	file     string // where this was read from
	Evidence struct {
		Retention time.Duration `yaml:"retention"` // how long a built evidence bundle is kept; 7 days when zero
	} `yaml:"evidence"`
	MailHolds struct {
		Retention time.Duration `yaml:"retention"` // how long the metadata of held mail stays after its decision; 90 days when zero
	} `yaml:"mail_holds"`
}

// Defaults returns a configuration for a single host.
func Defaults() Config {
	var c Config
	c.Listen = "127.0.0.1:8470"
	c.Gateway.Listen = "127.0.0.1:8480"
	c.Worker.Enabled = true
	c.Worker.Concurrency = 4
	c.Log.Level = "info"
	c.Log.Format = "text"
	c.Checkpoints.Every = 15 * time.Minute
	return c
}

// Load reads a YAML file over the defaults and then the environment.
func Load(path string) (Config, error) {
	c := Defaults()
	c.file = path
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return c, err
		}
		dec := yaml.NewDecoder(bytes.NewReader(b))
		dec.KnownFields(true) // a typo must not silently fall back to a default
		if err := dec.Decode(&c); err != nil {
			return c, fmt.Errorf("%s: %w", path, err)
		}
	}
	for name, out := range map[string]*string{
		"DATA_DIR": &c.DataDir, "LISTEN": &c.Listen, "PUBLIC_URL": &c.PublicURL, "ROOT_KEY_FILE": &c.RootKeyFile,
		"TLS_CERT_FILE": &c.TLS.CertFile, "TLS_KEY_FILE": &c.TLS.KeyFile, "DATABASE_URL": &c.Database.URL, "DATABASE_OWNER_URL": &c.Database.OwnerURL,
		"GATEWAY_LISTEN": &c.Gateway.Listen, "LOG_LEVEL": &c.Log.Level, "LOG_FORMAT": &c.Log.Format, "CHECKPOINTS_DIR": &c.Checkpoints.Dir,
		"METRICS_LISTEN": &c.Metrics.Listen, "METRICS_TOKEN_FILE": &c.Metrics.TokenFile,
	} {
		if v, ok := os.LookupEnv("DATACTL_" + name); ok {
			*out = v
		}
	}
	if v := os.Getenv("DATACTL_TRUSTED_PROXIES"); v != "" {
		c.TrustedProxies = strings.Split(v, ",")
	}
	if v := os.Getenv("DATACTL_SECRETS_DIRS"); v != "" {
		c.Secrets.Dirs = strings.Split(v, ",")
	}
	if v := os.Getenv("DATACTL_SECRETS_TOKEN_SERVICES"); v != "" {
		c.Secrets.TokenServices = strings.Split(v, ",")
	}
	if v := os.Getenv("DATACTL_FILES_ROOTS"); v != "" {
		c.Files.Roots = strings.Split(v, ",")
	}
	if v := os.Getenv("DATACTL_DATABASE_MIGRATE"); v != "" {
		c.Database.Migrate = v == "true" || v == "1"
	}
	return c, nil
}

// Place is what of this host the organisations may use.
func (c *Config) Place() secretref.Place {
	p := secretref.Place{Dirs: c.Secrets.Dirs, Folders: c.Files.Roots, TokenServices: c.Secrets.TokenServices}
	if len(p.Dirs) == 0 {
		p.Dirs = []string{secretref.SystemDir}
		if c.DataDir != "" {
			p.Dirs = append(p.Dirs, filepath.Join(c.DataDir, "secrets"))
		}
	}
	p.Own = slices.Clone(p.Dirs)
	for _, own := range []string{c.DataDir, c.RootKeyFile, c.TLS.KeyFile, c.file} {
		if own == "" {
			continue
		}
		if abs, err := filepath.Abs(own); err == nil {
			p.Own = append(p.Own, abs)
		}
	}
	return p
}

// Check validates what cannot be corrected later and returns warnings.
func (c *Config) Check() (warnings []string, err error) {
	for key, dirs := range map[string][]string{"secrets.dirs": c.Secrets.Dirs, "files.roots": c.Files.Roots} {
		for _, d := range dirs {
			if !filepath.IsAbs(d) {
				return nil, fmt.Errorf("%s: %q is not an absolute path", key, d)
			}
		}
	}
	own := []string{c.RootKeyFile, c.TLS.KeyFile}
	if c.DataDir != "" {
		own = append(own, filepath.Join(c.DataDir, "root.key"), filepath.Join(c.DataDir, "postgres", "owner.password"))
	}
	if err := c.Place().Exposes(own...); err != nil {
		return nil, fmt.Errorf("secrets.dirs: %w", err)
	}
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}
	loopback := host == "localhost"
	if ip, err := netip.ParseAddr(host); err == nil {
		loopback = ip.IsLoopback()
	}
	tls := c.TLS.CertFile != "" || c.TLS.KeyFile != ""
	if tls && (c.TLS.CertFile == "" || c.TLS.KeyFile == "") {
		return nil, errors.New("tls: give both cert_file and key_file")
	}
	if c.PublicURL == "" {
		scheme := "http"
		if tls {
			scheme = "https"
		}
		c.PublicURL = scheme + "://" + c.Listen
	}
	u, err := url.Parse(c.PublicURL)
	if err != nil || u.Host == "" {
		return nil, errors.New("public_url: give the address people open, for example https://datactl.example.com")
	}
	if !loopback && !tls && u.Scheme != "https" {
		return nil, errors.New("refusing to serve passwords without encryption: set tls.cert_file and tls.key_file, or put an HTTPS proxy in front and set public_url to its https address")
	}
	if !loopback && !tls {
		warnings = append(warnings, "TLS ends at the proxy; the connection between the proxy and datactl is not encrypted")
	}
	if u.Scheme == "http" {
		warnings = append(warnings, "the console is served without TLS on this host only; use TLS before you give others access")
	}
	for _, p := range c.TrustedProxies {
		if _, err := netip.ParsePrefix(strings.TrimSpace(p)); err != nil {
			return nil, fmt.Errorf("trusted_proxies: %q is not a network such as 10.0.0.0/8", p)
		}
	}
	if c.Database.Migrate && c.Database.OwnerURL == "" {
		return nil, errors.New("database.migrate needs database.owner_url")
	}
	return warnings, nil
}

// Secure reports whether people reach the console over HTTPS.
func (c *Config) Secure() bool { return strings.HasPrefix(c.PublicURL, "https://") }

func (c *Config) proxies() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range c.TrustedProxies {
		if x, err := netip.ParsePrefix(strings.TrimSpace(p)); err == nil {
			out = append(out, x)
		}
	}
	return out
}

// Logger builds the process logger.
func (c *Config) Logger() *slog.Logger {
	var level slog.Level
	if err := level.UnmarshalText([]byte(c.Log.Level)); err != nil {
		level = slog.LevelInfo
	}
	opt := &slog.HandlerOptions{Level: level}
	if c.Log.Format == "json" {
		return slog.New(slog.NewJSONHandler(os.Stderr, opt))
	}
	return slog.New(slog.NewTextHandler(os.Stderr, opt))
}

// RootKey reads the root key file, or creates it when create is set. The file
// protects every stored credential: without it nobody can open the ones in a
// copy of the database. A backup made by datactl holds it, sealed to the
// recovery keys.
func RootKey(path string, create bool) (crypto.Key, bool, error) {
	b, err := os.ReadFile(path)
	if err == nil {
		if st, serr := os.Stat(path); serr == nil && !keyFileAllowed(st) {
			return crypto.Key{}, false, fmt.Errorf("the root key file %s must be readable by its owner only, or be owned by root, belong to a group of this process, and have no bit for others and none for writing by the group", path)
		}
		k, err := crypto.ParseKey(string(b))
		return k, false, err
	}
	if !errors.Is(err, os.ErrNotExist) || !create {
		return crypto.Key{}, false, fmt.Errorf("root key: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return crypto.Key{}, false, err
	}
	k, text := crypto.GenerateKey()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return crypto.Key{}, false, err
	}
	_, werr := f.WriteString(text + "\n")
	if err := errors.Join(werr, f.Sync(), f.Close()); err != nil {
		return crypto.Key{}, false, err
	}
	return k, true, nil
}
