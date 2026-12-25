// Command datactl-init prepares a container installation on first start. It
// generates the secrets that the installation needs (database passwords, the
// root key and a private TLS certificate), writes the server configuration,
// and later applies the schema. It is idempotent: a secret that exists is
// never replaced, so it can run at every "docker compose up".
//
// It exists because the container image has no shell. Nothing here talks to
// the network.
package main

import (
	"context"
	"os/exec"

	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/jackc/pgx/v5"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/ctlplne/datactl/internal/crypto"
)

// settings come from the environment so that the compose file is the only
// place an operator may change anything.
type settings struct {
	ConfigDir   string // secrets and configuration, 0600 files
	PGSecretDir string // the one file that the PostgreSQL container may read
	DataDir     string
	PublicURL   string
	DBHost      string
	Program     string // the datactl binary
}

func fromEnv() settings {
	get := func(k, d string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return d
	}
	return settings{
		ConfigDir:   get("DATACTL_INIT_CONFIG_DIR", "/config"),
		PGSecretDir: get("DATACTL_INIT_PGSECRET_DIR", "/pgsecret"),
		DataDir:     get("DATACTL_INIT_DATA_DIR", "/var/lib/datactl"),
		PublicURL:   get("DATACTL_PUBLIC_URL", "https://localhost:8470"),
		DBHost:      get("DATACTL_INIT_DB_HOST", "postgres"),
		Program:     get("DATACTL_INIT_PROGRAM", "/usr/local/bin/datactl"),
	}
}

func main() {
	if len(os.Args) != 2 || (os.Args[1] != "prepare" && os.Args[1] != "migrate" && os.Args[1] != "backup") {
		fmt.Fprintln(os.Stderr, "usage: datactl-init prepare | migrate | backup")
		os.Exit(2)
	}
	s := fromEnv()
	var err error
	switch os.Args[1] {
	case "prepare":
		err = s.prepare(time.Now())
	case "migrate":
		err = s.migrate()
	default:
		err = s.backup()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "datactl-init "+os.Args[1]+": "+err.Error())
		os.Exit(1)
	}
}

// secret returns the stored value or creates it. Nothing is printed.
func secret(path string, make func() string) (string, error) {
	if b, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(b))) > 0 {
		return strings.TrimSpace(string(b)), nil
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	v := make()
	if err := writeAtomic(path, []byte(v+"\n"), 0o600); err != nil {
		return "", err
	}
	return v, nil
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func password() string {
	_, text := crypto.GenerateKey()
	return strings.TrimRight(base64.RawURLEncoding.EncodeToString([]byte(text)), "=")
}

func (s settings) prepare(now time.Time) error {
	owner, err := secret(filepath.Join(s.ConfigDir, "owner.password"), password)
	if err != nil {
		return err
	}
	app, err := secret(filepath.Join(s.ConfigDir, "app.password"), password)
	if err != nil {
		return err
	}
	// The PostgreSQL container reads this copy, so it must be readable by its
	// user. The volume is mounted only into that container and this one.
	admin, err := secret(filepath.Join(s.ConfigDir, "admin.password"), password)
	if err != nil {
		return err
	}
	if _, err := secret(filepath.Join(s.ConfigDir, "backup.password"), password); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(s.PGSecretDir, "password"), []byte(admin+"\n"), 0o644); err != nil {
		return err
	}
	if _, err := secret(filepath.Join(s.ConfigDir, "root.key"), func() string { _, t := crypto.GenerateKey(); return t }); err != nil {
		return err
	}
	u, err := url.Parse(s.PublicURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return fmt.Errorf("DATACTL_PUBLIC_URL must be an https address such as https://datactl.example.com:8470, not %q", s.PublicURL)
	}
	if err := s.tls(u.Hostname(), now); err != nil {
		return err
	}
	cfg := fmt.Sprintf(`# Written by datactl-init at every start. Change settings in the compose file
# environment (DATACTL_*), not here. Secrets are in this directory and never printed.
data_dir: %s
listen: 0.0.0.0:8470
public_url: %s
root_key_file: %s
tls:
  cert_file: %s
  key_file: %s
database:
  url: %s
  owner_url: %s
  migrate: false
worker:
  enabled: true
gateway:
  listen: 0.0.0.0:8480
log:
  format: json
`, s.DataDir, s.PublicURL, filepath.Join(s.ConfigDir, "root.key"),
		filepath.Join(s.ConfigDir, "tls", "server.crt"), filepath.Join(s.ConfigDir, "tls", "server.key"),
		s.dsn("datactl_app", app), s.dsn("datactl_owner", owner))
	return writeAtomic(filepath.Join(s.ConfigDir, "server.yaml"), []byte(cfg), 0o600)
}

func (s settings) dsn(user, pw string) string {
	u := url.URL{Scheme: "postgres", User: url.UserPassword(user, pw), Host: net.JoinHostPort(s.DBHost, "5432"), Path: "/datactl", RawQuery: "sslmode=disable"}
	return u.String()
}

// tls keeps a private certificate that covers the public host, localhost and
// the loopback addresses, and renews it a month before it ends.
func (s settings) tls(host string, now time.Time) error {
	dir := filepath.Join(s.ConfigDir, "tls")
	want := []string{host, "localhost", "127.0.0.1", "::1"}
	if b, err := os.ReadFile(filepath.Join(dir, "server.crt")); err == nil {
		if blk, _ := pem.Decode(b); blk != nil {
			if c, err := x509.ParseCertificate(blk.Bytes); err == nil && c.NotAfter.After(now.Add(30*24*time.Hour)) && covers(c, want) {
				return nil
			}
		}
	}
	ss, err := crypto.NewSelfSignedTLS(slices.Compact(want), now, 2*365*24*time.Hour)
	if err != nil {
		return err
	}
	for name, data := range map[string][]byte{"server.crt": ss.CertPEM, "ca.pem": ss.CAPEM} {
		if err := writeAtomic(filepath.Join(dir, name), data, 0o644); err != nil {
			return err
		}
	}
	return writeAtomic(filepath.Join(dir, "server.key"), ss.KeyPEM, 0o600)
}

func covers(c *x509.Certificate, hosts []string) bool {
	for _, h := range hosts {
		if err := c.VerifyHostname(h); err != nil {
			return false
		}
	}
	return true
}

// migrate applies the schema with the product's own command, sets the runtime
// role's password, and allows the backup role to sign in, which the schema
// creates without a sign-in.
func (s settings) migrate() error {
	owner, err := os.ReadFile(filepath.Join(s.ConfigDir, "owner.password"))
	if err != nil {
		return fmt.Errorf("run prepare first: %w", err)
	}
	ownerDSN := s.dsn("datactl_owner", strings.TrimSpace(string(owner)))
	if err := s.ensureOwner(strings.TrimSpace(string(owner))); err != nil {
		return err
	}
	cmd := exec.Command(s.Program, "migrate", "--app-password-file", filepath.Join(s.ConfigDir, "app.password")) //nolint:gosec // fixed program path inside the image
	cmd.Env = append(os.Environ(), "DATACTL_DATABASE_OWNER_URL="+ownerDSN)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return err
	}
	bp, err := os.ReadFile(filepath.Join(s.ConfigDir, "backup.password"))
	if err != nil {
		return err
	}
	verifier, err := crypto.SCRAMVerifier(strings.TrimSpace(string(bp)))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	conn, err := pgx.Connect(ctx, ownerDSN)
	if err != nil {
		return fmt.Errorf("connect as owner: %w", err)
	}
	defer conn.Close(ctx)
	var stmt string
	if err := conn.QueryRow(ctx, "SELECT format('ALTER ROLE datactl_backup LOGIN PASSWORD %L', $1::text)", verifier).Scan(&stmt); err != nil {
		return err
	}
	if _, err := conn.Exec(ctx, stmt); err != nil {
		return fmt.Errorf("allow the backup role to sign in: %w", err)
	}
	return nil
}

// ensureOwner creates the owner role and the database on the first run, as the
// cluster's administrator. The owner is an ordinary role without superuser
// rights, which PostgreSQL 16 and later accept; the administrator is used for
// nothing else.
func (s settings) ensureOwner(ownerPassword string) error {
	admin, err := os.ReadFile(filepath.Join(s.ConfigDir, "admin.password"))
	if err != nil {
		return err
	}
	u := url.URL{Scheme: "postgres", User: url.UserPassword("postgres", strings.TrimSpace(string(admin))), Host: net.JoinHostPort(s.DBHost, "5432"), Path: "/postgres", RawQuery: "sslmode=disable"}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	conn, err := pgx.Connect(ctx, u.String())
	if err != nil {
		return fmt.Errorf("connect as the cluster administrator: %w", err)
	}
	defer conn.Close(ctx)
	var have bool
	if err := conn.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'datactl_owner')").Scan(&have); err != nil {
		return err
	}
	if !have {
		var stmt string
		if err := conn.QueryRow(ctx, "SELECT format('CREATE ROLE datactl_owner LOGIN CREATEROLE NOSUPERUSER PASSWORD %L', $1::text)", ownerPassword).Scan(&stmt); err != nil {
			return err
		}
		if _, err := conn.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("create the owner role: %w", err)
		}
	}
	if err := conn.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'datactl')").Scan(&have); err != nil {
		return err
	}
	if !have {
		if _, err := conn.Exec(ctx, "CREATE DATABASE datactl OWNER datactl_owner"); err != nil {
			return fmt.Errorf("create the database: %w", err)
		}
	}
	return nil
}

// backup runs "datactl backup create" for the optional backup service. The
// recovery public key is the operator's; the private half never comes here.
func (s settings) backup() error {
	bp, err := os.ReadFile(filepath.Join(s.ConfigDir, "backup.password"))
	if err != nil {
		return fmt.Errorf("run prepare first: %w", err)
	}
	u := url.URL{Scheme: "postgres", User: url.UserPassword("datactl_backup", strings.TrimSpace(string(bp))), Host: net.JoinHostPort(s.DBHost, "5432"), Path: "/datactl", RawQuery: "sslmode=disable"}
	env := append(os.Environ(), "DATACTL_BACKUP_DATABASE_URL="+u.String())
	every := os.Getenv("DATACTL_BACKUP_EVERY")
	if every == "" {
		every = "15m"
	}
	args := []string{"datactl", "backup", "create", "--every", every, "--to", "/backup", "--recovery-key", "/recovery.pub", "--root-key-file", filepath.Join(s.ConfigDir, "root.key")}
	return syscall.Exec(s.Program, args, env) //nolint:gosec // fixed program path inside the image
}
