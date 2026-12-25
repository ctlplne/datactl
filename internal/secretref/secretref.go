// Package secretref decides what of a host the organisations of an installation
// may use: secrets that its operator keeps outside datactl, named as env:NAME
// or file:/absolute/path and read at the moment of use, further files that
// settings name, folders that sources read, and the identity that the host has
// at its cloud provider.
//
// The people who name these in the console are not always the people who run
// the host. Somebody who could name any file could point a source at a server
// of their own and send it the root key as a password. So a reference leads
// only to places that the operator of the host set aside for this.
package secretref

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

// EnvPrefix is how the name of a variable has to begin.
const EnvPrefix = "DATACTL_SECRET_"

// SystemDir is always one of the directories.
const SystemDir = "/etc/datactl/secrets"

// ErrPlace means that a reference leads outside the places set aside.
var ErrPlace = errors.New("the reference leads to a place that is not set aside for secrets")

var errForm = errors.New("a secret reference must name an environment variable or a file")

// Place is where the references of one organisation may lead.
type Place struct {
	// Dirs hold the files. Links are followed, and their targets have to be
	// below one of the directories too.
	Dirs []string
	// Guest is the short name of an organisation that does not run the host
	// itself. Its files are in a directory of that name below Dirs, and it
	// cannot name variables, which all organisations of a server share.
	Guest string
	// Folders hold what sources may read as files. The folders of a guest are
	// below them in one of its name. When there are none, the organisation that
	// runs the host may read every folder and a guest none.
	Folders []string
	// Own belongs to datactl itself: its keys, its database, the directories
	// above. No source reads it.
	Own []string
	// TokenServices are hosts, as host:port, to which a file of the server may
	// be exchanged for a token besides the provider's own hosts.
	TokenServices []string
}

// TokenService refuses a token service that the operator has not allowed.
func (p Place) TokenService(address string) error {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return fmt.Errorf("%w: a token service needs an https URL", ErrPlace)
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	want := strings.ToLower(net.JoinHostPort(u.Hostname(), port))
	if !slices.ContainsFunc(p.TokenServices, func(h string) bool { return strings.ToLower(strings.TrimSpace(h)) == want }) {
		return fmt.Errorf("%w: the operator of the server has not allowed the token service %s", ErrPlace, want)
	}
	return nil
}

// For narrows a place to an organisation. The one that holds the platform
// administrators runs the host.
func (p Place) For(slug string, runsHost bool) Place {
	if runsHost {
		p.Guest = ""
	} else {
		p.Guest = slug
	}
	return p
}

// ForTenant narrows a place to the organisation of a transaction.
func (p Place) ForTenant(ctx context.Context, tx interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}) (Place, error) {
	var slug string
	var runsHost bool
	if err := tx.QueryRow(ctx, "SELECT slug, is_platform FROM tenants WHERE id = datactl.current_tenant()").Scan(&slug, &runsHost); err != nil {
		return Place{}, fmt.Errorf("the organisation of a secret: %w", err)
	}
	return p.For(slug, runsHost), nil
}

var slugForm = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

func (p Place) dirs() []string { return p.within(p.Dirs) }

func (p Place) within(dirs []string) []string {
	if p.Guest == "" {
		return dirs
	}
	if !slugForm.MatchString(p.Guest) {
		return nil
	}
	out := make([]string, len(dirs))
	for i, d := range dirs {
		out[i] = filepath.Join(d, p.Guest)
	}
	return out
}

func below(path string, dirs []string) bool {
	return slices.ContainsFunc(dirs, func(d string) bool {
		rel, err := filepath.Rel(d, path)
		return err == nil && rel != "." && filepath.IsLocal(rel)
	})
}

// Check refuses a reference that could not be resolved here because of its form
// or its place. It does not look whether the secret exists.
func (p Place) Check(ref string) error {
	kind, rest, _ := strings.Cut(ref, ":")
	switch {
	case !Valid(ref):
		return errForm
	case kind == "env" && p.Guest != "":
		return fmt.Errorf("%w: your organisation can name files, not variables", ErrPlace)
	case kind == "env" && !strings.HasPrefix(rest, EnvPrefix):
		return fmt.Errorf("%w: the name of the variable has to begin with %s", ErrPlace, EnvPrefix)
	case kind == "file" && !below(filepath.Clean(rest), p.dirs()):
		return fmt.Errorf("%w: the file has to be below %s", ErrPlace, strings.Join(p.dirs(), " or "))
	}
	return nil
}

// Resolve reads the secret.
func (p Place) Resolve(ref string) (string, error) {
	if err := p.Check(ref); err != nil {
		return "", err
	}
	kind, rest, _ := strings.Cut(ref, ":")
	if kind == "env" {
		v, set := os.LookupEnv(rest)
		if !set {
			return "", fmt.Errorf("environment variable %s is not set on this host", rest)
		}
		return v, nil
	}
	b, err := p.read(rest)
	return strings.TrimRight(string(b), "\r\n"), err
}

// File reads a file that a setting names, such as a certificate authority.
func (p Place) File(path string) ([]byte, error) {
	if err := p.Check("file:" + path); err != nil {
		return nil, err
	}
	return p.read(path)
}

func (p Place) read(name string) ([]byte, error) {
	// The directories themselves may be links, for example /etc on macOS.
	var dirs []string
	for _, d := range p.dirs() {
		if real, err := filepath.EvalSymlinks(d); err == nil {
			dirs = append(dirs, real)
		}
	}
	path, err := filepath.EvalSymlinks(name)
	if err != nil {
		return nil, errors.New("the file does not exist or cannot be opened on this host")
	}
	if !below(path, dirs) {
		return nil, fmt.Errorf("%w: the file is a link to another place", ErrPlace)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("the file does not exist or cannot be opened on this host")
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, errors.New("the file cannot be read on this host")
	}
	if len(b) > maxFile {
		return nil, fmt.Errorf("the file is larger than %d KiB", maxFile>>10)
	}
	return b, nil
}

// maxFile leaves room for a bundle with every public authority.
const maxFile = 1 << 20

// Identity refuses the identity that the host has at its cloud provider to an
// organisation that does not run it.
func (p Place) Identity() error {
	if p.Guest != "" {
		return fmt.Errorf("%w: the cloud identity of the server belongs to the organisation that runs it; use credentials of your own", ErrPlace)
	}
	return nil
}

// Folder refuses a folder that sources of the organisation may not read.
func (p Place) Folder(path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("%w: a folder needs an absolute path", ErrPlace)
	}
	path = resolved(path)
	inside := func(dirs []string) bool {
		return slices.ContainsFunc(dirs, func(d string) bool { d = resolved(d); return path == d || below(path, []string{d}) })
	}
	if inside(p.Own) || same(p.Own, path) {
		return fmt.Errorf("%w: the folder belongs to datactl itself", ErrPlace)
	}
	allowed := p.within(p.Folders)
	switch {
	case p.Guest == "" && len(p.Folders) == 0 || inside(allowed):
		return nil
	case len(allowed) == 0:
		return fmt.Errorf("%w: the operator of the server has set aside no folders for your organisation", ErrPlace)
	}
	return fmt.Errorf("%w: the folder has to be below %s", ErrPlace, strings.Join(allowed, " or "))
}

// same reports whether one of the places is the path or above it by comparing
// the files, because a name can differ in case or lead through another mount.
func same(places []string, path string) bool {
	var own []os.FileInfo
	for _, d := range places {
		if fi, err := os.Stat(d); err == nil {
			own = append(own, fi)
		}
	}
	for p := path; ; p = filepath.Dir(p) {
		if fi, err := os.Stat(p); err == nil && slices.ContainsFunc(own, func(o os.FileInfo) bool { return os.SameFile(o, fi) }) {
			return true
		}
		if p == filepath.Dir(p) {
			return false
		}
	}
}

// resolved follows links as far as the path exists.
func resolved(path string) string {
	path = filepath.Clean(path)
	rest := ""
	for p := path; ; p = filepath.Dir(p) {
		if real, err := filepath.EvalSymlinks(p); err == nil {
			return filepath.Join(real, rest)
		}
		if p == filepath.Dir(p) {
			return path
		}
		rest = filepath.Join(filepath.Base(p), rest)
	}
}

// Exposes reports a file of the host itself, such as the root key, that lies
// where references may lead. A program does not start with such a setup.
func (p Place) Exposes(files ...string) error {
	for _, f := range files {
		if f == "" {
			continue
		}
		abs, err := filepath.Abs(f)
		if err != nil {
			return err
		}
		real, dirs := abs, slices.Clone(p.Dirs)
		if r, err := filepath.EvalSymlinks(abs); err == nil {
			real = r
		}
		for _, d := range p.Dirs {
			if r, err := filepath.EvalSymlinks(d); err == nil {
				dirs = append(dirs, r)
			}
		}
		if below(abs, dirs) || below(real, dirs) {
			return fmt.Errorf("%s lies in a directory for secrets of sources and channels (%s), so people who configure these could read it; move it", f, strings.Join(p.Dirs, ", "))
		}
	}
	return nil
}

// Valid checks the form of a reference without looking where it leads.
func Valid(ref string) bool {
	kind, rest, ok := strings.Cut(ref, ":")
	return ok && rest != "" && (kind == "env" && !strings.ContainsAny(rest, "= ") || kind == "file" && filepath.IsAbs(rest))
}
