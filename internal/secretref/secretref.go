// Package secretref resolves secrets that the operator of a host keeps outside
// datactl, named as env:NAME or file:/absolute/path. The value is read on the
// host that needs it, at the moment of use.
//
// The people who name a reference in the console are not always the people who
// run the host. Somebody who could name any file could point a source at a
// server of their own and send it the root key as a password. So a reference
// leads only to places that the operator of the host set aside for this.
package secretref

import (
	"context"
	"errors"
	"fmt"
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

func (p Place) dirs() []string {
	if p.Guest == "" {
		return p.Dirs
	}
	if !slugForm.MatchString(p.Guest) {
		return nil
	}
	out := make([]string, len(p.Dirs))
	for i, d := range p.Dirs {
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
	// The directories themselves may be links, for example /etc on macOS.
	var dirs []string
	for _, d := range p.dirs() {
		if real, err := filepath.EvalSymlinks(d); err == nil {
			dirs = append(dirs, real)
		}
	}
	path, err := filepath.EvalSymlinks(rest)
	if err != nil {
		return "", errors.New("the secret file does not exist or cannot be opened on this host")
	}
	if !below(path, dirs) {
		return "", fmt.Errorf("%w: the file is a link to another place", ErrPlace)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", errors.New("the secret file does not exist or cannot be opened on this host")
	}
	if len(b) > 64<<10 {
		return "", errors.New("the secret file is larger than 64 KiB")
	}
	return strings.TrimRight(string(b), "\r\n"), nil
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
