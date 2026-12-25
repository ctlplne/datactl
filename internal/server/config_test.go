package server

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/secretref"
)

// TestSecretsDirectoriesNeverHoldKeysOfTheServer sets up a server whose own
// keys lie where people who configure sources may name files.
func TestSecretsDirectoriesNeverHoldKeysOfTheServer(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"root.key", "shared/tls.key", "secrets/orders"} {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	good := func() Config {
		c := Defaults()
		c.DataDir, c.RootKeyFile = dir, filepath.Join(dir, "root.key")
		return c
	}
	c := good()
	if _, err := c.Check(); err != nil {
		t.Errorf("the default places: %v", err)
	}
	if got := c.Place().Dirs; len(got) != 2 || got[1] != filepath.Join(dir, "secrets") {
		t.Errorf("default places: %q", got)
	}
	for name, edit := range map[string]func(c *Config){
		"the data directory": func(c *Config) { c.Secrets.Dirs = []string{dir} },
		"everything":         func(c *Config) { c.Secrets.Dirs = []string{"/"} },
		"the directory with TLS": func(c *Config) {
			c.Secrets.Dirs, c.TLS.KeyFile, c.TLS.CertFile = []string{filepath.Join(dir, "shared")}, filepath.Join(dir, "shared", "tls.key"), "x"
		},
		"a path that is not a path": func(c *Config) { c.Secrets.Dirs = []string{"secrets"} },
	} {
		c := good()
		edit(&c)
		if _, err := c.Check(); err == nil || !strings.Contains(err.Error(), "secrets.dirs") {
			t.Errorf("%s: %v", name, err)
		}
	}
	c = good()
	c.TLS.KeyFile, c.Files.Roots = filepath.Join(dir, "shared", "tls.key"), []string{"/srv/shares"}
	if p := c.Place(); !slices.Equal(p.Folders, []string{"/srv/shares"}) || !slices.Contains(p.Own, dir) || !slices.Contains(p.Own, c.TLS.KeyFile) || !slices.Contains(p.Own, secretref.SystemDir) {
		t.Errorf("what sources may read %q and never read %q", p.Folders, p.Own)
	}
	c.Files.Roots = []string{"shares"}
	if _, err := c.Check(); err == nil || !strings.Contains(err.Error(), "files.roots") {
		t.Errorf("a folder that is not a path: %v", err)
	}
	file := filepath.Join(dir, "datactl.yaml")
	if err := os.WriteFile(file, []byte("files:\n  roots: [/srv/one]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The file of the configuration holds passwords of the database.
	if c, err := Load(file); err != nil || !slices.Contains(c.Place().Own, file) || len(c.Place().Folders) != 1 {
		t.Errorf("from a file: %+v %v", c.Place(), err)
	}
	t.Setenv("DATACTL_FILES_ROOTS", "/srv/one,/srv/two")
	if c, err := Load(file); err != nil || len(c.Place().Folders) != 2 {
		t.Errorf("folders from the environment: %q %v", c.Place().Folders, err)
	}
	t.Setenv("DATACTL_SECRETS_DIRS", "/srv/a,/srv/b")
	if c, err := Load(""); err != nil || len(c.Place().Dirs) != 2 {
		t.Errorf("from the environment: %q %v", c.Place().Dirs, err)
	}
}
