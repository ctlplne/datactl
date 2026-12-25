package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
	t.Setenv("DATACTL_SECRETS_DIRS", "/srv/a,/srv/b")
	if c, err := Load(""); err != nil || len(c.Place().Dirs) != 2 {
		t.Errorf("from the environment: %q %v", c.Place().Dirs, err)
	}
}
