package secretref

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestResolve(t *testing.T) {
	root := t.TempDir()
	p := Place{Dirs: []string{filepath.Join(root, "secrets")}}
	t.Setenv("DATACTL_SECRET_ORDERS", "s3cret")
	t.Setenv("DATACTL_ROOT_KEY_TEXT", "the key of everything")
	file := write(t, filepath.Join(root, "secrets", "orders"), "from file\n")
	guest := write(t, filepath.Join(root, "secrets", "acme", "db"), "of acme\n")
	rootKey := write(t, filepath.Join(root, "root.key"), "the key of everything")
	if err := os.Symlink(rootKey, filepath.Join(root, "secrets", "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(file, filepath.Join(root, "secrets", "again")); err != nil {
		t.Fatal(err)
	}

	for ref, want := range map[string]string{"env:DATACTL_SECRET_ORDERS": "s3cret", "file:" + file: "from file", "file:" + filepath.Join(root, "secrets", "again"): "from file"} {
		if got, err := p.Resolve(ref); err != nil || got != want {
			t.Errorf("%s: %q %v", ref, got, err)
		}
	}
	// Everything else on the host stays out of reach.
	for _, ref := range []string{
		"file:" + rootKey,
		"file:" + filepath.Join(root, "secrets", "link"),
		"file:" + filepath.Join(root, "secrets") + "/../root.key",
		"file:" + filepath.Join(root, "secrets"),
		"file:" + filepath.Join(root, "secrets-of-others"),
		"file:/etc/passwd",
		"env:DATACTL_ROOT_KEY_TEXT",
		"env:PATH",
	} {
		if got, err := p.Resolve(ref); !errors.Is(err, ErrPlace) {
			t.Errorf("%s: %q %v", ref, got, err)
		}
	}
	for _, ref := range []string{"env:DATACTL_SECRET_MISSING", "file:relative", "vault:x", "plain", "env:", "file:" + filepath.Join(root, "secrets", "missing")} {
		if got, err := p.Resolve(ref); err == nil {
			t.Errorf("%q resolved to %q", ref, got)
		}
	}

	// Another organisation on the same server sees its own directory only.
	acme, other := p.For("acme", false), p.For("other", false)
	if got, err := acme.Resolve("file:" + guest); err != nil || got != "of acme" {
		t.Errorf("acme: %q %v", got, err)
	}
	for name, err := range map[string]error{
		"a file of the host":          second(acme.Resolve("file:" + file)),
		"a file of another":           second(other.Resolve("file:" + guest)),
		"a way out":                   second(other.Resolve("file:" + filepath.Join(root, "secrets", "other") + "/../acme/db")),
		"a variable":                  second(acme.Resolve("env:DATACTL_SECRET_ORDERS")),
		"a name that is no directory": second(p.For("../..", false).Resolve("file:" + rootKey)),
	} {
		if !errors.Is(err, ErrPlace) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got, err := p.For("halden", true).Resolve("file:" + file); err != nil || got != "from file" {
		t.Errorf("the organisation that runs the host: %q %v", got, err)
	}
	// Nothing was set aside: nothing resolves.
	if _, err := (Place{}).Resolve("file:" + file); !errors.Is(err, ErrPlace) {
		t.Error("a file resolved without a place")
	}
}

func second(_ string, err error) error { return err }

func TestAProgramNoticesThatItsOwnKeyIsInReach(t *testing.T) {
	root := t.TempDir()
	p := Place{Dirs: []string{filepath.Join(root, "secrets")}}
	good := write(t, filepath.Join(root, "root.key"), "x")
	bad := write(t, filepath.Join(root, "secrets", "root.key"), "x")
	if err := p.Exposes(good, ""); err != nil {
		t.Error(err)
	}
	if err := p.Exposes(good, bad); err == nil || !strings.Contains(err.Error(), bad) {
		t.Errorf("%v", err)
	}
	// Through a link as well.
	link := filepath.Join(root, "key")
	if err := os.Symlink(bad, link); err != nil {
		t.Fatal(err)
	}
	if err := p.Exposes(link); err == nil {
		t.Error("a link to a file in reach was not noticed")
	}
}
