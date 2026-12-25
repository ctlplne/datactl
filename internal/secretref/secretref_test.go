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

func TestFilesThatSettingsName(t *testing.T) {
	root := t.TempDir()
	p := Place{Dirs: []string{filepath.Join(root, "secrets")}}
	ca := write(t, filepath.Join(root, "secrets", "ca.pem"), "authority\n")
	rootKey := write(t, filepath.Join(root, "root.key"), "the key of everything")
	if b, err := p.File(ca); err != nil || string(b) != "authority\n" {
		t.Errorf("%q %v", b, err)
	}
	if b, err := p.File(rootKey); !errors.Is(err, ErrPlace) || len(b) != 0 {
		t.Errorf("the root key was read: %d bytes, %v", len(b), err)
	}
	if _, err := p.For("acme", false).File(ca); !errors.Is(err, ErrPlace) {
		t.Errorf("a guest read a file of the host: %v", err)
	}
	big := write(t, filepath.Join(root, "secrets", "big"), strings.Repeat("x", maxFile+1))
	if b, err := p.File(big); err == nil || len(b) != 0 {
		t.Errorf("a file without a limit: %d bytes, %v", len(b), err)
	}
}

func TestFoldersThatSourcesRead(t *testing.T) {
	root := t.TempDir()
	data, shares := filepath.Join(root, "datactl"), filepath.Join(root, "shares")
	write(t, filepath.Join(data, "root.key"), "x")
	write(t, filepath.Join(data, "postgres", "PG_VERSION"), "16")
	write(t, filepath.Join(shares, "acme", "a.txt"), "x")
	write(t, filepath.Join(shares, "other", "b.txt"), "x")
	write(t, filepath.Join(root, "home", "c.txt"), "x")
	link := filepath.Join(root, "looks-harmless")
	if err := os.Symlink(data, link); err != nil {
		t.Fatal(err)
	}
	open := Place{Own: []string{data}}
	limited := Place{Own: []string{data}, Folders: []string{shares}}
	for _, c := range []struct {
		name string
		p    Place
		path string
		ok   bool
	}{
		{"any folder of a host without limits", open, filepath.Join(root, "home"), true},
		{"a folder that does not exist yet", open, filepath.Join(root, "later", "on"), true},
		{"a folder that holds datactl among other things", open, root, true}, // the connector leaves datactl out
		{"the data of datactl", open, data, false},
		{"its database", open, filepath.Join(data, "postgres"), false},
		{"its data through a link", open, filepath.Join(link, "postgres"), false},
		{"its data by a way around", open, filepath.Join(root, "home") + "/../datactl", false},
		{"something in it that does not exist", open, filepath.Join(data, "later"), false},
		{"a relative path", open, "home", false},
		{"below the limit", limited, filepath.Join(shares, "acme"), true},
		{"the limit itself", limited, shares, true},
		{"outside the limit", limited, filepath.Join(root, "home"), false},
		{"above the limit", limited, root, false},
		{"a guest of a host without limits", open.For("acme", false), filepath.Join(root, "home"), false},
		{"a guest in its folder", limited.For("acme", false), filepath.Join(shares, "acme"), true},
		{"a guest below its folder", limited.For("acme", false), filepath.Join(shares, "acme", "x"), true},
		{"a guest in the folder of another", limited.For("acme", false), filepath.Join(shares, "other"), false},
		{"a guest above its folder", limited.For("acme", false), shares, false},
		{"a guest with a name that is no folder", limited.For("..", false), root, false},
	} {
		if err := c.p.Folder(c.path); (err == nil) != c.ok || err != nil && !errors.Is(err, ErrPlace) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestTheIdentityOfTheHost(t *testing.T) {
	if err := (Place{}).For("halden", true).Identity(); err != nil {
		t.Error(err)
	}
	if err := (Place{}).For("acme", false).Identity(); !errors.Is(err, ErrPlace) {
		t.Errorf("a guest: %v", err)
	}
}
