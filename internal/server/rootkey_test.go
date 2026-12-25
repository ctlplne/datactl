package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/api/apitest"
	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/db/dbtest"
)

// TestAServerTakesOverANewRootKey: everything that was sealed opens with the new
// key alone, on a server that was started with both, and evidence goes on.
func TestAServerTakesOverANewRootKey(t *testing.T) {
	e := dbtest.New(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "root.key")
	write := func(name string) crypto.Key {
		t.Helper()
		k, text := crypto.GenerateKey()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return k
	}
	begin := func(root crypto.Key) (*apitest.Env, *apitest.Log, error) {
		cfg := Defaults()
		cfg.DataDir, cfg.Database.URL, cfg.Gateway.Listen, cfg.RootKeyFile = t.TempDir(), e.AppDSN, "", path
		log := &apitest.Log{}
		a, err := New(context.Background(), cfg, root, slog.New(slog.NewTextHandler(log, nil)))
		if err != nil {
			return nil, log, err
		}
		t.Cleanup(a.Close)
		s := httptest.NewServer(a.Handler())
		t.Cleanup(s.Close)
		return &apitest.Env{Server: s, Authn: a.Authn(), Log: log}, log, nil
	}
	first := write("root.key")
	one, _, err := begin(first)
	if err != nil {
		t.Fatal(err)
	}
	admin := one.Admin(t)
	keysOf := func(c *apitest.Client) string {
		t.Helper()
		var page json.RawMessage
		c.Must("GET", "/api/v1/audit/keys", nil, &page)
		return string(page)
	}
	before := keysOf(admin)

	// The next key is there on this server, but not in use: nothing changes.
	second := write("root.key.next")
	ready, log, err := begin(first)
	if err != nil || strings.Contains(log.String(), "new root key") {
		t.Fatalf("with a key that waits: %v %s", err, log.String())
	}
	if got := keysOf(admin.At(ready)); got != before {
		t.Error("the signing keys changed")
	}

	// The files are swapped, as the command does it.
	for _, m := range [][2]string{{"root.key", "root.key.old"}, {"root.key.next", "root.key"}} {
		if err := os.Rename(filepath.Join(dir, m[0]), filepath.Join(dir, m[1])); err != nil {
			t.Fatal(err)
		}
	}
	both, log, err := begin(second)
	if err != nil || !strings.Contains(log.String(), "wrapped with the new root key") || !strings.Contains(log.String(), "does not need the old root key") {
		t.Fatalf("the take-over: %v %s", err, log.String())
	}
	if got := keysOf(admin.At(both)); got != before {
		t.Error("the signing keys changed with the root key")
	}
	// The old server goes on until it is restarted, because it knew the next key.
	if got := keysOf(admin.At(ready)); got != before {
		t.Error("a server that knew the next key lost its keys")
	}

	// A key that belongs to something else is noticed at once.
	stranger, _ := crypto.GenerateKey()
	if _, _, err := begin(stranger); err == nil || !strings.Contains(err.Error(), "does not belong to this database") {
		t.Fatalf("a root key of another installation: %v", err)
	}

	// The old key is gone for good.
	if err := os.Remove(filepath.Join(dir, "root.key.old")); err != nil {
		t.Fatal(err)
	}
	alone, log, err := begin(second)
	if err != nil {
		t.Fatal(err)
	}
	c := admin.At(alone)
	if got := keysOf(c); got != before {
		t.Error("the new key alone does not open what was sealed")
	}
	if status, code := c.Do("POST", "/api/v1/audit/keys/rotate", map[string]any{"purpose": "evidence-manifest", "starts_in_hours": 0, "reason": "after the root key"}, nil); status != http.StatusOK {
		t.Errorf("a new signing key under the new root key: %d %s %s", status, code, log.String())
	}
	var events struct {
		Items []struct {
			Detail map[string]any
		}
	}
	c.Must("GET", "/api/v1/audit/events?action=root_key.replace", nil, &events)
	if len(events.Items) != 1 || events.Items[0].Detail["replaced"] != first.ID() {
		t.Errorf("the records of the take-over: %+v", events.Items)
	}
}
