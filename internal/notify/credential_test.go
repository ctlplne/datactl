package notify_test

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/notify"
	"github.com/ctlplne/datactl/internal/secretref"
)

// TestAChannelKeepsItsPasswordAtHome points a mail channel with a stored
// password at another server, and weakens its protection.
func TestAChannelKeepsItsPasswordAtHome(t *testing.T) {
	w := newWorld(t)
	home := notify.Settings{Host: "mail.example", Port: 587, Security: "starttls", Username: "datactl", From: "datactl@halden.example", To: []string{"ops@halden.example"}}
	c, _ := w.createChannel(notify.ChannelInput{Kind: "smtp", Name: "Mail", Scope: "shared", Settings: home, Secrets: map[string]string{"password": "copper-22"}})
	path := "/api/v1/notify/channels/" + c.ID + "/target"
	change := func(edit func(s *notify.Settings), secrets map[string]string) (int, string) {
		s := home
		edit(&s)
		return w.admin.Do("POST", path, notify.Retarget{Settings: s, Secrets: secrets}, nil)
	}
	for name, edit := range map[string]func(s *notify.Settings){
		"another server":    func(s *notify.Settings) { s.Host = "collector.example" },
		"another port":      func(s *notify.Settings) { s.Port = 2525 },
		"another authority": func(s *notify.Settings) { s.CAPEM = newPKI(t, []string{"mail.example"}).caPEM },
		"implicit TLS":      func(s *notify.Settings) { s.Security = "tls" },
	} {
		if status, code := change(edit, nil); status != http.StatusConflict || code != "credential_required" {
			t.Errorf("%s: %d %s", name, status, code)
		}
	}
	var got notify.Channel
	w.admin.Must("GET", "/api/v1/notify/channels/"+c.ID, nil, &got)
	if got.Target != "mail.example:587" {
		t.Fatalf("a refused change was stored: %s", got.Target)
	}
	if status, code := change(func(s *notify.Settings) { s.FromName = "datactl" }, nil); status >= 400 {
		t.Errorf("another sender name needs no password: %d %s", status, code)
	}
	if status, code := change(func(s *notify.Settings) { s.Host = "mail2.example" }, map[string]string{"password": "copper-23"}); status >= 400 {
		t.Errorf("with the password in hand: %d %s", status, code)
	}
}

// TestAChannelCannotReadTheHost names the root key as the secret of a channel.
func TestAChannelCannotReadTheHost(t *testing.T) {
	w := newWorld(t)
	dir := t.TempDir()
	key := filepath.Join(dir, "root.key")
	if err := os.WriteFile(key, []byte("the key of everything"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.svc.Secrets = secretref.Place{Dirs: []string{filepath.Join(dir, "secrets")}}
	rcv := newRecv(t, nil)
	for _, ref := range []string{"file:" + key, "env:HOME"} {
		var p struct{ Detail string }
		status, code := w.admin.Do("POST", "/api/v1/notify/channels", notify.ChannelInput{Kind: "webhook", Name: "X", Scope: "shared", Settings: notify.Settings{URL: rcv.URL, AllowCleartext: true, AllowPrivate: true}, Secrets: map[string]string{"signing": ref}}, &p)
		if status != http.StatusBadRequest || code != "invalid_request" || !strings.Contains(p.Detail, "set aside") {
			t.Errorf("%s: %d %s %s", ref, status, code, p.Detail)
		}
	}
}
