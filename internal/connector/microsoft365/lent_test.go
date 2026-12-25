package microsoft365

import (
	"errors"
	"testing"

	"github.com/ctlplne/datactl/internal/reader"
	"github.com/ctlplne/datactl/internal/secretref"
)

// The gate that the product applies when a source is saved and opened.
func TestWhatTheOperatorOfTheHostLends(t *testing.T) {
	runsHost := secretref.Place{Dirs: []string{"/etc/datactl/secrets"}}.For("platform", true)
	guest := secretref.Place{Dirs: []string{"/etc/datactl/secrets"}}.For("acme", false)
	set := map[string]string{"credential_mode": ModeWorkload, "federated_token_file": "/etc/datactl/secrets/token"}
	if err := reader.Lent(runsHost, descriptor, set); err != nil {
		t.Fatal(err)
	}
	if err := reader.Lent(guest, descriptor, set); !errors.Is(err, secretref.ErrPlace) {
		t.Fatalf("another organisation was lent the identity of the server: %v", err)
	}
	set["federated_token_file"] = "/etc/passwd"
	if err := reader.Lent(runsHost, descriptor, set); err == nil {
		t.Fatal("a file outside the directories for secrets was lent")
	}
}
