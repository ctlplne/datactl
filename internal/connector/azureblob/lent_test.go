package azureblob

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
	for _, mode := range []string{ModeManagedID, ModeWorkloadID} {
		set := map[string]string{"credential_mode": mode}
		if err := reader.Lent(runsHost, descriptor, set); err != nil {
			t.Fatal(err)
		}
		if err := reader.Lent(guest, descriptor, set); !errors.Is(err, secretref.ErrPlace) {
			t.Fatalf("%s: another organisation was lent the identity of the server: %v", mode, err)
		}
	}
	if err := reader.Lent(runsHost, descriptor, map[string]string{"credential_mode": ModeSAS, "ca_file": "/etc/passwd"}); err == nil {
		t.Fatal("a file outside the directories for secrets was lent")
	}
}
