package gcs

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
	meta := map[string]string{"credential_mode": ModeMetadata}
	if err := reader.Lent(runsHost, descriptor, meta); err != nil {
		t.Fatal(err)
	}
	if err := reader.Lent(guest, descriptor, meta); !errors.Is(err, secretref.ErrPlace) {
		t.Fatalf("another organisation was lent the identity of the server: %v", err)
	}
	fed := map[string]string{"credential_mode": ModeFederation, "subject_token_file": "/etc/datactl/secrets/token"}
	if err := reader.Lent(runsHost, descriptor, fed); err != nil {
		t.Fatal(err)
	}
	fed["subject_token_file"] = "/etc/passwd"
	if err := reader.Lent(runsHost, descriptor, fed); err == nil {
		t.Fatal("a file outside the directories for secrets was lent")
	}
	fed["subject_token_file"] = "/etc/datactl/secrets/token"
	for _, key := range []string{"sts_endpoint", "iam_credentials_endpoint"} {
		fed[key] = "https://broker.corp.example/token"
		if err := reader.Lent(runsHost, descriptor, fed); !errors.Is(err, secretref.ErrPlace) {
			t.Fatalf("%s: a token service that nobody allowed: %v", key, err)
		}
		allowed := runsHost
		allowed.TokenServices = []string{"broker.corp.example:443"}
		if err := reader.Lent(allowed, descriptor, fed); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		delete(fed, key)
	}
}
