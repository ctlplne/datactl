package bigquery

import (
	"os"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

// The operator page is checked against the code so that it cannot drift.
func TestTheOperatorPageDescribesTheSettingsModesAndErrors(t *testing.T) {
	b, err := os.ReadFile("../../../docs/operators/sources/bigquery.md")
	if err != nil {
		t.Fatal(err)
	}
	page := string(b)
	for _, s := range descriptor.Settings {
		if !strings.Contains(page, "`"+s.Key+"`") {
			t.Errorf("the page does not describe the setting %s", s.Key)
		}
	}
	for _, m := range []string{ModeServiceAccountKey, ModeFederation, ModeMetadata, "ErrCredential", "ErrThrottled", "ErrBytesBilled", "connector.ErrDenied", "connector.ErrNotFound", "connector.ErrIncomplete", "connector.ErrConflict", "connector.ErrUncertain"} {
		if !strings.Contains(page, m) {
			t.Errorf("the page does not describe %s", m)
		}
	}
	// The permissions of the role for changes are those of the script.
	_, perms, _ := strings.Cut(changeScript, "--permissions=")
	perms, _, _ = strings.Cut(perms, "\n")
	for _, p := range strings.Split(perms, ",") {
		if !strings.Contains(page, p) {
			t.Errorf("the page does not mention %s", p)
		}
	}
	for _, h := range []string{"## What has been tested", "## Least-privilege setup", "## Load and cost", "## Limits", "## Removing access", "## Reviewed changes"} {
		if !strings.Contains(page, h) {
			t.Errorf("the page lacks %q", h)
		}
	}
	if !strings.Contains(page, "Nothing has run against a real Google account") {
		t.Error("the page must say that nothing ran against a real account")
	}
}

func TestLeavingNamesWhatWasSetUp(t *testing.T) {
	cfg := connector.Config{Settings: map[string]string{"project": "proj-one-12345", "credential_mode": ModeServiceAccountKey, "change_user": changeEmail}}
	var all string
	for _, s := range New().(connector.Leaver).Leaving(cfg, "service account "+scanEmail) {
		all += s.Script + "\n"
	}
	for _, want := range []string{"service-accounts delete " + changeEmail, "keys delete <key id> --iam-account " + scanEmail, "roles delete datactlChange", "service-accounts delete " + scanEmail} {
		if !strings.Contains(all, want) {
			t.Errorf("leaving lacks %s", want)
		}
	}
}
