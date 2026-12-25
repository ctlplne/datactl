package googleworkspace

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

func TestLeavingNamesWhatWasSetUp(t *testing.T) {
	identity := "service account " + scanSA + " (client 1122334455) acting for " + admin + " and the people in scope"
	for mode, want := range map[string][]string{
		ModeServiceAccountKey: {"Domain-wide delegation > 1122334455 > Delete", "gcloud iam service-accounts delete " + scanSA},
		ModeFederation:        {"roles/iam.serviceAccountTokenCreator", "1122334455"},
	} {
		cfg := connector.Config{Settings: map[string]string{"credential_mode": mode, "admin_email": admin, "change_user": admin},
			Secrets: func(_ context.Context, k string) (string, error) { t.Fatalf("read the secret %s", k); return "", nil }}
		var all strings.Builder
		for _, s := range New().(connector.Leaver).Leaving(cfg, identity) {
			if s.Title == "" || s.Where == "" {
				t.Errorf("%+v", s)
			}
			all.WriteString(s.Script + "\n" + s.Note + "\n")
		}
		for _, w := range append(want, "account for changes") {
			if !strings.Contains(all.String(), w) {
				t.Errorf("%s: no %q in\n%s", mode, w, all.String())
			}
		}
	}
	if s := New().(connector.Leaver).Leaving(connector.Config{}, ""); len(s) != 0 {
		t.Fatalf("%+v", s)
	}
}

// The operator page is checked against the code so that it cannot drift.
func TestTheOperatorPage(t *testing.T) {
	b, err := os.ReadFile("../../../docs/operators/sources/googleworkspace.md")
	if err != nil {
		t.Fatal(err)
	}
	page := string(b)
	for _, s := range descriptor.Settings {
		if !strings.Contains(page, "`"+s.Key+"`") {
			t.Errorf("the page does not describe the setting %s", s.Key)
		}
	}
	for _, scope := range append([]string{scopeDriveWrite, scopeGmailMeta}, readScopes...) {
		if !strings.Contains(page, scope) {
			t.Errorf("the page does not name %s", scope)
		}
	}
	for _, w := range []string{"ErrOutOfScope", "ErrDelegation", "ErrThrottled", "ErrChanged", "ErrCredential", "ErrDownloadBlocked", "ErrExportTooLarge",
		"## Domain-wide delegation", "## What has been tested", "Nothing has run against a real Google Workspace tenant", "## Removing access", "## Limits"} {
		if !strings.Contains(page, w) {
			t.Errorf("the page lacks %q", w)
		}
	}
}
