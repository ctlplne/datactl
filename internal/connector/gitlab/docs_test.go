package gitlab

import (
	"os"
	"strings"
	"testing"
)

// The operator page is checked against the code so that it cannot drift.
func TestTheOperatorPageDescribesTheSettingsPermissionsAndErrors(t *testing.T) {
	b, err := os.ReadFile("../../../docs/operators/sources/gitlab.md")
	if err != nil {
		t.Fatal(err)
	}
	page := string(b)
	for _, s := range descriptor.Settings {
		if !strings.Contains(page, "`"+s.Key+"`") {
			t.Errorf("the page does not describe the setting %s", s.Key)
		}
	}
	for _, p := range descriptor.Permissions {
		if !strings.Contains(page, "`"+p.Grant+"`") {
			t.Errorf("the page does not mention %s", p.Grant)
		}
	}
	for _, want := range []string{"`ErrCredential`", "`ErrThrottled`", "`ErrLFS`", "`connector.ErrDenied`", "`connector.ErrNotFound`", "`connector.ErrCursorExpired`",
		"## What has been tested", "## Set up", "## What is read", "## Who can read", "## Activity", "## Changes", "## Load", "## Limits", "## Removing access", "Nothing has run against a real GitLab instance"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
}
