package slack

import (
	"os"
	"strings"
	"testing"
)

// The operator page lists the settings, the scopes and the errors. It is
// checked against the code so that the page cannot drift from it.
func TestTheOperatorPageDescribesTheSettingsScopesAndErrors(t *testing.T) {
	b, err := os.ReadFile("../../../docs/operators/sources/slack.md")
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
			t.Errorf("the page does not mention the scope %s", p.Grant)
		}
	}
	for _, e := range []string{"ErrCredential", "ErrThrottled", "ErrPlan", "connector.ErrDenied", "connector.ErrNotFound", "connector.ErrCursorExpired", "connector.ErrIncomplete"} {
		if !strings.Contains(page, "`"+e+"`") {
			t.Errorf("the page does not describe %s", e)
		}
	}
	for _, h := range []string{"## What has been tested", "## Set up", "## What is read, and what leaves Slack", "## Who can read", "## Changes", "## Load", "## Limits", "## Removing access"} {
		if !strings.Contains(page, h) {
			t.Errorf("the page lacks %q", h)
		}
	}
	if !strings.Contains(page, "Nothing has run against a real Slack workspace") {
		t.Error("the page must say that nothing ran against a real workspace")
	}
}
