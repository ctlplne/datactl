package microsoft365

import (
	"os"
	"strings"
	"testing"
)

// The operator page lists the settings, the permissions and the errors. It is
// checked against the code so that the page cannot drift from it.
func TestTheOperatorPageDescribesTheSettingsPermissionsAndErrors(t *testing.T) {
	b, err := os.ReadFile("../../../docs/operators/sources/microsoft365.md")
	if err != nil {
		t.Fatal(err)
	}
	page := string(b)
	for _, s := range descriptor.Settings {
		if !strings.Contains(page, "`"+s.Key+"`") {
			t.Errorf("the page does not describe the setting %s", s.Key)
		}
		for _, o := range s.Options {
			if o != "true" && o != "false" && !strings.Contains(page, "`"+o+"`") {
				t.Errorf("the page does not describe the option %s of %s", o, s.Key)
			}
		}
	}
	for _, p := range descriptor.Permissions {
		if !strings.Contains(page, "`"+p.Grant+"`") {
			t.Errorf("the page does not mention the permission %s", p.Grant)
		}
	}
	for _, e := range []string{"ErrCredential", "ErrThrottled", "ErrChanged", "ErrEncrypted", "connector.ErrDenied", "connector.ErrNotFound", "connector.ErrIncomplete", "connector.ErrCursorExpired"} {
		if !strings.Contains(page, "`"+e+"`") {
			t.Errorf("the page does not describe %s", e)
		}
	}
	for _, h := range []string{"## What has been tested", "## Set up", "## Rights per operation", "## What is read, and what leaves the tenant", "## Load and cost", "## Limits", "## Removing access"} {
		if !strings.Contains(page, h) {
			t.Errorf("the page lacks %q", h)
		}
	}
	if !strings.Contains(page, "Nothing has run against a real Microsoft 365 tenant") {
		t.Error("the page must say that nothing ran against a real tenant")
	}
}
