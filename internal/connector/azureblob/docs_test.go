package azureblob

import (
	"os"
	"strings"
	"testing"
)

// The operator page lists the settings, the modes and the errors. It is
// checked against the code so that the page cannot drift from it.
func TestTheOperatorPageDescribesTheSettingsModesAndErrors(t *testing.T) {
	b, err := os.ReadFile("../../../docs/operators/sources/azureblob.md")
	if err != nil {
		t.Fatal(err)
	}
	page := string(b)
	for _, s := range descriptor.Settings {
		if !strings.Contains(page, "`"+s.Key+"`") {
			t.Errorf("the page does not describe the setting %s", s.Key)
		}
	}
	for _, m := range []string{ModeAccountKey, ModeSAS, ModeSPSecret, ModeSPCertficate, ModeWorkloadID, ModeManagedID} {
		if !strings.Contains(page, "`"+m+"`") {
			t.Errorf("the page does not describe the credential mode %s", m)
		}
	}
	for _, e := range []string{"ErrCredential", "ErrThrottled", "ErrArchived", "ErrKeyUnavailable", "ErrChanged", "connector.ErrDenied", "connector.ErrNotFound", "connector.ErrIncomplete"} {
		if !strings.Contains(page, "`"+e+"`") && !strings.Contains(page, "`"+e+"` ") && !strings.Contains(page, e) {
			t.Errorf("the page does not describe %s", e)
		}
	}
	for _, p := range descriptor.Permissions {
		first, _, _ := strings.Cut(p.Grant, " ")
		if !strings.Contains(page, strings.Trim(first, ",")) && !strings.Contains(page, "Storage Blob Data Reader") {
			t.Errorf("the page does not mention the permission %q", p.Grant)
		}
	}
	for _, line := range strings.Split(page, "\n") {
		if strings.Contains(line, "__") {
			t.Errorf("unfilled placeholder: %s", line)
		}
	}
	for _, h := range []string{"## What has been tested", "## Least-privilege setup", "## Load and cost", "## Limits", "## Removing access"} {
		if !strings.Contains(page, h) {
			t.Errorf("the page lacks %q", h)
		}
	}
	if !strings.Contains(page, "Nothing has run against a real Azure account") {
		t.Error("the page must say that nothing ran against a real account")
	}
}
