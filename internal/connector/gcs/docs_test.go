package gcs

import (
	"os"
	"strings"
	"testing"
)

// The operator page lists the settings, the modes and the errors. It is
// checked against the code so that the page cannot drift from it.
func TestTheOperatorPageDescribesTheSettingsModesAndErrors(t *testing.T) {
	b, err := os.ReadFile("../../../docs/operators/sources/gcs.md")
	if err != nil {
		t.Fatal(err)
	}
	page := string(b)
	for _, s := range descriptor.Settings {
		if !strings.Contains(page, "`"+s.Key+"`") {
			t.Errorf("the page does not describe the setting %s", s.Key)
		}
	}
	for _, m := range []string{ModeServiceAccountKey, ModeFederation, ModeMetadata} {
		if !strings.Contains(page, "`"+m+"`") {
			t.Errorf("the page does not describe the credential mode %s", m)
		}
	}
	for _, e := range []string{"ErrCredential", "ErrThrottled", "ErrKeyUnavailable", "ErrChanged", "connector.ErrDenied", "connector.ErrNotFound", "connector.ErrIncomplete"} {
		if !strings.Contains(page, e) {
			t.Errorf("the page does not describe %s", e)
		}
	}
	// Every permission of the manifest is in the setup commands.
	for _, perm := range []string{"storage.buckets.get", "storage.objects.list", "storage.objects.get", "storage.buckets.getIamPolicy", "storage.managedFolders.getIamPolicy", "storage.objects.getIamPolicy", "storage.buckets.list", "resourcemanager.projects.getIamPolicy"} {
		if !strings.Contains(page, perm) {
			t.Errorf("the page does not mention %s", perm)
		}
	}
	// The permissions that Check tests for are the ones the manifest names.
	manifest := descriptor.Permissions[0].Grant + descriptor.Permissions[1].Grant + descriptor.Permissions[2].Grant
	for _, p := range append(append(append([]string{}, needDiscover...), needSample...), needAccess...) {
		if !strings.Contains(manifest, p) && !strings.Contains(manifest, "roles/storage.objectViewer") {
			t.Errorf("Check tests %s, which the manifest does not name", p)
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
	if !strings.Contains(page, "Nothing has run against a real Google account") {
		t.Error("the page must say that nothing ran against a real account")
	}
}
