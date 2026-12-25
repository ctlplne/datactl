package microsoft365

import (
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

func TestLeavingNamesWhatWasSetUpAndNothingElse(t *testing.T) {
	scripts := func(set map[string]string) string {
		var all []string
		for _, s := range (&conn{}).Leaving(connector.Config{Settings: set}, "") {
			all = append(all, s.Title, s.Script, s.Note)
		}
		return strings.Join(all, "\n")
	}
	plain := scripts(map[string]string{"client_id": ScanApp, "credential_mode": ModeSecret})
	if !strings.Contains(plain, "az ad app delete --id "+ScanApp) || strings.Contains(plain, "Exchange") || strings.Contains(plain, "SitePermission") || strings.Contains(plain, ChangeApp) || strings.Contains(plain, "federated") {
		t.Errorf("%s", plain)
	}
	full := scripts(map[string]string{"client_id": ScanApp, "change_user": ChangeApp, "credential_mode": ModeWorkload, "mail": "true", "sites": siteA + "\nx'; rm -rf /"})
	for _, want := range []string{"az ad app delete --id " + ChangeApp, "Remove-ManagementRoleAssignment", "Remove-MgSitePermission -SiteId '" + siteA + "'", "federated-credential delete"} {
		if !strings.Contains(full, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(full, "rm -rf") {
		t.Error("a setting became a command")
	}
}
