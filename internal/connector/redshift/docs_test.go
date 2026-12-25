package redshift

import (
	"os"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

// The operator page is checked against the code so that it cannot drift.
func TestTheOperatorPageDescribesTheSettingsModesAndErrors(t *testing.T) {
	b, err := os.ReadFile("../../../docs/operators/sources/redshift.md")
	if err != nil {
		t.Fatal(err)
	}
	page := string(b)
	for _, s := range descriptor.Settings {
		if !strings.Contains(page, "`"+s.Key+"`") {
			t.Errorf("the page does not describe the setting %s", s.Key)
		}
	}
	for _, m := range []string{TransportDataAPI, TransportWire, ModeStatic, ModeAssumeRole, ModeInstanceRole, "ErrCredential", "ErrThrottled", "ErrTimeout", "ErrFailed", "connector.ErrDenied", "connector.ErrImpossible",
		"GRANT ACCESS SYSTEM TABLE", "SYSLOG ACCESS UNRESTRICTED", "sys:secadmin"} {
		if !strings.Contains(page, m) {
			t.Errorf("the page does not describe %s", m)
		}
	}
	for _, h := range []string{"## What has been tested", "## Least-privilege setup", "## Load and cost", "## Limits", "## Removing access", "## Reviewed changes"} {
		if !strings.Contains(page, h) {
			t.Errorf("the page lacks %q", h)
		}
	}
	if !strings.Contains(page, "Nothing has run against a real Redshift warehouse") {
		t.Error("the page must say that nothing ran against a real warehouse")
	}
}

func TestLeavingNamesWhatWasSetUp(t *testing.T) {
	cfg := connector.Config{Settings: map[string]string{"user": `s"can`, "grant_reader": "true", "grant_reader_user": "g", "change_user": "c"}}
	var all string
	for _, s := range New().(connector.Leaver).Leaving(cfg, "") {
		all += s.Title + "\n" + s.Script + "\n"
	}
	for _, want := range []string{`DROP USER IF EXISTS "c";`, `DROP USER IF EXISTS "g";`, `DROP USER IF EXISTS "s""can";`, "delete-access-key"} {
		if !strings.Contains(all, want) {
			t.Errorf("leaving lacks %s", want)
		}
	}
	if strings.Index(all, `"c";`) > strings.Index(all, `"g";`) {
		t.Error("the user for changes goes first")
	}
}
