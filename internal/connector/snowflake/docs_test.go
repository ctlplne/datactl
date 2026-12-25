package snowflake

import (
	"os"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

// The operator page lists the settings, the modes, the views and the errors.
// It is checked against the code so that it cannot drift from it.
func TestTheOperatorPageDescribesTheSettingsViewsAndErrors(t *testing.T) {
	b, err := os.ReadFile("../../../docs/operators/sources/snowflake.md")
	if err != nil {
		t.Fatal(err)
	}
	page := string(b)
	for _, s := range descriptor.Settings {
		if !strings.Contains(page, "`"+s.Key+"`") {
			t.Errorf("the page does not describe the setting %s", s.Key)
		}
	}
	for _, m := range []string{ModeKeyPair, ModeOAuth, "ErrCredential", "ErrThrottled", "ErrTimeout", "ErrTooLarge", "connector.ErrDenied", "connector.ErrNotFound", "connector.ErrIncomplete", "connector.ErrUncertain", "connector.ErrConflict", "connector.ErrImpossible"} {
		if !strings.Contains(page, m) {
			t.Errorf("the page does not describe %s", m)
		}
	}
	for _, p := range probes {
		for _, v := range p.views {
			if !strings.Contains(page, "`"+v+"`") {
				t.Errorf("the page does not name the view %s", v)
			}
		}
	}
	for _, h := range []string{"## What has been tested", "## Least-privilege setup", "## Load and cost", "## Limits", "## Removing access", "## Reviewed changes"} {
		if !strings.Contains(page, h) {
			t.Errorf("the page lacks %q", h)
		}
	}
	if !strings.Contains(page, "Nothing has run against a real Snowflake account") {
		t.Error("the page must say that nothing ran against a real account")
	}
}

func TestLeavingNamesWhatWasSetUp(t *testing.T) {
	cfg := connector.Config{Settings: map[string]string{"account": "a", "user": `U"x`, "role": "R", "warehouse": "W", "auth_mode": ModeOAuth, "change_user": "C", "change_role": "CR"}}
	var all string
	for _, s := range New().(connector.Leaver).Leaving(cfg, "") {
		all += s.Title + "\n" + s.Script + "\n"
	}
	for _, want := range []string{`DROP USER IF EXISTS "U""x";`, `DROP ROLE IF EXISTS "R";`, `DROP USER IF EXISTS "C";`, `DROP ROLE IF EXISTS "CR";`, `DROP WAREHOUSE IF EXISTS "W";`, "DROP SECURITY INTEGRATION", "DROP NETWORK POLICY"} {
		if !strings.Contains(all, want) {
			t.Errorf("leaving lacks %s", want)
		}
	}
	if strings.Index(all, `DROP ROLE IF EXISTS "CR"`) > strings.Index(all, `DROP ROLE IF EXISTS "R";`) {
		t.Error("the role that could grant anything goes first")
	}
}
