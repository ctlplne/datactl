package slack

import (
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

func TestLeavingNamesWhatWasSetUpAndNothingElse(t *testing.T) {
	text := func(set map[string]string) string {
		var all []string
		for _, s := range (&conn{}).Leaving(connector.Config{Settings: set}, "") {
			all = append(all, s.Title, s.Where, s.Note)
		}
		return strings.Join(all, "\n")
	}
	if plain := text(nil); !strings.Contains(plain, "Delete the app") || strings.Contains(plain, "audit") || strings.Contains(plain, "changes") {
		t.Errorf("%s", plain)
	}
	full := text(map[string]string{"change_user": chgUser, "activity": "true"})
	for _, want := range []string{"token for changes", chgUser, "audit log token"} {
		if !strings.Contains(full, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(text(map[string]string{"change_user": "x'; rm -rf /"}), "rm -rf") {
		t.Error("a setting was repeated as it came")
	}
}
