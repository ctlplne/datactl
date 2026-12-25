package redis

import (
	"os"
	"strings"
	"testing"
)

// The operator page lists the grants, the settings, the commands and the error
// kinds. They are checked against the code so that the page cannot drift.
func TestTheOperatorPageListsTheExactGrantsAndSettings(t *testing.T) {
	b, err := os.ReadFile("../../../docs/operators/sources/redis.md")
	if err != nil {
		t.Fatal(err)
	}
	page := string(b)
	for _, kind := range []string{KindRedis, KindValkey} {
		d := New(kind).Descriptor()
		for _, p := range d.Permissions {
			if !strings.Contains(page, p.Grant) {
				t.Errorf("%s: the page does not list the grant of %s: %s", kind, p.Operation, p.Grant)
			}
		}
		for _, s := range d.Settings {
			if !strings.Contains(page, "`"+s.Key+"`") {
				t.Errorf("%s: the page does not describe the setting %s", kind, s.Key)
			}
		}
	}
	for _, k := range []ErrorKind{ErrAuth, ErrAuthRequired, ErrPermission, ErrUnreachable, ErrTLS, ErrConnectionLost, ErrTimeout, ErrEgress, ErrLoading, ErrBusy, ErrCluster, ErrUnsupported, ErrNotFound, ErrServer} {
		if !strings.Contains(page, "`"+string(k)+"`") {
			t.Errorf("the page does not describe the error kind %s", k)
		}
	}
	for name := range readCommands {
		if !strings.Contains(page, name) {
			t.Errorf("the page does not list the command %s", name)
		}
	}
}
