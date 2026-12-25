package mysql

import (
	"os"
	"strings"
	"testing"
)

// The operator page lists the grants and the settings. They are checked against
// the code so that the page cannot drift from what Check and ReadAccess do.
func TestTheOperatorPageListsTheExactGrantsAndSettings(t *testing.T) {
	b, err := os.ReadFile("../../../docs/operators/sources/mysql.md")
	if err != nil {
		t.Fatal(err)
	}
	page := string(b)
	for _, fam := range []family{famMySQL, famMariaDB} {
		for _, stmt := range accessGrantStatements(fam, "'datactl_scan'@'<worker address>'") {
			if !strings.Contains(page, stmt+";") {
				t.Errorf("%s: the page does not list %q", fam, stmt)
			}
		}
	}
	for _, d := range []string{KindMySQL, KindMariaDB} {
		for _, s := range New(d).Descriptor().Settings {
			if !strings.Contains(page, "`"+s.Key+"`") {
				t.Errorf("%s: the page does not describe the setting %s", d, s.Key)
			}
		}
	}
	for _, k := range []ErrorKind{ErrAuth, ErrPasswordExpired, ErrAccountLocked, ErrUnreachable, ErrTLS, ErrTooManyConns, ErrPermission, ErrConnectionLost, ErrQueryKilled, ErrTimeout, ErrNotFound, ErrEgress, ErrUnsuitable, ErrReadOnlyRefused} {
		if !strings.Contains(page, "`"+string(k)+"`") {
			t.Errorf("the page does not describe the error kind %s", k)
		}
	}
	if strings.Contains(page, "__") {
		t.Error("the page has an unfilled placeholder")
	}
}
