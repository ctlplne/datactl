package mongodb

import (
	"os"
	"strings"
	"testing"
)

// The operator page lists the grants, the settings and the error kinds. They
// are checked against the code so that the page cannot drift from it.
func TestTheOperatorPageListsTheExactGrantsAndSettings(t *testing.T) {
	b, err := os.ReadFile("../../../docs/operators/sources/mongodb.md")
	if err != nil {
		t.Fatal(err)
	}
	page := string(b)
	for _, p := range descriptor.Permissions {
		if !strings.Contains(page, p.Grant) {
			t.Errorf("the page does not list the grant of %s: %s", p.Operation, p.Grant)
		}
		if !strings.Contains(page, p.Revoke) && p.Operation == "account" {
			t.Errorf("the page does not list how to remove %s", p.Operation)
		}
	}
	for _, s := range descriptor.Settings {
		if !strings.Contains(page, "`"+s.Key+"`") {
			t.Errorf("the page does not describe the setting %s", s.Key)
		}
	}
	for _, k := range []ErrorKind{ErrAuth, ErrUnreachable, ErrTLS, ErrReplicaSet, ErrNoMember, ErrPermission, ErrConnectionLost, ErrFailover, ErrQueryKilled, ErrTimeout, ErrNotFound, ErrEgress, ErrThrottled, ErrSeedList, ErrResponseTooBig, ErrServer} {
		if !strings.Contains(page, "`"+string(k)+"`") {
			t.Errorf("the page does not describe the error kind %s", k)
		}
	}
	for name := range readCommands {
		if readCommands[name] && !strings.Contains(page, "`"+name+"`") {
			t.Errorf("the page does not list the read command %s", name)
		}
	}
	for st := range readStages {
		if !strings.Contains(page, "`"+st+"`") {
			t.Errorf("the page does not list the aggregation stage %s", st)
		}
	}
	if strings.Contains(page, "__") {
		t.Error("the page has an unfilled placeholder")
	}
}
