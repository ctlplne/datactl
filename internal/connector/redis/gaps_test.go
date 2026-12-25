//go:build connectors

package redis

import (
	"context"
	"slices"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

// Without ACL DRYRUN nobody's rights on the keys are known. Each database is
// then a gap, so that it says so, while users that were removed still end.
func TestDatabasesWhoseRightsCannotBeEvaluatedAreGaps(t *testing.T) {
	e := newEnv(t)
	e.r.must("SET", "k", "v")
	user, pw := e.scanUser()
	e.r.must("ACL", "SETUSER", user, "-acl|dryrun")
	s := open(t, KindValkey, e.settings(user), pw)
	var gaps []string
	users := 0
	err := s.(connector.AccessReader).ReadAccess(context.Background(), connector.Scope{}, func(a connector.AccessFact) error {
		if a.Gap != nil {
			gaps = append(gaps, a.Gap.Object)
		}
		if a.Principal != nil {
			users++
		}
		return nil
	})
	if err != nil || users == 0 {
		t.Fatalf("%v, %d users", err, users)
	}
	if !slices.Equal(gaps, []string{dbID(0)}) {
		t.Errorf("gaps %q", gaps)
	}
}
