//go:build connectors

package mysql

import (
	"context"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

// TestNothingOfDatactlRemains runs the printed statement word for word and
// looks for anything that still names the account.
func TestNothingOfDatactlRemains(t *testing.T) {
	eachFamily(t, func(t *testing.T, e *env) {
		db := e.db("shop")
		e.exec("CREATE TABLE " + db + ".orders (id int PRIMARY KEY)")
		user, password := e.scanUser(db)
		e.grantAccessReads(user)
		s := e.open(user, password)
		rep, err := s.Check(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		_ = s.Close()
		steps := New(e.kind()).(connector.Leaver).Leaving(connector.Config{Settings: e.settings(user)}, rep.Identity)
		if len(steps) != 1 {
			t.Fatalf("%+v", steps)
		}
		if err := e.tryExec(steps[0].Script); err != nil {
			t.Fatalf("%s: %v", steps[0].Script, err)
		}
		for _, table := range []string{"user", "db", "tables_priv", "columns_priv", "procs_priv"} {
			if n := e.query1("SELECT COUNT(*) FROM mysql." + table + " WHERE User = '" + user + "'"); n != "0" {
				t.Errorf("mysql.%s still has %s rows for the account", table, n)
			}
		}
	})
}
