//go:build connectors

package mongodb

import (
	"context"
	"strings"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/ctlplne/datactl/internal/connector"
)

func TestCheckPassesForTheDocumentedLeastPrivilegeAccount(t *testing.T) {
	e := newEnv(t)
	app := e.db("app")
	e.insert(app, "customers", bson.D{{Key: "x", Value: 1}})
	user, pw := e.scanUser()
	s := open(t, e.settings(user, "databases", app), pw)
	rep, err := s.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Reachable || len(rep.Missing) != 0 || len(rep.Excess) != 0 {
		t.Errorf("missing %v excess %v", rep.Missing, rep.Excess)
	}
	if !strings.Contains(rep.Identity, user) || !strings.HasPrefix(rep.Product, "MongoDB 8.") || rep.Properties["topology"] != "standalone" || rep.Properties["access_control"] != "enforced" {
		t.Errorf("report = %+v", rep)
	}
	if !strings.Contains(rep.ReadProof, "find on "+app+".customers") || !strings.Contains(rep.ReadProof, "discarded") {
		t.Errorf("read proof = %q", rep.ReadProof)
	}
	if len(rep.Warnings) == 0 || !strings.Contains(strings.Join(rep.Warnings, " "), "tls_mode=disable") {
		t.Errorf("a disabled TLS mode must be a warning: %v", rep.Warnings)
	}
	if rep.Properties["estimate"] == "" || rep.Properties["load"] == "" {
		t.Errorf("properties = %v", rep.Properties)
	}
}

func TestCheckReportsEveryRightBeyondReading(t *testing.T) {
	e := newEnv(t)
	app := e.db("app")
	e.insert(app, "customers", bson.D{{Key: "x", Value: 1}})
	user, pw := e.user("admin", e.prefix+"_admin", bson.A{bson.D{{Key: "role", Value: "readWriteAnyDatabase"}, {Key: "db", Value: "admin"}}, bson.D{{Key: "role", Value: "userAdminAnyDatabase"}, {Key: "db", Value: "admin"}}})
	s := open(t, e.settings(user, "databases", app), pw)
	rep, err := s.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(rep.Excess, "\n")
	for _, want := range []string{"insert", "remove", "update", "createUser", "dropCollection"} {
		if !strings.Contains(all, want) {
			t.Errorf("the excess list misses %s:\n%s", want, all)
		}
	}
	root := open(t, e.settings(e.srv.User, "databases", app), e.srv.Password)
	rep, err = root.Check(context.Background())
	if err != nil || !strings.Contains(strings.Join(rep.Excess, " "), "anyAction") && !strings.Contains(strings.Join(rep.Excess, " "), "insert") {
		t.Errorf("root excess = %v err %v", rep.Excess, err)
	}
}

// Every statement that Check prints for a missing right is run and the right
// is then there.
func TestEveryMissingRightComesWithAStatementThatGrantsIt(t *testing.T) {
	e := newEnv(t)
	app := e.db("app")
	e.insert(app, "customers", bson.D{{Key: "x", Value: 1}})
	// The statements name the role of the operator page; the test owns that name for its duration.
	e.run("admin", bson.D{{Key: "createRole", Value: roleName}, {Key: "roles", Value: bson.A{}}, {Key: "privileges", Value: bson.A{}}})
	e.roles = append(e.roles, [2]string{"admin", roleName})
	user, pw := e.user("admin", e.prefix+"_bare", bson.A{bson.D{{Key: "role", Value: roleName}, {Key: "db", Value: "admin"}}})
	set := e.settings(user, "databases", "*")
	s := open(t, set, pw)
	rep, err := s.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Missing) < 5 || !strings.HasPrefix(rep.ReadProof, "none") {
		t.Fatalf("missing %v proof %q", rep.Missing, rep.ReadProof)
	}
	ran := 0
	for _, line := range append(append([]string{}, rep.Missing...), rep.Warnings...) {
		i := strings.Index(line, "run db.getSiblingDB")
		if i < 0 {
			continue
		}
		stmt := strings.TrimPrefix(line[i:], "run ")
		if _, err := e.srv.Exec(context.Background(), "mongosh", "--quiet", "-u", e.srv.User, "-p", e.srv.Password, "--authenticationDatabase", "admin", "--eval", stmt); err != nil {
			t.Fatalf("the statement %q failed: %v", stmt, err)
		}
		ran++
	}
	if ran < 5 {
		t.Fatalf("only %d statements were found in %v", ran, rep.Missing)
	}
	s2 := open(t, set, pw)
	rep, err = s2.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Missing) != 0 || strings.HasPrefix(rep.ReadProof, "none") {
		t.Errorf("after the grants: missing %v proof %q", rep.Missing, rep.ReadProof)
	}
	for _, w := range rep.Warnings {
		if strings.Contains(w, "serverStatus") {
			t.Errorf("serverStatus is still missing: %s", w)
		}
	}
	var _ connector.CheckReport
}
