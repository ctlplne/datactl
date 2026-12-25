//go:build connectors

package mongodb

import (
	"os/exec"
	"strings"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/ctlplne/datactl/internal/connector"
)

// TestNothingOfDatactlRemains runs the printed statements word for word in the
// shell of the server and looks for the account and its role.
func TestNothingOfDatactlRemains(t *testing.T) {
	e := newEnv(t)
	if e.srv.Container == "" {
		t.Fatal("this test needs the shell inside the container of the server")
	}
	e.run("admin", bson.D{{Key: "createRole", Value: "datactlScan"}, {Key: "privileges", Value: bson.A{}}, {Key: "roles", Value: bson.A{}}})
	e.roles = append(e.roles, [2]string{"admin", "datactlScan"})
	user, _ := e.user("admin", e.prefix+`_o'ne"il`, bson.A{"datactlScan"})
	steps := New().(connector.Leaver).Leaving(connector.Config{Settings: e.settings(user)}, "")
	if len(steps) != 1 {
		t.Fatalf("%+v", steps)
	}
	out, err := exec.Command("docker", "exec", e.srv.Container, "mongosh", "--quiet", "-u", e.srv.User, "-p", e.srv.Password, "--authenticationDatabase", "admin", "--eval", steps[0].Script).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if raw := e.run("admin", bson.D{{Key: "usersInfo", Value: bson.D{{Key: "user", Value: user}, {Key: "db", Value: "admin"}}}}); !strings.Contains(raw.String(), `"users": []`) {
		t.Errorf("the account remains: %s", raw)
	}
	if raw := e.run("admin", bson.D{{Key: "rolesInfo", Value: bson.D{{Key: "role", Value: "datactlScan"}, {Key: "db", Value: "admin"}}}}); !strings.Contains(raw.String(), `"roles": []`) {
		t.Errorf("the role remains: %s", raw)
	}
}
