package leaving

import (
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/files"
	"github.com/ctlplne/datactl/internal/connector/ldap"
	"github.com/ctlplne/datactl/internal/connector/mongodb"
	"github.com/ctlplne/datactl/internal/connector/mysql"
	"github.com/ctlplne/datactl/internal/connector/postgres"
	"github.com/ctlplne/datactl/internal/connector/redis"
	"github.com/ctlplne/datactl/internal/connector/s3"
)

// TestStepsNameWhatWasSetUp checks the statements for every kind of source with
// names that need quoting. The connector tests run them against real servers.
func TestStepsNameWhatWasSetUp(t *testing.T) {
	for _, c := range []struct {
		name     string
		c        connector.Connector
		settings map[string]string
		identity string
		want     []string // in this order
		not      []string
	}{
		{"PostgreSQL that only reads", postgres.New(), map[string]string{"database": "appdb", "user": `da"ta`}, "", []string{`DROP OWNED BY "da""ta";`, `DROP ROLE "da""ta";`}, []string{"datactl_change"}},
		{"PostgreSQL with changes", postgres.New(), map[string]string{"database": "*", "user": "datactl_scan", "change_user": "fixer"}, "",
			[]string{"each database", "DROP SCHEMA IF EXISTS datactl_change CASCADE;", `DROP ROLE "fixer";`, `DROP OWNED BY "datactl_scan";`, `DROP ROLE "datactl_scan";`}, nil},
		{"MySQL after a check", mysql.New(mysql.KindMySQL), map[string]string{"user": "datactl_scan"}, "datactl_scan@10.0.%, active roles `r`@`%`", []string{"DROP USER 'datactl_scan'@'10.0.%';"}, []string{"<host>"}},
		{"MySQL that was never checked", mysql.New(mysql.KindMySQL), map[string]string{"user": "o'neil"}, "", []string{"WHERE User = 'o''neil'", "-- DROP USER 'o''neil'@'<host>'"}, nil},
		{"MySQL that answered with another account", mysql.New(mysql.KindMariaDB), map[string]string{"user": "datactl_scan"}, "root@localhost", []string{"WHERE User = 'datactl_scan'"}, []string{"root"}},
		{"a key of AWS", s3.New(), map[string]string{"credential_mode": "static", "access_key_id": "AKEXAMPLE"}, "arn:aws:iam::000000000000:user/ops/datactl", []string{"AKEXAMPLE", "--user-name 'datactl' --access-key-id 'AKEXAMPLE'", "aws iam delete-user --user-name 'datactl'"}, nil},
		{"a role of AWS", s3.New(), map[string]string{"credential_mode": "assume_role", "role_arn": "arn:aws:iam::000000000000:role/datactl"}, "", []string{"the role arn:aws:iam::000000000000:role/datactl"}, []string{"access key"}},
		{"MinIO", s3.New(), map[string]string{"credential_mode": "static", "access_key_id": "scanner", "flavor": "minio", "endpoint": "https://minio.example", "admin_access_key_id": "boss"}, "", []string{"mc admin user remove ALIAS 'scanner'", "mc admin user remove ALIAS 'boss'"}, []string{"aws iam"}},
		{"OpenLDAP", ldap.New(ldap.KindLDAP), map[string]string{"bind_dn": "cn=o'neil,dc=example,dc=org"}, "", []string{`ldapdelete`, `'cn=o'\''neil,dc=example,dc=org'`}, nil},
		{"a directory without an account", ldap.New(ldap.KindLDAP), map[string]string{}, "", nil, []string{"ldapdelete"}},
		{"MongoDB", mongodb.New(), map[string]string{"user": "datactl_scan"}, "", []string{`db.getSiblingDB("admin").dropUser("datactl_scan")`, `dropRole("datactlScan")`}, nil},
		{"Redis", redis.New(redis.KindRedis), map[string]string{"user": "datactl_scan"}, "", []string{"ACL DELUSER datactl_scan"}, nil},
		{"Redis with the common account", redis.New(redis.KindRedis), map[string]string{"user": "default"}, "", nil, []string{"DELUSER"}},
		{"folders", files.New(), map[string]string{"roots": "/srv/a b\n/srv/c"}, "", []string{"setfacl -R -x u:datactl '/srv/a b'", "setfacl -R -x u:datactl '/srv/c'"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := &Report{MadeAt: time.Unix(0, 0), Sources: []SourceSteps{{Name: "Orders", Kind: c.c.Descriptor().Kind, Steps: c.c.(connector.Leaver).Leaving(connector.Config{Settings: c.settings}, c.identity)}}}
			text := r.Text()
			at := 0
			for _, w := range c.want {
				i := strings.Index(text[at:], w)
				if i < 0 {
					t.Fatalf("%q is missing or comes too early:\n%s", w, text)
				}
				at += i
			}
			for _, n := range c.not {
				if strings.Contains(text, n) {
					t.Errorf("%q should not be there:\n%s", n, text)
				}
			}
		})
	}
}

func TestReportText(t *testing.T) {
	at := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	r := &Report{MadeAt: at,
		Unfinished: []Unfinished{{Type: "change", ID: "chg_1", Title: "Take support out of finance", State: "paused"}},
		InForce: []InForce{
			{Change: "chg_2", Source: "Orders", What: "Membership of support in finance", Undo: `GRANT "finance" TO "support" GRANTED BY "lab"`, At: &at},
			{Change: "chg_3", Source: "Orders", What: "Membership of temp in finance", Expired: true},
		},
		Routes:    []RouteEnd{{Name: "order-tools", Kind: "mcp", Path: "/mcp/order-tools", Upstream: "http://tools.example/mcp", Credential: "env:TOOLS", Agents: []string{"Support assistant"}, Enforced: true}},
		Connected: []Connected{{Type: "channel", Name: "Pager", Where: "events.example:443", What: "Delete the integration."}},
		Keep:      []string{"This export."}}
	got := r.Text()
	at0 := -1
	for _, w := range []string{"1. Finish what is under way", "chg_1 (paused)", "2. Point applications", "clients use /mcp/order-tools of the gateway now. Afterwards: http://tools.example/mcp", "need one of their own", "nothing checks what is sent there",
		"3. Decide about permissions", `GRANT "finance" TO "support" GRANTED BY "lab"`, "Do not give it back", "4. Remove the accounts", "No source is connected", "5. End the connections", `channel "Pager", events.example:443`, "6. Stop datactl", "7. Keep for later"} {
		i := strings.Index(got, w)
		if i <= at0 {
			t.Fatalf("%q is missing or in the wrong place:\n%s", w, got)
		}
		at0 = i
	}
}
