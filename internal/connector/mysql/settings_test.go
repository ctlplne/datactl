package mysql

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

func cfg(settings map[string]string) connector.Config {
	return connector.Config{SourceID: "src_t", Settings: settings, Net: netx.NewPolicy()}
}

func valid() map[string]string {
	return map[string]string{"hosts": "db1.example:3307, db2.example", "databases": "appdb,billing", "user": "scan"}
}

func TestBothKindsAreRegisterableAndDescribed(t *testing.T) {
	for _, kind := range []string{KindMySQL, KindMariaDB} {
		c := New(kind)
		d := c.Descriptor()
		if d.Kind != kind || d.Family != "relational" || d.Summary == "" {
			t.Errorf("%s: descriptor %+v", kind, d)
		}
		secrets := 0
		for _, s := range d.Settings {
			if s.Secret {
				secrets++
				if s.Key != "password" {
					t.Errorf("%s: unexpected secret setting %s", kind, s.Key)
				}
			}
		}
		if secrets != 1 {
			t.Errorf("%s: %d secret settings", kind, secrets)
		}
		for _, op := range []string{"discover", "sample", "full_read", "permissions"} {
			if !d.Supports(op) {
				t.Errorf("%s does not claim %s", kind, op)
			}
		}
		for _, op := range []string{"activity", "labels", "delta"} {
			if d.Supports(op) {
				t.Errorf("%s claims %s without implementing it", kind, op)
			}
		}
		if _, ok := c.(connector.Session); ok {
			t.Error("a connector is not a session")
		}
	}
	if New(KindMySQL).Descriptor().Title == New(KindMariaDB).Descriptor().Title {
		t.Error("the two descriptors share a title")
	}
	defer func() {
		if recover() == nil {
			t.Error("an unknown kind must panic: it is a build mistake")
		}
	}()
	New("oracle")
}

func TestEndpointsAreExactlyTheConfiguredHosts(t *testing.T) {
	rules, err := New(KindMySQL).Endpoints(cfg(valid()))
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 2 || rules[0].Host != "db1.example" || rules[0].Port != 3307 || rules[1].Host != "db2.example" || rules[1].Port != 3306 {
		t.Fatalf("rules %+v", rules)
	}
	m := valid()
	m["hosts"] = "[::1]:3310, 10.0.0.5, 10.0.0.5"
	rules, err = New(KindMariaDB).Endpoints(cfg(m))
	if err != nil || len(rules) != 2 || rules[0].Host != "::1" || rules[0].Port != 3310 {
		t.Fatalf("ipv6 and duplicates: %+v %v", rules, err)
	}
}

func TestSettingsAreValidated(t *testing.T) {
	cases := []struct {
		name string
		edit func(m map[string]string)
		want string
	}{
		{"no hosts", func(m map[string]string) { delete(m, "hosts") }, "hosts is required"},
		{"unix socket", func(m map[string]string) { m["hosts"] = "/var/run/mysqld/mysqld.sock" }, "unix socket"},
		{"bad port", func(m map[string]string) { m["hosts"] = "db:99999" }, "invalid port"},
		{"default port", func(m map[string]string) { m["port"] = "abc" }, "not a valid port"},
		{"userinfo in host", func(m map[string]string) { m["hosts"] = "root:pw@db" }, "not allowed"},
		{"too many hosts", func(m map[string]string) { m["hosts"] = "a,b,c,d,e,f,g,h,i" }, "at most 8"},
		{"no databases", func(m map[string]string) { delete(m, "databases") }, "databases is required"},
		{"system schema", func(m map[string]string) { m["databases"] = "appdb, mysql" }, "system schema"},
		{"performance schema", func(m map[string]string) { m["databases"] = "Performance_Schema" }, "system schema"},
		{"no user", func(m map[string]string) { delete(m, "user") }, "user is required"},
		{"tls mode", func(m map[string]string) { m["tls_mode"] = "prefer" }, "tls_mode"},
		{"cert without key", func(m map[string]string) { m["tls_cert"] = "/c.pem" }, "set together"},
		{"ca with disable", func(m map[string]string) { m["tls_mode"] = "disable"; m["tls_ca"] = "/ca.pem" }, "no effect"},
		{"statistics", func(m map[string]string) { m["statistics"] = "live" }, "statistics"},
		{"replica preference", func(m map[string]string) { m["replica_preference"] = "always" }, "replica_preference"},
	}
	for _, c := range cases {
		m := valid()
		c.edit(m)
		_, err := New(KindMySQL).Endpoints(cfg(m))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want text %q", c.name, err, c.want)
		}
	}
	m := valid()
	m["databases"] = "*"
	st, err := parseSettings(mysqlDescriptor, cfg(m))
	if err != nil || !st.all || st.tlsMode != tlsVerifyFull || st.prefer != prefAny || st.cached {
		t.Fatalf("defaults: %+v %v", st, err)
	}
}

func TestWeakerTLSModesAreWarnedAboutAndTheDefaultIsNot(t *testing.T) {
	m := valid()
	st, _ := parseSettings(mysqlDescriptor, cfg(m))
	if st.tlsWarning() != "" {
		t.Error("verify-full must not warn")
	}
	for _, mode := range []string{"verify-ca", "require", "disable"} {
		m["tls_mode"] = mode
		st, err := parseSettings(mysqlDescriptor, cfg(m))
		if err != nil || !strings.Contains(st.tlsWarning(), mode) {
			t.Errorf("%s: %v %q", mode, err, st.tlsWarning())
		}
	}
}

func TestOpenNeedsAPolicyAndDoesNotConnect(t *testing.T) {
	c := cfg(valid())
	c.Net = nil
	if _, err := New(KindMySQL).Open(context.Background(), c); err == nil {
		t.Error("Open without an egress policy must fail")
	}
	c = cfg(valid())
	c.Secrets = func(context.Context, string) (string, error) { return "", errors.New("vault says: pw=hunter2") }
	_, err := New(KindMySQL).Open(context.Background(), c)
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("a secret failure must not repeat the provider's text: %v", err)
	}
	// Opening with valid settings reaches nothing: the policy would refuse every dial.
	var attempts int
	c = cfg(valid())
	c.Net.Observe(func(netx.Attempt) { attempts++ })
	s, err := New(KindMySQL).Open(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	if attempts != 0 {
		t.Errorf("Open made %d connection attempts", attempts)
	}
}
