package ldap

import (
	"strconv"
	"strings"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/ctlplne/datactl/internal/connector"
)

func entryOf(attrs ...srvAttr) *goldap.Entry {
	e := &goldap.Entry{DN: "cn=x,dc=example,dc=org"}
	for _, a := range attrs {
		ea := &goldap.EntryAttribute{Name: a.name}
		for _, v := range a.vals {
			ea.Values = append(ea.Values, string(v))
			ea.ByteValues = append(ea.ByteValues, v)
		}
		e.Attributes = append(e.Attributes, ea)
	}
	return e
}

func TestAccountStates(t *testing.T) {
	s := &session{st: settings{idAttr: "objectGUID", loginAttr: "sAMAccountName"}}
	future := strconv.FormatInt((testNow.Add(24*time.Hour).Unix()+filetimeEpochDelta)*10_000_000, 10)
	past := strconv.FormatInt((testNow.Add(-24*time.Hour).Unix()+filetimeEpochDelta)*10_000_000, 10)
	cases := []struct {
		name    string
		attrs   []srvAttr
		state   string
		enabled string // true, false or unknown
		expires string
		extra   map[string]string
	}{
		{"enabled, never expires as zero", []srvAttr{attr("userAccountControl", "512"), attr("accountExpires", "0")}, "enabled", "true", "never", nil},
		{"never expires as max", []srvAttr{attr("userAccountControl", "512"), attr("accountExpires", "9223372036854775807")}, "enabled", "true", "never", nil},
		{"absent accountExpires", []srvAttr{attr("userAccountControl", "512")}, "enabled", "true", "never", nil},
		{"expires tomorrow", []srvAttr{attr("userAccountControl", "512"), attr("accountExpires", future)}, "enabled", "true", "", nil},
		{"expired yesterday", []srvAttr{attr("userAccountControl", "512"), attr("accountExpires", past)}, "expired", "false", "", nil},
		{"negative expiry is not a date", []srvAttr{attr("userAccountControl", "512"), attr("accountExpires", "-5")}, "enabled", "true", "unknown", nil},
		{"disabled wins over expired", []srvAttr{attr("userAccountControl", "514"), attr("accountExpires", past)}, "disabled", "false", "", nil},
		{"locked by the computed attribute", []srvAttr{attr("userAccountControl", "512"), attr("msDS-User-Account-Control-Computed", "16")}, "locked", "true", "never", map[string]string{"locked": "true"}},
		{"lapsed lockout is not locked", []srvAttr{attr("userAccountControl", "512"), attr("msDS-User-Account-Control-Computed", "0"), attr("lockoutTime", past)}, "enabled", "true", "never", nil},
		{"lockoutTime alone is a hint", []srvAttr{attr("userAccountControl", "512"), attr("lockoutTime", past)}, "locked", "true", "never", map[string]string{"locked": "true"}},
		{"password expired", []srvAttr{attr("userAccountControl", "512"), attr("msDS-User-Account-Control-Computed", "8388608")}, "enabled", "true", "never", map[string]string{"password_expired": "true"}},
		{"pwdLastSet zero", []srvAttr{attr("userAccountControl", "512"), attr("pwdLastSet", "0")}, "enabled", "true", "never", map[string]string{"password_last_set": "must_change_at_next_logon"}},
		{"password never expires flag", []srvAttr{attr("userAccountControl", "66048")}, "enabled", "true", "never", map[string]string{"password_never_expires": "true"}},
		{"389 account inactivated", []srvAttr{attr("nsAccountLock", "true")}, "disabled", "false", "", nil},
		{"389 account not inactivated", []srvAttr{attr("nsAccountLock", "false")}, "enabled", "true", "", nil},
		{"ppolicy permanent lock", []srvAttr{attr("pwdAccountLockedTime", "000001010000Z")}, "locked", "true", "", nil},
		{"ppolicy end time", []srvAttr{attr("pwdEndTime", "20200101000000Z")}, "expired", "false", "", nil},
		{"shadow expired", []srvAttr{attr("shadowExpire", "100")}, "expired", "false", "", nil},
		{"shadow never", []srvAttr{attr("shadowExpire", "-1")}, "enabled", "unknown", "", nil},
		{"no state attributes at all", nil, "enabled", "unknown", "", nil},
		{"last logon carries its accuracy", []srvAttr{attr("userAccountControl", "512"), attr("lastLogonTimestamp", past)}, "enabled", "true", "never", map[string]string{"last_logon_accuracy": "lastLogonTimestamp is replicated lazily and can lag the real logon by 14 days or more"}},
	}
	for _, c := range cases {
		v := newView(entryOf(c.attrs...))
		var uac uint64
		var hasUAC bool
		if u := v.str("userAccountControl"); u != "" {
			uac, hasUAC = parseUint(u)
		}
		got := s.state(v, uac, hasUAC, testNow)
		if got.state != c.state {
			t.Errorf("%s: state %q, want %q", c.name, got.state, c.state)
		}
		en := "unknown"
		if got.enabled != nil {
			en = strconv.FormatBool(*got.enabled)
		}
		if en != c.enabled {
			t.Errorf("%s: enabled %s, want %s", c.name, en, c.enabled)
		}
		if c.expires != "" && got.attrs["account_expires"] != c.expires {
			t.Errorf("%s: account_expires %q, want %q", c.name, got.attrs["account_expires"], c.expires)
		}
		for k, want := range c.extra {
			if got.attrs[k] != want {
				t.Errorf("%s: %s = %q, want %q", c.name, k, got.attrs[k], want)
			}
		}
	}
}

func TestIdentityKinds(t *testing.T) {
	s := &session{st: settings{idAttr: "entryUUID", loginAttr: "uid"}}
	cases := []struct {
		name    string
		attrs   []srvAttr
		kind    string
		class   string
		conf    string
		basisIn string
	}{
		{"person", []srvAttr{attr("objectClass", "inetOrgPerson")}, "user", "human", "likely", "inetorgperson"},
		{"AD user", []srvAttr{attr("objectClass", "top", "person", "organizationalPerson", "user")}, "user", "human", "likely", "objectClass=user"},
		{"computer", []srvAttr{attr("objectClass", "user", "computer"), attr("userAccountControl", "4096")}, "service", "machine", "certain", "WORKSTATION_TRUST_ACCOUNT"},
		{"domain controller", []srvAttr{attr("objectClass", "user", "computer"), attr("userAccountControl", "532480")}, "service", "machine", "certain", "SERVER_TRUST_ACCOUNT"},
		{"trust account without class", []srvAttr{attr("objectClass", "user"), attr("userAccountControl", "2048")}, "service", "machine", "certain", "INTERDOMAIN_TRUST_ACCOUNT"},
		{"gMSA", []srvAttr{attr("objectClass", "user", "computer", "msDS-GroupManagedServiceAccount")}, "service", "service", "certain", "msDS-GroupManagedServiceAccount"},
		{"MSA", []srvAttr{attr("objectClass", "user", "computer", "msDS-ManagedServiceAccount")}, "service", "service", "certain", "msDS-ManagedServiceAccount"},
		{"user with SPN", []srvAttr{attr("objectClass", "user"), attr("servicePrincipalName", "HTTP/x")}, "service", "service", "likely", "servicePrincipalName"},
		{"bind object", []srvAttr{attr("objectClass", "organizationalRole", "simpleSecurityObject")}, "service", "service", "likely", "simplesecurityobject"},
		{"system account", []srvAttr{attr("objectClass", "account", "posixAccount"), attr("uidNumber", "5")}, "service", "machine", "likely", "uidNumber below 1000"},
		{"posix account only", []srvAttr{attr("objectClass", "posixAccount"), attr("uidNumber", "2000")}, "user", "human", "weak", "no person object class"},
		{"unknown shape", []srvAttr{attr("objectClass", "extensibleObject")}, "user", "human", "weak", "no object class identifies a person"},
	}
	for _, c := range cases {
		v := newView(entryOf(c.attrs...))
		var uac uint64
		var hasUAC bool
		if u := v.str("userAccountControl"); u != "" {
			uac, hasUAC = parseUint(u)
		}
		id := s.classify(v, uac, hasUAC)
		if id.kind != c.kind || id.class != c.class || id.confidence != c.conf || !strings.Contains(strings.Join(id.basis, "; "), c.basisIn) {
			t.Errorf("%s: %+v, want kind %s class %s confidence %s basis containing %q", c.name, id, c.kind, c.class, c.conf, c.basisIn)
		}
	}
}

func TestStableIdentifiers(t *testing.T) {
	g := "6f9619ff-8b86-d011-b42d-00c04fc964ff"
	ad := &session{st: settings{idAttr: "objectGUID"}}
	e := entryOf(battr("objectGUID", mkGUID(t, g)), attr("entryUUID", "ffffffff-0000-4000-8000-000000000000"))
	if id, basis := ad.idOf(newView(e)); id != "guid:"+g || basis != "objectGUID" {
		t.Errorf("AD id = %s (%s)", id, basis)
	}
	ol := &session{st: settings{idAttr: "entryUUID"}}
	if id, _ := ol.idOf(newView(entryOf(attr("entryUUID", "A7B1C2D3-0000-4000-8000-0123456789AB")))); id != "uuid:a7b1c2d3-0000-4000-8000-0123456789ab" {
		t.Errorf("OpenLDAP id = %s", id)
	}
	ds := &session{st: settings{idAttr: "nsUniqueId"}}
	if id, _ := ds.idOf(newView(entryOf(attr("nsUniqueId", "11111111-22222222-33333333-44444444")))); id != "uuid:11111111-22222222-33333333-44444444" {
		t.Errorf("389 id = %s", id)
	}
	// A malformed GUID falls back to the DN and the fallback is explicit.
	if id, basis := ad.idOf(newView(entryOf(battr("objectGUID", []byte{1, 2, 3})))); !strings.HasPrefix(id, "dn:") || basis != "dn" {
		t.Errorf("fallback id = %s (%s)", id, basis)
	}
	// IDs do not depend on the DN, so a rename does not change them.
	e2 := entryOf(battr("objectGUID", mkGUID(t, g)))
	e2.DN = "cn=renamed,ou=elsewhere,dc=example,dc=org"
	if id, _ := ad.idOf(newView(e2)); id != "guid:"+g {
		t.Errorf("rename changed the id: %s", id)
	}
}

func TestRegisterBothKinds(t *testing.T) {
	Register()
	for _, kind := range []string{KindLDAP, KindAD} {
		c, ok := connector.Lookup(kind)
		if !ok {
			t.Fatalf("%s is not registered", kind)
		}
		d := c.Descriptor()
		if d.Family != "identity" || d.Kind != kind || !d.Supports("permissions") || d.Supports("sample") {
			t.Errorf("descriptor %+v", d)
		}
		var secret bool
		for _, s := range d.Settings {
			if s.Key == "password" && s.Secret {
				secret = true
			}
		}
		if !secret {
			t.Errorf("%s: the password must be a secret setting", kind)
		}
	}
}
