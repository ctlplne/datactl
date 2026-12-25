package ldap

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/netx"
)

func TestBindFailuresAreTypedAndSafe(t *testing.T) {
	cases := []struct {
		name string
		code int
		diag string
		want Kind
	}{
		{"wrong password", 49, "80090308: LdapErr: DSID-0C090569, comment: AcceptSecurityContext error, data 52e, v4563", KindBadCredentials},
		{"locked", 49, "80090308: LdapErr: DSID-0C090569, comment: AcceptSecurityContext error, data 775, v4563", KindAccountLocked},
		{"disabled", 49, "... data 533, v4563", KindAccountDisabled},
		{"account expired", 49, "... data 701, v4563", KindAccountExpired},
		{"password expired", 49, "... data 532, v4563", KindPasswordExpired},
		{"must change", 49, "... data 773, v4563", KindPasswordExpired},
		{"389 inactivated", 49, "Account inactivated. Contact system administrator.", KindAccountLocked},
		{"plain", 49, "", KindBadCredentials},
		{"strong auth", 8, "confidentiality required", KindSecurityRequired},
		{"unwilling", 53, "unwilling to perform", KindUnwilling},
		{"unavailable", 52, "shutting down", KindUnavailable},
	}
	for _, c := range cases {
		srv := newFakeServer(t)
		srv.bind = func(string, string) (int, string, []byte) { return c.code, c.diag + " secret-dn-cn=hidden,dc=x", nil }
		_, err := openAgainst(t, KindAD, nil, srv)
		if KindOf(err) != c.want {
			t.Errorf("%s: kind = %q (%v), want %q", c.name, KindOf(err), err, c.want)
			continue
		}
		msg := err.Error()
		if strings.Contains(msg, testPassword) || strings.Contains(msg, "secret-dn") || strings.Contains(msg, "hidden") {
			t.Errorf("%s: the error repeats the server's text or the password: %q", c.name, msg)
		}
		denied := errors.Is(err, connector.ErrDenied)
		wantDenied := c.want != KindUnwilling && c.want != KindUnavailable && c.want != KindSecurityRequired
		if denied != wantDenied {
			t.Errorf("%s: errors.Is(ErrDenied) = %v", c.name, denied)
		}
	}
}

func TestBadCredentialsAreNotRetriedOnOtherServers(t *testing.T) {
	var tries atomic.Int32
	mk := func() *fakeServer {
		s := newFakeServer(t)
		s.bind = func(string, string) (int, string, []byte) { tries.Add(1); return 49, "data 52e", nil }
		return s
	}
	_, err := openAgainst(t, KindAD, nil, mk(), mk(), mk())
	if KindOf(err) != KindBadCredentials || tries.Load() != 1 {
		t.Fatalf("kind %q after %d bind attempts; a refused password must not be tried on every server (lockout)", KindOf(err), tries.Load())
	}
}

func TestFirstServerDownFallsOver(t *testing.T) {
	good := newFakeServer(t)
	d, _ := adFixture(t)
	good.search = d.handler
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := dead.Addr().String()
	dead.Close()
	s := &fakeServer{t: t, ln: nil}
	_ = s
	goodAddr := good.start()
	c := New(KindAD).(driver)
	cfg := cfgFor(t, KindAD, []string{deadAddr, goodAddr}, nil)
	sess, err := c.open(context.Background(), cfg, &hooks{backoff: func(int) int { return 0 }, now: func() time.Time { return testNow }})
	if err != nil {
		t.Fatalf("the second server should have answered: %v", err)
	}
	defer sess.Close()
	if sess.server.String() != goodAddr {
		t.Errorf("connected to %s", sess.server)
	}
}

func TestEgressPolicyRefusesUnlistedServer(t *testing.T) {
	srv := newFakeServer(t)
	addr := srv.start()
	c := New(KindLDAP).(driver)
	cfg := cfgFor(t, KindLDAP, []string{addr}, nil)
	cfg.Net = netx.NewPolicy() // nothing allowed
	var attempts []netx.Attempt
	cfg.Net.Observe(func(a netx.Attempt) { attempts = append(attempts, a) })
	_, err := c.Open(context.Background(), cfg)
	if KindOf(err) != KindEgress || !errors.Is(err, netx.ErrNotAllowed) {
		t.Fatalf("err = %v", err)
	}
	if len(attempts) != 1 || attempts[0].Allowed {
		t.Errorf("the refused attempt must be reported: %+v", attempts)
	}
	if len(srv.seen()) != 0 {
		t.Errorf("the server saw %v", srv.seen())
	}
}

func TestReferralsAreReportedAndOnlyConfiguredTargetsFollowed(t *testing.T) {
	other := newFakeServer(t)
	otherAddr := other.start()
	foreign := newFakeServer(t) // never configured: must see nothing
	foreignAddr := foreign.start()
	main := newFakeServer(t)
	d, _ := adFixture(t)
	main.search = func(r srvSearch) srvReply {
		rep := d.handler(r)
		if strings.Contains(r.filter, "foreignSecurityPrincipal") {
			rep.refs = []string{"ldap://" + foreignAddr + "/DC=ForestDnsZones,DC=corp,DC=example,DC=org", "ldap://" + foreignAddr + "/DC=child," + adBase}
		}
		if r.filter == "(objectClass=group)" && r.hasPaging && len(r.cookie) == 0 {
			rep.refs = []string{"ldap://" + otherAddr + "/OU=Branch," + adBase}
		}
		return rep
	}
	other.search = func(r srvSearch) srvReply {
		if r.base != "OU=Branch,"+adBase {
			return srvReply{}
		}
		return srvReply{entries: []srvEntry{{dn: "CN=Branch Staff,OU=Branch," + adBase, attrs: []srvAttr{attr("objectClass", "top", "group"), battr("objectGUID", mkGUID(t, guidFor(90))), attr("cn", "Branch Staff"),
			attr("member", "CN=Alice Smith,OU=Staff,"+adBase)}}}}
	}
	mainAddr := main.start()
	c := New(KindAD).(driver)
	cfg := cfgFor(t, KindAD, []string{mainAddr, otherAddr}, nil)
	s, err := c.open(context.Background(), cfg, &hooks{backoff: func(int) int { return 0 }, now: func() time.Time { return testNow }})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got, err := collect(t, s, connector.Scope{})
	if len(foreign.seen()) != 0 {
		t.Errorf("a referral to an unconfigured server was followed: %v", foreign.seen())
	}
	if got.principals[gid(90)] == nil || !got.hasEdge(gid(1), gid(90)) {
		t.Errorf("the referral to the configured server should have been followed")
	}
	// The child domain was not read, so the read is incomplete. ForestDnsZones
	// holds no accounts and is only reported.
	var inc *IncompleteError
	if !errors.As(err, &inc) || len(inc.Reasons) != 1 || !strings.Contains(inc.Reasons[0], "DC=child,"+adBase+" is part of a search base") {
		t.Errorf("a referral into a search base that is not followed must make the read incomplete: %v", err)
	}
	rep := s.referralsSeen()
	joined := strings.Join(rep, "|")
	if !strings.Contains(joined, "not followed (not a configured server), names a DN below a search base") || !strings.Contains(joined, "followed (a configured server)") {
		t.Errorf("referrals report = %v", rep)
	}
}

func TestBusyIsRetriedThenSucceeds(t *testing.T) {
	d, _ := adFixture(t)
	srv := adServer(t, d)
	var n atomic.Int32
	base := srv.search
	srv.search = func(r srvSearch) srvReply {
		if r.base == "" {
			return base(r)
		}
		if n.Add(1) <= 2 {
			return srvReply{code: 51, diag: "busy"}
		}
		return base(r)
	}
	s, err := openAgainst(t, KindAD, nil, srv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := collect(t, s, connector.Scope{}); err != nil {
		t.Fatalf("busy answers must be retried: %v", err)
	}
	if n.Load() < 3 {
		t.Errorf("only %d attempts", n.Load())
	}
}

func TestPersistentFailuresSurfaceTyped(t *testing.T) {
	for _, c := range []struct {
		name string
		rep  srvReply
		want Kind
	}{
		{"busy", srvReply{code: 51}, KindBusy},
		{"unwilling", srvReply{code: 53}, KindUnwilling},
		{"time limit", srvReply{code: 3}, KindTimeLimit},
		{"insufficient access", srvReply{code: 50}, KindInsufficientAccess},
		{"no such object", srvReply{code: 32}, KindNoSuchObject},
	} {
		d, _ := adFixture(t)
		srv := adServer(t, d)
		base := srv.search
		srv.search = func(r srvSearch) srvReply {
			if r.base == "" {
				return base(r)
			}
			return c.rep
		}
		s, err := openAgainst(t, KindAD, nil, srv)
		if err != nil {
			t.Fatal(err)
		}
		_, err = collect(t, s, connector.Scope{})
		if KindOf(err) != c.want {
			t.Errorf("%s: kind %q (%v)", c.name, KindOf(err), err)
		}
		if err != nil && strings.Contains(err.Error(), "(objectClass") {
			t.Errorf("%s: the error leaks a filter: %v", c.name, err)
		}
	}
}

func TestServerGoingAwayMidSearch(t *testing.T) {
	d, _ := adFixture(t)
	dying := newFakeServer(t)
	var dropped atomic.Int32
	dying.search = func(r srvSearch) srvReply {
		rep := d.handler(r)
		if r.base != "" && len(rep.entries) > 2 {
			dropped.Add(1)
			rep.dropAfter = 2
		}
		return rep
	}
	healthy := adServer(t, d)
	// With a second server the read completes on it.
	s, err := openAgainst(t, KindAD, nil, dying, healthy)
	if err != nil {
		t.Fatal(err)
	}
	c, err := collect(t, s, connector.Scope{})
	if err != nil {
		t.Fatalf("a dropped connection must fail over: %v", err)
	}
	if dropped.Load() == 0 || len(c.principals) < 15 {
		t.Errorf("dropped %d, principals %d", dropped.Load(), len(c.principals))
	}
	// With only the dying server the failure is typed.
	only := newFakeServer(t)
	only.search = dying.search
	s2, err := openAgainst(t, KindAD, nil, only)
	if err != nil {
		t.Fatal(err)
	}
	_, err = collect(t, s2, connector.Scope{})
	if KindOf(err) != KindServerGone {
		t.Fatalf("kind %q (%v)", KindOf(err), err)
	}
}

func TestMalformedServerOutput(t *testing.T) {
	d, _ := adFixture(t)
	srv := adServer(t, d)
	base := srv.search
	srv.search = func(r srvSearch) srvReply {
		if r.base == "" {
			return base(r)
		}
		return srvReply{garbage: []byte{0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0x02}}
	}
	s, err := openAgainst(t, KindAD, nil, srv)
	if err != nil {
		t.Fatal(err)
	}
	_, err = collect(t, s, connector.Scope{})
	if k := KindOf(err); k != KindServerGone && k != KindMalformed {
		t.Fatalf("garbage from the server must be a typed error, got %q (%v)", k, err)
	}
}

func TestEntriesWithoutExpectedAttributesDoNotBreakTheRead(t *testing.T) {
	d, _ := adFixture(t)
	// An entry with no object class, no GUID and an empty DN-valued attribute.
	d.users = append(d.users,
		srvEntry{dn: "CN=Bare,OU=Staff," + adBase},
		srvEntry{dn: "CN=Odd,OU=Staff," + adBase, attrs: []srvAttr{attr("objectClass", "user"), battr("objectGUID", []byte{1, 2, 3}), battr("objectSid", []byte{9}), attr("accountExpires", "not a number"), attr("userAccountControl", "x"), attr("manager", "")}})
	srv := adServer(t, d)
	s, err := openAgainst(t, KindAD, nil, srv)
	if err != nil {
		t.Fatal(err)
	}
	c, err := collect(t, s, connector.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	bare := c.principals["dn:cn=bare,ou=staff,dc=corp,dc=example,dc=org"]
	if bare == nil || bare.Attributes["id_source"] != "dn" {
		t.Errorf("an entry without objectGUID must fall back to the DN and say so: %+v", bare)
	}
	odd := c.principals["dn:cn=odd,ou=staff,dc=corp,dc=example,dc=org"]
	if odd == nil || odd.Attributes["account_expires"] != "unknown" || odd.Attributes["value_issues"] == "" {
		t.Errorf("malformed values must be flagged: %+v", odd)
	}
}

// --- TLS ---

type testPKI struct {
	caPEM  []byte
	server tls.Certificate
}

func newPKI(t testing.TB, names []string, ips []net.IP, notAfter time.Time) testPKI {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "datactl test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "ldap.test"}, DNSNames: names, IPAddresses: ips,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return testPKI{caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), server: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}}
}

func tlsSession(t *testing.T, pki testPKI, mode string, extra map[string]string) error {
	t.Helper()
	d, _ := adFixture(t)
	srv := adServer(t, d)
	if mode == "ldaps" {
		srv.tlsConfig = &tls.Config{Certificates: []tls.Certificate{pki.server}}
	} else {
		srv.startTLS = &tls.Config{Certificates: []tls.Certificate{pki.server}}
	}
	addr := srv.start()
	_, port, _ := net.SplitHostPort(addr)
	url := "ldaps://127.0.0.1:" + port
	if mode == "starttls" {
		url = "ldap://127.0.0.1:" + port
	}
	cfg := cfgFor(t, KindAD, []string{addr}, map[string]string{"servers": url, "tls_mode": "", "allow_cleartext": "false"})
	for k, v := range extra {
		cfg.Settings[k] = v
	}
	s, err := New(KindAD).(driver).open(context.Background(), cfg, nil)
	if s != nil {
		defer s.Close()
	}
	return err
}

func TestTLSVerification(t *testing.T) {
	future := time.Now().Add(time.Hour)
	good := newPKI(t, []string{"ldap.test"}, []net.IP{net.ParseIP("127.0.0.1")}, future)

	for _, mode := range []string{"ldaps", "starttls"} {
		if err := tlsSession(t, good, mode, map[string]string{"ca_pem": string(good.caPEM)}); err != nil {
			t.Errorf("%s with the right CA: %v", mode, err)
		}
		// No CA configured: the system roots do not know the test authority.
		err := tlsSession(t, good, mode, nil)
		if KindOf(err) != KindCertificate || !strings.Contains(err.Error(), "not trusted") {
			t.Errorf("%s with an unknown authority: %v", mode, err)
		}
		// Right CA, wrong name.
		err = tlsSession(t, good, mode, map[string]string{"ca_pem": string(good.caPEM), "tls_server_name": "other.example"})
		if KindOf(err) != KindCertificate || !strings.Contains(err.Error(), "host name") {
			t.Errorf("%s with a wrong name: %v", mode, err)
		}
		// tls_server_name makes a certificate for another name acceptable.
		namedOnly := newPKI(t, []string{"dc1.corp.example"}, nil, future)
		if err := tlsSession(t, namedOnly, mode, map[string]string{"ca_pem": string(namedOnly.caPEM), "tls_server_name": "dc1.corp.example"}); err != nil {
			t.Errorf("%s with tls_server_name: %v", mode, err)
		}
		expired := newPKI(t, []string{"ldap.test"}, []net.IP{net.ParseIP("127.0.0.1")}, time.Now().Add(-time.Minute))
		err = tlsSession(t, expired, mode, map[string]string{"ca_pem": string(expired.caPEM)})
		if KindOf(err) != KindCertificate || !strings.Contains(err.Error(), "expired") {
			t.Errorf("%s with an expired certificate: %v", mode, err)
		}
	}
	// ca_file is read from disk.
	dir := t.TempDir()
	f := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(f, good.caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := tlsSession(t, good, "ldaps", map[string]string{"ca_file": f}); err != nil {
		t.Errorf("ca_file: %v", err)
	}
	if err := tlsSession(t, good, "ldaps", map[string]string{"ca_file": "/nonexistent/ca.pem"}); KindOf(err) != KindSettings || !strings.Contains(err.Error(), "/nonexistent/ca.pem") {
		t.Errorf("a missing ca_file: %v", err)
	}
	// A server that is not speaking TLS on an ldaps port.
	plain := newFakeServer(t)
	addr := plain.start()
	cfg := cfgFor(t, KindAD, []string{addr}, map[string]string{"servers": "ldaps://" + addr, "tls_mode": "", "allow_cleartext": "false"})
	_, err := New(KindAD).Open(context.Background(), cfg)
	if k := KindOf(err); k != KindTLS && k != KindServerGone && k != KindCertificate {
		t.Errorf("plain text on an ldaps port: %v", err)
	}
}

func TestClearTextNeedsExplicitSetting(t *testing.T) {
	c := New(KindLDAP)
	base := func() map[string]string {
		return map[string]string{"servers": "ldap://ldap.example.org", "base_dns": "dc=example,dc=org", "bind_dn": "cn=r,dc=example,dc=org"}
	}
	cfg := func(m map[string]string) connector.Config {
		return connector.Config{Settings: m, Net: netx.NewPolicy(), Secrets: func(context.Context, string) (string, error) { return testPassword, nil }}
	}
	// ldap:// alone means StartTLS, which is fine.
	if _, err := c.Endpoints(cfg(base())); err != nil {
		t.Errorf("StartTLS default: %v", err)
	}
	m := base()
	m["tls_mode"] = "none"
	if _, err := c.Endpoints(cfg(m)); err == nil || !strings.Contains(err.Error(), "allow_cleartext") {
		t.Errorf("tls_mode none without allow_cleartext: %v", err)
	}
	m["allow_cleartext"] = "true"
	rules, err := c.Endpoints(cfg(m))
	if err != nil || len(rules) != 1 || rules[0].Port != 389 {
		t.Errorf("explicit clear text: %v %v", rules, err)
	}
	m = base()
	m["servers"] = "ldaps://a.example.org,ldap://b.example.org"
	m["tls_mode"] = "ldaps"
	if _, err := c.Endpoints(cfg(m)); err == nil {
		t.Error("an ldap:// server under tls_mode ldaps must be refused, not silently upgraded")
	}
	// The session refuses to send a password without TLS even if settings
	// validation were bypassed.
	srv := newFakeServer(t)
	addr := srv.start()
	d := New(KindLDAP).(driver)
	st, err := parseSettings(d.d, cfgFor(t, KindLDAP, []string{addr}, nil))
	if err != nil {
		t.Fatal(err)
	}
	st.cleartext = false
	s := &session{d: d.d, st: st, cfg: cfgFor(t, KindLDAP, []string{addr}, nil), password: testPassword}
	if _, _, err := s.dialBind(context.Background(), st.servers[0]); KindOf(err) != KindSettings {
		t.Errorf("clear text password: %v", err)
	}
	for _, op := range srv.seen() {
		if op == "bind" {
			t.Error("a bind was sent")
		}
	}
	// An empty password is never sent as an unauthenticated bind.
	cf := cfgFor(t, KindLDAP, []string{addr}, nil)
	cf.Secrets = func(context.Context, string) (string, error) { return "", nil }
	if _, err := d.Open(context.Background(), cf); KindOf(err) != KindSettings {
		t.Errorf("empty password: %v", err)
	}
}

func TestSettingsValidation(t *testing.T) {
	good := map[string]string{"servers": "ldaps://dc1.example.org", "base_dns": "dc=example,dc=org"}
	for name, mod := range map[string]map[string]string{
		"no servers":          {"servers": ""},
		"no base":             {"base_dns": ""},
		"bad base":            {"base_dns": "not a dn"},
		"bad scheme":          {"servers": "http://x"},
		"path in server":      {"servers": "ldaps://x/dc=y"},
		"too many servers":    {"servers": "a,b,c,d,e,f,g,h,i"},
		"bad port":            {"servers": "ldaps://x:99999"},
		"filter early close":  {"user_filter": "(a=b))(objectClass=*"},
		"filter no parens":    {"user_filter": "a=b"},
		"filter junk after":   {"group_filter": "(a=b)(c=d)"},
		"bad preset":          {"preset": "nope"},
		"ad preset on ldap":   {"preset": "ad"},
		"bad page size":       {"page_size": "5"},
		"bad attribute":       {"id_attribute": "x)(y"},
		"bad member attr":     {"member_attributes": "member,a)b"},
		"bad tls":             {"tls_mode": "ssl"},
		"ca without cert":     {"ca_pem": "no certificate here"},
		"bad cleartext flag":  {"allow_cleartext": "maybe"},
		"bad timeout":         {"request_timeout_seconds": "1"},
		"principal limit low": {"max_principals": "10"},
	} {
		m := map[string]string{}
		for k, v := range good {
			m[k] = v
		}
		for k, v := range mod {
			m[k] = v
		}
		_, err := New(KindLDAP).Endpoints(connector.Config{Settings: m})
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := New(KindLDAP).Endpoints(connector.Config{Settings: good, Secrets: nil}); err != nil {
		t.Errorf("a valid configuration was refused: %v", err)
	}
	rules, err := New(KindLDAP).Endpoints(connector.Config{Settings: map[string]string{"servers": "dc1.example.org, ldaps://[2001:db8::1]:3636", "base_dns": "dc=example,dc=org;ou=x,dc=example,dc=org"}})
	if err != nil || len(rules) != 2 || rules[0].Port != 636 || rules[1].Host != "2001:db8::1" || rules[1].Port != 3636 {
		t.Errorf("endpoints = %+v %v", rules, err)
	}
	if _, err := New(KindAD).Endpoints(connector.Config{Settings: map[string]string{"servers": "dc1", "base_dns": "DC=a", "preset": "openldap"}}); err == nil {
		t.Error("an OpenLDAP preset must be refused on the AD connector")
	}
}

// TestNothingIsWritten proves the read-only claim twice: the source of this
// package never calls a write method of the LDAP client, and the bytes a real
// session sends contain only permitted operations.
func TestNothingIsWritten(t *testing.T) {
	banned := map[string]bool{"Add": true, "Modify": true, "ModifyWithResult": true, "ModifyDN": true, "ModifyDNWithResult": true, "Del": true, "DelWithResult": true,
		"PasswordModify": true, "Compare": true, "NewAddRequest": true, "NewModifyRequest": true, "NewDelRequest": true, "NewModifyDNRequest": true,
		"NewPasswordModifyRequest": true, "NewCompareRequest": true, "Syncrepl": true, "SyncReplAsync": true, "DirSync": true, "DirSyncAsync": true,
		"ModifyDNRequest": true, "AddRequest": true, "ModifyRequest": true, "DelRequest": true, "ControlPaging": false}
	fset := token.NewFileSet()
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(af, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			// Only calls on the LDAP client, or identifiers of the ldap package.
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "goldap" && banned[sel.Sel.Name] {
				t.Errorf("%s: calls goldap.%s", fset.Position(sel.Pos()), sel.Sel.Name)
			}
			if banned[sel.Sel.Name] {
				if id, ok := sel.X.(*ast.Ident); ok && (id.Name == "l" || id.Name == "c") {
					t.Errorf("%s: calls %s.%s on a connection", fset.Position(sel.Pos()), id.Name, sel.Sel.Name)
				}
			}
			return true
		})
	}

	d, _ := adFixture(t)
	srv := adServer(t, d)
	s, err := openAgainst(t, KindAD, nil, srv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := collect(t, s, connector.Scope{}); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	var ops []string
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if ops = srv.seen(); slices.Contains(ops, "unbind") {
			break
		}
	}
	if bad := forbiddenOps(ops); len(bad) != 0 {
		t.Fatalf("the server received operations a read-only client must not send: %v", bad)
	}
	has := map[string]bool{}
	for _, o := range ops {
		has[o] = true
	}
	for _, want := range []string{"bind", "search", "unbind", "extended:" + oidWhoAmI} {
		if !has[want] {
			t.Errorf("expected the %s operation among %d", want, len(ops))
		}
	}
	// And the recorder really does see a write when one is sent.
	if bad := forbiddenOps([]string{"bind", "other:6", "other:8", "extended:1.3.6.1.4.1.4203.1.11.1"}); len(bad) != 3 {
		t.Errorf("forbiddenOps = %v", bad)
	}
}
