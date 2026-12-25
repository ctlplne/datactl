package mysql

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
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/netx"
)

type testPKI struct {
	caPEM, leafPEM, leafKeyPEM []byte
	ca, leaf                   *x509.Certificate
	other                      *x509.Certificate // a certificate of an unrelated authority
}

func newPKI(t *testing.T, names ...string) testPKI {
	t.Helper()
	mk := func(tmpl, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, []byte, *ecdsa.PrivateKey) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if parent == nil {
			parent, parentKey = tmpl, key
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c, der, key
	}
	now := time.Now()
	caT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	ca, caDER, caKey := mk(caT, nil, nil)
	leafT := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "db"}, DNSNames: names, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	leaf, leafDER, leafKey := mk(leafT, ca, caKey)
	otherT := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "other ca"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	other, _, _ := mk(otherT, nil, nil)
	keyDER, _ := x509.MarshalECPrivateKey(leafKey)
	return testPKI{
		caPEM:      pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		leafPEM:    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		leafKeyPEM: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		ca:         ca, leaf: leaf, other: other,
	}
}

func writeFile(t *testing.T, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTLSModesBuildTheRightVerification(t *testing.T) {
	ctx, files := context.Background(), connector.Config{ReadFile: connectortest.ReadFile}
	pki := newPKI(t, "db.internal")
	ca := writeFile(t, "ca.pem", pki.caPEM)
	base := func(mode string) settings {
		return settings{tlsMode: mode, caFile: ca}
	}
	if c, err := base(tlsDisable).tlsConfig(ctx, files); err != nil || c != nil {
		t.Errorf("disable: %v %v", c, err)
	}
	full, err := base(tlsVerifyFull).tlsConfig(ctx, files)
	if err != nil || full.InsecureSkipVerify || full.RootCAs == nil || full.MinVersion < tls.VersionTLS12 || full.VerifyConnection != nil {
		t.Fatalf("verify-full must verify chain and name with the configured roots: %+v %v", full, err)
	}
	// verify-ca checks the chain itself and skips the name.
	vca, err := base(tlsVerifyCA).tlsConfig(ctx, files)
	if err != nil || !vca.InsecureSkipVerify || vca.VerifyConnection == nil {
		t.Fatalf("verify-ca: %+v %v", vca, err)
	}
	good := tls.ConnectionState{PeerCertificates: []*x509.Certificate{pki.leaf}, ServerName: "some-other-name"}
	if err := vca.VerifyConnection(good); err != nil {
		t.Errorf("verify-ca must accept a certificate from the authority whatever its name: %v", err)
	}
	if err := vca.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{pki.other}}); err == nil {
		t.Error("verify-ca accepted a certificate from another authority")
	}
	if err := vca.VerifyConnection(tls.ConnectionState{}); err == nil {
		t.Error("verify-ca accepted a handshake without a certificate")
	}
	req, err := base(tlsRequire).tlsConfig(ctx, files)
	if err != nil || !req.InsecureSkipVerify || req.VerifyConnection != nil {
		t.Errorf("require encrypts without verifying: %+v %v", req, err)
	}
	// Errors name the setting, never the contents.
	if _, err := (settings{tlsMode: tlsVerifyFull, caFile: filepath.Join(t.TempDir(), "missing.pem")}).tlsConfig(ctx, files); err == nil || !strings.Contains(err.Error(), "tls_ca") {
		t.Errorf("missing CA file: %v", err)
	}
	if _, err := (settings{tlsMode: tlsVerifyFull, caFile: writeFile(t, "junk.pem", []byte("not a certificate"))}).tlsConfig(ctx, files); err == nil || strings.Contains(err.Error(), "not a certificate") {
		t.Errorf("junk CA file: %v", err)
	}
	cert, key := writeFile(t, "c.pem", pki.leafPEM), writeFile(t, "k.pem", pki.leafKeyPEM)
	withCert := base(tlsVerifyFull)
	withCert.certFile, withCert.keyFile = cert, key
	c, err := withCert.tlsConfig(ctx, files)
	if err != nil || len(c.Certificates) != 1 {
		t.Errorf("client certificate: %v", err)
	}
	withCert.keyFile = writeFile(t, "wrong.pem", []byte("junk"))
	if _, err := withCert.tlsConfig(ctx, files); err == nil {
		t.Error("a client key that does not match must fail at Open")
	}
}

func TestVerifyFullChecksTheHostName(t *testing.T) {
	pki := newPKI(t, "db.internal")
	pool := x509.NewCertPool()
	pool.AddCert(pki.ca)
	if _, err := pki.leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "db.internal"}); err != nil {
		t.Fatalf("the test certificate should verify for its name: %v", err)
	}
	if _, err := pki.leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "evil.example"}); err == nil {
		t.Fatal("the test certificate verified for a name it does not carry")
	}
}

// The driver must reach the network only through the egress policy.
func TestTheDriverDialsOnlyThroughThePolicy(t *testing.T) {
	var attempts []netx.Attempt
	pol := netx.NewPolicy() // allows nothing
	pol.Observe(func(a netx.Attempt) { attempts = append(attempts, a) })
	s := &session{kind: KindMySQL, st: settings{user: "u", tlsMode: tlsDisable, hosts: []hostPort{{host: "10.255.255.1", port: 3306}}, prefer: prefAny}, conns: 2, cfg: cfgWithPolicy(pol), stmtTimeout: time.Minute}
	c := s.config(hostPort{host: "10.255.255.1", port: 3306})
	if c.DialFunc == nil {
		t.Fatal("the driver would open its own socket")
	}
	_, err := c.DialFunc(context.Background(), "tcp", "10.255.255.1:3306")
	if !errors.Is(err, netx.ErrNotAllowed) || len(attempts) != 1 || attempts[0].Allowed {
		t.Fatalf("a destination outside the policy must be refused before any socket is opened: %v %+v", err, attempts)
	}
	// The same refusal is what Check reports, typed and without the address of a server.
	rep, cerr := s.Check(context.Background())
	if KindOf(cerr) != ErrEgress || !errors.Is(cerr, netx.ErrNotAllowed) || rep.Reachable {
		t.Errorf("Check through a refusing policy: %v %+v", cerr, rep)
	}
	// An allowed destination is dialled by the policy and observed.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	pol.Set([]netx.Rule{{Host: host, Port: atoi(port), Purpose: "test"}})
	conn, err := c.DialFunc(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if last := attempts[len(attempts)-1]; !last.Allowed || last.Purpose != "test" {
		t.Errorf("the allowed dial was not observed: %+v", last)
	}
}

func atoi(s string) int {
	n := 0
	for _, r := range s {
		n = n*10 + int(r-'0')
	}
	return n
}

func TestDriverIsConfiguredNotToTrustTheServer(t *testing.T) {
	s := &session{kind: KindMySQL, st: settings{user: "u", tlsMode: tlsRequire}, password: "pw-not-in-errors", cfg: cfgWithPolicy(netx.NewPolicy()), stmtTimeout: time.Minute, tlsBase: &tls.Config{MinVersion: tls.VersionTLS12}}
	c := s.config(hostPort{host: "db", port: 3306})
	if c.AllowAllFiles {
		t.Error("the driver would send any file the server asks for with LOAD DATA LOCAL INFILE")
	}
	if c.AllowCleartextPasswords {
		t.Error("the driver would send the password in clear text when the server asks")
	}
	if c.AllowFallbackToPlaintext || c.TLS == nil {
		t.Error("the driver would fall back to an unencrypted connection")
	}
	if c.AllowOldPasswords {
		t.Error("old password hashes")
	}
	if !c.InterpolateParams || c.ParseTime {
		t.Error("statements must use the text protocol and values must stay as the server prints them")
	}
	if c.Logger == nil {
		t.Error("the driver logger must be replaced: its lines can quote server text")
	}
	if _, ok := c.Logger.(discardLogger); !ok {
		t.Errorf("logger %T", c.Logger)
	}
	if c.MaxAllowedPacket <= 0 || c.ReadTimeout <= time.Minute {
		t.Errorf("limits: packet %d, read timeout %s", c.MaxAllowedPacket, c.ReadTimeout)
	}
	// With TLS disabled the driver gets no TLS configuration and still never falls back.
	s.tlsBase = nil
	c = s.config(hostPort{host: "db", port: 3306})
	if c.TLS != nil || c.AllowFallbackToPlaintext {
		t.Error("disable means no TLS and no fallback logic")
	}
}

func TestAConnectionToNothingIsReportedWithoutTheAddressOrPassword(t *testing.T) {
	oldBase := retryBase
	retryBase = time.Millisecond
	t.Cleanup(func() { retryBase = oldBase })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close() // nothing listens there now
	host, port, _ := net.SplitHostPort(addr)
	pol := netx.NewPolicy(netx.Rule{Host: host, Port: atoi(port), Purpose: "test"})
	c := cfgWithPolicy(pol)
	c.Settings = map[string]string{"hosts": addr, "databases": "*", "user": "scan", "tls_mode": "disable"}
	c.Secrets = func(context.Context, string) (string, error) { return "s3cret-password", nil }
	sess, err := New(KindMySQL).Open(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	rep, cerr := sess.Check(context.Background())
	if KindOf(cerr) != ErrUnreachable || rep.Reachable {
		t.Fatalf("expected unreachable: %v %+v", cerr, rep)
	}
	all := cerr.Error() + strings.Join(rep.Missing, " ")
	for _, leak := range []string{"s3cret-password", "scan", "tcp(", "@"} {
		if strings.Contains(all, leak) {
			t.Errorf("the report contains %q: %s", leak, all)
		}
	}
	if _, err := sess.Estimate(context.Background(), connectorScope()); KindOf(err) != ErrUnreachable {
		t.Errorf("Estimate: %v", err)
	}
}
