//go:build connectors

package mongodb

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/event"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/writeconcern"

	"github.com/ctlplne/datactl/internal/connector"
	"github.com/ctlplne/datactl/internal/connector/connectortest"
	"github.com/ctlplne/datactl/internal/netx"
)

// docker runs a docker command and returns its output.
func docker(t testing.TB, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", args...) //nolint:gosec // test helper: the arguments are built by the test
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("docker %s: %v: %s", args[0], err, strings.TrimSpace(errb.String()))
	}
	return strings.TrimSpace(out.String())
}

// ---- TLS ------------------------------------------------------------------

type pki struct {
	dir      string
	caFile   string
	certFile string // client certificate
	keyFile  string
	other    string // a CA that signed nothing
}

type certSpec struct {
	dns       []string
	ips       []net.IP
	notBefore time.Time
	notAfter  time.Time
}

func writePEM(t testing.TB, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
}

func appendPEM(t testing.TB, path, typ string, der []byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := pem.Encode(f, &pem.Block{Type: typ, Bytes: der}); err != nil {
		t.Fatal(err)
	}
}

// newPKI writes a CA, a server certificate (cert and key in server.pem) and a
// client certificate into a directory that is copied into the container.
func newPKI(t testing.TB, server certSpec) pki {
	t.Helper()
	dir := t.TempDir()
	mk := func(tpl *x509.Certificate, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if parent == nil {
			parent, parentKey = tpl, key
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &key.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c, key, der
	}
	serial := int64(0)
	next := func() *big.Int { serial++; return big.NewInt(serial + time.Now().UnixNano()) }
	now := time.Now()
	ca, caKey, caDER := mk(&x509.Certificate{SerialNumber: next(), Subject: pkix.Name{CommonName: "datactl test CA"}, NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}, nil, nil)
	writePEM(t, filepath.Join(dir, "ca.pem"), "CERTIFICATE", caDER)
	_, _, otherDER := mk(&x509.Certificate{SerialNumber: next(), Subject: pkix.Name{CommonName: "another CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}, nil, nil)
	writePEM(t, filepath.Join(dir, "other-ca.pem"), "CERTIFICATE", otherDER)
	_, sKey, sDER := mk(&x509.Certificate{SerialNumber: next(), Subject: pkix.Name{CommonName: "mongo.test"}, DNSNames: server.dns, IPAddresses: server.ips, NotBefore: server.notBefore, NotAfter: server.notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}, ca, caKey)
	sk, _ := x509.MarshalECPrivateKey(sKey)
	writePEM(t, filepath.Join(dir, "server.pem"), "CERTIFICATE", sDER)
	appendPEM(t, filepath.Join(dir, "server.pem"), "EC PRIVATE KEY", sk)
	_, cKey, cDER := mk(&x509.Certificate{SerialNumber: next(), Subject: pkix.Name{CommonName: "datactl-client"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, ca, caKey)
	ck, _ := x509.MarshalECPrivateKey(cKey)
	writePEM(t, filepath.Join(dir, "client.pem"), "CERTIFICATE", cDER)
	writePEM(t, filepath.Join(dir, "client-key.pem"), "EC PRIVATE KEY", ck)
	return pki{dir: dir, caFile: filepath.Join(dir, "ca.pem"), certFile: filepath.Join(dir, "client.pem"), keyFile: filepath.Join(dir, "client-key.pem"), other: filepath.Join(dir, "other-ca.pem")}
}

// tlsServer starts a server that requires TLS (and a client certificate when
// asked) without access control, and returns its address.
func tlsServer(t testing.TB, p pki, clientCert bool, extra ...string) string {
	t.Helper()
	name := "datactl-doc-mongodb-tls-" + randHex(4)
	args := []string{"create", "--name", name, "--label", "datactl.test=1", "--memory", "1g", "-p", "127.0.0.1::27017", "--tmpfs", "/data/db:rw,size=512m",
		"mongo:8.0", "mongod", "--bind_ip_all", "--tlsMode", "requireTLS", "--tlsCertificateKeyFile", "/certs/server.pem", "--tlsCAFile", "/certs/ca.pem"}
	if !clientCert {
		args = append(args, "--tlsAllowConnectionsWithoutCertificates")
	}
	args = append(args, extra...)
	docker(t, args...)
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() }) //nolint:gosec // removes the container this test created
	docker(t, "cp", p.dir+"/.", name+":/certs")
	docker(t, "start", name)
	addr := docker(t, "port", name, "27017/tcp")
	addr = strings.SplitN(addr, "\n", 2)[0]
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // readiness probe of a test server
		if err == nil {
			_ = c.Close()
			return addr
		}
		time.Sleep(500 * time.Millisecond)
	}
	logs := docker(t, "logs", "--tail", "10", name)
	t.Fatalf("the TLS server did not come up: %s", logs)
	return ""
}

func checkWith(t testing.TB, set map[string]string) (connector.CheckReport, error) {
	t.Helper()
	s := open(t, set, "")
	return s.Check(context.Background())
}

func tlsSettings(addr string, extra ...string) map[string]string {
	m := map[string]string{"hosts": addr, "databases": "*", "read_preference": "primary"}
	for i := 0; i+1 < len(extra); i += 2 {
		m[extra[i]] = extra[i+1]
	}
	return m
}

func TestTLSModesAcceptAndRefuseCertificatesAsDocumented(t *testing.T) {
	fast(t)
	now := time.Now()
	good := newPKI(t, certSpec{dns: []string{"localhost"}, ips: []net.IP{net.ParseIP("127.0.0.1")}, notBefore: now.Add(-time.Hour), notAfter: now.Add(24 * time.Hour)})
	addr := tlsServer(t, good, false)

	rep, err := checkWith(t, tlsSettings(addr, "tls_mode", "verify-full", "tls_ca", good.caFile))
	if err != nil || !rep.Reachable {
		t.Fatalf("verify-full with the right CA: %v", err)
	}
	for _, w := range rep.Warnings {
		if strings.Contains(w, "tls_mode") {
			t.Errorf("verify-full warned about TLS: %s", w)
		}
	}
	if _, err := checkWith(t, tlsSettings(addr, "tls_mode", "verify-full")); KindOf(err) != ErrTLS {
		t.Errorf("verify-full with the system roots: %v", err)
	}
	if _, err := checkWith(t, tlsSettings(addr, "tls_mode", "verify-full", "tls_ca", good.other)); KindOf(err) != ErrTLS {
		t.Errorf("verify-full with another CA: %v", err)
	}
	if _, err := checkWith(t, tlsSettings(addr, "tls_mode", "disable")); err == nil {
		t.Error("a plain connection to a TLS-only server worked")
	}
	rep, err = checkWith(t, tlsSettings(addr, "tls_mode", "require"))
	if err != nil || !strings.Contains(strings.Join(rep.Warnings, " "), "tls_mode=require") {
		t.Errorf("require: err %v warnings %v", err, rep.Warnings)
	}
	rep, err = checkWith(t, tlsSettings(addr, "tls_mode", "verify-ca", "tls_ca", good.caFile))
	if err != nil || !strings.Contains(strings.Join(rep.Warnings, " "), "verify-ca") {
		t.Errorf("verify-ca: err %v warnings %v", err, rep.Warnings)
	}
	// A client certificate that the server did not ask for is harmless.
	if _, err := checkWith(t, tlsSettings(addr, "tls_mode", "verify-full", "tls_ca", good.caFile, "tls_cert", good.certFile, "tls_key", good.keyFile)); err != nil {
		t.Errorf("with a client certificate: %v", err)
	}
	// A CA file that does not exist is refused before any connection, naming the file and nothing else.
	cfg := connector.Config{Settings: tlsSettings(addr, "tls_ca", "/nonexistent/ca.pem"), Net: netx.NewPolicy(), ReadFile: connectortest.ReadFile}
	if _, err := New().Open(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "/nonexistent/ca.pem") {
		t.Errorf("missing CA file: %v", err)
	}
}

func TestACertificateForAnotherNameIsRefusedByVerifyFullAndAcceptedByVerifyCA(t *testing.T) {
	fast(t)
	now := time.Now()
	p := newPKI(t, certSpec{dns: []string{"other.test.example"}, notBefore: now.Add(-time.Hour), notAfter: now.Add(24 * time.Hour)})
	addr := tlsServer(t, p, false)
	if _, err := checkWith(t, tlsSettings(addr, "tls_mode", "verify-full", "tls_ca", p.caFile)); KindOf(err) != ErrTLS {
		t.Errorf("verify-full: %v", err)
	}
	if _, err := checkWith(t, tlsSettings(addr, "tls_mode", "verify-ca", "tls_ca", p.caFile)); err != nil {
		t.Errorf("verify-ca checks the chain only: %v", err)
	}
}

func TestAnExpiredServerCertificateIsRefusedUnlessTheModeDoesNotVerify(t *testing.T) {
	fast(t)
	now := time.Now()
	// mongod refuses to start with a certificate that has expired, so the
	// certificate is valid for 45 seconds, the server starts, and the test waits
	// for the end of its validity: the server keeps presenting it.
	expires := now.Add(45 * time.Second)
	p := newPKI(t, certSpec{dns: []string{"localhost"}, ips: []net.IP{net.ParseIP("127.0.0.1")}, notBefore: now.Add(-time.Hour), notAfter: expires})
	addr := tlsServer(t, p, false)
	if _, err := checkWith(t, tlsSettings(addr, "tls_mode", "verify-full", "tls_ca", p.caFile)); err != nil && time.Now().Before(expires.Add(-2*time.Second)) {
		t.Errorf("before it expires the certificate is fine: %v", err)
	}
	time.Sleep(time.Until(expires.Add(2 * time.Second)))
	for _, mode := range []string{"verify-full", "verify-ca"} {
		_, err := checkWith(t, tlsSettings(addr, "tls_mode", mode, "tls_ca", p.caFile))
		if KindOf(err) != ErrTLS {
			t.Errorf("%s with an expired certificate: %v", mode, err)
		}
	}
	if _, err := checkWith(t, tlsSettings(addr, "tls_mode", "require")); err != nil {
		t.Errorf("require does not verify: %v", err)
	}
}

func TestAServerThatRequiresAClientCertificateNeedsOne(t *testing.T) {
	fast(t)
	now := time.Now()
	p := newPKI(t, certSpec{dns: []string{"localhost"}, ips: []net.IP{net.ParseIP("127.0.0.1")}, notBefore: now.Add(-time.Hour), notAfter: now.Add(24 * time.Hour)})
	addr := tlsServer(t, p, true)
	_, err := checkWith(t, tlsSettings(addr, "tls_mode", "verify-full", "tls_ca", p.caFile))
	if k := KindOf(err); k != ErrTLS && k != ErrConnectionLost && k != ErrNoMember {
		t.Errorf("without a client certificate: %v", err)
	}
	if err == nil {
		t.Error("the server accepted a client without a certificate")
	}
	if _, err := checkWith(t, tlsSettings(addr, "tls_mode", "verify-full", "tls_ca", p.caFile, "tls_cert", p.certFile, "tls_key", p.keyFile)); err != nil {
		t.Errorf("with a client certificate: %v", err)
	}
}

// ---- seed list --------------------------------------------------------------

func TestADNSSeedListIsResolvedCheckedAndOnlyItsTargetsAreDialled(t *testing.T) {
	fast(t)
	for _, h := range []string{"node0.dev.localhost", "node1.dev.localhost"} {
		if _, err := net.LookupHost(h); err != nil {
			t.Fatalf("this test needs %s to resolve to the loopback address (names under .localhost do on macOS and with systemd-resolved; otherwise add `127.0.0.1 %s` to /etc/hosts): %v", h, h, err)
		}
	}
	e := newEnv(t)
	app := e.db("app")
	e.insert(app, "c", bson.D{{Key: "x", Value: 1}})
	user, pw := e.scanUser(app)
	p := port(t, e.srv.Addr())

	oldSRV, oldTXT := lookupSRV, lookupTXT
	t.Cleanup(func() { lookupSRV, lookupTXT = oldSRV, oldTXT })
	var mu sync.Mutex
	targets := []string{"node0.dev.localhost"}
	lookupSRV = func(context.Context, string) ([]*net.SRV, error) {
		mu.Lock()
		defer mu.Unlock()
		var out []*net.SRV
		for _, h := range targets {
			out = append(out, &net.SRV{Target: h + ".", Port: uint16(p)})
		}
		return out, nil
	}
	lookupTXT = func(context.Context, string) ([]string, error) { return nil, nil }

	set := map[string]string{"srv": "cluster0.dev.localhost", "user": user, "databases": app, "tls_mode": "disable", "read_preference": "primary"}
	cfg := connector.Config{Settings: set, Secrets: func(context.Context, string) (string, error) { return pw, nil }}
	rules, err := New().Endpoints(cfg)
	if err != nil || len(rules) != 1 || rules[0].Host != "node0.dev.localhost" || rules[0].Port != p {
		t.Fatalf("rules %+v err %v", rules, err)
	}
	// With the policy built from those rules, the read works and dials only that target.
	s, log := openObserved(t, set, pw)
	if _, err := s.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	mustFind(t, discoverAll(t, s, connector.Scope{}), app+"/c")
	for _, a := range log.all() {
		if !strings.HasPrefix(a, "node0.dev.localhost:") && !strings.HasPrefix(a, "127.0.0.1:") {
			t.Errorf("dialled %s", a)
		}
	}
	// The seed list changes after the allow list was built: the new target is refused, typed and recorded.
	mu.Lock()
	targets = []string{"node1.dev.localhost"}
	mu.Unlock()
	cfg.Net = netx.NewPolicy(rules...)
	var refused []string
	cfg.Net.Observe(func(a netx.Attempt) {
		if !a.Allowed {
			mu.Lock()
			refused = append(refused, a.Address)
			mu.Unlock()
		}
	})
	s2, err := New().Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if _, err := s2.Check(context.Background()); KindOf(err) != ErrEgress {
		t.Errorf("a target that is not on the allow list: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(refused) == 0 || !strings.HasPrefix(refused[0], "node1.dev.localhost:") {
		t.Errorf("refused = %v", refused)
	}
}

// ---- replica set --------------------------------------------------------------

type replicaSet struct {
	names [3]string
	ports [3]int
}

func (r replicaSet) hosts(i ...int) string {
	var out []string
	for _, k := range i {
		out = append(out, fmt.Sprintf("127.0.0.1:%d", r.ports[k]))
	}
	return strings.Join(out, ",")
}

func freePorts(t testing.TB, n int) []int {
	t.Helper()
	var ls []net.Listener
	var out []int
	for range n {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ls = append(ls, l)
		out = append(out, l.Addr().(*net.TCPAddr).Port)
	}
	for _, l := range ls {
		_ = l.Close()
	}
	return out
}

// startReplicaSet runs three members that share one network namespace, so that
// each announces 127.0.0.1:<its port> and every member and the test reach one
// another under exactly those addresses. Access control is off.
func startReplicaSet(t testing.TB) replicaSet {
	t.Helper()
	var rs replicaSet
	ps := freePorts(t, 3)
	suffix := randHex(3)
	for i := range 3 {
		rs.ports[i] = ps[i]
		rs.names[i] = fmt.Sprintf("datactl-doc-mongodb-rs%d-%s", i, suffix)
	}
	for i := range 3 {
		args := []string{"run", "-d", "--rm", "--name", rs.names[i], "--label", "datactl.test=1", "--memory", "1g", "--tmpfs", "/data/db:rw,size=512m"}
		if i == 0 {
			for _, p := range ps {
				args = append(args, "-p", fmt.Sprintf("127.0.0.1:%d:%d", p, p))
			}
		} else {
			args = append(args, "--network", "container:"+rs.names[0])
		}
		args = append(args, "mongo:8.0", "mongod", "--replSet", "rs0", "--port", strconv.Itoa(ps[i]), "--bind_ip_all", "--wiredTigerCacheSizeGB", "0.25", "--setParameter", "enableTestCommands=1")
		docker(t, args...)
		name := rs.names[i]
		t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() }) //nolint:gosec // removes the container this test created
	}
	init := fmt.Sprintf(`rs.initiate({_id: "rs0", members: [{_id: 0, host: "127.0.0.1:%d", priority: 2}, {_id: 1, host: "127.0.0.1:%d"}, {_id: 2, host: "127.0.0.1:%d"}]})`, ps[0], ps[1], ps[2])
	deadline := time.Now().Add(2 * time.Minute)
	for {
		out, err := exec.Command("docker", "exec", rs.names[0], "mongosh", "--quiet", "--port", strconv.Itoa(ps[0]), "--eval", init).CombinedOutput() //nolint:gosec // test helper
		if err == nil && !strings.Contains(string(out), "MongoNetworkError") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the replica set was not initiated: %s", out)
		}
		time.Sleep(time.Second)
	}
	for {
		out, _ := exec.Command("docker", "exec", rs.names[0], "mongosh", "--quiet", "--port", strconv.Itoa(ps[0]), "--eval", `JSON.stringify(rs.status().members.map(m => m.stateStr))`).CombinedOutput() //nolint:gosec // test helper
		// The first member has the highest priority. Another one may be elected
		// before it, and hands over a little later.
		if strings.Contains(string(out), `["PRIMARY","SECONDARY","SECONDARY"]`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the replica set did not settle: %s", out)
		}
		time.Sleep(time.Second)
	}
	return rs
}

func rsRoot(t testing.TB, rs replicaSet) *mongo.Client {
	t.Helper()
	c, err := mongo.Connect(options.Client().SetHosts(strings.Split(rs.hosts(0, 1, 2), ",")).SetReplicaSet("rs0").SetServerSelectionTimeout(30 * time.Second))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Disconnect(context.Background()) })
	return c
}

func rsSettings(rs replicaSet, hosts string, extra ...string) map[string]string {
	m := map[string]string{"hosts": hosts, "replica_set": "rs0", "databases": "app", "tls_mode": "disable", "read_preference": "primary"}
	for i := 0; i+1 < len(extra); i += 2 {
		m[extra[i]] = extra[i+1]
	}
	return m
}

func TestAReplicaSetIsReadFromSecondariesSurvivesAStepDownAndKeepsToItsAllowList(t *testing.T) {
	rs := startReplicaSet(t)
	root := rsRoot(t, rs)
	ctx := context.Background()
	docs := mixedKeyDocs(3000)
	// Acknowledged by every member, not by a majority: the read below goes to
	// whichever secondary the driver picks.
	all := options.Database().SetWriteConcern(&writeconcern.WriteConcern{W: 3})
	if _, err := root.Database("app", all).Collection("c").InsertMany(ctx, docs, options.InsertMany().SetOrdered(false)); err != nil {
		t.Fatal(err)
	}
	fast(t)
	maxAttempts, selectionTimeout = 10, 8*time.Second

	t.Run("topology and secondaries", func(t *testing.T) {
		hosts := make(map[string]int)
		var mu sync.Mutex
		testMonitor = &event.CommandMonitor{Started: func(_ context.Context, e *event.CommandStartedEvent) {
			if e.CommandName == "find" || e.CommandName == "aggregate" {
				mu.Lock()
				hosts[e.ConnectionID[:strings.LastIndex(e.ConnectionID, "[")]]++
				mu.Unlock()
			}
		}}
		t.Cleanup(func() { testMonitor = nil })
		s := open(t, rsSettings(rs, rs.hosts(0, 1, 2), "read_preference", "secondary"), "")
		rep, err := s.Check(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if rep.Properties["topology"] != "replica_set" || rep.Properties["replica_set"] != "rs0" || !strings.Contains(strings.Join(rep.Warnings, " "), "secondary") {
			t.Errorf("report = %+v", rep.Properties)
		}
		o := mustFind(t, discoverAll(t, s, connector.Scope{}), "app/c")
		seen, st, err := readWithEvents(t, s, o, connector.ReadPlan{Mode: "full"}, nil)
		if err != nil || !st.Complete {
			t.Fatal(err, st)
		}
		exactlyOnce(t, seen, 3000)
		primary := fmt.Sprintf("127.0.0.1:%d", rs.ports[0])
		mu.Lock()
		defer mu.Unlock()
		if len(hosts) == 0 || hosts[primary] != 0 {
			t.Errorf("reads were served by %v; with read_preference=secondary none may reach the primary %s", hosts, primary)
		}
	})

	t.Run("a step down in the middle of a read", func(t *testing.T) {
		s := open(t, rsSettings(rs, rs.hosts(0, 1, 2)), "")
		o := mustFind(t, discoverAll(t, s, connector.Scope{}), "app/c")
		var retried []string
		retryObserver = func(n int, err error) { retried = append(retried, fmt.Sprintf("%d:%s", n, KindOf(err))) }
		t.Cleanup(func() { retryObserver = nil })
		seen, st, err := readWithEvents(t, s, o, connector.ReadPlan{Mode: "full"}, map[int]func(){1200: func() {
			err := root.Database("admin").RunCommand(ctx, bson.D{{Key: "replSetStepDown", Value: 20}, {Key: "force", Value: true}}).Err()
			var ce mongo.CommandError
			if err != nil && !errors.As(err, &ce) && !mongo.IsNetworkError(err) {
				t.Error(err)
			}
		}})
		if err != nil || !st.Complete {
			t.Fatalf("stats %+v err %v retries %v", st, err, retried)
		}
		exactlyOnce(t, seen, 3000)
		t.Logf("retries during the step down: %v", retried)
	})

	t.Run("a wrong replica set name", func(t *testing.T) {
		s := open(t, rsSettings(rs, rs.hosts(0, 1, 2), "replica_set", "other"), "")
		_, err := s.Check(context.Background())
		if k := KindOf(err); k != ErrReplicaSet && k != ErrNoMember {
			t.Errorf("err = %v", err)
		}
	})

	t.Run("a member that is not on the allow list is never dialled", func(t *testing.T) {
		s, log := openObserved(t, rsSettings(rs, rs.hosts(0, 1), "read_preference", "nearest"), "")
		o := mustFind(t, discoverAll(t, s, connector.Scope{}), "app/c")
		if _, st, err := tryRead(s, o, connector.ReadPlan{Mode: "sample", MaxRows: 100}); err != nil || st.Rows != 100 {
			t.Fatal(err, st)
		}
		third := fmt.Sprintf("127.0.0.1:%d", rs.ports[2])
		// The monitor of the announced third member runs on its own.
		refused := log.refused()
		for end := time.Now().Add(30 * time.Second); !containsString(refused, third) && time.Now().Before(end); refused = log.refused() {
			time.Sleep(50 * time.Millisecond)
		}
		if !containsString(refused, third) {
			t.Errorf("the member %s was announced by the set and must have been refused; refused = %v", third, refused)
		}
		for _, a := range log.all() {
			if a == third && !containsString(refused, a) {
				t.Errorf("%s was dialled", a)
			}
		}
	})

	t.Run("a member that stops", func(t *testing.T) {
		s := open(t, rsSettings(rs, rs.hosts(0, 1, 2), "read_preference", "secondary-preferred"), "")
		o := mustFind(t, discoverAll(t, s, connector.Scope{}), "app/c")
		seen, st, err := readWithEvents(t, s, o, connector.ReadPlan{Mode: "full"}, map[int]func(){1200: func() { docker(t, "stop", "-t", "1", rs.names[2]) }})
		if err != nil || !st.Complete {
			t.Fatalf("stats %+v err %v", st, err)
		}
		exactlyOnce(t, seen, 3000)
	})
}

func containsString(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func runCommand(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput() //nolint:gosec // test helper: the arguments are built by the test
	return string(out), err
}
