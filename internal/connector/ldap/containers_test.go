//go:build connectors

package ldap

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	goldap "github.com/go-ldap/ldap/v3"

	"github.com/ctlplne/datactl/internal/netx"
)

// The helpers here start throwaway OpenLDAP and Samba containers. They are
// private to this package so that the branches that add other connector
// helpers merge cleanly. A server that cannot be started fails the test with
// the reason; nothing is skipped.

const (
	openldapImage = "osixia/openldap:1.5.0"
	sambaImage    = "nowsci/samba-domain:latest"
	ldapDomain    = "example.org"
	ldapBaseDN    = "dc=example,dc=org"
	ldapAdminDN   = "cn=admin,dc=example,dc=org"
	ldapHostName  = "ldap.example.org"
)

type container struct {
	t    testing.TB
	name string
	port map[int]int // container port -> loopback port
}

func randomName(t testing.TB) string {
	b := make([]byte, 5)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "datactl-test-ldap-" + hex.EncodeToString(b)
}

func docker(t testing.TB, stdin string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("docker", args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

// startContainer runs image with a unique name, random loopback ports and a
// memory limit, and removes exactly that container when the test ends. It does
// not use --rm, which would delete the log of a container that stops early.
func startContainer(t testing.TB, image string, memory string, ports []int, env map[string]string, files map[string][]byte, extra ...string) *container {
	t.Helper()
	if out, err := docker(t, "", "image", "inspect", image, "--format", "{{.Os}}/{{.Architecture}}"); err != nil {
		t.Fatalf("the image %s is not available on this machine, so the real-server tests cannot run: %s", image, strings.TrimSpace(out))
	}
	c := &container{t: t, name: randomName(t), port: map[int]int{}}
	args := []string{"create", "--name", c.name, "--memory", memory}
	for _, p := range ports {
		args = append(args, "-p", "127.0.0.1::"+strconv.Itoa(p))
	}
	for k, v := range env {
		args = append(args, "-e", k+"="+v)
	}
	args = append(args, extra...)
	args = append(args, image)
	if out, err := docker(t, "", args...); err != nil {
		t.Fatalf("docker could not create a container from %s: %s", image, strings.TrimSpace(out))
	}
	t.Cleanup(func() {
		_, _ = docker(t, "", "stop", "-t", "2", c.name)
		_, _ = docker(t, "", "rm", "-f", "-v", c.name)
	})
	dir := t.TempDir()
	for dest, data := range files {
		src := filepath.Join(dir, filepath.Base(dest))
		if err := os.WriteFile(src, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := docker(t, "", "cp", src, c.name+":"+dest); err != nil {
			t.Fatalf("docker cp %s: %s", dest, strings.TrimSpace(out))
		}
	}
	if out, err := docker(t, "", "start", c.name); err != nil {
		t.Fatalf("docker could not start %s: %s", image, strings.TrimSpace(out))
	}
	for _, p := range ports {
		out, err := docker(t, "", "port", c.name, strconv.Itoa(p)+"/tcp")
		if err != nil {
			logs, _ := docker(t, "", "logs", "--tail", "20", c.name)
			imageArch, _ := docker(t, "", "image", "inspect", image, "--format", "{{.Os}}/{{.Architecture}}")
			hostArch, _ := docker(t, "", "version", "--format", "{{.Server.Os}}/{{.Server.Arch}}")
			t.Fatalf("the container from %s exited at start (%s), so no port %d is published. The image is %s and the Docker server is %s; a mismatch without emulation fails with \"exec format error\". Container log:\n%s",
				image, strings.TrimSpace(out), p, strings.TrimSpace(imageArch), strings.TrimSpace(hostArch), logs)
		}
		line := strings.TrimSpace(strings.Split(out, "\n")[0])
		_, portText, err := net.SplitHostPort(line)
		if err != nil {
			t.Fatalf("cannot read the port mapping %q", line)
		}
		c.port[p], _ = strconv.Atoi(portText)
	}
	return c
}

func (c *container) exec(stdin string, args ...string) (string, error) {
	c.t.Helper()
	return docker(c.t, stdin, append([]string{"exec", "-i", c.name}, args...)...)
}

func (c *container) alive() bool {
	out, err := docker(c.t, "", "inspect", "-f", "{{.State.Running}}", c.name)
	return err == nil && strings.TrimSpace(out) == "true"
}

// openLDAP is a running OpenLDAP server with the memberof and refint overlays
// of the image.
type openLDAP struct {
	*container
	adminPW string
	caPEM   []byte
}

func startOpenLDAP(t testing.TB) *openLDAP { return startOpenLDAPWith(t, "768m") }

func startOpenLDAPWith(t testing.TB, memory string) *openLDAP {
	t.Helper()
	pw := make([]byte, 9)
	_, _ = rand.Read(pw)
	o := &openLDAP{adminPW: "admin-" + hex.EncodeToString(pw)}
	// The CA that ships in the image expired in January 2026, so the test
	// brings its own authority and certificate.
	pki := newPKI(t, []string{ldapHostName}, []net.IP{net.ParseIP("127.0.0.1")}, time.Now().Add(24*time.Hour))
	ca, crt, key := pki.files(t)
	o.caPEM = ca
	certDir := "/container/service/slapd/assets/certs/"
	o.container = startContainer(t, openldapImage, memory, []int{389, 636}, map[string]string{
		"LDAP_ORGANISATION": "Example", "LDAP_DOMAIN": ldapDomain, "LDAP_ADMIN_PASSWORD": o.adminPW, "LDAP_TLS_VERIFY_CLIENT": "never",
		"LDAP_TLS_CRT_FILENAME": "server.crt", "LDAP_TLS_KEY_FILENAME": "server.key", "LDAP_TLS_CA_CRT_FILENAME": "ca.crt",
	}, map[string][]byte{certDir + "server.crt": crt, certDir + "server.key": key, certDir + "ca.crt": ca}, "--hostname", ldapHostName)
	deadline := time.Now().Add(120 * time.Second)
	for {
		if !o.alive() {
			logs, _ := docker(t, "", "logs", "--tail", "20", o.name)
			t.Fatalf("the OpenLDAP container stopped while starting:\n%s", logs)
		}
		// The image first runs a bootstrap slapd that it then replaces; only
		// the final one, started by the run process, is the server to use.
		if logs, _ := docker(t, "", "logs", o.name); strings.Contains(logs, "Running /container/run/process/slapd/run") {
			if c, err := o.adminConn(); err == nil {
				c.Close()
				break
			}
		}
		if time.Now().After(deadline) {
			logs, _ := docker(t, "", "logs", "--tail", "20", o.name)
			t.Fatalf("OpenLDAP did not accept connections within 120 s:\n%s", logs)
		}
		time.Sleep(500 * time.Millisecond)
	}
	return o
}

func (o *openLDAP) addr() string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(o.port[389])) }

func (o *openLDAP) tlsAddr() string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(o.port[636])) }

// adminConn is the test's own write access, used only to load fixtures.
func (o *openLDAP) adminConn() (*goldap.Conn, error) {
	c, err := goldap.DialURL("ldap://" + o.addr())
	if err != nil {
		return nil, err
	}
	c.SetTimeout(30 * time.Second)
	if err := c.Bind(ldapAdminDN, o.adminPW); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// modifyConfig applies an LDIF to cn=config through the local socket.
func (o *openLDAP) modifyConfig(ldif string) {
	o.t.Helper()
	if out, err := o.exec(ldif, "ldapmodify", "-Y", "EXTERNAL", "-H", "ldapi:///"); err != nil {
		o.t.Fatalf("ldapmodify failed: %s\n%s", strings.TrimSpace(out), ldif)
	}
}

// grantReader creates a bind account that may read everything except
// password attributes and has no size limit, and a second one with the default
// limits and the same read access.
func (o *openLDAP) grantReader(dn, password string, unlimited bool) {
	o.t.Helper()
	c, err := o.adminConn()
	if err != nil {
		o.t.Fatal(err)
	}
	defer c.Close()
	if err := c.Add(&goldap.AddRequest{DN: "ou=service," + ldapBaseDN, Attributes: []goldap.Attribute{{Type: "objectClass", Vals: []string{"organizationalUnit"}}, {Type: "ou", Vals: []string{"service"}}}}); err != nil && !goldap.IsErrorWithCode(err, goldap.LDAPResultEntryAlreadyExists) {
		o.t.Fatal(err)
	}
	if err := c.Add(&goldap.AddRequest{DN: dn, Attributes: []goldap.Attribute{
		{Type: "objectClass", Vals: []string{"organizationalRole", "simpleSecurityObject"}}, {Type: "cn", Vals: []string{strings.TrimPrefix(strings.SplitN(dn, ",", 2)[0], "cn=")}}, {Type: "userPassword", Vals: []string{password}}}}); err != nil {
		o.t.Fatal(err)
	}
	o.modifyConfig(fmt.Sprintf(`dn: olcDatabase={1}mdb,cn=config
changetype: modify
add: olcAccess
olcAccess: {1}to attrs=userPassword,shadowLastChange by dn.exact="%[1]s" none by * break
olcAccess: {2}to * by dn.exact="%[1]s" read by * break
`, dn))
	if unlimited {
		o.modifyConfig(fmt.Sprintf(`dn: olcDatabase={1}mdb,cn=config
changetype: modify
add: olcLimits
olcLimits: dn.exact="%s" size.soft=unlimited size.hard=soft size.pr=unlimited size.prtotal=unlimited time.soft=unlimited time.hard=soft
`, dn))
	}
}

// --- wire audit proxy ---

// auditProxy forwards TCP to a target and decodes the LDAP requests flowing
// to the server, recording the kind of each. It sees clear text only, so tests
// that audit use tls_mode none.
type auditProxy struct {
	ln       net.Listener
	target   string
	mu       sync.Mutex
	ops      []string
	cutAfter int64 // close the connection after this many server-to-client bytes (0 = never)
	conns    int
}

func startAuditProxy(t testing.TB, target string) *auditProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &auditProxy{ln: ln, target: target}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.serve(c)
		}
	}()
	return p
}

func (p *auditProxy) addr() string { return p.ln.Addr().String() }

func (p *auditProxy) serve(client net.Conn) {
	defer client.Close()
	server, err := net.Dial("tcp", p.target)
	if err != nil {
		return
	}
	defer server.Close()
	p.mu.Lock()
	p.conns++
	cut := p.cutAfter
	p.mu.Unlock()
	done := make(chan struct{}, 2)
	go func() {
		var sent int64
		buf := make([]byte, 32<<10)
		for {
			n, err := server.Read(buf)
			if n > 0 {
				if cut > 0 && sent+int64(n) > cut {
					n = int(cut - sent)
					_, _ = client.Write(buf[:n])
					client.Close()
					break
				}
				sent += int64(n)
				if _, werr := client.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		done <- struct{}{}
	}()
	go func() {
		pr, pw := io.Pipe()
		go func() {
			defer pw.Close()
			_, _ = io.Copy(io.MultiWriter(server, pw), client)
		}()
		for {
			pk, err := ber.ReadPacket(pr)
			if err != nil {
				io.Copy(io.Discard, pr)
				break
			}
			if len(pk.Children) >= 2 {
				p.record(pk.Children[1])
			}
		}
		done <- struct{}{}
	}()
	<-done
}

func (p *auditProxy) record(op *ber.Packet) {
	name := fmt.Sprintf("app%d", op.Tag)
	switch op.Tag {
	case 0:
		name = "bind"
	case 2:
		name = "unbind"
	case 3:
		name = "search"
	case 16:
		name = "abandon"
	case 23:
		name = "extended:" + op.Children[0].Data.String()
	}
	p.mu.Lock()
	p.ops = append(p.ops, name)
	p.mu.Unlock()
}

func (p *auditProxy) seen() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.ops...)
}

// cleartextConfig connects through a policy that allows one address.
func cleartextHooks() *hooks {
	return &hooks{backoff: func(int) int { return 50 }}
}

func policyFor(addrs ...string) *netx.Policy {
	var rules []netx.Rule
	for _, a := range addrs {
		h, p, _ := net.SplitHostPort(a)
		n, _ := strconv.Atoi(p)
		rules = append(rules, netx.Rule{Host: h, Port: n, Purpose: "test"})
	}
	return netx.NewPolicy(rules...)
}

// files returns the PEM files a server needs: the CA, the certificate and the key.
func (p testPKI) files(t testing.TB) (ca, crt, key []byte) {
	t.Helper()
	k, err := x509.MarshalPKCS8PrivateKey(p.server.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return p.caPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.server.Certificate[0]}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k})
}
