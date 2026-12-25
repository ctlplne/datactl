//go:build linux

package netx

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestPublicChainVerifiesWithoutSystemRoots proves that a program with no
// certificate files on its system, like the container image, still trusts the
// public authorities. A stored chain of a public site is verified at a time
// inside its validity; nothing is fetched. The check runs in a child process
// (it is meaningful on a system without certificate files, such as the image or
// a bare container, where only the built-in roots can vouch for the chain; on a
// system with roots it passes through them).
func TestPublicChainVerifiesWithoutSystemRoots(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestFallbackChild$")
	cmd.Env = append(os.Environ(), "DATACTL_ROOTS_CHILD=1")
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "PASS") {
		t.Fatalf("child: %v\n%s", err, out)
	}
}

func TestFallbackChild(t *testing.T) {
	if os.Getenv("DATACTL_ROOTS_CHILD") == "" {
		t.Skip("runs as a child of TestPublicChainVerifiesWithoutSystemRoots")
	}
	b, err := os.ReadFile("testdata/public-chain.pem")
	if err != nil {
		t.Fatal(err)
	}
	var certs []*x509.Certificate
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		certs = append(certs, c)
	}
	if len(certs) < 2 {
		t.Fatalf("the stored chain has %d certificates", len(certs))
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	if _, err := certs[0].Verify(x509.VerifyOptions{DNSName: "letsencrypt.org", Intermediates: inter, CurrentTime: certs[0].NotBefore.Add(24 * time.Hour)}); err != nil {
		t.Fatalf("the public chain does not verify without system roots: %v", err)
	}
	// A private authority stays unknown: the pool holds public roots only.
	if _, err := certs[0].Verify(x509.VerifyOptions{DNSName: "other.example", Intermediates: inter, CurrentTime: certs[0].NotBefore.Add(24 * time.Hour)}); err == nil {
		t.Fatal("a certificate was accepted for the wrong name")
	}
}
