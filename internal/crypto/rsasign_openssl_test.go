package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// openssl runs the program, which shares no code with this package. The test
// fails, and does not skip, where it is missing.
func openssl(t *testing.T, args ...string) []byte {
	t.Helper()
	var out, stderr bytes.Buffer
	cmd := exec.Command("openssl", args...)
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("this test needs the openssl program on PATH: openssl %s: %v: %s", args[0], err, stderr.String())
	}
	return out.Bytes()
}

// A token signed by OpenSSL with a key made for this test. RS256 is
// deterministic, so the two signatures must be the same bytes, and each
// implementation must accept the other's.
func TestRS256AgainstOpenSSL(t *testing.T) {
	dir := t.TempDir()
	at := func(n string) string { return filepath.Join(dir, n) }
	openssl(t, "genrsa", "-out", at("key.pem"), "2048")
	openssl(t, "rsa", "-in", at("key.pem"), "-pubout", "-out", at("pub.pem"))
	enc := base64.RawURLEncoding
	signing := enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + enc.EncodeToString([]byte(`{"iss":"test","exp":2000000000}`))
	if err := os.WriteFile(at("message"), []byte(signing), 0o600); err != nil {
		t.Fatal(err)
	}
	theirs := openssl(t, "dgst", "-sha256", "-sign", at("key.pem"), at("message"))

	pemKey, err := os.ReadFile(at("key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ParseRSASigner(pemKey)
	if err != nil {
		t.Fatal(err)
	}
	ours, err := signer.SignRS256([]byte(signing))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ours, theirs) {
		t.Fatalf("signatures differ: %d and %d bytes", len(ours), len(theirs))
	}
	if err := os.WriteFile(at("ours"), ours, 0o600); err != nil {
		t.Fatal(err)
	}
	openssl(t, "dgst", "-sha256", "-verify", at("pub.pem"), "-signature", at("ours"), at("message"))
	// And a changed message is refused, so the verification means something.
	if err := os.WriteFile(at("other"), []byte(signing+"x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("openssl", "dgst", "-sha256", "-verify", at("pub.pem"), "-signature", at("ours"), at("other")).Run(); err == nil {
		t.Fatal("openssl accepted the signature for another message")
	}
}

// Thumbprints as OpenSSL computes them for a certificate made for this test.
func TestCertificateThumbprintsAgainstOpenSSL(t *testing.T) {
	dir := t.TempDir()
	at := func(n string) string { return filepath.Join(dir, n) }
	openssl(t, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", at("key.pem"), "-out", at("cert.pem"), "-subj", "/CN=datactl-test", "-days", "1")
	thumb := func(digest string) string {
		out := string(openssl(t, "x509", "-in", at("cert.pem"), "-noout", "-fingerprint", "-"+digest))
		_, v, ok := strings.Cut(strings.TrimSpace(out), "=")
		if !ok {
			t.Fatalf("unexpected output %q", out)
		}
		b, err := hex.DecodeString(strings.ReplaceAll(v, ":", ""))
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	pemCert, err := os.ReadFile(at("cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	t1, t256, err := CertificateThumbprints(pemCert)
	if err != nil || t1 != thumb("sha1") || t256 != thumb("sha256") {
		t.Fatalf("%q %q %v", t1, t256, err)
	}
}

// The keyed hash of shared key signing, against RFC 4231 test case 2.
func TestHMACSHA256KnownAnswer(t *testing.T) {
	got := hex.EncodeToString(HMACSHA256([]byte("Jefe"), []byte("what do ya want for nothing?")))
	if got != "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843" {
		t.Fatal(got)
	}
}
