package crypto

import (
	stdcrypto "crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestRSASignerAndThumbprints(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	certDER, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	bundle := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})...)
	s, err := ParseRSASigner(bundle)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := s.SignRS256([]byte("message"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("message"))
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, stdcrypto.SHA256, sum[:], sig); err != nil {
		t.Fatal(err)
	}
	t1, t256, err := CertificateThumbprints(bundle)
	want := sha256.Sum256(certDER)
	if err != nil || t256 != base64.RawURLEncoding.EncodeToString(want[:]) || t1 == "" {
		t.Fatalf("%q %q %v", t1, t256, err)
	}
	pkcs1 := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if _, err := ParseRSASigner(pkcs1); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "-----BEGIN " + "PRIVATE KEY-----\nQUJD\n-----END " + "PRIVATE KEY-----", "-----BEGIN " + "ENCRYPTED PRIVATE KEY-----\nQUJD\n-----END " + "ENCRYPTED PRIVATE KEY-----"} {
		if _, err := ParseRSASigner([]byte(bad)); err == nil || strings.Contains(err.Error(), "QUJD") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if _, _, err := CertificateThumbprints([]byte("x")); err == nil {
		t.Fatal("no certificate accepted")
	}
}
