package netx

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/crypto"
)

func clientWith(t *testing.T, caPEM []byte) *http.Client {
	t.Helper()
	pool, err := RootsWith(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
}

// TestExtraAuthority: the right private authority is trusted, a wrong one is refused,
// and an unknown server certificate is refused without any.
func TestExtraAuthority(t *testing.T) {
	mine, err := crypto.NewSelfSignedTLS([]string{"127.0.0.1"}, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(mine.CertPEM, mine.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	if resp, err := clientWith(t, mine.CAPEM).Get(srv.URL); err != nil {
		t.Fatalf("the right authority was refused: %v", err)
	} else {
		resp.Body.Close()
	}
	other, err := crypto.NewSelfSignedTLS([]string{"127.0.0.1"}, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	refused := func(roots []byte, what string) {
		t.Helper()
		if resp, err := clientWith(t, roots).Get(srv.URL); err == nil {
			resp.Body.Close()
			t.Fatal(what)
		}
	}
	refused(other.CAPEM, "a wrong authority was accepted")
	refused(nil, "an unknown server certificate was accepted without an authority")
	if _, err := RootsWith([]byte("not a certificate")); err == nil {
		t.Fatal("garbage was accepted as an authority")
	}
}
