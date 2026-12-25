package cli

import (
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/ctlplne/datactl/internal/secretref"
)

// The certificates and keys of the channels are read only from where the
// operator set credentials aside, like every other credential of the host.
func TestChannelCertificatesComeFromTheSecretsDirectories(t *testing.T) {
	h := httptest.NewTLSServer(http.NotFoundHandler())
	defer h.Close()
	pair := h.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
	inside, outside := t.TempDir(), t.TempDir()
	write := func(dir, name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cert, k := write(inside, "gw.pem", certPEM), write(inside, "gw.key", keyPEM)
	place := secretref.Place{Dirs: []string{inside}}

	server, client, err := mailTLS(place, cert, k, cert, cert)
	if err != nil {
		t.Fatal(err)
	}
	if server == nil || server.ClientCAs == nil || client.RootCAs == nil {
		t.Fatal("TLS was not set up")
	}
	// The next hop may be verified by a public authority or the given one; a
	// client certificate only by the given one.
	if server.ClientCAs.Equal(client.RootCAs) {
		t.Error("client certificates would be accepted from any public authority")
	}
	icap, err := serverTLS(place, cert, k)
	if err != nil || icap == nil {
		t.Fatalf("icap: %v", err)
	}
	for name, args := range map[string][2]string{
		"certificate elsewhere": {write(outside, "c.pem", certPEM), k},
		"key elsewhere":         {cert, write(outside, "k.key", keyPEM)},
	} {
		if _, err := serverTLS(place, args[0], args[1]); err == nil {
			t.Errorf("%s was read", name)
		}
	}
	if _, _, err := mailTLS(place, "", "", "", write(outside, "ca.pem", certPEM)); err == nil {
		t.Error("an authority outside the secrets directories was read")
	}
}
