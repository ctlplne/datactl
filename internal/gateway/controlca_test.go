package gateway_test

import (
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/gateway"
)

// A gateway told to trust an authority for the control plane refuses something
// that is not a certificate, and accepts a real one. That a wrong authority makes
// the handshake fail is tested where the roots are built, in internal/netx.
func TestControlAuthorityMustBeACertificate(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, err := gateway.New(gateway.Config{ServerURL: "https://control.invalid", Token: "x", StateDir: t.TempDir(), ControlCA: []byte("not a certificate"), Log: log}); err == nil {
		t.Fatal("a gateway started with a control plane authority that is no certificate")
	}
	ss, err := crypto.NewSelfSignedTLS([]string{"control.example.test"}, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gateway.New(gateway.Config{ServerURL: "https://control.invalid", Token: "x", StateDir: t.TempDir(), ControlCA: ss.CAPEM, Log: log}); err != nil {
		t.Fatalf("a real authority was refused: %v", err)
	}
}
