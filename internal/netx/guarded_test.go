package netx_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/ctlplne/datactl/internal/netx"
)

func TestGuardedTransportRefusesInternalAddressesUnlessAllowed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	pol := netx.NewPolicy(netx.Rule{Host: u.Hostname(), Port: mustPort(t, u), Purpose: "test"})
	if err := get(pol.GuardedTransport(false), srv.URL); !errors.Is(err, netx.ErrPrivate) {
		t.Fatalf("a loopback destination was reached: %v", err)
	}
	if err := get(pol.GuardedTransport(true), srv.URL); err != nil {
		t.Fatal(err)
	}
	// A shield holds even where the private network is open.
	shielded := netx.NewPolicy(netx.Rule{Host: u.Hostname(), Port: mustPort(t, u), Purpose: "test"})
	shielded.Shield(netx.OfTheHost)
	if err := get(shielded.GuardedTransport(true), srv.URL); !errors.Is(err, netx.ErrNotAllowed) {
		t.Fatalf("a shielded policy reached loopback: %v", err)
	}
	// A host that is not configured is refused whatever the setting.
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer other.Close()
	if err := get(pol.GuardedTransport(true), other.URL); !errors.Is(err, netx.ErrNotAllowed) {
		t.Fatalf("an unconfigured port was reached: %v", err)
	}
}

func get(rt http.RoundTripper, address string) error {
	resp, err := (&http.Client{Transport: rt}).Get(address)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func mustPort(t *testing.T, u *url.URL) int {
	t.Helper()
	var p int
	for _, c := range u.Port() {
		p = p*10 + int(c-'0')
	}
	return p
}
