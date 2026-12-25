package netx

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"testing"
)

func TestRules(t *testing.T) {
	cases := []struct {
		rule Rule
		host string
		port int
		want bool
	}{
		{Rule{Host: "db.internal", Port: 5432}, "db.internal", 5432, true},
		{Rule{Host: "db.internal", Port: 5432}, "DB.internal.", 5432, true},
		{Rule{Host: "db.internal", Port: 5432}, "db.internal", 5433, false},
		{Rule{Host: "*.example.com"}, "api.example.com", 443, true},
		{Rule{Host: "*.example.com"}, "example.com", 443, false},
		{Rule{Host: "*.example.com"}, "badexample.com", 443, false},
		{Rule{Host: "10.0.0.0/8"}, "10.2.3.4", 22, true},
		{Rule{Host: "10.0.0.0/8"}, "11.2.3.4", 22, false},
		{Rule{Host: "::1/128"}, "::1", 80, true},
	}
	for _, c := range cases {
		if got := c.rule.matches(c.host, c.port); got != c.want {
			t.Errorf("%+v matches %s:%d = %v, want %v", c.rule, c.host, c.port, got, c.want)
		}
	}
}

func TestDialRefusesAndReports(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}

	var attempts []Attempt
	p := NewPolicy()
	p.Observe(func(a Attempt) { attempts = append(attempts, a) })
	client := &http.Client{Transport: p.Transport()}

	if resp, err := client.Get(srv.URL); !errors.Is(err, ErrNotAllowed) {
		if resp != nil {
			resp.Body.Close()
		}
		t.Fatalf("an empty policy must refuse, got %v", err)
	}
	p.Set([]Rule{{Host: "127.0.0.1", Port: port, Purpose: "test"}})
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(attempts) != 2 || attempts[0].Allowed || !attempts[1].Allowed || attempts[1].Purpose != "test" {
		t.Fatalf("attempts not recorded correctly: %+v", attempts)
	}
	if _, err := p.DialContext(context.Background(), "tcp", net.JoinHostPort("localhost", u.Port())); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("a different name for the same address must be refused, got %v", err)
	}
}

func TestAShieldLooksAtTheAddressNotTheName(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	p := NewPolicy(Rule{Host: "localhost", Port: port}, Rule{Host: "127.0.0.1", Port: port}, Rule{Host: "::ffff:127.0.0.1", Port: port})
	hosts := []string{"localhost", "127.0.0.1", "[::ffff:127.0.0.1]"}
	client := &http.Client{Transport: p.Transport()}
	for _, h := range hosts {
		if resp, err := client.Get("http://" + h + ":" + u.Port()); err != nil {
			t.Fatalf("%s without a shield: %v", h, err)
		} else {
			resp.Body.Close()
		}
	}
	client.CloseIdleConnections()
	p.Shield(OfTheHost)
	hits = 0
	for _, h := range hosts {
		if resp, err := client.Get("http://" + h + ":" + u.Port()); !errors.Is(err, ErrNotAllowed) {
			if resp != nil {
				resp.Body.Close()
			}
			t.Errorf("%s behind a shield: %v", h, err)
		}
	}
	if hits != 0 {
		t.Errorf("the server was reached %d times", hits)
	}
}

func TestAddressesOfTheHost(t *testing.T) {
	for a, want := range map[string]bool{
		"127.0.0.1": true, "127.8.9.10": true, "::1": true, "0.0.0.0": true, "::": true, "::ffff:127.0.0.1": true,
		"169.254.169.254": true, "169.254.170.2": true, "fe80::1%eth0": true, "fd00:ec2::254": true, "100.100.100.200": true,
		"10.1.2.3": false, "192.168.1.10": false, "100.100.100.201": false, "fd12:3456::1": false, "203.0.113.7": false, "2001:db8::1": false,
	} {
		if got := OfTheHost(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s: %t", a, got)
		}
	}
}
