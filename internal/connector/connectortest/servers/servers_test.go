package servers

import (
	"net"
	"strings"
	"testing"
)

// greeter accepts connections and sends a few bytes, as a database server does.
func greeter(t *testing.T) (host string, port string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte{0x4a, 0, 0, 0, 0x0a})
			c.Close()
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	return h, p
}

func TestAServerNamedByTheEnvironmentIsUsedAndLeftAlone(t *testing.T) {
	h, p := greeter(t)
	t.Setenv("DATACTL_TEST_FAKESQL_DSN", "scan:p@ss:word@"+h+":"+p)
	s, err := start(Spec{Kind: "fakesql"})
	if err != nil {
		t.Fatal(err)
	}
	if !s.External() || s.User != "scan" || s.Password != "p@ss:word" || s.Addr() != h+":"+p || s.Container != "" {
		t.Errorf("%+v", s)
	}
	s.close() // must not try to stop anything
	if _, err := s.Exec(t.Context(), "true"); err == nil {
		t.Error("an external server has no container to run a command in")
	}
}

func TestEnvironmentDSNsAreValidated(t *testing.T) {
	for _, dsn := range []string{"nohost", "user:pw@nohostport", "user:pw@host:notaport"} {
		t.Setenv("DATACTL_TEST_FAKESQL_DSN", dsn)
		if _, err := start(Spec{Kind: "fakesql"}); err == nil || !strings.Contains(err.Error(), "DATACTL_TEST_FAKESQL_DSN") {
			t.Errorf("%q: %v", dsn, err)
		}
	}
}

// Without a server or a way to start one the test fails and says what to do;
// it does not skip.
func TestNothingAvailableFailsWithAnExplanation(t *testing.T) {
	t.Setenv("DATACTL_TEST_FAKESQL_DSN", "")
	t.Setenv("PATH", t.TempDir())
	_, err := start(Spec{Kind: "fakesql", Port: 3306})
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, want := range []string{"DATACTL_TEST_FAKESQL_DSN", "docker"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the explanation does not mention %s: %v", want, err)
		}
	}
	if _, err := start(Spec{}); err == nil {
		t.Error("a spec without a kind")
	}
}

func TestImageSelectionNeverPulls(t *testing.T) {
	t.Setenv("DATACTL_TEST_FAKESQL_IMAGE", "")
	_, err := pickImage(Spec{Kind: "fakesql", Images: []string{"registry.invalid/never-here:1"}}, defaults{})
	if err == nil || !strings.Contains(err.Error(), "never pulled") {
		t.Errorf("an image that is not local must be reported, not pulled: %v", err)
	}
}

func TestReadinessNeedsAGreeting(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { // accepts and closes without a word, like a port forward to nothing
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	s := &Server{Host: h}
	s.Port = atoi(p)
	if err := waitReady(s, 1500e6, nil); err == nil {
		t.Error("a port that accepts and says nothing is not a ready server")
	}
}

func atoi(s string) int {
	n := 0
	for _, r := range s {
		n = n*10 + int(r-'0')
	}
	return n
}
