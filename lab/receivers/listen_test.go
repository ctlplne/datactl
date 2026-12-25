package receivers_test

import (
	"testing"

	"github.com/ctlplne/datactl/lab/receivers"
)

// The recorder that containers talk to listens on one address, never on all.
func TestSMTPRecorderListensOnOneAddressOnly(t *testing.T) {
	for _, host := range []string{"0.0.0.0", "::", "somewhere.example"} {
		if s, err := receivers.NewSMTP(receivers.SMTPOptions{Host: host}); err == nil {
			s.Close()
			t.Errorf("listening on %q was accepted", host)
		}
	}
	s, err := receivers.NewSMTP(receivers.SMTPOptions{Host: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.Address() == "" {
		t.Fatal("no address")
	}
}
