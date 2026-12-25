package ids

import (
	"bytes"
	"testing"
	"testing/quick"
	"time"
)

func TestNewIsVersion7AndIncreasing(t *testing.T) {
	prev := New()
	for range 20000 {
		u := New()
		if u[6]>>4 != 7 || u[8]>>6 != 2 {
			t.Fatalf("wrong version or variant: %s", u)
		}
		if bytes.Compare(u[:], prev[:]) <= 0 {
			t.Fatalf("not increasing: %s then %s", prev, u)
		}
		prev = u
	}
	if d := time.Since(prev.Time()); d < -time.Minute || d > time.Minute {
		t.Fatalf("embedded time is off by %s", d)
	}
}

func TestFormatRoundTrip(t *testing.T) {
	f := func(u UUID) bool {
		s := Format("src", u)
		back, err := Parse("src", s)
		if err != nil || back != u {
			return false
		}
		hy, err := ParseUUID(u.String())
		return err == nil && hy == u
	}
	if err := quick.Check(f, nil); err != nil {
		t.Fatal(err)
	}
}

func TestParseRejectsOtherTypesAndNoise(t *testing.T) {
	good := Format("src", New())
	for _, s := range []string{"", "src_", good + "0", "fnd_" + good[4:], good[:10] + "u" + good[11:], "src_8" + good[5:]} {
		if _, err := Parse("src", s); err == nil {
			t.Errorf("Parse accepted %q", s)
		}
	}
}
