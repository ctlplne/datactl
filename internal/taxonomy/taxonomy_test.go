package taxonomy

import "testing"

func TestBuiltinClassesAreWellFormed(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range Builtin() {
		if seen[c.ID] {
			t.Errorf("duplicate class %s", c.ID)
		}
		seen[c.ID] = true
		if !c.Tier.Valid() {
			t.Errorf("%s has invalid tier %q", c.ID, c.Tier)
		}
		if c.Name == "" || c.Description == "" {
			t.Errorf("%s needs a name and description", c.ID)
		}
		if c.Family != Family(c.ID) {
			t.Errorf("%s family %q does not match id", c.ID, c.Family)
		}
	}
	if len(seen) < 70 {
		t.Fatalf("unexpectedly few classes: %d", len(seen))
	}
}

func TestWithin(t *testing.T) {
	cases := []struct {
		id, pattern string
		want        bool
	}{
		{"personal.gov_id.us_ssn", "personal.gov_id", true},
		{"personal.gov_id.us_ssn", "personal.gov_id.*", true},
		{"personal.gov_id.us_ssn", "personal", true},
		{"personal.gov_id.us_ssn", "*", true},
		{"personal.gov_id.us_ssn", "personal.gov", false},
		{"payment.pan", "personal", false},
		{"payment.pan", "payment.pan", true},
	}
	for _, c := range cases {
		if got := Within(c.id, c.pattern); got != c.want {
			t.Errorf("Within(%q,%q)=%v want %v", c.id, c.pattern, got, c.want)
		}
	}
}

func TestTierOrderingFailsClosed(t *testing.T) {
	if !TierRestricted.AtLeast(TierConfidential) || TierInternal.AtLeast(TierConfidential) {
		t.Fatal("tier ordering is wrong")
	}
	if !Tier("typo").AtLeast(TierRestricted) {
		t.Fatal("an unknown tier must be treated as restricted")
	}
	if TierOf("custom.unknown") != TierConfidential {
		t.Fatal("unknown classes must not default to public")
	}
}
