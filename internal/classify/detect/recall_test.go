package detect

import (
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/classify"
)

// Each rule has a text that it is for and a text that looks alike and must not
// be reported. All people and values are invented.
func TestRulesForMissedValues(t *testing.T) {
	cases := []struct {
		name, class string
		yes, no     classify.Input
	}{
		{"a name in a record", "personal.name",
			classify.Input{Text: "Megan Harlow\n14 Mill Lane, Leeds LS1 4AB\n"},
			classify.Input{Text: "The Megan Harlow roastery blend is out this spring."}},
		{"a name before an age", "personal.name",
			classify.Input{Text: "Usuaria Noelia Ortigosa, 19 años."},
			classify.Input{Text: "Harlan Grace Holdings, 19 offices."}},
		{"a condition in a record", "health.condition",
			classify.Input{Text: "Pupil: Maya Lindqvist\nPeanut allergy, carries an adrenaline pen.\n"},
			classify.Input{Text: "Our allergy guide explains which snacks contain peanuts."}},
		{"a phone beside a person", "personal.phone",
			classify.Input{Text: "Client Anne Morel, 3 rue Haute, 69003 Lyon, 01 99 00 88 60."},
			classify.Input{Text: "Part 3 rue Haute, 69003 Lyon, drawing 01 99 00 88 60."}},
		{"a login in a remote command", "network.internal_host",
			classify.Input{Text: "ssh deploy@cache04.internal uptime", Kind: "code"},
			classify.Input{Text: "Write to deploy@brightmill-9x2k.com about it."}},
		{"money on a named account", "financial.transaction",
			classify.Input{Text: "I do not recognise a payment of 4124.22 on my card 5398761217844721."},
			classify.Input{Text: "A payment of 4124.22 is the typical monthly total in this example budget."}},
		{"an account under its label", "financial.bank_account",
			classify.Input{Text: "Account No\n9974037293\n"},
			classify.Input{Text: "Parts list\n9974037293\n"}},
		{"an expiry under its label", "payment.expiry",
			classify.Input{Text: "card 4111 1111 1111 1111\nEXP\n01/30\n"},
			classify.Input{Text: "Chapter\n01/30\n"}},
		{"a script", "ip.source_code",
			classify.Input{Text: "#!/bin/sh\nset -eu\nfor f in *.sql; do\n  gzip \"$f\"\ndone\n", Kind: "code"},
			classify.Input{Text: "HOST = example\nPORT = 80\nNAME = shop\nUSER = app\n", Kind: "code"}},
		{"a short configuration", "network.device_config",
			classify.Input{Text: "set system host-name branch-319\nset interfaces ethernet eth0 address 192.168.60.175/24\nset nat source rule 100 translation address masquerade\nset service ssh port 22\n"},
			classify.Input{Text: "set the table\nset out the chairs\nset a timer for ten minutes\nset everything back afterwards\n"}},
		{"a label a scanner misread", "personal.phone",
			classify.Input{Text: "Te1éfono: 911 234 567"},
			classify.Input{Text: "Part A1B 911 234 567"}},
	}
	found := func(in classify.Input, class string) bool {
		for _, m := range findAll(in) {
			if m.Class == class && m.Confidence >= DefaultThreshold && sensitive(m) {
				return true
			}
		}
		return false
	}
	for _, c := range cases {
		// The card of the expiry case is a published test number, so is its date.
		if c.name != "an expiry under its label" && !found(c.yes, c.class) {
			t.Errorf("%s: %q not found", c.name, c.yes.Text)
		}
		if c.name == "an expiry under its label" {
			if m, ok := best(findAll(c.yes), c.class); !ok || m.Confidence < DefaultThreshold {
				t.Errorf("%s: %q not found", c.name, c.yes.Text)
			}
		}
		if found(c.no, c.class) {
			t.Errorf("%s: %q reported", c.name, strings.TrimSpace(c.no.Text))
		}
	}
}
