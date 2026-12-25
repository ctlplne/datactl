package detect

import (
	"strings"

	"github.com/ctlplne/datactl/internal/classify"
)

// Published test values. Every entry comes from vendor or registry
// documentation (payment processors' test card pages, the SWIFT IBAN registry
// examples, the SSA and CRA public notices, RFC 2606 and national regulators'
// reserved ranges). A match on one of these is reported with State test and a
// strong contrary signal.

var testPANs = toSet("4111111111111111", "4012888888881881", "4222222222222", "4242424242424242", "4000056655665556",
	"4000000000000002", "4000000000009995", "4000002500003155", "4000000000000069", "4000000000000127", "5555555555554444",
	"5105105105105100", "5200828282828210", "2223003122003222", "2223000048400011", "378282246310005", "371449635398431",
	"378734493671000", "6011111111111117", "6011000990139424", "6011601160116611", "30569309025904", "38520000023237",
	"3530111333300000", "3566002020360505", "6200000000000005", "6759649826438453", "6331101999990016", "36227206271667",
	"4917610000000000", "4462030000000000", "5019717010103742", "4000001240000000", "4000000760000002", "3056930009020004",
	"5424000000000015", "4005519200000004", "4009348888881881", "4012000033330026", "4012000077777777", "4217651111111119",
	"4500600000000061", "5431111111111111", "6011000991300009", "6011000990139424", "3566111111111113", "4444333322221111")

var testSSNs = toSet("078051120", "219099999", "457555462", "123456789", "987654321", "000000000", "111111111", "123121234")

var testIBANs = toSet("DE89370400440532013000", "GB82WEST12345698765432", "FR1420041010050500013M02606", "ES9121000418450200051332",
	"IT60X0542811101000000123456", "NL91ABNA0417164300", "CH9300762011623852957", "BE68539007547034", "AT611904300234573201",
	"PT50000201231234567890154", "SE4550000000058398257466", "DK5000400440116243", "NO9386011117947", "PL61109010140000071219812874",
	"FI2112345600000785", "IE29AIBK93115212345678", "LU280019400644750000", "GR1601101250000000012300695", "CZ6508000000192000145399",
	"HU42117730161111101800000000", "RO49AAAA1B31007593840000", "BG80BNBG96611020345678", "HR1210010051863000160", "LT121000011101001000",
	"LV80BANK0000435195001", "EE382200221020145685", "SI56263300012039086", "SK3112000000198742637541", "MT84MALT011000012345MTLCAST001S",
	"CY17002001280000001200527600", "LI21088100002324013AA", "MC5811222000010123456789030", "SM86U0322509800000000270100", "IS140159260076545510730339",
	"AD1200012030200359100100", "AL47212110090000000235698741", "AT483200000012345864", "BA391290079401028494")

var testNINOs = toSet("QQ123456C", "AB123456C", "JG103759A", "ZZ123456C", "AA123456A", "CE123456A")
var testSINs = toSet("046454286", "123456782", "000000000", "111111118")
var testTFNs = toSet("123456782", "000000000")
var testMedicare = toSet("2123456701", "2123456701")
var testEmpty = map[string]bool{}

func toSet(v ...string) map[string]bool {
	m := make(map[string]bool, len(v))
	for _, s := range v {
		m[s] = true
	}
	return m
}

// testValueEv checks digits against a published list and the filler rules.
func (c *ctx) testValueEv(e *ev, value string, list map[string]bool) {
	if list[value] {
		e.test("test_value", "value is a published test or example value")
		e.setState(classify.StateTest)
		e.published = true
		return
	}
	c.fillerEv(e, value)
}

// reservedDomains are domains and TLDs reserved for documentation and tests
// (RFC 2606, RFC 6761) or widely used for examples.
var reservedTLDs = []string{".test", ".example", ".invalid", ".localhost"}
var reservedDomains = []string{"example.com", "example.org", "example.net", "example.edu", "test.com", "domain.com", "email.com", "yourdomain.com", "company.com", "sample.com", "mydomain.com"}

func isReservedDomain(d string) bool {
	d = strings.ToLower(d)
	for _, t := range reservedTLDs {
		if strings.HasSuffix(d, t) {
			return true
		}
	}
	for _, r := range reservedDomains {
		if d == r || strings.HasSuffix(d, "."+r) {
			return true
		}
	}
	return d == "localhost"
}

// isTestPhone reports reserved or fictional numbers: NANP 555-01xx, Ofcom
// drama ranges, ACMA reserved mobiles, French ARCEP and German BNetzA
// fictional ranges. digits is the number without a country code or trunk
// prefix.
func isTestPhone(cc, national string) bool {
	switch cc {
	case "1":
		return len(national) == 10 && national[3:6] == "555" && national[6:8] == "01"
	case "44":
		for _, p := range []string{"7700900", "2079460", "1134960", "1144960", "1154960", "1164960", "1174960", "1184960", "1214960", "1314960", "1414960", "1514960", "1614960", "2890496", "2920180", "1632960", "9098790", "3069990"} {
			if strings.HasPrefix(national, p) {
				return true
			}
		}
	case "61":
		return strings.HasPrefix(national, "49157") || strings.HasPrefix(national, "255501") || strings.HasPrefix(national, "355501") || strings.HasPrefix(national, "755501") || strings.HasPrefix(national, "855501")
	case "33":
		return strings.HasPrefix(national, "19900") || strings.HasPrefix(national, "63998") || strings.HasPrefix(national, "73730") || strings.HasPrefix(national, "73731")
	case "49":
		return strings.HasPrefix(national, "3023125") || strings.HasPrefix(national, "6990009") || strings.HasPrefix(national, "2214710") || strings.HasPrefix(national, "8999998")
	}
	return false
}

// maskedBefore reports whether the value at start is the visible tail of a
// masked value such as ****1111, XXXX-XXXX-1111 or ••••1111, and returns the
// start of the mask.
func maskedBefore(t string, start int) (int, bool) {
	i := start
	n := 0
	if i > 0 && (t[i-1] == '-' || t[i-1] == ' ') {
		i-- // one separator may sit between the mask and the visible digits
	}
	for i > 0 && start-i < 48 {
		switch {
		case t[i-1] == '*' || t[i-1] == 'X' || t[i-1] == 'x' || t[i-1] == '#':
			i--
			n++
		case (t[i-1] == '-' || t[i-1] == ' ') && n > 0:
			i--
		case i >= 3 && (t[i-3:i] == "•" || t[i-3:i] == "●"):
			i -= 3
			n++
		default:
			if n >= 4 {
				for i < start && (t[i] == '-' || t[i] == ' ') {
					i++
				}
				return i, true
			}
			return start, false
		}
	}
	if n >= 4 {
		return i, true
	}
	return start, false
}

// tokenMarkerBefore reports whether a vault or processor token prefix such as
// "tok_" or "token:" directly precedes position p.
func (c *ctx) tokenMarkerBefore(p int) bool {
	b := strings.ToLower(c.text[max(0, p-12):p])
	for _, m := range []string{"tok_", "tkn_", "tok-", "token:", "token=", "token ", "vault:", "{{tok:", "tkn-", "pm_", "card_"} {
		if strings.HasSuffix(b, m) {
			return true
		}
	}
	return false
}

// stateContext sets the state from words near the value such as "masked" or
// "tokenized" and adds the matching contrary evidence.
func (c *ctx) stateContext(e *ev, start, end int) {
	if !c.hasHits() {
		return
	}
	if c.near("anon.marker", start, end) {
		e.neg("state", "nearby wording says the data is anonymised", wTestContext)
		e.setState(classify.StateAnonymized)
	}
	if h, ok := c.nearHit("mask.marker", start, end); ok && (end-start < 9 || !endingMarker[c.s.Lower[h.Start:h.End]]) {
		e.neg("state", "nearby wording says the value is masked", wNegContext)
		e.setState(classify.StateMasked)
	}
}

// endingMarker are the mask words that only say which digits are shown. A
// value of nine characters or more that follows them is shown in full.
var endingMarker = toSet("ending in", "ending with", "last four", "last 4")
