package detect

import (
	"testing"

	"github.com/ctlplne/datactl/internal/classify"
)

// More hard negatives, one or more for each class family.
func TestHardNegativesByClass(t *testing.T) {
	cpf := gen(t, "529", 11, cpfValid)
	runNeg(t, []negCase{
		{"itin shape without label", classify.Input{Text: "part 912-70-1234 in stock"}, "personal.gov_id.us_itin"},
		{"ein shape without label", classify.Input{Text: "ref 47-1234567 filed"}, "personal.gov_id.us_ein"},
		{"nino shape without label", classify.Input{Text: "code CE654321B in the catalogue"}, "personal.gov_id.uk_nino"},
		{"nric shape bad letter", classify.Input{Text: "NRIC S1234567A"}, "personal.gov_id.sg_nric"},
		{"cpf bad check digits", classify.Input{Text: "CPF " + cpf[:10] + string('0'+(cpf[10]-'0'+1)%10)}, "personal.gov_id.br_cpf"},
		{"cnpj repeated digits", classify.Input{Text: "CNPJ 00000000000000"}, "personal.gov_id.br_cnpj"},
		{"aadhaar wrong check", classify.Input{Text: "Aadhaar 2345 6789 0123"}, "personal.gov_id.in_aadhaar"},
		{"passport word alone", classify.Input{Text: "Please bring your passport to the interview."}, "personal.gov_id.passport"},
		{"driver licence word alone", classify.Input{Text: "A driver's license is required to rent a car."}, "personal.gov_id.us_drivers_license"},
		{"mrn label without value", classify.Input{Text: "Enter the MRN in the box below."}, "health.mrn"},
		{"member id label without value", classify.Input{Text: "Your member ID is printed on the card."}, "health.member_id"},
		{"cvv word without digits", classify.Input{Text: "The CVV is on the back of the card."}, "payment.cvv"},
		{"cvv five digits", classify.Input{Field: "cvv", Text: "12345"}, "payment.cvv"},
		{"expiry word without date", classify.Input{Text: "Check the expiry before use."}, "payment.expiry"},
		{"track-like semicolon text", classify.Input{Text: "a;b;c=1;d=2?"}, "payment.track_data"},
		{"swift bad country", classify.Input{Field: "swift_code", Text: "ABCDXXYY"}, "financial.swift_bic"},
		{"bank account text value", classify.Input{Field: "account_number", Text: "n/a"}, "financial.bank_account"},
		{"base58 bad checksum", classify.Input{Text: "send 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"}, "financial.crypto_wallet"},
		{"eip55 bad case", classify.Input{Text: "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD"}, "financial.crypto_wallet"},
		{"amount without context", classify.Input{Text: "the widget costs $15.00 each"}, "financial.transaction"},
		{"short biometric value", classify.Input{Field: "fingerprint", Text: "yes"}, "personal.biometric"},
		{"username empty-ish", classify.Input{Field: "username", Text: "--"}, "personal.username"},
		{"religion field bad value", classify.Input{Field: "religion", Text: "123456"}, "personal.religion"},
		{"nationality word in code", classify.Input{Text: "let german = true"}, "personal.nationality"},
		{"phone with extension word", classify.Input{Text: "extension 4521 or ext. 12"}, "personal.phone"},
		{"hash not password", classify.Input{Field: "etag", Text: randomish("0123456789abcdef", 40, 8)}, "credential.password"},
		{"employee word without id", classify.Input{Text: "Every employee ID badge must be worn."}, "employment.employee_id"},
		{"npi shape without label", classify.Input{Text: "item 1234567893 shipped"}, "health.us_npi"},
		{"aba shape without label", classify.Input{Text: "item 021000021 shipped"}, "financial.us_routing"},
		{"dea shape without label", classify.Input{Text: "model AB1234563 in stock"}, "health.us_dea"},
		{"imei shape without label", classify.Input{Text: "serial " + gen(t, "3567", 15, luhn)}, "personal.device_id"},
		{"internal host word", classify.Input{Text: "the local network is fine and the internal audit passed"}, "network.internal_host"},
		{"public ip word", classify.Input{Text: "an ip address is a number"}, "personal.ip_address"},
	})
}

func TestConfidenceRisesWithEvidence(t *testing.T) {
	type step struct {
		name string
		in   classify.Input
	}
	chains := map[string][]step{
		"personal.gov_id.us_ssn": {
			{"bare digits", classify.Input{Text: "536904399"}},
			{"dashed", classify.Input{Text: "536-90-4399"}},
			{"with context", classify.Input{Text: "SSN 536-90-4399"}},
			{"with field and context", classify.Input{Field: "ssn", Text: "SSN 536-90-4399"}},
		},
		"payment.pan": {
			{"bare luhn", classify.Input{Text: gen(t, "453914", 16, luhn)}},
			{"with label", classify.Input{Text: "card number " + gen(t, "453914", 16, luhn)}},
			{"with field and label", classify.Input{Field: "card_number", Text: "card number " + gen(t, "453914", 16, luhn)}},
		},
		"personal.dob": {
			{"label", classify.Input{Text: "born 1985-03-14"}},
			{"field", classify.Input{Field: "dob", Text: "1985-03-14"}},
		},
	}
	for class, steps := range chains {
		prev := -1.0
		for _, s := range steps {
			m, ok := best(findAll(s.in), class)
			conf := 0.0
			if ok {
				conf = m.Confidence
			}
			if conf+1e-9 < prev {
				t.Errorf("%s: %q gives %.2f, lower than the previous step %.2f", class, s.name, conf, prev)
			}
			prev = conf
		}
		if prev < 0.8 {
			t.Errorf("%s: the best-evidenced case only reaches %.2f", class, prev)
		}
	}
	// Format alone never reaches the threshold for ID classes with no check digit.
	for _, in := range []classify.Input{{Text: "reference 536-90-4399 noted"}, {Text: "code CE654321B noted"}, {Text: "reference 47-1234567 noted"}, {Text: "part 912-70-1234 noted"}} {
		for _, m := range findAll(in) {
			if m.Confidence >= DefaultThreshold && m.State != classify.StateTest && (m.Class == "personal.gov_id.us_ssn" || m.Class == "personal.gov_id.uk_nino" || m.Class == "personal.gov_id.us_ein" || m.Class == "personal.gov_id.us_itin") {
				t.Errorf("%s reached %.2f on format alone", m.Class, m.Confidence)
			}
		}
	}
}

func TestCodeSegmentsKeepSecretDetection(t *testing.T) {
	text := "const apiKey = \"sk-" + randomish(alnum62, 48, 77) + "\";\nfunction main() { return apiKey; }\n"
	in := classify.Input{Text: text, Kind: "code"}
	if m, ok := best(findAll(in), "credential.ai_api_key"); !ok || m.Confidence < 0.9 {
		t.Errorf("secret in code not found: %v", ok)
	}
}

// A sample marker inside an email address, host name or path is not wording
// about the value, and the plain word "card" beside a valid number is a label.
func TestContextTermsMustBeWordsOfTheirOwn(t *testing.T) {
	pan := gen(t, "406281", 16, luhn)
	for _, tx := range []string{
		"Please send the receipt to zoe.angstrom@leak.example, card " + pan + ".",
		"see https://test.shop.example/orders/v1 and card " + pan,
		"file sample_data.csv, card " + pan,
		"Karte " + pan, "tarjeta " + pan, "carte " + pan, "カード " + pan,
	} {
		m := best1(t, classify.Input{Text: tx}, "payment.pan")
		if m.Confidence < 0.8 || m.State == classify.StateTest {
			t.Errorf("%q: confidence %.2f state %q, want a confident live card", tx, m.Confidence, m.State)
		}
		for _, s := range m.Contrary {
			if s.Kind == "test_context" || s.Kind == "negative_term" {
				t.Errorf("%q: unexpected contrary %v", tx, s)
			}
		}
	}
	// A real marker word beside the value still says sample, and the documented
	// test number stays a test value.
	if m := best1(t, classify.Input{Text: "sample card " + pan}, "payment.pan"); m.State != classify.StateTest {
		t.Errorf("sample wording must set the state")
	}
	if m := best1(t, classify.Input{Text: "card 4242424242424242"}, "payment.pan"); m.State != classify.StateTest {
		t.Errorf("published test card must stay a test value")
	}
	// The address itself keeps the documentation-domain rule.
	if m := best1(t, classify.Input{Text: "mail zoe.angstrom@leak.example now"}, "personal.email"); m.State != classify.StateTest {
		t.Errorf("reserved domain must stay test")
	}
}
