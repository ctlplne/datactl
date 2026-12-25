package detect

import (
	"testing"

	"github.com/ctlplne/datactl/internal/classify"
)

func TestTokenisedDataUnderTokenNames(t *testing.T) {
	body := randomish(alnum62, 24, 91)
	hexv := randomish("0123456789abcdef", 32, 92)
	cell := func(f, v string) classify.Input { return classify.Input{Field: f, Text: v, Kind: "cell"} }
	pos := []struct {
		in    classify.Input
		class string
	}{
		{cell("card_token", "tok_"+body), "payment.pan"},
		{cell("card_token", body), "payment.pan"},
		{cell("payment_token", "pm_"+body), "payment.pan"},
		{cell("payment_token", hexv), "payment.pan"},
		{cell("cc_token", "tkn_"+body), "payment.pan"},
		{cell("pan_token", hexv), "payment.pan"},
		{cell("customer_token", "cus_"+body), "personal.identity_bundle"},
		{cell("patient_token", hexv), "personal.identity_bundle"},
		{cell("ssn_token", "tok_"+body), "personal.gov_id.us_ssn"},
		{cell("email_token", "tkn_"+body), "personal.email"},
		{cell("phone_token", "tok_"+body), "personal.phone"},
		{cell("iban_token", "tok_"+body), "financial.iban"},
		{cell("vault_ref", "vault:"+body), "payment.pan"},
		{cell("vault_ref", hexv), "payment.pan"},
		{cell("card_ref", "ref_"+body), "payment.pan"},
		{cell("dob_token", hexv), "personal.dob"},
		{classify.Input{Text: "{\"card_token\": \"tok_" + body + "\", \"amount\": 12}"}, "payment.pan"},
		{classify.Input{Text: "payment_token=pm_" + body}, "payment.pan"},
		{classify.Input{Text: "customer_token: " + hexv}, "personal.identity_bundle"},
	}
	for i, c := range pos {
		m, ok := best(findAll(c.in), c.class)
		if !ok || m.Confidence < 0.7 || m.State != classify.StateTokenized {
			t.Errorf("tokenised %d (%s): %s at %.2f state %q, want tokenized", i, c.in.Field, c.class, m.Confidence, m.State)
		}
		for _, o := range findAll(c.in) {
			if (o.Class == "credential.generic_secret" || o.Class == "credential.password") && o.Confidence >= DefaultThreshold {
				t.Errorf("tokenised %d (%s) is reported as a %s at %.2f", i, c.in.Field, o.Class, o.Confidence)
			}
		}
	}
	// Real credentials stay credentials.
	for _, f := range []string{"api_token", "access_token", "auth_token", "bearer_token", "refresh_token", "session_token", "secret", "token", "client_secret", "user_token"} {
		if m, ok := best(findAll(cell(f, body)), "credential.generic_secret"); !ok || m.Confidence < 0.7 {
			t.Errorf("%s: a credential was not reported (%.2f)", f, m.Confidence)
		}
	}
	// A real card number under a token name is a card number, not a token.
	for _, v := range []string{"4111111111111111"} {
		for _, m := range findAll(cell("card_token", v)) {
			if m.Class == "payment.pan" && m.State == classify.StateTokenized {
				t.Errorf("a plain card number under card_token was reported as tokenised")
			}
		}
	}
	// Masked values keep the masked state.
	for _, m := range findAll(cell("card_number", "411111******1111")) {
		if m.Class == "payment.pan" && m.State != classify.StateMasked {
			t.Errorf("masked card number has state %q", m.State)
		}
	}
	// Counts and settings named with the word are not data.
	for _, c := range []classify.Input{cell("max_tokens", "4096"), cell("token_count", "1520"), cell("prompt_tokens", "88")} {
		for _, m := range findAll(c) {
			if m.Confidence >= DefaultThreshold && (m.Class == "payment.pan" || m.State == classify.StateTokenized) {
				t.Errorf("%s=%s reported as %s", c.Field, c.Text, m.Class)
			}
		}
	}
}
