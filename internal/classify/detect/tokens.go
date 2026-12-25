package detect

import (
	"strings"

	"github.com/ctlplne/datactl/internal/classify"
)

// A value under a name such as card_token, payment_token, customer_token or
// vault_ref is not a leaked secret: it is the tokenised form of the data the
// name refers to. The detector reports the class of the underlying data in the
// state "tokenized", so that policy can treat the token as what it is, and the
// column name stops counting as evidence of a credential.

// tokenQualifiers maps the word before "token" to the class of the data that
// the token stands for. Words that name a credential (api, access, auth,
// bearer, refresh, session, csrf, oauth, device, user, account) are absent on
// purpose: user_token and device_token are usually credentials.
var tokenQualifiers = map[string]string{
	"card": "payment.pan", "pan": "payment.pan", "cc": "payment.pan", "credit_card": "payment.pan", "creditcard": "payment.pan", "debit_card": "payment.pan",
	"payment": "payment.pan", "pm": "payment.pan", "cardholder": "payment.pan", "karten": "payment.pan", "carte": "payment.pan", "tarjeta": "payment.pan",
	"ssn": "personal.gov_id.us_ssn", "social_security": "personal.gov_id.us_ssn",
	"passport": "personal.gov_id.passport", "passnummer": "personal.gov_id.passport",
	"dl": "personal.gov_id.us_drivers_license", "driver_license": "personal.gov_id.us_drivers_license", "drivers_license": "personal.gov_id.us_drivers_license",
	"email": "personal.email", "mail": "personal.email", "e_mail": "personal.email",
	"phone": "personal.phone", "mobile": "personal.phone", "msisdn": "personal.phone", "tel": "personal.phone", "telephone": "personal.phone",
	"name": "personal.name", "fullname": "personal.name", "full_name": "personal.name", "surname": "personal.name",
	"address": "personal.address", "street": "personal.address",
	"dob": "personal.dob", "birthdate": "personal.dob", "birth_date": "personal.dob", "birthday": "personal.dob",
	"iban": "financial.iban", "bank": "financial.bank_account", "bank_account": "financial.bank_account", "routing": "financial.us_routing",
	"customer": "personal.identity_bundle", "patient": "personal.identity_bundle", "member": "personal.identity_bundle", "person": "personal.identity_bundle",
	"nin": "personal.gov_id.uk_nino", "subscriber": "personal.identity_bundle", "employee": "personal.identity_bundle", "pii": "personal.identity_bundle", "identity": "personal.identity_bundle", "holder": "personal.identity_bundle",
}

// tokenWords are the words that say a value is a reference or surrogate.
var tokenWords = toSet("token", "tok", "tokens", "ref", "reference", "surrogate", "alias", "tokenized", "tokenised", "vault", "vault_ref", "vault_id", "pseudonym", "handle")

// tokenFieldClass reads a column or key name and returns the class of the data
// it holds a token of. generic is set for names that say "reference into a
// vault" without naming the data.
func tokenFieldClass(norm string) (class string, generic bool, ok bool) {
	if norm == "" || len(norm) > 60 {
		return "", false, false
	}
	segs := strings.Split(norm, "_")
	hasWord, wordIdx := false, -1
	for i, s := range segs {
		if tokenWords[s] {
			hasWord, wordIdx = true, i
			break
		}
	}
	if !hasWord {
		return "", false, false
	}
	// A credential qualifier next to the word wins: api_token is a secret.
	for _, s := range segs {
		switch s {
		case "api", "access", "auth", "bearer", "refresh", "session", "csrf", "xsrf", "oauth", "jwt", "secret", "private", "bot", "deploy", "push", "fcm", "apns", "login", "reset", "verification", "invite", "activation", "confirmation", "device", "max", "total", "prompt", "completion", "input", "output", "context", "count", "limit", "usage", "token_count":
			return "", false, false
		}
	}
	for n := 3; n >= 1; n-- {
		for i := 0; i+n <= len(segs); i++ {
			if i <= wordIdx && wordIdx < i+n {
				continue
			}
			if cls, found := tokenQualifiers[strings.Join(segs[i:i+n], "_")]; found {
				return cls, false, true
			}
		}
	}
	if segs[wordIdx] == "vault" || norm == "token_ref" || norm == "tokenized_value" || norm == "surrogate" || strings.HasPrefix(norm, "vault_") {
		return "payment.pan", true, true
	}
	return "", false, false
}

// tokenShape reports the shape of a surrogate value: a processor or vault
// prefix with an opaque body, a UUID, or a long opaque string. Plain numbers
// of card length are real data, and masked values keep their own state.
func tokenShape(v string) (prefixed, ok bool) {
	v = strings.TrimSpace(v)
	v = strings.TrimSuffix(strings.TrimPrefix(v, "{{"), "}}")
	if len(v) < 10 || len(v) > 128 || strings.ContainsAny(v, " \t\n@") || strings.Contains(v, "://") {
		return false, false
	}
	if strings.Contains(v, "***") || strings.Contains(v, "xxx") || strings.Contains(v, "XXX") || strings.Contains(v, "•••") {
		return false, false
	}
	low := strings.ToLower(v)
	for _, p := range []string{"tok_", "tkn_", "tok-", "tkn-", "pm_", "cus_", "card_", "src_", "ref_", "vault:", "tok:", "token:", "tk_", "surr_", "pay_", "vlt_", "tokn_", "tokenized_", "tokenised_"} {
		if strings.HasPrefix(low, p) && len(v)-len(p) >= 8 {
			return true, true
		}
	}
	digits, letters, other := 0, 0, 0
	for i := 0; i < len(v); i++ {
		switch ch := v[i]; {
		case ch >= '0' && ch <= '9':
			digits++
		case ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z':
			letters++
		case ch == '-' || ch == '_' || ch == '.' || ch == ':' || ch == '+' || ch == '/' || ch == '=':
			other++
		default:
			return false, false
		}
	}
	switch {
	case digits == len(v) && len(v) >= 13: // a card number or account number, not a token
		return false, false
	case len(v) >= 16 && letters > 0 && digits > 0:
		return false, true
	case len(v) >= 24 && letters+digits >= len(v)-other:
		return false, true
	}
	return false, false
}

func tokenRefDetector() *detector {
	classes := []string{"payment.pan", "personal.gov_id.us_ssn", "personal.gov_id.passport", "personal.gov_id.us_drivers_license", "personal.email", "personal.phone", "personal.name", "personal.address", "personal.dob", "financial.iban", "financial.bank_account", "financial.us_routing", "personal.identity_bundle"}
	return newDetector("token.reference/field", "context", "Tokenised data", "A surrogate value under a name such as card_token, customer_token or vault_ref: the tokenised form of the named data, not a credential.", 256, classes, func(c *ctx, emit func(classify.Match)) {
		try := func(norm string, f *fieldInfo, vs, ve int, neighbors []string) {
			if f == nil || !f.tokOK {
				return
			}
			class, generic := f.tokClass, f.tokGeneric
			v := c.text[vs:ve]
			prefixed, shaped := tokenShape(v)
			if !shaped {
				return
			}
			if generic {
				class = c.neighborClass(neighbors)
			}
			e := newEv(-2.0)
			if generic {
				e.pos("field_name", "the name says this is a reference into a token vault", 2.6)
			} else {
				e.pos("field_name", "the name says this is a token of "+shortClass(class)+" data ("+norm+")", 3.4)
			}
			if prefixed {
				e.pos("format", "a processor or vault prefix with an opaque body", 1.6)
			} else {
				e.pos("format", "a long opaque identifier of letters and digits", 0.8)
			}
			e.labelled = true
			e.setState(classify.StateTokenized)
			e.pos("state", "the value is a surrogate for the data, not the data itself", 0)
			c.testFieldEv(e)
			c.report(emit, class, vs, ve, e, 0.92)
		}
		if c.in.Field != "" {
			a, b := c.trimmed()
			if a < b && b-a <= 140 && c.field != nil && c.field.tokOK {
				try(normField(c.in.Field), c.field, a, b, c.in.Neighbors)
			}
			return
		}
		if !c.hasHits() && len(c.text) > 4096 {
			return
		}
		for _, p := range c.pairs() {
			if p.ve-p.vs <= 140 && p.info != nil && p.info.tokOK {
				try(p.key, p.info, p.vs, p.ve, nil)
			}
		}
	})
}

// neighborClass picks the class of a vault reference from the columns beside
// it: a card column, an SSN column and so on. Without a hint a vault holds
// card data.
func (c *ctx) neighborClass(neighbors []string) string {
	for _, n := range neighbors {
		for _, seg := range strings.Split(normField(n), "_") {
			if cls, ok := tokenQualifiers[seg]; ok && cls != "personal.identity_bundle" {
				return cls
			}
		}
	}
	return "payment.pan"
}
