package synth_test

import (
	"strings"
	"testing"

	"github.com/ctlplne/datactl/lab/dataset/synth"
	"github.com/ctlplne/datactl/lab/dataset/synth/verify"
)

func TestKnownVectors(t *testing.T) {
	good := map[string][]string{
		"payment.pan":                    {"4111111111111111", "378282246310005"},
		"personal.gov_id.it_cf":          {"RSSMRA85T10A562S"},
		"financial.iban":                 {"GB82WEST12345698765432", "DE89370400440532013000"},
		"financial.crypto_wallet":        {"bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"},
		"health.us_npi":                  {"1234567893"},
		"personal.gov_id.uk_nhs":         {"9434765919"},
		"personal.gov_id.nl_bsn":         {"111222333"},
		"personal.gov_id.es_dni":         {"12345678Z"},
		"personal.gov_id.passport":       {"L898902C36UTO7408122F1204159ZE184226B<<<<<10"},
		"personal.gov_id.cn_resident_id": {"11010519491231002X"},
	}
	for class, vals := range good {
		for _, v := range vals {
			if ok, known := verify.Check(class, v); !known || !ok {
				t.Errorf("%s: known good vector rejected", class)
			}
		}
	}
	if !verify.Verhoeff("2363") || !verify.Verhoeff("758722") || verify.Verhoeff("2364") {
		t.Error("verhoeff vectors")
	}
}

func TestEveryGeneratorIsValid(t *testing.T) {
	r := synth.New(7, "ids")
	gens := map[string]func() string{
		"payment.pan":                     func() string { return synth.PAN(r, synth.Pick(r, synth.Brands)) },
		"personal.gov_id.us_ssn":          func() string { return synth.SSN(r) },
		"personal.gov_id.us_itin":         func() string { return synth.ITIN(r) },
		"personal.gov_id.us_ein":          func() string { return synth.EIN(r) },
		"personal.gov_id.uk_nino":         func() string { return synth.NINO(r) },
		"personal.gov_id.uk_nhs":          func() string { return synth.NHS(r) },
		"personal.gov_id.ca_sin":          func() string { return synth.SIN(r) },
		"personal.gov_id.au_tfn":          func() string { return synth.TFN(r) },
		"personal.gov_id.au_medicare":     func() string { return synth.AUMedicare(r) },
		"personal.gov_id.in_aadhaar":      func() string { return synth.Aadhaar(r) },
		"personal.gov_id.in_pan":          func() string { return synth.IndiaPAN(r) },
		"personal.gov_id.sg_nric":         func() string { return synth.NRIC(r) },
		"personal.gov_id.br_cpf":          func() string { return synth.CPF(r) },
		"personal.gov_id.br_cnpj":         func() string { return synth.CNPJ(r) },
		"personal.gov_id.mx_curp":         func() string { return synth.CURP(r) },
		"personal.gov_id.de_tax_id":       func() string { return synth.DETaxID(r) },
		"personal.gov_id.fr_nir":          func() string { return synth.FRNIR(r) },
		"personal.gov_id.es_dni":          func() string { return synth.DNI(r) },
		"personal.gov_id.it_cf":           func() string { return synth.CodiceFiscale(r) },
		"personal.gov_id.nl_bsn":          func() string { return synth.BSN(r) },
		"personal.gov_id.pl_pesel":        func() string { return synth.PESEL(r) },
		"personal.gov_id.se_personnummer": func() string { return synth.Personnummer(r) },
		"personal.gov_id.ch_ahv":          func() string { return synth.AHV(r) },
		"personal.gov_id.za_id":           func() string { return synth.ZAID(r) },
		"personal.gov_id.jp_my_number":    func() string { return synth.MyNumber(r) },
		"personal.gov_id.kr_rrn":          func() string { return synth.RRN(r) },
		"personal.gov_id.cn_resident_id":  func() string { return synth.ChinaID(r) },
		"financial.iban":                  func() string { return synth.IBAN(r, synth.Pick(r, synth.IBANCountries)) },
		"financial.swift_bic":             func() string { return synth.BIC(r) },
		"financial.us_routing":            func() string { return synth.Routing(r) },
		"financial.crypto_wallet": func() string {
			return synth.Pick(r, []func(*synth.Rand) string{synth.BitcoinLegacy, synth.BitcoinBech32, synth.Ethereum})(r)
		},
		"health.us_npi":            func() string { return synth.NPI(r) },
		"health.us_dea":            func() string { return synth.DEA(r) },
		"health.us_medicare_id":    func() string { return synth.MBI(r) },
		"personal.gov_id.passport": func() string { _, l2 := synth.MRZ(r, "Whitfield", "Olivia"); return l2 },
	}
	for class, gen := range gens {
		for i := 0; i < 300; i++ {
			v := gen()
			if ok, known := verify.Check(class, v); !known || !ok {
				t.Fatalf("%s: generated an invalid value (len %d, sample %d)", class, len(v), i)
			}
		}
	}
	for _, v := range synth.TestPANs {
		if !verify.Luhn(v) {
			t.Errorf("test PAN %s fails Luhn", v)
		}
	}
	for i := 0; i < 200; i++ {
		if verify.Luhn(synth.FailLuhn(r, 16)) {
			t.Fatal("FailLuhn produced a passing value")
		}
		if n := synth.FailLuhnFrom(r, "4", 16); verify.Luhn(n) || len(n) != 16 || n[0] != '4' {
			t.Fatalf("FailLuhnFrom produced %d digits, passing %v", len(n), verify.Luhn(n))
		}
	}
}

func TestDeterministic(t *testing.T) {
	a, b := synth.New(1, "x"), synth.New(1, "x")
	for i := 0; i < 50; i++ {
		if synth.IBAN(a, "DE") != synth.IBAN(b, "DE") {
			t.Fatal("same seed and label must give the same stream")
		}
	}
	if synth.New(1, "x").Digits(12) == synth.New(1, "y").Digits(12) {
		t.Error("labels must give independent streams")
	}
}

func TestSecretsAreShapedButNotLiteral(t *testing.T) {
	r := synth.New(3, "sec")
	s := synth.AWSAccessKeyID(r)
	if !strings.HasPrefix(s, "AKIA") || len(s) != 20 {
		t.Errorf("aws key id shape: %d", len(s))
	}
	if j := synth.JWT(r); strings.Count(j, ".") != 2 || !strings.HasPrefix(j, "eyJ") {
		t.Error("jwt shape")
	}
	if p := synth.PrivateKeyPEM(r, "RSA PRIVATE"); !strings.Contains(p, "-----BEGIN RSA PRIVATE "+"KEY-----") || !strings.HasSuffix(strings.TrimSpace(p), "-----END RSA PRIVATE "+"KEY-----") {
		t.Error("pem shape")
	}
}
