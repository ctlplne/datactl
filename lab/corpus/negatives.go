package corpus

import (
	"fmt"
	"strings"

	"github.com/ctlplne/datactl/lab/dataset/synth"
	"github.com/ctlplne/datactl/lab/dataset/synth/verify"
)

// numericIDs are the classes whose values are bare digit strings, which is
// why order numbers, tracking numbers and serials are hard negatives for them.
var numericIDs = []string{"payment.pan", "financial.bank_account", "financial.us_routing", "personal.phone", "personal.gov_id.us_ssn", "personal.gov_id.us_itin",
	"personal.gov_id.uk_nhs", "personal.gov_id.ca_sin", "personal.gov_id.au_tfn", "personal.gov_id.au_medicare", "personal.gov_id.in_aadhaar", "personal.gov_id.br_cpf",
	"personal.gov_id.de_tax_id", "personal.gov_id.fr_nir", "personal.gov_id.nl_bsn", "personal.gov_id.pl_pesel", "personal.gov_id.se_personnummer",
	"personal.gov_id.ch_ahv", "personal.gov_id.za_id", "personal.gov_id.jp_my_number", "personal.gov_id.kr_rrn", "health.us_npi", "health.mrn"}

// negKind is a kind of hard negative: text that looks like a class but is not.
type negKind struct {
	name    string
	key     string   // label key used to introduce the value
	classes []string // classes the text must never be reported as
	val     func(c *gctx) string
	testEnv bool // only meaningful in a document that says it is a test
}

func isbn13(c *gctx) string {
	d := "978" + c.r.Digits(9)
	s := 0
	for i, ch := range d {
		w := 1
		if i%2 == 1 {
			w = 3
		}
		s += int(ch-'0') * w
	}
	d += fmt.Sprint((10 - s%10) % 10)
	return d[:3] + "-" + d[3:4] + "-" + d[4:9] + "-" + d[9:12] + "-" + d[12:]
}

func genericNegatives() []negKind {
	return []negKind{
		{name: "order_number", key: "order", classes: numericIDs, val: func(c *gctx) string {
			return synth.Pick(c.r, []string{orderRef(c.r), fmt.Sprintf("%s-%s", c.r.Chars(2, synth.Upper), c.r.Digits(9)), c.r.Digits(c.r.Range(9, 12)), "#" + c.r.Digits(8)})
		}},
		{name: "tracking_number", key: "tracking", classes: []string{"payment.pan", "financial.bank_account", "personal.phone", "financial.iban"}, val: func(c *gctx) string {
			return synth.Pick(c.r, []string{"9" + c.r.Digits(15), "1Z" + c.r.Chars(6, synth.UpperNum) + c.r.Digits(10), "9" + c.r.Digits(21), "JD" + c.r.Digits(18)})
		}},
		{name: "isbn", key: "isbn", classes: []string{"payment.pan", "financial.bank_account", "personal.phone"}, val: isbn13},
		{name: "version_string", key: "version", classes: []string{"network.private_ip", "personal.ip_address"}, val: func(c *gctx) string {
			return synth.Pick(c.r, []string{fmt.Sprintf("%d.%d.%d.%d", c.r.Range(1, 12), c.r.Range(0, 30), c.r.Range(0, 20), c.r.Range(1, 99)), fmt.Sprintf("v%d.%d.%d.%d", c.r.Range(10, 12), c.r.Range(0, 30), c.r.Range(0, 20), c.r.Range(1, 99))})
		}},
		{name: "uuid", key: "ref", classes: []string{"personal.device_id", "credential.generic_secret", "credential.aws_access_key", "credential.github_token"}, val: func(c *gctx) string {
			if c.r.Chance(1, 4) {
				return strings.ToUpper(synth.UUID(c.r))
			}
			return synth.UUID(c.r)
		}},
		{name: "hash", key: "checksum", classes: []string{"credential.generic_secret", "credential.aws_access_key", "credential.stripe_key", "credential.password"}, val: func(c *gctx) string {
			return c.r.Chars(synth.Pick(c.r, []int{32, 40, 64}), synth.Hex)
		}},
		{name: "date", key: "date", classes: []string{"personal.dob", "personal.age"}, val: func(c *gctx) string {
			return dateIn(c.r, c.lang, synth.Date{Y: c.r.Range(2023, 2025), M: c.r.Range(1, 12), D: c.r.Range(1, 28)})
		}},
		{name: "site_coordinates", key: "site", classes: []string{"personal.geolocation"}, val: geoValue},
		{name: "phone_extension", key: "ext", classes: []string{"personal.phone", "financial.bank_account"}, val: func(c *gctx) string {
			return synth.Pick(c.r, []string{c.r.Digits(4), "x" + c.r.Digits(3), c.r.Digits(5)})
		}},
		{name: "email_lookalike", key: "ref", classes: []string{"personal.email"}, val: func(c *gctx) string {
			return synth.Pick(c.r, []string{"logo@2x.png", "icon-" + c.r.Chars(3, synth.Lower) + "@3x.webp", "lodash@4." + fmt.Sprint(c.r.Range(1, 17)) + "." + fmt.Sprint(c.r.Range(0, 21)), "react@18." + fmt.Sprint(c.r.Range(0, 3)) + ".0"})
		}},
		{name: "place_or_product_name", key: "name", classes: []string{"personal.name"}, val: func(c *gctx) string {
			return synth.Pick(c.r, []string{"Mount Wilson", "Cedar Trekking Poles", "Fernhollow Lane", "Rose Garden Inn", "Summit Down Jacket", "Marlow Bridge", "Blue Heron Cafe", "Pellar Forge"})
		}},
		{name: "stripe_test_key", key: "key", classes: []string{"credential.stripe_key"}, testEnv: true, val: func(c *gctx) string { return synth.StripeKey(c.r, false) }},
	}
}

var semNegatives = map[string]string{"religion": "personal.religion", "political": "personal.political", "orientation": "personal.orientation",
	"condition": "health.condition", "performance": "employment.performance", "nationality": "personal.nationality", "biometric": "personal.biometric"}

// mutate returns v with one digit or letter changed so that its check fails.
func mutate(c *gctx, class, v string) (string, bool) {
	rs := []rune(v)
	var pos []int
	for i := len(rs) / 3; i < len(rs); i++ {
		if (rs[i] >= '0' && rs[i] <= '9') || (class == "financial.crypto_wallet" && rs[i] != 'x' && i > 4) {
			pos = append(pos, i)
		}
	}
	for try := 0; try < 40 && len(pos) > 0; try++ {
		out := append([]rune(nil), rs...)
		p := synth.Pick(c.r, pos)
		if out[p] >= '0' && out[p] <= '9' {
			out[p] = rune('0' + (int(out[p]-'0')+c.r.Range(1, 9))%10)
		} else {
			out[p] = rune(synth.Pick(c.r, []string{"B", "C", "D", "E", "F", "G", "H", "J", "K", "L"})[0])
		}
		if ok, known := verify.Check(class, string(out)); known && !ok {
			return string(out), true
		}
	}
	return "", false
}

// failingClasses are the classes with a check the generator can break.
var failingClasses = []string{"payment.pan", "personal.gov_id.uk_nhs", "personal.gov_id.ca_sin", "personal.gov_id.au_tfn", "personal.gov_id.au_medicare",
	"personal.gov_id.in_aadhaar", "personal.gov_id.sg_nric", "personal.gov_id.br_cpf", "personal.gov_id.br_cnpj", "personal.gov_id.mx_curp",
	"personal.gov_id.de_tax_id", "personal.gov_id.fr_nir", "personal.gov_id.es_dni", "personal.gov_id.it_cf", "personal.gov_id.nl_bsn", "personal.gov_id.pl_pesel",
	"personal.gov_id.se_personnummer", "personal.gov_id.ch_ahv", "personal.gov_id.za_id", "personal.gov_id.jp_my_number", "personal.gov_id.kr_rrn",
	"personal.gov_id.cn_resident_id", "financial.iban", "financial.us_routing", "health.us_npi", "health.us_dea", "financial.crypto_wallet"}

// passingClasses are classes whose check a random number passes by chance,
// so a valid-looking value in a serial or SKU context is a hard negative.
var passingClasses = []string{"personal.gov_id.uk_nhs", "personal.gov_id.ca_sin", "personal.gov_id.au_tfn", "personal.gov_id.in_aadhaar", "personal.gov_id.br_cpf",
	"personal.gov_id.de_tax_id", "personal.gov_id.nl_bsn", "personal.gov_id.pl_pesel", "personal.gov_id.za_id", "personal.gov_id.jp_my_number", "personal.gov_id.kr_rrn",
	"health.us_npi", "financial.us_routing", "payment.pan"}

var plainKeys = []string{"serial", "sku", "ref", "order", "version", "tracking"}

// valueNoContext returns a value that passes the class check, to be placed
// where no identifier is meant. A card-length number passing Luhn gets a
// prefix no issuer uses, since the class requires an issuer range.
func valueNoContext(c *gctx, s *spec) string {
	if s.id == "payment.pan" {
		p := synth.Pick(c.r, []string{"9", "0"}) + c.r.Digits(14)
		return p + fmt.Sprint(synth.LuhnDigit(p))
	}
	return strings.NewReplacer(" ", "", "-", "", ".", "").Replace(s.val(c))
}
