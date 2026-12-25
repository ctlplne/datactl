package detect

import (
	"fmt"
	"hash/crc32"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/classify"
)

// Test values are documented examples (payment processors' test cards, the
// SWIFT registry, national notices) or are generated at run time from each
// scheme's rule. Values shaped like live secrets are assembled from pieces so
// that secret scanners stay quiet.

func findAll(in classify.Input) []classify.Match {
	var out []classify.Match
	for _, d := range Builtin() {
		d.Find(&in, func(m classify.Match) { out = append(out, m) })
	}
	return out
}

func best(ms []classify.Match, class string) (classify.Match, bool) {
	var b classify.Match
	found := false
	for _, m := range ms {
		if m.Class == class && (!found || m.Confidence > b.Confidence) {
			b, found = m, true
		}
	}
	return b, found
}

type posCase struct {
	name  string
	in    classify.Input
	class string
	min   float64
	state classify.State // expected state when set
}

type negCase struct {
	name  string
	in    classify.Input
	class string // no match of this class at or above DefaultThreshold
}

func runPos(t *testing.T, cases []posCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ms := findAll(c.in)
			m, ok := best(ms, c.class)
			if !ok {
				t.Fatalf("no %s match; got %s", c.class, summarize(ms))
			}
			if m.Confidence < c.min {
				t.Errorf("%s confidence %.2f below %.2f; signals %v contrary %v", c.class, m.Confidence, c.min, m.Signals, m.Contrary)
			}
			if c.state != "" && m.State != c.state {
				t.Errorf("%s state %q, want %q", c.class, m.State, c.state)
			}
			checkMatch(t, c.in, m)
		})
	}
}

func runNeg(t *testing.T, cases []negCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ms := findAll(c.in)
			for _, m := range ms {
				if m.Class == c.class && m.Confidence >= DefaultThreshold && m.State != classify.StateTest {
					t.Errorf("unexpected %s match at %.2f; signals %v contrary %v", c.class, m.Confidence, m.Signals, m.Contrary)
				}
			}
		})
	}
}

func summarize(ms []classify.Match) string {
	var parts []string
	for _, m := range ms {
		parts = append(parts, fmt.Sprintf("%s@%.2f", m.Class, m.Confidence))
	}
	return strings.Join(parts, ", ")
}

// checkMatch verifies structural invariants and that no signal quotes the value.
func checkMatch(t *testing.T, in classify.Input, m classify.Match) {
	t.Helper()
	if m.Start < 0 || m.End > len(in.Text) || m.Start >= m.End {
		t.Fatalf("bad span %d-%d for text of %d", m.Start, m.End, len(in.Text))
	}
	val := in.Text[m.Start:m.End]
	if len(val) >= 8 {
		for _, s := range append(append([]classify.Signal{}, m.Signals...), m.Contrary...) {
			if strings.Contains(s.Detail, val) {
				t.Errorf("signal detail quotes the value: %q", s.Detail)
			}
		}
	}
	if m.Confidence < 0 || m.Confidence > 1 {
		t.Errorf("confidence %v out of range", m.Confidence)
	}
}

// gen builds a value of n digits starting with prefix whose remaining digits are
// chosen deterministically until valid accepts it.
func gen(t *testing.T, prefix string, n int, valid func(string) bool) string {
	t.Helper()
	free := n - len(prefix)
	if free < 0 {
		t.Fatalf("prefix too long")
	}
	limit := 1
	for i := 0; i < free && i < 7; i++ {
		limit *= 10
	}
	for seed := 7919; seed < 7919+limit; seed += 37 {
		fill := fmt.Sprintf("%0*d", free, seed%limit)
		if len(fill) > free {
			fill = fill[len(fill)-free:]
		}
		v := prefix + fill
		if len(v) == n && valid(v) && !isFiller(v) {
			return v
		}
	}
	t.Fatalf("no valid value for prefix %q", prefix)
	return ""
}

func TestDigitIDsPositive(t *testing.T) {
	nhs := gen(t, "943", 10, nhsValid)
	sin := gen(t, "13", 9, sinValid)
	tfn := gen(t, "37", 9, tfnValid)
	med := gen(t, "2", 10, auMedicareValid)
	aadhaar := gen(t, "4", 12, aadhaarValid)
	cpf := gen(t, "529", 11, cpfValid)
	cnpj := gen(t, "1122", 14, cnpjValid)
	detax := gen(t, "6592", 11, deTaxIDValid)
	nir := gen(t, "18412", 15, nirValid)
	bsn := gen(t, "1112", 9, bsnValid)
	pesel := gen(t, "4405", 11, peselValid)
	ahv := gen(t, "7569", 13, ahvValid)
	zaBody := "8001015" + "123" + "08"
	za := zaBody + string(luhnCheckDigit(zaBody))
	mynum := gen(t, "1234", 12, myNumberValid)
	rrn := gen(t, "9001011", 13, rrnValid)
	npi := gen(t, "12", 10, npiValid)
	aba := gen(t, "0210", 9, abaValid)
	imei := gen(t, "3567", 15, luhn)
	pnr := gen(t, "811218", 10, personnummerValid)

	cases := []posCase{
		{"nhs bare with label", classify.Input{Text: "NHS number: " + nhs}, "personal.gov_id.uk_nhs", 0.5, ""},
		{"nhs grouped", classify.Input{Text: "NHS no " + nhs[:3] + " " + nhs[3:6] + " " + nhs[6:]}, "personal.gov_id.uk_nhs", 0.5, ""},
		{"sin grouped with label", classify.Input{Text: "SIN: " + sin[:3] + " " + sin[3:6] + " " + sin[6:]}, "personal.gov_id.ca_sin", 0.5, ""},
		{"tfn field", classify.Input{Field: "tfn", Text: tfn}, "personal.gov_id.au_tfn", 0.5, ""},
		{"medicare field", classify.Input{Field: "medicare_number", Text: med}, "personal.gov_id.au_medicare", 0.5, ""},
		{"aadhaar grouped", classify.Input{Text: "Aadhaar " + aadhaar[:4] + " " + aadhaar[4:8] + " " + aadhaar[8:]}, "personal.gov_id.in_aadhaar", 0.5, ""},
		{"aadhaar full-width", classify.Input{Field: "aadhaar", Text: fullWidth(aadhaar)}, "personal.gov_id.in_aadhaar", 0.5, ""},
		{"cpf formatted", classify.Input{Text: "CPF " + cpf[:3] + "." + cpf[3:6] + "." + cpf[6:9] + "-" + cpf[9:]}, "personal.gov_id.br_cpf", 0.5, ""},
		{"cpf formatted no label", classify.Input{Text: "pessoa " + cpf[:3] + "." + cpf[3:6] + "." + cpf[6:9] + "-" + cpf[9:]}, "personal.gov_id.br_cpf", 0.5, ""},
		{"cnpj formatted", classify.Input{Text: "CNPJ " + cnpj[:2] + "." + cnpj[2:5] + "." + cnpj[5:8] + "/" + cnpj[8:12] + "-" + cnpj[12:]}, "personal.gov_id.br_cnpj", 0.5, ""},
		{"de tax id", classify.Input{Text: "Steuer-ID: " + detax}, "personal.gov_id.de_tax_id", 0.5, ""},
		{"fr nir spaced", classify.Input{Text: "N° de sécurité sociale " + nir[:1] + " " + nir[1:3] + " " + nir[3:5] + " " + nir[5:7] + " " + nir[7:10] + " " + nir[10:13] + " " + nir[13:]}, "personal.gov_id.fr_nir", 0.5, ""},
		{"nl bsn", classify.Input{Text: "BSN " + bsn}, "personal.gov_id.nl_bsn", 0.5, ""},
		{"pl pesel", classify.Input{Field: "pesel", Text: pesel}, "personal.gov_id.pl_pesel", 0.5, ""},
		{"se personnummer", classify.Input{Text: "Personnummer " + pnr[:6] + "-" + pnr[6:]}, "personal.gov_id.se_personnummer", 0.5, ""},
		{"ch ahv dotted", classify.Input{Text: "AHV-Nr " + ahv[:3] + "." + ahv[3:7] + "." + ahv[7:11] + "." + ahv[11:]}, "personal.gov_id.ch_ahv", 0.5, ""},
		{"za id", classify.Input{Text: "ID number " + za}, "personal.gov_id.za_id", 0.5, ""},
		{"jp my number", classify.Input{Text: "マイナンバー " + mynum[:4] + " " + mynum[4:8] + " " + mynum[8:]}, "personal.gov_id.jp_my_number", 0.5, ""},
		{"kr rrn", classify.Input{Text: "주민등록번호 " + rrn[:6] + "-" + rrn[6:]}, "personal.gov_id.kr_rrn", 0.5, ""},
		{"npi", classify.Input{Field: "npi", Text: npi}, "health.us_npi", 0.5, ""},
		{"aba routing", classify.Input{Text: "routing number " + aba}, "financial.us_routing", 0.5, ""},
		{"imei", classify.Input{Field: "imei", Text: imei}, "personal.device_id", 0.5, ""},
	}
	runPos(t, cases)
}

func fullWidth(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r - '0' + 0xFF10)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func makeIBAN(cc, bban string) string {
	for c := 2; c < 98; c++ {
		v := fmt.Sprintf("%s%02d%s", cc, c, bban)
		if ibanValid(v) {
			return v
		}
	}
	return ""
}

func spaced(s string, n int) string {
	var parts []string
	for len(s) > n {
		parts = append(parts, s[:n])
		s = s[n:]
	}
	return strings.Join(append(parts, s), " ")
}

func nricFor(prefix byte, digits string) string {
	w := []int{2, 7, 6, 5, 4, 3, 2}
	sum := 0
	for i, c := range w {
		sum += c * int(digits[i]-'0')
	}
	if prefix == 'T' || prefix == 'G' {
		sum += 4
	}
	tbl := "JZIHGFEDCBA"
	if prefix == 'F' || prefix == 'G' {
		tbl = "XWUTRQPNMLK"
	}
	return string(prefix) + digits + string(tbl[sum%11])
}

func TestAlnumIDsAndFinance(t *testing.T) {
	nric := nricFor('S', "8123456")
	dni := fmt.Sprintf("40001234%c", dniLetters[40001234%23])
	deaDigits := "123456"
	dea := "BR" + deaDigits + fmt.Sprint((1+3+5+2*(2+4+6))%10)
	curpBody := "BADD110313HCMLNS0"
	total := 0
	for i, r := range []rune(curpBody) {
		total += slicesIndexRune([]rune(curpAlphabet), r) * (18 - i)
	}
	curp := curpBody + fmt.Sprint((10-total%10)%10)
	iban := makeIBAN("DE", "370400440532013001")
	ibanFR := makeIBAN("FR", "30006000011234567890189")
	pan := gen(t, "453914", 16, luhn)
	amex := gen(t, "37", 15, luhn)
	cases := []posCase{
		{"nino spaced", classify.Input{Text: "NI number: CE 65 43 21 B"}, "personal.gov_id.uk_nino", 0.5, ""},
		{"nric", classify.Input{Text: "NRIC " + nric}, "personal.gov_id.sg_nric", 0.5, ""},
		{"curp", classify.Input{Text: "CURP: " + curp}, "personal.gov_id.mx_curp", 0.5, ""},
		{"dni", classify.Input{Text: "DNI " + dni}, "personal.gov_id.es_dni", 0.5, ""},
		{"codice fiscale", classify.Input{Text: "Codice fiscale RSSMRA85T10A562S"}, "personal.gov_id.it_cf", 0.5, ""},
		{"chinese id", classify.Input{Text: "身份证号 11010519491231002X"}, "personal.gov_id.cn_resident_id", 0.5, ""},
		{"dea", classify.Input{Text: "DEA number " + dea}, "health.us_dea", 0.5, ""},
		{"mbi", classify.Input{Field: "mbi", Text: "1EG4TE5MK73"}, "health.us_medicare_id", 0.5, ""},
		{"in pan", classify.Input{Text: "PAN card ABCPE1234F"}, "personal.gov_id.in_pan", 0.5, ""},
		{"iban spaced", classify.Input{Text: "IBAN " + spaced(iban, 4)}, "financial.iban", 0.8, ""},
		{"iban compact no label", classify.Input{Text: "pay to " + ibanFR}, "financial.iban", 0.5, ""},
		{"pan grouped", classify.Input{Text: "card " + spaced(pan, 4)}, "payment.pan", 0.8, ""},
		{"pan bare", classify.Input{Field: "card_number", Text: pan}, "payment.pan", 0.8, ""},
		{"pan amex", classify.Input{Text: "Amex " + amex[:4] + " " + amex[4:10] + " " + amex[10:]}, "payment.pan", 0.5, ""},
		{"pan test card state", classify.Input{Text: "Visa test card 4111 1111 1111 1111"}, "payment.pan", 0.0, classify.StateTest},
		{"pan masked", classify.Input{Text: "card number ************1111"}, "payment.pan", 0.3, classify.StateMasked},
		{"pan tokenised", classify.Input{Text: "card tok_" + pan}, "payment.pan", 0.0, classify.StateTokenized},
		{"cvv", classify.Input{Field: "cvv", Text: "737"}, "payment.cvv", 0.5, ""},
		{"expiry", classify.Input{Text: "expires 09/28"}, "payment.expiry", 0.5, ""},
		{"track2", classify.Input{Text: ";" + pan + "=29121010000000000?"}, "payment.track_data", 0.5, ""},
		{"swift", classify.Input{Field: "swift_code", Text: "DEUTDEFF500"}, "financial.swift_bic", 0.5, ""},
		{"routing", classify.Input{Field: "routing_number", Text: gen(t, "0210", 9, abaValid)}, "financial.us_routing", 0.5, ""},
		{"bank account", classify.Input{Field: "account_number", Text: "40012345678"}, "financial.bank_account", 0.5, ""},
		{"btc", classify.Input{Text: "send to 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa now"}, "financial.crypto_wallet", 0.5, ""},
		{"bech32", classify.Input{Text: "wallet bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"}, "financial.crypto_wallet", 0.5, ""},
		{"eth eip55", classify.Input{Text: "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"}, "financial.crypto_wallet", 0.5, ""},
		{"passport mrz", classify.Input{Text: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<\nL898902C36UTO7408122F1204159ZE184226B<<<<<10"}, "personal.gov_id.passport", 0.5, classify.StateTest},
		{"transaction", classify.Input{Field: "transaction_amount", Text: "$1,250.00"}, "financial.transaction", 0.4, ""},
	}
	runPos(t, cases)
}

func TestPersonalPositive(t *testing.T) {
	runPos(t, []posCase{
		{"email", classify.Input{Text: "Write to maria.lopez@acme-corp.com for details."}, "personal.email", 0.7, ""},
		{"email reserved domain", classify.Input{Text: "Write to maria.lopez@example.com for details."}, "personal.email", 0.0, classify.StateTest},
		{"phone e164", classify.Input{Text: "Call +49 30 12345678 tomorrow"}, "personal.phone", 0.5, ""},
		{"phone nanp parens", classify.Input{Text: "Call (415) 867-5309 tomorrow"}, "personal.phone", 0.5, ""},
		{"phone 555-01xx is test", classify.Input{Text: "Phone: 415-555-0132"}, "personal.phone", 0.0, classify.StateTest},
		{"phone ofcom drama", classify.Input{Text: "Tel +44 20 7946 0958"}, "personal.phone", 0.0, classify.StateTest},
		{"phone jp field", classify.Input{Field: "電話番号", Text: "03-1234-5678"}, "personal.phone", 0.5, ""},
		{"phone jp full-width", classify.Input{Field: "phone", Text: "０３－１２３４－５６７８"}, "personal.phone", 0.5, ""},
		{"phone india", classify.Input{Text: "मोबाइल +91 98765 43210"}, "personal.phone", 0.5, ""},
		{"phone china field", classify.Input{Field: "手机", Text: "138 0013 8000"}, "personal.phone", 0.5, ""},
		{"phone german label", classify.Input{Text: "Telefon: 030 1234567"}, "personal.phone", 0.5, ""},
		{"phone french", classify.Input{Field: "telephone", Text: "01 42 68 53 00"}, "personal.phone", 0.5, ""},
		{"ssn labelled", classify.Input{Text: "SSN: 536-90-4399"}, "personal.gov_id.us_ssn", 0.7, ""},
		{"ssn field", classify.Input{Field: "ssn", Text: "536904399"}, "personal.gov_id.us_ssn", 0.7, ""},
		{"ssn famous test", classify.Input{Text: "SSN 078-05-1120"}, "personal.gov_id.us_ssn", 0.0, classify.StateTest},
		{"ssn invalid area", classify.Input{Text: "SSN 666-12-3456"}, "personal.gov_id.us_ssn", 0.0, classify.StateTest},
		{"ssn masked", classify.Input{Text: "SSN: XXX-XX-4399"}, "personal.gov_id.us_ssn", 0.3, classify.StateMasked},
		{"itin", classify.Input{Text: "ITIN 912-70-1234"}, "personal.gov_id.us_itin", 0.5, ""},
		{"ein", classify.Input{Text: "EIN: 47-1234567"}, "personal.gov_id.us_ein", 0.5, ""},
		{"dob iso field", classify.Input{Field: "date_of_birth", Text: "1985-03-14"}, "personal.dob", 0.7, ""},
		{"dob german", classify.Input{Text: "Geburtsdatum: 14.03.1985"}, "personal.dob", 0.7, ""},
		{"dob french named", classify.Input{Text: "né le 14 mars 1985 à Lyon"}, "personal.dob", 0.7, ""},
		{"dob spanish", classify.Input{Text: "nacido el 14 de marzo de 1985"}, "personal.dob", 0.6, ""},
		{"dob us named", classify.Input{Text: "Date of birth: March 14, 1985"}, "personal.dob", 0.7, ""},
		{"dob japanese", classify.Input{Text: "生年月日 1985年3月14日"}, "personal.dob", 0.7, ""},
		{"dob hindi", classify.Input{Text: "जन्म तिथि 14 मार्च 1985"}, "personal.dob", 0.6, ""},
		{"dob full-width", classify.Input{Field: "dob", Text: fullWidth("1985-03-14")}, "personal.dob", 0.7, ""},
		{"age field", classify.Input{Field: "age", Text: "42"}, "personal.age", 0.5, ""},
		{"age text", classify.Input{Text: "The patient is 42 years old and lives alone."}, "personal.age", 0.5, ""},
		{"name field", classify.Input{Field: "full_name", Text: "Maria Gonzalez"}, "personal.name", 0.7, ""},
		{"name dear", classify.Input{Text: "Dear Anna Schmidt, thank you for your letter."}, "personal.name", 0.5, ""},
		{"name japanese honorific", classify.Input{Text: "山田太郎様、ご連絡ありがとうございます。"}, "personal.name", 0.3, ""},
		{"address en", classify.Input{Text: "Ship to 221B Baker Street, London NW1 6XE"}, "personal.address", 0.7, ""},
		{"address fr", classify.Input{Text: "Adresse: 12 rue de la Paix, 75002 Paris"}, "personal.address", 0.7, ""},
		{"address de", classify.Input{Text: "Anschrift: Hauptstraße 12, 10115 Berlin"}, "personal.address", 0.7, ""},
		{"address es", classify.Input{Text: "Dirección: Calle Mayor 5, 28013 Madrid"}, "personal.address", 0.7, ""},
		{"address it", classify.Input{Text: "Indirizzo: Via Roma 10, 00184 Roma"}, "personal.address", 0.7, ""},
		{"address nl", classify.Input{Text: "Adres: Kerkstraat 12, 1017 GR Amsterdam"}, "personal.address", 0.7, ""},
		{"address pl", classify.Input{Text: "Adres: ul. Długa 5, 00-238 Warszawa"}, "personal.address", 0.7, ""},
		{"address jp", classify.Input{Text: "住所: 〒100-0005 東京都千代田区丸の内1-1-1"}, "personal.address", 0.6, ""},
		{"address field", classify.Input{Field: "billing_address", Text: "42 Elm Road, Springfield"}, "personal.address", 0.7, ""},
		{"nationality", classify.Input{Field: "nationality", Text: "German"}, "personal.nationality", 0.7, ""},
		{"religion", classify.Input{Text: "Religion: Buddhist"}, "personal.religion", 0.5, ""},
		{"political", classify.Input{Field: "political_party", Text: "Labour Party"}, "personal.political", 0.7, ""},
		{"orientation", classify.Input{Text: "sexual orientation: bisexual"}, "personal.orientation", 0.5, ""},
		{"biometric field", classify.Input{Field: "fingerprint_template", Text: strings.Repeat("QUJD", 16)}, "personal.biometric", 0.7, ""},
		{"geo pair", classify.Input{Text: "last seen at 48.858844, 2.294351 yesterday"}, "personal.geolocation", 0.5, ""},
		{"ipv4 labelled", classify.Input{Text: "client ip 84.17.45.201 logged in"}, "personal.ip_address", 0.5, ""},
		{"ipv4 documentation range", classify.Input{Text: "client ip 203.0.113.7 logged in"}, "personal.ip_address", 0.0, classify.StateTest},
		{"ipv6", classify.Input{Text: "client ip 2a02:6b8:0:1::1 logged in"}, "personal.ip_address", 0.5, ""},
		{"mac", classify.Input{Text: "device mac 3c:22:fb:1a:9e:07 seen"}, "personal.device_id", 0.5, ""},
		{"username field", classify.Input{Field: "username", Text: "mlopez84"}, "personal.username", 0.5, ""},
		{"private ip", classify.Input{Text: "gateway 10.20.30.40 is down"}, "network.private_ip", 0.5, ""},
		{"internal host", classify.Input{Text: "connect to db-01.corp.internal on port 5432"}, "network.internal_host", 0.5, ""},
	})
}

// randomish returns n deterministic characters from alphabet that look random
// (entropy close to the maximum for the alphabet).
func randomish(alphabet string, n, seed int) string {
	b := make([]byte, n)
	x := uint64(seed)*6364136223846793005 + 1442695040888963407
	for i := range b {
		x = x*6364136223846793005 + 1442695040888963407
		b[i] = alphabet[int(x>>33)%len(alphabet)]
	}
	return string(b)
}

const (
	alnum62  = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	b64url   = alnum62 + "-_"
	upperA7  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	cryptB64 = "./" + alnum62
)

func githubToken(prefix string, seed int) string {
	core := randomish(alnum62, 30, seed)
	crc := crc32Sum(core)
	var out [6]byte
	for i := 5; i >= 0; i-- {
		out[i] = base62Alphabet[crc%62]
		crc /= 62
	}
	return prefix + core + string(out[:])
}

func TestSecretsPositive(t *testing.T) {
	pemBody := randomish(alnum62+"+/", 64, 1) + "\n" + randomish(alnum62+"+/", 64, 2) + "\n" + randomish(alnum62+"+/", 40, 3) + "=="
	pem := "-----BEGIN " + "RSA PRIVATE KEY-----\n" + pemBody + "\n-----END " + "RSA PRIVATE KEY-----\n"
	jwt := b64("{\"alg\":\"HS256\",\"typ\":\"JWT\"}") + "." + b64("{\"sub\":\"u-42\",\"role\":\"admin\"}") + "." + randomish(b64url, 43, 4)
	gcp := "{\n  \"type\": \"service_account\",\n  \"project_id\": \"proj-demo\",\n  \"private_key_id\": \"" + randomish("0123456789abcdef", 40, 5) +
		"\",\n  \"private_key\": \"-----BEGIN " + "PRIVATE KEY-----\\n" + randomish(alnum62, 120, 6) + "\\n-----END " + "PRIVATE KEY-----\\n\",\n  \"client_email\": \"svc@proj-demo.iam.example\"\n}"
	runPos(t, []posCase{
		{"private key", classify.Input{Text: pem}, "credential.private_key", 0.9, ""},
		{"aws key id", classify.Input{Text: "aws_access_key_id = AK" + "IA" + randomish(upperA7, 16, 7)}, "credential.aws_access_key", 0.9, ""},
		{"aws example key is test", classify.Input{Text: "key AK" + "IAIOSFODNN7EXAMPLE"}, "credential.aws_access_key", 0.0, classify.StateTest},
		{"github token with checksum", classify.Input{Text: "token: " + githubToken("gh"+"p_", 8)}, "credential.github_token", 0.95, ""},
		{"github fine grained", classify.Input{Text: "GITHUB_TOKEN=" + "github_" + "pat_" + randomish(b64url, 82, 9)}, "credential.github_token", 0.9, ""},
		{"gitlab", classify.Input{Text: "gl" + "pat-" + randomish(b64url, 20, 10)}, "credential.gitlab_token", 0.9, ""},
		{"slack bot", classify.Input{Text: "xo" + "xb-" + "1234567890123-" + "1234567890123-" + randomish(alnum62, 24, 11)}, "credential.slack_token", 0.9, ""},
		{"slack webhook", classify.Input{Text: "https://hooks.slack" + ".com/services/T" + randomish(upperA7, 8, 12) + "/B" + randomish(upperA7, 10, 13) + "/" + randomish(alnum62, 24, 14)}, "credential.slack_token", 0.9, ""},
		{"stripe live", classify.Input{Text: "sk_" + "live_" + randomish(alnum62, 28, 15)}, "credential.stripe_key", 0.9, ""},
		{"openai style", classify.Input{Text: "OPENAI_API_KEY=sk-" + randomish(alnum62, 48, 17)}, "credential.ai_api_key", 0.9, ""},
		{"anthropic style", classify.Input{Text: "sk-" + "ant-" + "api03-" + randomish(b64url, 93, 18)}, "credential.ai_api_key", 0.9, ""},
		{"huggingface", classify.Input{Text: "hf" + "_" + randomish(alnum62, 34, 19)}, "credential.ai_api_key", 0.9, ""},
		{"jwt", classify.Input{Text: "Authorization: Bearer " + jwt}, "credential.jwt", 0.9, ""},
		{"connection url", classify.Input{Text: "DATABASE_URL=postgres://app_user:" + "T7q!x9Lm2Zr" + "@db.internal:5432/app"}, "credential.connection_string", 0.9, ""},
		{"connection ado", classify.Input{Text: "Server=tcp:db.example.net,1433;Database=app;User ID=svc;Password=" + "Zk3#mQ8vLp2" + ";Encrypt=true;"}, "credential.connection_string", 0.9, ""},
		{"bcrypt", classify.Input{Text: "hash: $2" + "b$12$" + randomish("./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", 53, 20)}, "credential.password", 0.9, ""},
		{"sha512crypt", classify.Input{Text: "root:$6" + "$saltsalt$" + randomish(cryptB64, 86, 21) + ":19000:0:99999:7:::"}, "credential.password", 0.9, ""},
		{"argon2", classify.Input{Text: "$argon2" + "id$v=19$m=65536,t=3,p=4$" + randomish(alnum62, 22, 22) + "$" + randomish(alnum62, 43, 23)}, "credential.password", 0.9, ""},
		{"password assignment", classify.Input{Text: "db_password = \"" + "k9#Vd2!qLm8Z" + "\""}, "credential.password", 0.7, ""},
		{"password field", classify.Input{Field: "password", Text: "k9#Vd2!qLm8Z"}, "credential.password", 0.7, ""},
		{"password changeme is test", classify.Input{Text: "password: changeme"}, "credential.password", 0.0, classify.StateTest},
		{"password template is test", classify.Input{Text: "password: ${DB_PASSWORD}"}, "credential.password", 0.0, classify.StateTest},
		{"generic secret", classify.Input{Text: "client_secret = \"" + randomish(alnum62+"+/", 44, 24) + "\""}, "credential.generic_secret", 0.7, ""},
		{"gcp service account", classify.Input{Text: gcp}, "credential.gcp_service_account", 0.9, ""},
		{"azure account key", classify.Input{Text: "Account" + "Key=" + randomish(alnum62+"+/", 86, 25) + "=="}, "credential.azure_secret", 0.9, ""},
	})
}

func TestSecretsNegative(t *testing.T) {
	jwtBad := "eyJhbGciOiJub3QgYSBqd3QifQ.abcdef.ghijkl"
	runNeg(t, []negCase{
		{"stripe test key is not a live key", classify.Input{Text: "sk_" + "test_" + randomish(alnum62, 28, 16)}, "credential.stripe_key"},
		{"private key doc stub", classify.Input{Text: "-----BEGIN " + "RSA PRIVATE KEY-----\n...\n-----END " + "RSA PRIVATE KEY-----"}, "credential.private_key"},
		{"certificate is not a key", classify.Input{Text: "-----BEGIN " + "CERTIFICATE-----\n" + randomish(alnum62, 120, 2) + "\n-----END " + "CERTIFICATE-----"}, "credential.private_key"},
		{"public key", classify.Input{Text: "-----BEGIN " + "PUBLIC KEY-----\n" + randomish(alnum62, 120, 3) + "\n-----END " + "PUBLIC KEY-----"}, "credential.private_key"},
		{"aws lowercase", classify.Input{Text: "AKIA" + strings.ToLower(randomish(upperA7, 16, 4))}, "credential.aws_access_key"},
		{"github placeholder", classify.Input{Text: "gh" + "p_" + strings.Repeat("x", 36)}, "credential.github_token"},
		{"not a jwt", classify.Input{Text: jwtBad}, "credential.jwt"},
		{"jwt like words", classify.Input{Text: "eyJzdWIiOiIxMjM0NTY3ODkwIn0 is just a payload"}, "credential.jwt"},
		{"url without password", classify.Input{Text: "see https://user@example.net/path and postgres://db.internal:5432/app"}, "credential.connection_string"},
		{"url placeholder password", classify.Input{Text: "postgres://app:${DB_PASS}@db.internal/app"}, "credential.connection_string"},
		{"md5 hex is not a password", classify.Input{Text: "etag 5d41402abc4b2a76b9719d911017c592"}, "credential.password"},
		{"password label without value", classify.Input{Text: "Enter your password below to log in."}, "credential.password"},
		{"password from env", classify.Input{Text: "password = os.environ[\"DB_PASSWORD\"]"}, "credential.password"},
		{"secret word value", classify.Input{Text: "secret: hunter"}, "credential.generic_secret"},
		{"token count field", classify.Input{Field: "max_tokens", Text: "4096"}, "credential.generic_secret"},
		{"uuid request id", classify.Input{Field: "request_id", Text: "3f2504e0-4f89-41d3-9a0c-0305e82c3301"}, "credential.generic_secret"},
	})
}

func b64(s string) string {
	const a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	var out []byte
	b := []byte(s)
	for i := 0; i < len(b); i += 3 {
		var v uint32
		n := 0
		for j := 0; j < 3; j++ {
			v <<= 8
			if i+j < len(b) {
				v |= uint32(b[i+j])
				n++
			}
		}
		for k := 0; k < n+1; k++ {
			out = append(out, a[(v>>(18-6*uint(k)))&63])
		}
	}
	return string(out)
}

func crc32Sum(s string) uint32 { return crc32.ChecksumIEEE([]byte(s)) }

func TestHardNegatives(t *testing.T) {
	luhn16 := gen(t, "453914", 16, luhn)
	ibanBad := "DE89 3704 0044 0532 0130 01"
	runNeg(t, []negCase{
		// Numeric look-alikes are not phone numbers.
		{"timestamp not phone", classify.Input{Text: "logged at 2024-01-15 10:30:00 by cron"}, "personal.phone"},
		{"iso date not phone", classify.Input{Text: "released on 2024-01-15"}, "personal.phone"},
		{"isbn not phone", classify.Input{Text: "ISBN 978-3-16-148410-0 hardcover"}, "personal.phone"},
		{"order number not phone", classify.Input{Text: "order 1234567890 shipped"}, "personal.phone"},
		{"version not phone", classify.Input{Text: "upgrade to version 10.2.3.4 today"}, "personal.phone"},
		{"ip not phone", classify.Input{Text: "host 192.168.100.200 replied"}, "personal.phone"},
		{"tracking not phone", classify.Input{Text: "tracking 1Z999AA10123456784"}, "personal.phone"},
		{"bare nanp digits without label", classify.Input{Text: "reference 4158675309 for the file"}, "personal.phone"},
		{"coordinates not phone", classify.Input{Text: "position 40.7128, -74.0060 marked"}, "personal.phone"},
		{"phone field with order id", classify.Input{Field: "order_id", Text: "4158675309"}, "personal.phone"},
		// SSN look-alikes.
		{"ssn shape in order column", classify.Input{Field: "order_number", Text: "536-90-4399"}, "personal.gov_id.us_ssn"},
		{"ssn bare digits no label", classify.Input{Text: "item 536904399 in stock"}, "personal.gov_id.us_ssn"},
		{"ssn shape with tracking word", classify.Input{Text: "tracking number 536-90-4399"}, "personal.gov_id.us_ssn"},
		{"ssn version", classify.Input{Text: "build 536.90.4399"}, "personal.gov_id.us_ssn"},
		// Card look-alikes.
		{"order number luhn valid in order field", classify.Input{Field: "order_id", Text: luhn16}, "payment.pan"},
		{"timestamp field", classify.Input{Field: "created_at_ms", Text: "1700000000123"}, "payment.pan"},
		{"invoice context", classify.Input{Text: "invoice number " + luhn16 + " is overdue"}, "payment.pan"},
		{"luhn invalid", classify.Input{Text: "card 4539 1488 0343 6468"}, "payment.pan"},
		{"isbn13", classify.Input{Text: "ISBN 9783161484100"}, "payment.pan"},
		{"year list", classify.Input{Text: "years 2019 2020 2021 2022 2023"}, "payment.pan"},
		// IBAN, email, dates, names, addresses, geo.
		{"iban bad check", classify.Input{Text: "account " + ibanBad}, "financial.iban"},
		{"email filename", classify.Input{Text: "logo@2x.png and sprite@3x.webp"}, "personal.email"},
		{"npm scope", classify.Input{Text: "import @types/node from the registry"}, "personal.email"},
		{"git remote", classify.Input{Text: "git clone git@github.com:org/repo.git"}, "personal.email"},
		{"order date not dob", classify.Input{Field: "order_date", Text: "1985-03-14"}, "personal.dob"},
		{"plain date no label", classify.Input{Text: "The meeting is on 14 March 1985 in the archive"}, "personal.dob"},
		{"expiry not dob", classify.Input{Text: "valid until 14.03.2030"}, "personal.dob"},
		{"company name not a person", classify.Input{Field: "company_name", Text: "Acme Industries Incorporated"}, "personal.name"},
		{"prose no names", classify.Input{Text: "The quick brown fox jumps over the lazy dog"}, "personal.name"},
		{"product name", classify.Input{Field: "product_name", Text: "Maria Gonzalez Deluxe Blender"}, "personal.name"},
		{"version string not address", classify.Input{Text: "release 2.4.1 build 3321 shipped"}, "personal.address"},
		{"street word alone", classify.Input{Text: "We walked down the street and took a road trip"}, "personal.address"},
		{"coords version", classify.Input{Text: "protocol 1.2.3.4567 negotiated"}, "personal.geolocation"},
		{"private ip not personal", classify.Input{Text: "client ip 192.168.1.20 logged in"}, "personal.ip_address"},
		{"version not ip", classify.Input{Text: "client ip v10.20.30.40 logged in"}, "personal.ip_address"},
		{"age of file", classify.Input{Field: "file_age", Text: "42"}, "personal.age"},
		{"zip not gov id", classify.Input{Field: "zip", Text: "9434765919"}, "personal.gov_id.uk_nhs"},
		{"nhs-like number in unrelated prose", classify.Input{Text: "part 9434765918 was delayed"}, "personal.gov_id.uk_nhs"},
		{"mac-like version", classify.Input{Text: "ids 12:34:56 and 10:20"}, "personal.device_id"},
		{"internal host settings file", classify.Input{Text: "edit settings.local.json now"}, "network.internal_host"},
		{"icd-looking word without context", classify.Input{Text: "Flight B52 departs from gate C10 at 9"}, "health.icd10"},
		{"salary word without amount", classify.Input{Text: "We discussed salary expectations at length"}, "employment.compensation"},
		{"diabetes without clinical context", classify.Input{Text: "diabetes is a word in this dictionary entry list"}, "health.condition"},
	})
}

func TestStateAndMaskedValues(t *testing.T) {
	runPos(t, []posCase{
		{"filler digits", classify.Input{Text: "SSN: 123-45-6789"}, "personal.gov_id.us_ssn", 0.0, classify.StateTest},
		{"repeated digits", classify.Input{Field: "card_number", Text: "4444444444444448"}, "payment.pan", 0.0, classify.StateTest},
		{"registry example iban", classify.Input{Text: "IBAN DE89 3704 0044 0532 0130 00"}, "financial.iban", 0.0, classify.StateTest},
		{"documented test card", classify.Input{Field: "card_number", Text: "4242424242424242"}, "payment.pan", 0.0, classify.StateTest},
		{"masked pan with x", classify.Input{Text: "Visa card XXXX-XXXX-XXXX-1111 on file"}, "payment.pan", 0.3, classify.StateMasked},
		{"masked ssn stars", classify.Input{Text: "ssn ***-**-4399"}, "personal.gov_id.us_ssn", 0.3, classify.StateMasked},
		{"nino test", classify.Input{Text: "NINO: QQ 12 34 56 C"}, "personal.gov_id.uk_nino", 0.0, classify.StateTest},
		{"sample marker in field", classify.Input{Field: "sample_ssn", Text: "536-90-4399"}, "personal.gov_id.us_ssn", 0.0, ""},
	})
	// Sample wording marks the value as test data without lowering confidence:
	// a sample SSN is still an SSN, and policy decides what to do with test data.
	live := best1(t, classify.Input{Text: "SSN: 536-90-4399"}, "personal.gov_id.us_ssn")
	sample := best1(t, classify.Input{Text: "Example only, not real. SSN: 536-90-4399"}, "personal.gov_id.us_ssn")
	if sample.State != classify.StateTest || live.State == classify.StateTest {
		t.Errorf("states: live %q, sample %q", live.State, sample.State)
	}
	if sample.Confidence < live.Confidence {
		t.Errorf("test state must not lower confidence: %.2f vs %.2f", sample.Confidence, live.Confidence)
	}
}

func best1(t *testing.T, in classify.Input, class string) classify.Match {
	t.Helper()
	m, ok := best(findAll(in), class)
	if !ok {
		t.Fatalf("no %s match", class)
	}
	return m
}
