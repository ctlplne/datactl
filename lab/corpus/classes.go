package corpus

import (
	"fmt"
	"strings"

	"github.com/ctlplne/datactl/lab/dataset/synth"
)

// gctx is the state a value generator draws on.
type gctx struct {
	r     *synth.Rand
	lang  string
	test  bool   // the document says it is a test, staging or sandbox record
	label string // set by a generator that needs a particular label key
	field string // set by a generator that needs a particular field name
	org   *org
	inner []Span // spans inside the value just generated
}

func (c *gctx) person() synth.Name { return synth.NameIn(c.r, c.lang) }

// spec describes how to generate one taxonomy class.
type spec struct {
	id       string
	key      string   // label key in the language banks
	native   []string // labels people write regardless of language
	fields   []string // field names in structured records
	bare     bool     // the value is recognisable without a label
	multi    bool     // the value spans lines
	semantic bool     // the value is a sentence or paragraph
	val      func(c *gctx) string
}

func group(s string, sizes []int, sep string) string {
	var parts []string
	for _, n := range sizes {
		if len(s) < n {
			n = len(s)
		}
		parts = append(parts, s[:n])
		s = s[n:]
	}
	if s != "" {
		parts = append(parts, s)
	}
	return strings.Join(parts, sep)
}

func form(r *synth.Rand, canon string, layouts ...[]int) string {
	i := r.Intn(len(layouts) + 1)
	if i == len(layouts) {
		return canon
	}
	return group(canon, layouts[i], synth.Pick(r, []string{" ", "-", " ", "."}))
}

func semantic(c *gctx, key string) string {
	li := langs[c.lang]
	s := li.pick(c.r, li.sem, key)
	return fill(c, s)
}

func fill(c *gctx, s string) string {
	s = strings.ReplaceAll(s, "{h}", strings.ToUpper(c.r.Chars(8, synth.Hex)))
	s = strings.ReplaceAll(s, "{c}", synth.Pick(c.r, codeWords))
	s = strings.ReplaceAll(s, "{o}", c.org.name)
	s = strings.ReplaceAll(s, "{o2}", synth.Pick(c.r, orgStems)+" "+synth.Pick(c.r, orgTails))
	name := c.person().Display // one person per sentence
	var out strings.Builder
	for {
		i := strings.Index(s, "{n}")
		if i < 0 {
			out.WriteString(s)
			break
		}
		out.WriteString(s[:i])
		st := out.Len()
		out.WriteString(name)
		c.inner = append(c.inner, Span{st, out.Len(), "personal.name"})
		s = s[i+3:]
	}
	return out.String()
}

var codeWords = []string{"Larkspur", "Ironwood", "Kestrel", "Marlin", "Cinder", "Harbour", "Tamarind", "Quarry"}

func phoneValue(c *gctx) string {
	return synth.Phone(c.r, synth.Pick(c.r, synth.Regions), c.r.Intn(4))
}

func ssn(c *gctx) string { return form(c.r, synth.SSN(c.r), []int{3, 2, 4}, []int{3, 2, 4}) }

func ipDocs(c *gctx) string {
	if c.r.Chance(1, 4) {
		return synth.IPv6Doc(c.r)
	}
	return synth.PublicIP(c.r)
}

func catHost(c *gctx) string {
	return fmt.Sprintf("%s%02d.%s.example", synth.Pick(c.r, []string{"db", "app", "ldap", "build", "vault", "mq", "files"}), c.r.Range(1, 40), synth.Pick(c.r, []string{"internal", "corp", "intra", "lan"}))
}

func geoValue(c *gctx) string {
	lat, lon := float64(c.r.Range(-60, 65))+float64(c.r.Intn(100000))/100000, float64(c.r.Range(-170, 175))+float64(c.r.Intn(100000))/100000
	return synth.Pick(c.r, []string{fmt.Sprintf("%.5f, %.5f", lat, lon), fmt.Sprintf("%.4f,%.4f", lat, lon), fmt.Sprintf("geo:%.5f,%.5f", lat, lon), fmt.Sprintf("%.3f N, %.3f E", lat, lon)})
}

func sourceCode(c *gctx) string {
	f, v := "compute"+c.r.Chars(1, synth.Upper)+c.r.Chars(4, synth.Lower), c.r.Chars(3, synth.Lower)
	return synth.Pick(c.r, []string{
		"func " + f + "(items []int) int {\n\ttotal := 0\n\tfor _, " + v + " := range items {\n\t\tif " + v + " > 10 {\n\t\t\ttotal += " + v + " * 2\n\t\t}\n\t}\n\treturn total\n}",
		"def " + f + "(items):\n    total = 0\n    for " + v + " in items:\n        if " + v + " > 10:\n            total += " + v + " * 2\n    return total",
		"function " + f + "(items) {\n  let total = 0;\n  for (const " + v + " of items) {\n    if (" + v + " > 10) total += " + v + " * 2;\n  }\n  return total;\n}",
		"public static int " + f + "(int[] items) {\n    int total = 0;\n    for (int " + v + " : items) {\n        if (" + v + " > 10) { total += " + v + " * 2; }\n    }\n    return total;\n}",
		"int " + f + "(const int *items, size_t n) {\n    int total = 0;\n    for (size_t i = 0; i < n; i++) {\n        if (items[i] > 10) total += items[i] * 2;\n    }\n    return total;\n}",
	})
}

func deviceConfig(c *gctx) string {
	a, b := synth.PrivateIP(c.r), synth.PrivateIP(c.r)
	return "hostname edge-" + c.r.Digits(2) + "\n!\ninterface GigabitEthernet0/0\n description uplink\n ip address " + a + " 255.255.255.0\n no shutdown\n!\ninterface GigabitEthernet0/1\n ip address " + b + " 255.255.255.0\n!\nip route 0.0.0.0 0.0.0.0 " + a + "\nsnmp-server community " + c.r.Chars(8, synth.Lower) + " RO\nline vty 0 4\n transport input ssh"
}

func connString(c *gctx) string {
	user, pw := "svc_"+c.r.Chars(5, synth.Lower), c.r.Chars(20, synth.Base62)
	host := catHost(c)
	return synth.Pick(c.r, []string{
		"postgres://" + user + ":" + pw + "@" + host + ":5432/app?sslmode=require",
		"mysql://" + user + ":" + pw + "@" + host + ":3306/shop",
		"mongodb://" + user + ":" + pw + "@" + host + ":27017/admin",
		"amqp://" + user + ":" + pw + "@" + host + ":5672/%2f",
		"Server=" + host + ";Database=app;User Id=" + user + ";Password=" + pw + ";",
	})
}

func pgpBlock(c *gctx) string {
	body := synth.PrivateKeyPEM(c.r, "X")
	lines := strings.Split(strings.TrimSpace(body), "\n")
	return "-----BEGIN PGP PRIVATE " + "KEY BLOCK-----\n\n" + strings.Join(lines[1:len(lines)-1], "\n") + "\n=" + c.r.Chars(4, synth.Base62) + "\n-----END PGP PRIVATE " + "KEY BLOCK-----"
}

func track(c *gctx) string {
	pan := synth.PAN(c.r, "visa")
	f := synth.Pick(c.r, []string{"%B" + pan + "^%s^%s101%s?", ";" + pan + "=%s101%s?"})
	yymm := fmt.Sprintf("%02d%02d", c.r.Range(26, 31), c.r.Range(1, 12))
	disc := c.r.Digits(10)
	if strings.HasPrefix(f, "%B") {
		n := strings.ToUpper(synth.Slug(synth.NameIn(c.r, "en").Latin))
		n = strings.ReplaceAll(n, ".", " ")
		fam, giv, _ := strings.Cut(n, " ")
		out := fmt.Sprintf(f, giv+"/"+fam, yymm, disc)
		i := strings.Index(out, giv+"/"+fam)
		c.inner = []Span{{i, i + len(giv+"/"+fam), "personal.name"}}
		return out
	}
	return fmt.Sprintf(f, yymm, disc)
}

func usDL(c *gctx) string {
	return synth.Pick(c.r, []string{c.r.Chars(1, synth.Upper) + c.r.Digits(7), c.r.Chars(1, synth.Upper) + c.r.Digits(3) + "-" + c.r.Digits(4) + "-" + c.r.Digits(4), c.r.Digits(2) + " " + c.r.Digits(3) + " " + c.r.Digits(4), c.r.Chars(1, synth.Upper) + c.r.Digits(12)})
}

func passport(c *gctx) string {
	if c.r.Chance(2, 5) {
		giv, fam, _ := strings.Cut(c.person().Latin, " ")
		l1, l2 := synth.MRZ(c.r, fam, giv)
		c.inner = []Span{{5, len(strings.TrimRight(l1, "<")), "personal.name"}}
		return l1 + "\n" + l2
	}
	return synth.PassportNumber(c.r)
}

func empID(c *gctx) string {
	return synth.Pick(c.r, []string{"E" + c.r.Digits(5), "EMP-" + c.r.Digits(6), c.r.Chars(2, synth.Upper) + "-" + c.r.Digits(5), c.r.Digits(7)})
}

func icd(c *gctx) string {
	code := c.r.Chars(1, "ABCDEFGHIJKLMNOPQRSTVWXYZ") + c.r.Digits(2)
	if c.r.Chance(3, 4) {
		code += "." + c.r.Chars(1, synth.Num) + c.r.Chars(c.r.Intn(3), synth.Num)
	}
	return code
}

func mbi(c *gctx) string {
	v := synth.MBI(c.r)
	if c.r.Chance(1, 2) {
		return v[:4] + "-" + v[4:7] + "-" + v[7:]
	}
	return v
}

func pesel(c *gctx) string { return form(c.r, synth.PESEL(c.r), []int{6, 5}) }

func pnr(c *gctx) string {
	v := synth.Personnummer(c.r)
	century := "19"
	if v[:2] < "40" {
		century = "20"
	}
	return synth.Pick(c.r, []string{v[:6] + "-" + v[6:], v, century + v[:6] + "-" + v[6:], century + v})
}

func cnid(c *gctx) string { return synth.ChinaID(c.r) }

func wallet(c *gctx) string {
	return synth.Pick(c.r, []string{synth.BitcoinLegacy(c.r), synth.BitcoinBech32(c.r), synth.Ethereum(c.r)})
}

func azure(c *gctx) string {
	switch c.r.Intn(3) {
	case 0:
		return synth.AzureClientSecret(c.r)
	case 1:
		return synth.AzureStorageKey(c.r)
	}
	return synth.AzureSAS(c.r)
}

func github(c *gctx) string {
	if c.r.Chance(1, 4) {
		return "github_pat_" + c.r.Chars(22, synth.Base62) + "_" + c.r.Chars(59, synth.Base62)
	}
	return synth.GitHubToken(c.r, synth.Pick(c.r, []string{"ghp", "gho", "ghs", "ghu"}))
}

func slack(c *gctx) string {
	if c.r.Chance(1, 2) {
		return synth.SlackWebhook(c.r)
	}
	return synth.SlackBotToken(c.r)
}

func stripeLive(c *gctx) string {
	return synth.Pick(c.r, []string{"sk", "rk"}) + "_live_" + c.r.Chars(24, synth.Base62)
}

func password(c *gctx) string {
	if c.r.Chance(1, 4) {
		return synth.BcryptHash(c.r)
	}
	return synth.Password(c.r, c.r.Range(10, 20))
}

func aws(c *gctx) string {
	if c.r.Chance(1, 2) {
		return synth.AWSAccessKeyID(c.r)
	}
	c.label, c.field = "secret", "AWS_SECRET_ACCESS_KEY"
	return synth.AWSSecretKey(c.r)
}

func generic(c *gctx) string {
	c.label = "secret"
	return synth.Pick(c.r, []string{c.r.Chars(40, synth.Base62), c.r.Chars(64, synth.Hex), c.r.Chars(32, synth.Base62+"-_")})
}

func pan(c *gctx) string {
	if c.test {
		return form(c.r, synth.Pick(c.r, synth.TestPANs), []int{4, 4, 4, 4})
	}
	brand := synth.Pick(c.r, synth.Brands)
	v := synth.PAN(c.r, brand)
	if brand == "amex" {
		return form(c.r, v, []int{4, 6, 5})
	}
	return form(c.r, v, []int{4, 4, 4, 4}, []int{4, 4, 4, 4})
}

func username(c *gctx) string {
	n := c.person()
	f, l, _ := strings.Cut(n.Latin, " ")
	h := strings.ToLower(synth.Slug(f[:1] + l))
	return synth.Pick(c.r, []string{h + c.r.Digits(2), strings.ToLower(synth.Slug(f)) + "_" + strings.ToLower(synth.Slug(l)), h})
}

func device(c *gctx) string {
	switch c.r.Intn(3) {
	case 0:
		return form(c.r, synth.IMEI(c.r), []int{2, 6, 6, 1})
	case 1:
		m := synth.MAC(c.r)
		if c.r.Chance(1, 2) {
			return strings.ReplaceAll(m, ":", "-")
		}
		return m
	}
	return strings.ToUpper(synth.UUID(c.r))
}

func identityBundle(c *gctx) string {
	n := c.person()
	d := synth.BirthDate(c.r)
	dob := dateIn(c.r, c.lang, d)
	c.inner = []Span{{0, len(n.Display), "personal.name"}, {len(n.Display) + 2, len(n.Display) + 2 + len(dob), "personal.dob"}}
	return fmt.Sprintf("%s, %s, %s", n.Display, dob, c.r.Digits(5))
}

// registry lists every class the corpus labels. A test checks that it covers
// every built-in taxonomy class.
func registry() []*spec {
	n := func(s ...string) []string { return s }
	sem := func(id, key string) *spec {
		return &spec{id: id, semantic: true, fields: n("notes", "comment", "remarks"), val: func(c *gctx) string { return semantic(c, key) }}
	}
	return []*spec{
		{id: "personal.name", key: "name", fields: n("name", "full_name", "customer"), val: func(c *gctx) string { return c.person().Display }},
		{id: "personal.email", key: "email", fields: n("email", "contact_email", "mail"), bare: true, val: func(c *gctx) string { return synth.Email(c.r, c.person(), c.org.domain) }},
		{id: "personal.phone", key: "phone", fields: n("phone", "mobile", "tel"), val: phoneValue},
		{id: "personal.address", key: "addr", fields: n("address", "shipping_address", "street"), val: func(c *gctx) string { return addressIn(c.r, c.lang) }},
		{id: "personal.dob", key: "dob", fields: n("dob", "date_of_birth", "birthdate"), val: func(c *gctx) string { return dateIn(c.r, c.lang, synth.BirthDate(c.r)) }},
		{id: "personal.age", key: "age", fields: n("age", "customer_age"), val: func(c *gctx) string { return fmt.Sprint(c.r.Range(18, 89)) }},
		sem("personal.nationality", "nationality"), sem("personal.religion", "religion"), sem("personal.political", "political"), sem("personal.orientation", "orientation"), sem("personal.biometric", "biometric"),
		{id: "personal.geolocation", key: "geo", fields: n("last_location", "coordinates", "geo"), val: geoValue},
		{id: "personal.ip_address", key: "ip", fields: n("ip", "client_ip", "remote_addr"), bare: true, val: ipDocs},
		{id: "personal.device_id", key: "device", fields: n("device_id", "imei", "mac"), val: device},
		{id: "personal.username", key: "user", fields: n("username", "login", "user"), val: username},
		{id: "personal.identity_bundle", semantic: true, fields: n("notes", "record", "identity"), val: identityBundle},
		{id: "personal.gov_id.us_ssn", key: "natid", native: n("SSN", "Social Security number"), fields: n("ssn", "social_security_number"), bare: true, val: ssn},
		{id: "personal.gov_id.us_itin", key: "taxid", native: n("ITIN", "taxpayer identification number"), fields: n("itin", "tax_id"), val: func(c *gctx) string { return form(c.r, synth.ITIN(c.r), []int{3, 2, 4}) }},
		{id: "personal.gov_id.us_ein", key: "taxid", native: n("EIN", "employer identification number"), fields: n("ein", "employer_id"), val: func(c *gctx) string { return form(c.r, synth.EIN(c.r), []int{2, 7}) }},
		{id: "personal.gov_id.us_drivers_license", key: "license", fields: n("drivers_license", "dl_number"), val: usDL},
		{id: "personal.gov_id.passport", key: "passport", fields: n("passport_number", "passport"), multi: false, val: passport},
		{id: "personal.gov_id.uk_nino", key: "natid", native: n("National Insurance number", "NINO", "NI number"), fields: n("nino", "ni_number"), bare: true, val: func(c *gctx) string { return form(c.r, synth.NINO(c.r), []int{2, 2, 2, 2, 1}, []int{2, 6, 1}) }},
		{id: "personal.gov_id.uk_nhs", key: "natid", native: n("NHS number"), fields: n("nhs_number"), val: func(c *gctx) string { return form(c.r, synth.NHS(c.r), []int{3, 3, 4}) }},
		{id: "personal.gov_id.ca_sin", key: "natid", native: n("SIN", "Social Insurance Number"), fields: n("sin", "social_insurance_number"), val: func(c *gctx) string { return form(c.r, synth.SIN(c.r), []int{3, 3, 3}) }},
		{id: "personal.gov_id.au_tfn", key: "taxid", native: n("TFN", "tax file number"), fields: n("tfn", "tax_file_number"), val: func(c *gctx) string { return form(c.r, synth.TFN(c.r), []int{3, 3, 3}) }},
		{id: "personal.gov_id.au_medicare", key: "natid", native: n("Medicare number", "Medicare card"), fields: n("medicare_number"), val: func(c *gctx) string { return form(c.r, synth.AUMedicare(c.r), []int{4, 5, 1}) }},
		{id: "personal.gov_id.in_aadhaar", key: "natid", native: n("Aadhaar", "आधार"), fields: n("aadhaar", "aadhaar_number"), val: func(c *gctx) string { return form(c.r, synth.Aadhaar(c.r), []int{4, 4, 4}) }},
		{id: "personal.gov_id.in_pan", key: "taxid", native: n("PAN", "permanent account number"), fields: n("pan", "pan_number"), bare: true, val: func(c *gctx) string { return synth.IndiaPAN(c.r) }},
		{id: "personal.gov_id.sg_nric", key: "natid", native: n("NRIC", "FIN"), fields: n("nric", "fin"), bare: true, val: func(c *gctx) string { return synth.NRIC(c.r) }},
		{id: "personal.gov_id.br_cpf", key: "taxid", native: n("CPF"), fields: n("cpf"), bare: true, val: func(c *gctx) string {
			v := synth.CPF(c.r)
			return synth.Pick(c.r, []string{v[:3] + "." + v[3:6] + "." + v[6:9] + "-" + v[9:], v})
		}},
		{id: "personal.gov_id.br_cnpj", key: "taxid", native: n("CNPJ"), fields: n("cnpj"), bare: true, val: func(c *gctx) string {
			v := synth.CNPJ(c.r)
			return synth.Pick(c.r, []string{v[:2] + "." + v[2:5] + "." + v[5:8] + "/" + v[8:12] + "-" + v[12:], v})
		}},
		{id: "personal.gov_id.mx_curp", key: "natid", native: n("CURP"), fields: n("curp"), bare: true, val: func(c *gctx) string { return synth.CURP(c.r) }},
		{id: "personal.gov_id.de_tax_id", key: "taxid", native: n("Steuer-ID", "IdNr."), fields: n("steuer_id", "tax_id"), val: func(c *gctx) string { return form(c.r, synth.DETaxID(c.r), []int{2, 3, 3, 3}) }},
		{id: "personal.gov_id.fr_nir", key: "natid", native: n("NIR", "numéro de sécurité sociale"), fields: n("nir", "numero_secu"), val: func(c *gctx) string { return form(c.r, synth.FRNIR(c.r), []int{1, 2, 2, 2, 3, 3, 2}) }},
		{id: "personal.gov_id.es_dni", key: "natid", native: n("DNI", "NIE"), fields: n("dni", "nie"), bare: true, val: func(c *gctx) string {
			if c.r.Chance(1, 4) {
				return synth.NIE(c.r)
			}
			v := synth.DNI(c.r)
			return synth.Pick(c.r, []string{v, v[:2] + "." + v[2:5] + "." + v[5:8] + "-" + v[8:], v[:8] + "-" + v[8:]})
		}},
		{id: "personal.gov_id.it_cf", key: "taxid", native: n("codice fiscale", "CF"), fields: n("codice_fiscale", "cf"), bare: true, val: func(c *gctx) string { return synth.CodiceFiscale(c.r) }},
		{id: "personal.gov_id.nl_bsn", key: "natid", native: n("BSN", "burgerservicenummer"), fields: n("bsn"), val: func(c *gctx) string { return form(c.r, synth.BSN(c.r), []int{3, 3, 3}) }},
		{id: "personal.gov_id.pl_pesel", key: "natid", native: n("PESEL"), fields: n("pesel"), val: pesel},
		{id: "personal.gov_id.se_personnummer", key: "natid", native: n("personnummer", "personal identity number"), fields: n("personnummer"), val: pnr},
		{id: "personal.gov_id.ch_ahv", key: "natid", native: n("AHV-Nummer", "AVS", "AHVN13"), fields: n("ahv_number", "avs"), bare: true, val: func(c *gctx) string { return form(c.r, synth.AHV(c.r), []int{3, 4, 4, 2}) }},
		{id: "personal.gov_id.za_id", key: "natid", native: n("South African ID number", "ID-nommer"), fields: n("id_number", "sa_id"), val: func(c *gctx) string { return form(c.r, synth.ZAID(c.r), []int{6, 4, 3}) }},
		{id: "personal.gov_id.jp_my_number", key: "natid", native: n("マイナンバー", "My Number"), fields: n("my_number", "individual_number"), val: func(c *gctx) string { return form(c.r, synth.MyNumber(c.r), []int{4, 4, 4}) }},
		{id: "personal.gov_id.kr_rrn", key: "natid", native: n("주민등록번호", "RRN"), fields: n("rrn", "resident_registration_number"), val: func(c *gctx) string { return form(c.r, synth.RRN(c.r), []int{6, 7}) }},
		{id: "personal.gov_id.cn_resident_id", key: "natid", native: n("居民身份证号码", "身份证号"), fields: n("resident_id", "id_card"), val: cnid},

		{id: "payment.pan", key: "card", fields: n("card_number", "pan", "cc_number"), bare: true, val: pan},
		{id: "payment.cvv", key: "cvv", fields: n("cvv", "cvc", "security_code"), val: func(c *gctx) string { return synth.CVV(c.r, c.r.Chance(1, 8)) }},
		{id: "payment.expiry", key: "expiry", fields: n("expiry", "card_expiry", "exp_date"), val: func(c *gctx) string {
			m, y := c.r.Range(1, 12), c.r.Range(26, 32)
			return synth.Pick(c.r, []string{fmt.Sprintf("%02d/%02d", m, y), fmt.Sprintf("%02d/20%02d", m, y), fmt.Sprintf("%02d-%02d", m, y), fmt.Sprintf("%02d%02d", m, y)})
		}},
		{id: "payment.track_data", key: "card", fields: n("track2", "track_data"), bare: true, val: track},
		{id: "financial.iban", key: "iban", fields: n("iban", "account_iban"), bare: true, val: func(c *gctx) string {
			v := synth.IBAN(c.r, synth.Pick(c.r, synth.IBANCountries))
			return synth.Pick(c.r, []string{group(v, []int{4, 4, 4, 4, 4, 4, 4, 4}, " "), v, group(v, []int{4, 4, 4, 4, 4, 4, 4, 4}, " ")})
		}},
		{id: "financial.swift_bic", key: "bic", fields: n("bic", "swift"), val: func(c *gctx) string { return synth.BIC(c.r) }},
		{id: "financial.us_routing", key: "routing", fields: n("routing_number", "aba"), val: func(c *gctx) string { return synth.Routing(c.r) }},
		{id: "financial.bank_account", key: "bank", fields: n("account_number", "bank_account"), val: func(c *gctx) string { return synth.BankAccount(c.r) }},
		{id: "financial.crypto_wallet", key: "wallet", fields: n("wallet", "btc_address", "eth_address"), bare: true, val: wallet},
		sem("financial.transaction", "transaction"),

		{id: "health.mrn", key: "mrn", fields: n("mrn", "medical_record_number"), val: func(c *gctx) string {
			return synth.Pick(c.r, []string{c.r.Digits(c.r.Range(7, 10)), "MR-" + c.r.Digits(6), "MRN" + c.r.Digits(8)})
		}},
		{id: "health.member_id", key: "member", fields: n("member_id", "subscriber_id"), val: func(c *gctx) string { return c.r.Chars(3, synth.Upper) + c.r.Digits(9) }},
		{id: "health.us_medicare_id", key: "member", native: n("Medicare number", "MBI"), fields: n("mbi", "medicare_id"), val: mbi},
		{id: "health.us_npi", key: "medid", native: n("NPI"), fields: n("npi"), val: func(c *gctx) string { return synth.NPI(c.r) }},
		{id: "health.us_dea", key: "medid", native: n("DEA number", "DEA"), fields: n("dea_number", "dea"), val: func(c *gctx) string { return synth.DEA(c.r) }},
		{id: "health.icd10", key: "icd", fields: n("icd10", "diagnosis_code", "dx"), val: icd},
		sem("health.condition", "condition"),

		{id: "employment.compensation", key: "salary", fields: n("salary", "annual_pay", "compensation"), val: func(c *gctx) string { return amountIn(c.r, c.lang) }},
		sem("employment.performance", "performance"),
		{id: "employment.employee_id", key: "empid", fields: n("employee_id", "staff_no"), val: empID},

		{id: "credential.private_key", key: "key", fields: n("private_key", "ssh_key"), bare: true, multi: true, val: func(c *gctx) string {
			if c.r.Chance(1, 5) {
				return pgpBlock(c)
			}
			return strings.TrimSpace(synth.PrivateKeyPEM(c.r, synth.Pick(c.r, []string{"RSA PRIVATE", "OPENSSH PRIVATE", "EC PRIVATE", "PRIVATE"})))
		}},
		{id: "credential.aws_access_key", key: "key", fields: n("AWS_ACCESS_KEY_ID", "aws_access_key_id"), bare: true, val: aws},
		{id: "credential.gcp_service_account", key: "key", fields: n("service_account"), bare: true, multi: true, val: func(c *gctx) string {
			return synth.GCPServiceAccount(c.r, "proj-"+c.r.Chars(6, synth.Lower))
		}},
		{id: "credential.azure_secret", key: "secret", fields: n("AZURE_CLIENT_SECRET", "storage_key"), bare: true, val: azure},
		{id: "credential.github_token", key: "token", fields: n("GITHUB_TOKEN", "gh_token"), bare: true, val: github},
		{id: "credential.gitlab_token", key: "token", fields: n("GITLAB_TOKEN", "gl_token"), bare: true, val: func(c *gctx) string { return synth.GitLabToken(c.r) }},
		{id: "credential.slack_token", key: "token", fields: n("SLACK_BOT_TOKEN", "SLACK_WEBHOOK_URL"), bare: true, val: slack},
		{id: "credential.stripe_key", key: "key", fields: n("STRIPE_SECRET_KEY", "stripe_key"), bare: true, val: stripeLive},
		{id: "credential.ai_api_key", key: "key", fields: n("AI_API_KEY", "MODEL_API_KEY"), bare: true, val: func(c *gctx) string { return synth.AIKey(c.r) }},
		{id: "credential.jwt", key: "token", fields: n("access_token", "id_token"), bare: true, val: func(c *gctx) string { return synth.JWT(c.r) }},
		{id: "credential.password", key: "pw", fields: n("password", "DB_PASSWORD", "passwd"), val: password},
		{id: "credential.connection_string", key: "conn", fields: n("DATABASE_URL", "connection_string"), bare: true, val: connString},
		{id: "credential.generic_secret", key: "secret", fields: n("API_SECRET", "client_secret", "signing_secret"), val: generic},

		sem("legal.privileged", "privileged"),
		{id: "legal.contract", semantic: true, fields: n("notes", "clause"), val: func(c *gctx) string { return semantic(c, "contract") }},
		sem("business.financial_forecast", "forecast"), sem("business.merger_acquisition", "merger"),
		{id: "business.confidential_marking", semantic: true, fields: n("classification", "marking"), val: func(c *gctx) string { return semantic(c, "confidential") }},
		{id: "ip.source_code", multi: true, fields: n("snippet"), val: sourceCode},
		sem("ip.research", "research"), sem("ip.export_controlled", "export"),

		{id: "network.private_ip", key: "ip", fields: n("host_ip", "private_ip", "gateway"), bare: true, val: func(c *gctx) string {
			if c.r.Chance(1, 6) {
				return fmt.Sprintf("fd%02x:%x:%x::%x", c.r.Intn(256), c.r.Intn(65536), c.r.Intn(65536), c.r.Range(1, 999))
			}
			return synth.PrivateIP(c.r)
		}},
		{id: "network.internal_host", key: "host", fields: n("db_host", "internal_host", "upstream"), bare: true, val: catHost},
		{id: "network.device_config", multi: true, fields: n("config"), val: deviceConfig},
	}
}
