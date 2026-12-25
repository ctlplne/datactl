package documents

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/ctlplne/datactl/lab/dataset/synth"
)

// kind is one slot a frame can name. A kind with a class records every value
// it writes. A kind with only "not" is a look-alike: it is written like data
// but is not sensitive, and the file gains a must-not-report entry.
type kind struct {
	class string
	not   string
	why   string
	gen   func(g *G, n string) string
	rec   func(v string) string
}

var kinds = map[string]kind{}

func val(name, class string, gen func(g *G, n string) string) {
	kinds[name] = kind{class: class, gen: gen}
}

func look(name, not, why string, gen func(g *G, n string) string) {
	kinds[name] = kind{not: not, why: why, gen: gen}
}

func plain(name string, gen func(g *G, n string) string) { kinds[name] = kind{gen: gen} }

func grp(s string, sizes ...int) string {
	var parts []string
	for _, n := range sizes {
		if s == "" {
			break
		}
		if len(s) < n {
			n = len(s)
		}
		parts = append(parts, s[:n])
		s = s[n:]
	}
	if s != "" {
		parts = append(parts, s)
	}
	return strings.Join(parts, " ")
}

func sep(g *G, s string, sizes []int, seps ...string) string {
	sp := seps[g.R.Intn(len(seps))]
	return strings.ReplaceAll(grp(s, sizes...), " ", sp)
}

func luhnNumber(r *synth.Rand, prefix string, n int) string {
	p := prefix + r.Digits(n-1-len(prefix))
	return p + fmt.Sprint(synth.LuhnDigit(p))
}

func ean13(r *synth.Rand, prefix string) string {
	p := prefix + r.Digits(12-len(prefix))
	s := 0
	for i, c := range p {
		d := int(c - '0')
		if i%2 == 1 {
			d *= 3
		}
		s += d
	}
	return p + fmt.Sprint((10-s%10)%10)
}

func mod97(iban string) int {
	s := iban[4:] + iban[:4]
	rem := 0
	for _, c := range s {
		if c >= 'A' && c <= 'Z' {
			rem = (rem*100 + int(c-'A') + 10) % 97
		} else {
			rem = (rem*10 + int(c-'0')) % 97
		}
	}
	return rem
}

func (g *G) phone() string {
	style := g.R.Intn(4)
	if g.Reserved && g.L.Phone != "" {
		return synth.Phone(g.R, g.L.Phone, style)
	}
	d := func(n int) string { return g.R.Digits(n) }
	nz := func(n int) string { return fmt.Sprint(g.R.Range(2, 9)) + d(n-1) }
	switch g.L.Tag {
	case "en-US":
		a := fmt.Sprintf("%d%s", g.R.Range(2, 9), d(2))
		if a == "555" {
			a = "415"
		}
		return [...]string{"+1 " + a + " 0" + d(2) + " " + d(4), "(" + a + ") 0" + d(2) + "-" + d(4), a + "-0" + d(2) + "-" + d(4)}[style%3]
	case "en-GB":
		return [...]string{"020 0" + d(3) + " " + d(4), "+44 20 0" + d(3) + " " + d(4), "(020) 0" + d(3) + " " + d(4), "020 0" + d(3) + d(4)}[style]
	case "en-IN", "hi":
		return [...]string{"+91 5" + d(4) + " " + d(5), "+91-5" + d(9), "05" + d(4) + " " + d(5), "+91 5" + d(9)}[style]
	case "de":
		return [...]string{"+49 30 0" + d(7), "030 0" + d(7), "+49 (0)30 / 0" + d(6), "030-0" + d(7)}[style]
	case "fr":
		return [...]string{"01 00 " + d(2) + " " + d(2) + " " + d(2), "+33 1 00 " + d(2) + " " + d(2) + " " + d(2), "01.00." + d(2) + "." + d(2) + "." + d(2), "0100" + d(6)}[style]
	case "es":
		return [...]string{"+34 0" + d(2) + " " + d(3) + " " + d(3), "0" + d(2) + " " + d(3) + " " + d(3), "+34 0" + d(8), "0" + d(2) + "-" + d(3) + "-" + d(3)}[style]
	case "pt":
		return [...]string{"+351 0" + d(2) + " " + d(3) + " " + d(3), "0" + d(2) + " " + d(3) + " " + d(3), "+55 11 0" + d(4) + "-" + d(4), "(11) 0" + d(4) + "-" + d(4)}[style]
	case "it":
		return [...]string{"+39 06 0" + d(3) + " " + d(4), "06 0" + d(3) + " " + d(4), "+39 0" + d(9), "06/0" + d(7)}[style]
	case "nl":
		return [...]string{"020 0" + d(6), "+31 20 0" + d(6), "020-0" + d(6), "(020) 0" + d(6)}[style]
	case "pl":
		return [...]string{"22 0" + d(2) + " " + d(2) + " " + d(2), "+48 22 0" + d(2) + " " + d(2) + " " + d(2), "22 0" + d(6), "(22) 0" + d(2) + "-" + d(2) + "-" + d(2)}[style]
	case "sv":
		return [...]string{"08-0" + d(2) + " " + d(2) + " " + d(2), "+46 8 0" + d(2) + " " + d(2) + " " + d(2), "08-0" + d(6), "08 0" + d(6)}[style]
	case "ja":
		return [...]string{"03-0" + d(3) + "-" + d(4), "+81 3 0" + d(3) + " " + d(4), "06-0" + d(3) + "-" + d(4), "03(0" + d(3) + ")" + d(4)}[style]
	case "zh":
		return [...]string{"010-0" + d(3) + " " + d(4), "+86 10 0" + d(3) + " " + d(4), "021-0" + d(3) + d(4), "010 0" + d(3) + " " + d(4)}[style]
	case "ar":
		return [...]string{"+966 11 0" + d(2) + " " + d(4), "011 0" + d(2) + " " + d(4), "+966-11-0" + d(2) + "-" + d(4), "+966 11 0" + d(6)}[style]
	}
	return "+" + nz(2) + " " + d(8)
}

func (g *G) email(n string) string {
	return synth.Email(g.R, g.ident(n), g.mailDomain())
}

func (g *G) mailDomain() string {
	if g.Reserved {
		return g.Domain
	}
	return g.Domain
}

func (g *G) publicIP() string {
	if g.Reserved {
		return synth.PublicIP(g.R)
	}
	return fmt.Sprintf("%d.%d.%d.%d", g.R.Range(240, 253), g.R.Intn(256), g.R.Intn(256), g.R.Range(1, 254))
}

func (g *G) host() string {
	return fmt.Sprintf("%s%02d.%s", synth.Pick(g.R, []string{"db", "ldap", "vpn", "jump", "fw", "nas", "build", "cache", "mail", "erp", "hr-app"}), g.R.Range(1, 40), g.Zone)
}

func (g *G) dob() string {
	d := synth.BirthDate(g.R)
	return g.L.date(d, g.R.Chance(1, 3))
}

func pemKind(g *G) string {
	return synth.Pick(g.R, []string{"RSA PRIVATE", "OPENSSH PRIVATE", "EC PRIVATE", "PRIVATE", "ENCRYPTED PRIVATE"})
}

func init() {
	// People and contact data.
	val("person", "personal.name", func(g *G, n string) string { return g.ident(n).Display })
	val("email", "personal.email", func(g *G, n string) string { return g.email(n) })
	val("phone", "personal.phone", func(g *G, n string) string { return g.phone() })
	val("addr", "personal.address", func(g *G, n string) string { return g.L.addr(g) })
	val("dob", "personal.dob", func(g *G, n string) string { return g.dob() })
	val("user", "personal.username", func(g *G, n string) string {
		p := g.ident(n)
		given, family, _ := strings.Cut(p.Latin, " ")
		return synth.Slug(given[:1]) + synth.Slug(family) + g.R.Digits(2)
	})
	val("ip", "personal.ip_address", func(g *G, n string) string { return g.publicIP() })
	val("mac", "personal.device_id", func(g *G, n string) string { return synth.MAC(g.R) })
	val("imei", "personal.device_id", func(g *G, n string) string { return synth.IMEI(g.R) })
	val("geo", "personal.geolocation", func(g *G, n string) string {
		return fmt.Sprintf("%d.%04d, %d.%04d", g.R.Range(35, 58), g.R.Intn(10000), g.R.Range(2, 19), g.R.Intn(10000))
	})

	// National identifiers.
	val("ssn", "personal.gov_id.us_ssn", func(g *G, n string) string {
		s := synth.SSN(g.R)
		return [...]string{s[:3] + "-" + s[3:5] + "-" + s[5:], s[:3] + " " + s[3:5] + " " + s[5:], s[:3] + "-" + s[3:5] + "-" + s[5:], s}[g.R.Intn(4)]
	})
	val("itin", "personal.gov_id.us_itin", func(g *G, n string) string { s := synth.ITIN(g.R); return s[:3] + "-" + s[3:5] + "-" + s[5:] })
	val("ein", "personal.gov_id.us_ein", func(g *G, n string) string { s := synth.EIN(g.R); return s[:2] + "-" + s[2:] })
	val("dl", "personal.gov_id.us_drivers_license", func(g *G, n string) string {
		return g.R.Chars(1, synth.Upper) + g.R.Digits(g.R.Range(7, 8))
	})
	val("nino", "personal.gov_id.uk_nino", func(g *G, n string) string {
		s := synth.NINO(g.R)
		if g.R.Chance(3, 5) {
			return s[:2] + " " + s[2:4] + " " + s[4:6] + " " + s[6:8] + " " + s[8:]
		}
		return s
	})
	val("nhs", "personal.gov_id.uk_nhs", func(g *G, n string) string { return sep(g, synth.NHS(g.R), []int{3, 3, 4}, " ", "-") })
	val("sin", "personal.gov_id.ca_sin", func(g *G, n string) string { return sep(g, synth.SIN(g.R), []int{3, 3, 3}, " ", "-") })
	val("tfn", "personal.gov_id.au_tfn", func(g *G, n string) string { return sep(g, synth.TFN(g.R), []int{3, 3, 3}, " ") })
	val("aumed", "personal.gov_id.au_medicare", func(g *G, n string) string { return grp(synth.AUMedicare(g.R), 4, 5, 1) })
	val("aadhaar", "personal.gov_id.in_aadhaar", func(g *G, n string) string { return sep(g, synth.Aadhaar(g.R), []int{4, 4, 4}, " ", "-") })
	val("inpan", "personal.gov_id.in_pan", func(g *G, n string) string { return synth.IndiaPAN(g.R) })
	val("nric", "personal.gov_id.sg_nric", func(g *G, n string) string { return synth.NRIC(g.R) })
	val("cpf", "personal.gov_id.br_cpf", func(g *G, n string) string {
		s := synth.CPF(g.R)
		return s[:3] + "." + s[3:6] + "." + s[6:9] + "-" + s[9:]
	})
	val("cnpj", "personal.gov_id.br_cnpj", func(g *G, n string) string {
		s := synth.CNPJ(g.R)
		return s[:2] + "." + s[2:5] + "." + s[5:8] + "/" + s[8:12] + "-" + s[12:]
	})
	val("curp", "personal.gov_id.mx_curp", func(g *G, n string) string { return synth.CURP(g.R) })
	val("detax", "personal.gov_id.de_tax_id", func(g *G, n string) string {
		s := synth.DETaxID(g.R)
		if g.R.Chance(1, 2) {
			return s[:2] + " " + s[2:5] + " " + s[5:8] + " " + s[8:]
		}
		return s
	})
	val("nir", "personal.gov_id.fr_nir", func(g *G, n string) string {
		s := synth.FRNIR(g.R)
		if g.R.Chance(2, 3) {
			return s[:1] + " " + s[1:3] + " " + s[3:5] + " " + s[5:7] + " " + s[7:10] + " " + s[10:13] + " " + s[13:]
		}
		return s
	})
	val("dni", "personal.gov_id.es_dni", func(g *G, n string) string { return synth.DNI(g.R) })
	val("nie", "personal.gov_id.es_dni", func(g *G, n string) string { return synth.NIE(g.R) })
	val("cf", "personal.gov_id.it_cf", func(g *G, n string) string { return synth.CodiceFiscale(g.R) })
	val("bsn", "personal.gov_id.nl_bsn", func(g *G, n string) string { return synth.BSN(g.R) })
	val("pesel", "personal.gov_id.pl_pesel", func(g *G, n string) string { return synth.PESEL(g.R) })
	val("pnr", "personal.gov_id.se_personnummer", func(g *G, n string) string { s := synth.Personnummer(g.R); return s[:6] + "-" + s[6:] })
	val("ahv", "personal.gov_id.ch_ahv", func(g *G, n string) string {
		s := synth.AHV(g.R)
		return s[:3] + "." + s[3:7] + "." + s[7:11] + "." + s[11:]
	})
	val("zaid", "personal.gov_id.za_id", func(g *G, n string) string { return synth.ZAID(g.R) })
	val("mynum", "personal.gov_id.jp_my_number", func(g *G, n string) string { return sep(g, synth.MyNumber(g.R), []int{4, 4, 4}, " ", "-", " ") })
	val("rrn", "personal.gov_id.kr_rrn", func(g *G, n string) string { s := synth.RRN(g.R); return s[:6] + "-" + s[6:] })
	val("cnid", "personal.gov_id.cn_resident_id", func(g *G, n string) string { return synth.ChinaID(g.R) })
	val("passport", "personal.gov_id.passport", func(g *G, n string) string { return synth.PassportNumber(g.R) })
	kinds["mrz"] = kind{class: "personal.gov_id.passport", gen: func(g *G, n string) string {
		p := g.ident(n)
		l1, l2 := synth.MRZ(g.R, nonASCIIFold(p.Family), nonASCIIFold(p.Given))
		return l1 + "\n" + l2
	}, rec: func(v string) string { _, l2, _ := strings.Cut(v, "\n"); return l2 }}

	// Payment and financial data.
	val("pan", "payment.pan", func(g *G, n string) string {
		b := synth.Pick(g.R, []string{"visa", "mastercard", "amex", "discover", "jcb", "visa", "mastercard"})
		s := synth.PAN(g.R, b)
		if b == "amex" {
			return grp(s, 4, 6, 5)
		}
		switch g.R.Intn(4) {
		case 0:
			return s
		case 1:
			return strings.ReplaceAll(grp(s, 4, 4, 4, 4), " ", "-")
		}
		return grp(s, 4, 4, 4, 4)
	})
	val("cvv", "payment.cvv", func(g *G, n string) string { return synth.CVV(g.R, false) })
	val("expiry", "payment.expiry", func(g *G, n string) string {
		return fmt.Sprintf("%02d/%02d", g.R.Range(1, 12), g.R.Range(26, 31))
	})
	val("track2", "payment.track_data", func(g *G, n string) string {
		return ";" + synth.PAN(g.R, "visa") + "=" + fmt.Sprintf("%02d%02d", g.R.Range(26, 31), g.R.Range(1, 12)) + "101" + g.R.Digits(8) + "?"
	})
	val("iban", "financial.iban", func(g *G, n string) string {
		c := g.L.IBAN
		if c == "" {
			c = synth.Pick(g.R, synth.IBANCountries)
		}
		s := synth.IBAN(g.R, c)
		switch g.R.Intn(3) {
		case 0:
			return s
		}
		return grp(s, 4, 4, 4, 4, 4, 4, 4)
	})
	val("bic", "financial.swift_bic", func(g *G, n string) string { return synth.BIC(g.R) })
	val("routing", "financial.us_routing", func(g *G, n string) string { return synth.Routing(g.R) })
	val("acct", "financial.bank_account", func(g *G, n string) string { return synth.BankAccount(g.R) })
	val("wallet", "financial.crypto_wallet", func(g *G, n string) string {
		switch g.R.Intn(3) {
		case 0:
			return synth.BitcoinLegacy(g.R)
		case 1:
			return synth.BitcoinBech32(g.R)
		}
		return synth.Ethereum(g.R)
	})

	// Health and employment data.
	val("mrn", "health.mrn", func(g *G, n string) string { return g.R.Digits(g.R.Range(7, 9)) })
	val("memberid", "health.member_id", func(g *G, n string) string { return g.R.Chars(3, synth.Upper) + g.R.Digits(9) })
	val("mbi", "health.us_medicare_id", func(g *G, n string) string { return synth.MBI(g.R) })
	val("npi", "health.us_npi", func(g *G, n string) string { return synth.NPI(g.R) })
	val("dea", "health.us_dea", func(g *G, n string) string { return synth.DEA(g.R) })
	val("icd", "health.icd10", func(g *G, n string) string {
		return synth.Pick(g.R, []string{"E11.9", "I10", "J45.909", "M54.5", "F32.1", "N39.0", "K21.9", "G43.909", "C50.911", "E78.5", "L40.0", "H25.9", "O80", "S52.501A", "Z34.00"})
	})
	val("salary", "employment.compensation", func(g *G, n string) string { return g.L.money(g.R.Range(38, 185) * 1000) })
	val("bonus", "employment.compensation", func(g *G, n string) string { return g.L.money(g.R.Range(2, 30) * 1000) })
	val("empid", "employment.employee_id", func(g *G, n string) string {
		return synth.Pick(g.R, []string{"E-", "EMP", "PN", "MA"}) + g.R.Digits(6)
	})

	// Credentials.
	kinds["pem"] = kind{class: "credential.private_key", gen: func(g *G, n string) string { return synth.PrivateKeyPEM(g.R, pemKind(g)) },
		rec: func(v string) string { lines := strings.Split(v, "\n"); return lines[1] }}
	val("awsid", "credential.aws_access_key", func(g *G, n string) string { return synth.AWSAccessKeyID(g.R) })
	val("awssecret", "credential.aws_access_key", func(g *G, n string) string { return synth.AWSSecretKey(g.R) })
	kinds["gcpsa"] = kind{class: "credential.gcp_service_account", gen: func(g *G, n string) string {
		return synth.GCPServiceAccount(g.R, "proj-"+g.R.Chars(8, synth.Lower+synth.Num))
	}, rec: func(v string) string {
		var m map[string]string
		_ = json.Unmarshal([]byte(v), &m)
		return m["private_key_id"]
	}}
	val("azsecret", "credential.azure_secret", func(g *G, n string) string { return synth.AzureClientSecret(g.R) })
	val("azkey", "credential.azure_secret", func(g *G, n string) string { return synth.AzureStorageKey(g.R) })
	val("ghtoken", "credential.github_token", func(g *G, n string) string { return synth.GitHubToken(g.R, "ghp") })
	val("gltoken", "credential.gitlab_token", func(g *G, n string) string { return synth.GitLabToken(g.R) })
	val("slacktoken", "credential.slack_token", func(g *G, n string) string { return synth.SlackBotToken(g.R) })
	val("slackhook", "credential.slack_token", func(g *G, n string) string { return synth.SlackWebhook(g.R) })
	val("stripe", "credential.stripe_key", func(g *G, n string) string { return synth.StripeKey(g.R, true) })
	val("aikey", "credential.ai_api_key", func(g *G, n string) string { return synth.AIKey(g.R) })
	val("jwt", "credential.jwt", func(g *G, n string) string { return synth.JWT(g.R) })
	val("passwd", "credential.password", func(g *G, n string) string { return synth.Password(g.R, g.R.Range(10, 18)) })
	val("bcrypt", "credential.password", func(g *G, n string) string { return synth.BcryptHash(g.R) })
	val("connstr", "credential.connection_string", func(g *G, n string) string { return synth.ConnectionString(g.R, g.host()) })
	val("secret", "credential.generic_secret", func(g *G, n string) string { return synth.GenericSecret(g.R) })

	// Network detail.
	val("privip", "network.private_ip", func(g *G, n string) string { return synth.PrivateIP(g.R) })
	val("host", "network.internal_host", func(g *G, n string) string { return g.host() })

	// Look-alikes that must not be reported.
	look("order", "payment.pan", "order or parcel number that passes the Luhn check by construction; it has no card issuer prefix and its field says order", func(g *G, n string) string {
		return luhnNumber(g.R, synth.Pick(g.R, []string{"7", "8", "9", "90", "71"}), g.R.Range(10, 16))
	})
	look("ordercard", "payment.pan", "carrier tracking number that happens to pass Luhn and sit in a card issuer range; the field label says tracking number", func(g *G, n string) string {
		return luhnNumber(g.R, "4", 16)
	})
	look("badpan", "payment.pan", "sixteen digits in a card issuer range that fail the Luhn check", func(g *G, n string) string {
		return synth.FailLuhnFrom(g.R, "4", 16)
	})
	look("fixpan", "payment.pan", "published payment provider test card number inside a test fixture", func(g *G, n string) string {
		return synth.Pick(g.R, synth.TestPANs)
	})
	look("badiban", "financial.iban", "account number shaped like an IBAN whose mod 97 check fails", func(g *G, n string) string {
		for {
			s := synth.IBAN(g.R, "DE")
			t := s[:2] + fmt.Sprintf("%02d", (int(s[2]-'0')*10+int(s[3]-'0')+g.R.Range(1, 96))%97) + s[4:]
			if t != s && mod97(t) != 1 {
				return t
			}
		}
	})
	look("ean", "personal.gov_id.ch_ahv", "product barcode (EAN-13) with a valid check digit; it is not a person's number", func(g *G, n string) string {
		return ean13(g.R, "756")
	})
	look("isbn", "personal.gov_id.ch_ahv", "ISBN-13 of a book with a valid check digit", func(g *G, n string) string {
		s := ean13(g.R, "978")
		return s[:3] + "-" + s[3:4] + "-" + s[4:8] + "-" + s[8:12] + "-" + s[12:]
	})
	look("ups", "credential.generic_secret", "carrier tracking number", func(g *G, n string) string {
		return "1Z" + g.R.Chars(3, synth.UpperNum) + g.R.Chars(3, synth.UpperNum) + g.R.Digits(10)
	})
	look("s10", "personal.gov_id.passport", "international postal item number, two letters, nine digits and a country code", func(g *G, n string) string {
		d := g.R.Digits(8)
		w := []int{8, 6, 4, 2, 3, 5, 9, 7}
		s := 0
		for i := range w {
			s += int(d[i]-'0') * w[i]
		}
		c := 11 - s%11
		switch c {
		case 10:
			c = 0
		case 11:
			c = 5
		}
		return "R" + g.R.Chars(1, "BCDEFGHJKL") + d + fmt.Sprint(c) + synth.Pick(g.R, []string{"GB", "DE", "NL", "SE"})
	})
	look("sku", "credential.generic_secret", "product code", func(g *G, n string) string {
		return g.R.Chars(2, synth.Upper) + "-" + g.R.Digits(4) + "-" + synth.Pick(g.R, []string{"BLK", "NVY", "OAK", "RED", "WHT"})
	})
	look("ver", "network.private_ip", "software version with four numeric parts that reads like a private address", func(g *G, n string) string {
		return fmt.Sprintf("%d.%d.%d.%d", synth.Pick(g.R, []int{10, 10, 172, 192}), g.R.Range(1, 31), g.R.Intn(20), g.R.Range(1, 40))
	})
	look("build", "personal.ip_address", "build or release number with dots", func(g *G, n string) string {
		return fmt.Sprintf("%d.%d.%d.%d", g.R.Range(20, 24), g.R.Range(1, 12), g.R.Range(1, 28), g.R.Range(100, 254))
	})
	look("uuid", "credential.generic_secret", "random identifier of a record, not a secret", func(g *G, n string) string { return synth.UUID(g.R) })
	look("githash", "credential.generic_secret", "commit or content hash", func(g *G, n string) string { return g.R.Chars(40, synth.Hex) })
	look("prodperson", "personal.name", "product name that looks like a person's name", func(g *G, n string) string {
		return synth.Pick(g.R, []string{"Walter Gray desk lamp", "Tilda Noor armchair", "Oscar Wilde-Brook oak shelf", "Margot Finch kettle", "Hugo Marlowe floor lamp", "Clara Bell bookcase", "Arlo Pine bunk bed", "Ivy Rowan side table"})
	})
	look("officestreet", "personal.address", "street address of a company's premises, published as such", func(g *G, n string) string {
		return g.L.addr(g)
	})
	look("fixssn", "personal.gov_id.us_ssn", "placeholder in a test fixture with an invalid area number", func(g *G, n string) string {
		return fmt.Sprintf("000-%02d-%04d", g.R.Range(1, 99), g.R.Range(1, 9999))
	})
	look("phname", "personal.name", "placeholder name used in a template or sample", func(g *G, n string) string {
		return synth.Pick(g.R, []string{"John Doe", "Jane Doe", "Max Mustermann", "Erika Mustermann", "Jean Dupont", "Mario Rossi", "Jan Kowalski", "Foo Bar", "Test User"})
	})
	look("phemail", "personal.email", "placeholder address in a sample", func(g *G, n string) string {
		return synth.Pick(g.R, []string{"name@example.com", "first.last@example.org", "user@example.net", "your.email@example.com"})
	})
	look("avgsalary", "employment.compensation", "aggregate figure for a whole group, not tied to a person", func(g *G, n string) string {
		return g.L.money(g.R.Range(40, 90) * 1000)
	})

	// Plain slots, never recorded.
	plain("org", func(g *G, n string) string { return g.Org })
	plain("date", func(g *G, n string) string { return g.Date() })
	plain("domain", func(g *G, n string) string { return g.Domain })
	plain("money", func(g *G, n string) string { return g.Money(120, 98000) })
	plain("ref", func(g *G, n string) string {
		return g.R.Chars(2, synth.Upper) + "-" + fmt.Sprint(g.R.Range(2023, 2025)) + "-" + g.R.Digits(4)
	})
	plain("city", func(g *G, n string) string {
		a := g.L.addr(g)
		if i := strings.LastIndexAny(a, " "); i >= 0 {
			return a[i+1:]
		}
		return a
	})
	plain("num", func(g *G, n string) string { return fmt.Sprint(g.R.Range(12, 980)) })
	plain("pct", func(g *G, n string) string { return fmt.Sprintf("%d.%d", g.R.Range(1, 40), g.R.Intn(10)) })
}

var foldRepl = strings.NewReplacer("ä", "a", "ö", "o", "ü", "u", "ß", "ss", "é", "e", "è", "e", "ê", "e", "ë", "e", "à", "a", "â", "a", "ç", "c",
	"î", "i", "ï", "i", "ô", "o", "ù", "u", "û", "u", "á", "a", "í", "i", "ó", "o", "ú", "u", "ñ", "n", "ã", "a", "õ", "o", "å", "a", "ł", "l", "ą", "a", "ę", "e", "ś", "s", "ć", "c", "ż", "z", "ź", "z", "ń", "n", "'", "", "-", "")

func nonASCIIFold(s string) string { return foldRepl.Replace(s) }

func init() {
	val("txn", "financial.transaction", func(g *G, n string) string { return g.numFmt(float64(g.R.Range(1000, 500000)) / 100) })
	val("bundle", "personal.identity_bundle", func(g *G, n string) string {
		return g.ident(n).Display + ", " + g.dob() + ", " + g.R.Digits(5)
	})
}

func init() {
	look("rolemail", "personal.email", "role mailbox of the organisation, not a person", func(g *G, n string) string {
		return synth.Pick(g.R, []string{"privacy", "info", "datenschutz", "support", "legal", "hello", "press", "contact"}) + "@" + g.Domain
	})
	look("rolephone", "personal.phone", "switchboard of the organisation printed on public material", func(g *G, n string) string { return g.phone() })
}

func init() {
	val("bio", "personal.biometric", func(g *G, n string) string { return "FPT1:" + g.R.Chars(48, synth.Hex) })
}
