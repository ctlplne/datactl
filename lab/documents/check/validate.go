package check

import (
	"math/big"
	"strings"
)

func digitsOnly(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, s)
}

func alnumUpper(s string) string {
	return strings.ToUpper(strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			return r
		}
		return -1
	}, s))
}

func luhnOK(d string) bool {
	if len(d) < 2 {
		return false
	}
	sum, dbl := 0, false
	for i := len(d) - 1; i >= 0; i-- {
		n := int(d[i] - '0')
		if dbl {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		dbl = !dbl
	}
	return sum%10 == 0
}

func ibanOK(s string) bool {
	s = alnumUpper(s)
	if len(s) < 15 {
		return false
	}
	r := s[4:] + s[:4]
	var sb strings.Builder
	for _, c := range r {
		if c >= 'A' && c <= 'Z' {
			sb.WriteString(big.NewInt(int64(c-'A') + 10).String())
		} else {
			sb.WriteRune(c)
		}
	}
	n, ok := new(big.Int).SetString(sb.String(), 10)
	return ok && new(big.Int).Mod(n, big.NewInt(97)).Int64() == 1
}

func nhsOK(d string) bool {
	if len(d) != 10 {
		return false
	}
	sum := 0
	for i := 0; i < 9; i++ {
		sum += int(d[i]-'0') * (10 - i)
	}
	c := 11 - sum%11
	if c == 11 {
		c = 0
	}
	return c != 10 && c == int(d[9]-'0')
}

func cpfOK(d string) bool {
	if len(d) != 11 {
		return false
	}
	for k := 9; k <= 10; k++ {
		s := 0
		for i := 0; i < k; i++ {
			s += int(d[i]-'0') * (k + 1 - i)
		}
		c := (s * 10) % 11 % 10
		if c != int(d[k]-'0') {
			return false
		}
	}
	return true
}

func bsnOK(d string) bool {
	if len(d) != 9 {
		return false
	}
	s := 0
	for i := 0; i < 8; i++ {
		s += int(d[i]-'0') * (9 - i)
	}
	s -= int(d[8] - '0')
	return s%11 == 0
}

func peselOK(d string) bool {
	if len(d) != 11 {
		return false
	}
	w := []int{1, 3, 7, 9, 1, 3, 7, 9, 1, 3}
	s := 0
	for i, k := range w {
		s += int(d[i]-'0') * k
	}
	return (10-s%10)%10 == int(d[10]-'0')
}

func dniOK(s string) bool {
	s = alnumUpper(s)
	const letters = "TRWAGMYFPDXBNJZSQVHLCKE"
	if len(s) != 9 {
		return false
	}
	num := s[:8]
	switch s[0] {
	case 'X':
		num = "0" + s[1:8]
	case 'Y':
		num = "1" + s[1:8]
	case 'Z':
		num = "2" + s[1:8]
	}
	n := 0
	for _, c := range num {
		if c < '0' || c > '9' {
			return false
		}
		n = n*10 + int(c-'0')
	}
	return letters[n%23] == s[8]
}

// validate returns a reason when a value of a class with a check digit fails
// it, or "" when it passes or the class has no check.
func validate(class, v string) string {
	d := digitsOnly(v)
	switch class {
	case "payment.pan":
		if !luhnOK(d) {
			return "Luhn"
		}
	case "financial.iban":
		if !ibanOK(v) {
			return "mod 97"
		}
	case "personal.gov_id.uk_nhs":
		if !nhsOK(d) {
			return "NHS modulus 11"
		}
	case "personal.gov_id.br_cpf":
		if !cpfOK(d) {
			return "CPF digits"
		}
	case "personal.gov_id.nl_bsn":
		if !bsnOK(d) {
			return "BSN 11 test"
		}
	case "personal.gov_id.pl_pesel":
		if !peselOK(d) {
			return "PESEL digit"
		}
	case "personal.gov_id.se_personnummer":
		if !luhnOK(d) {
			return "Luhn"
		}
	case "personal.gov_id.ca_sin":
		if !luhnOK(d) {
			return "Luhn"
		}
	case "personal.gov_id.es_dni":
		if !dniOK(v) {
			return "control letter"
		}
	case "personal.gov_id.us_ssn":
		if len(d) != 9 || d[:3] == "000" || d[:3] == "666" || d[0] == '9' || d[3:5] == "00" || d[5:] == "0000" {
			return "SSN structure"
		}
	case "health.us_npi":
		if len(d) != 10 || !luhnOK("80840"+d) {
			return "NPI Luhn"
		}
	}
	return ""
}
