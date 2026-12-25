// Package verify holds validators for the identifier formats the lab
// generates. They are written separately from the generators (different
// decomposition, table derivation where possible) so a mistake in one is
// unlikely to be repeated in the other. Tests use them to prove that every
// generated identifier is valid by construction.
package verify

import (
	"math/big"
	"regexp"
	"strings"
)

// Strip removes the separators identifiers are commonly written with.
func Strip(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case ' ', '-', '.', '/', ' ', '‑':
			return -1
		}
		return r
	}, s)
}

func digitsOnly(s string) ([]int, bool) {
	out := make([]int, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return nil, false
		}
		out[i] = int(s[i] - '0')
	}
	return out, true
}

func dot(d, w []int) int {
	s := 0
	for i := range w {
		s += d[i] * w[i]
	}
	return s
}

// Luhn reports whether the digit string passes the Luhn test.
func Luhn(s string) bool {
	d, ok := digitsOnly(s)
	if !ok || len(d) < 2 {
		return false
	}
	dbl := [10]int{0, 2, 4, 6, 8, 1, 3, 5, 7, 9}
	total := 0
	for i := range d {
		v := d[len(d)-1-i]
		if i%2 == 1 {
			v = dbl[v]
		}
		total += v
	}
	return total%10 == 0
}

// dihedral multiplication used by Verhoeff, derived rather than tabulated.
func vd(j, k int) int {
	switch {
	case j < 5 && k < 5:
		return (j + k) % 5
	case j < 5:
		return (j+k)%5 + 5
	case k < 5:
		return (j-k+5)%5 + 5
	}
	return (j - k + 5) % 5
}

func vperm(n int) [10]int {
	base := [10]int{1, 5, 7, 6, 2, 8, 3, 0, 9, 4}
	p := [10]int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	for i := 0; i < n; i++ {
		var q [10]int
		for x := 0; x < 10; x++ {
			q[x] = base[p[x]]
		}
		p = q
	}
	return p
}

// Verhoeff reports whether the digit string passes the Verhoeff test.
func Verhoeff(s string) bool {
	d, ok := digitsOnly(s)
	if !ok {
		return false
	}
	c := 0
	for i := range d {
		c = vd(c, vperm(i % 8)[d[len(d)-1-i]])
	}
	return c == 0
}

var ssnRe = regexp.MustCompile(`^(\d{3})(\d{2})(\d{4})$`)

// Check validates value for a class. known is false when the class has no
// validator here. Separators are stripped first.
func Check(class, value string) (ok, known bool) {
	v := Strip(value)
	switch class {
	case "payment.pan":
		return len(v) >= 13 && len(v) <= 19 && Luhn(v), true
	case "personal.gov_id.us_ssn":
		m := ssnRe.FindStringSubmatch(v)
		return m != nil && m[1] != "000" && m[1] != "666" && m[1][0] != '9' && m[2] != "00" && m[3] != "0000", true
	case "personal.gov_id.us_itin":
		m := regexp.MustCompile(`^9\d{2}(\d{2})\d{4}$`).FindStringSubmatch(v)
		if m == nil {
			return false, true
		}
		g := int(m[1][0]-'0')*10 + int(m[1][1]-'0')
		return (g >= 70 && g <= 88) || (g >= 90 && g <= 92) || (g >= 94 && g <= 99), true
	case "personal.gov_id.us_ein":
		return regexp.MustCompile(`^\d{9}$`).MatchString(v), true
	case "personal.gov_id.uk_nino":
		return regexp.MustCompile(`^[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]\d{6}[A-D]$`).MatchString(v) && !regexp.MustCompile(`^(BG|GB|NK|KN|TN|NT|ZZ)`).MatchString(v), true
	case "personal.gov_id.uk_nhs":
		d, ok := digitsOnly(v)
		if !ok || len(d) != 10 {
			return false, true
		}
		r := dot(d[:9], []int{10, 9, 8, 7, 6, 5, 4, 3, 2}) % 11
		want := (11 - r) % 11
		return want != 10 && want == d[9], true
	case "personal.gov_id.ca_sin":
		return len(v) == 9 && Luhn(v), true
	case "personal.gov_id.au_tfn":
		d, ok := digitsOnly(v)
		return ok && len(d) == 9 && dot(d, []int{1, 4, 3, 7, 5, 8, 6, 9, 10})%11 == 0, true
	case "personal.gov_id.au_medicare":
		d, ok := digitsOnly(v)
		if !ok || len(d) < 10 || d[0] < 2 || d[0] > 6 {
			return false, true
		}
		return dot(d[:8], []int{1, 3, 7, 9, 1, 3, 7, 9})%10 == d[8], true
	case "personal.gov_id.in_aadhaar":
		return len(v) == 12 && v[0] >= '2' && Verhoeff(v), true
	case "personal.gov_id.in_pan":
		return regexp.MustCompile(`^[A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z]$`).MatchString(v), true
	case "personal.gov_id.sg_nric":
		m := regexp.MustCompile(`^([STFG])(\d{7})([A-Z])$`).FindStringSubmatch(v)
		if m == nil {
			return false, true
		}
		d, _ := digitsOnly(m[2])
		s := dot(d, []int{2, 7, 6, 5, 4, 3, 2})
		if m[1] == "T" || m[1] == "G" {
			s += 4
		}
		letters := map[string]string{"S": "JZIHGFEDCBA", "T": "JZIHGFEDCBA", "F": "XWUTRQPNMLK", "G": "XWUTRQPNMLK"}[m[1]]
		return string(letters[s%11]) == m[3], true
	case "personal.gov_id.br_cpf":
		d, ok := digitsOnly(v)
		if !ok || len(d) != 11 {
			return false, true
		}
		a := (dot(d[:9], []int{10, 9, 8, 7, 6, 5, 4, 3, 2}) * 10 % 11) % 10
		b := (dot(d[:10], []int{11, 10, 9, 8, 7, 6, 5, 4, 3, 2}) * 10 % 11) % 10
		return a == d[9] && b == d[10], true
	case "personal.gov_id.br_cnpj":
		d, ok := digitsOnly(v)
		if !ok || len(d) != 14 {
			return false, true
		}
		f := func(w []int, n int) int {
			if r := dot(d[:n], w) % 11; r >= 2 {
				return 11 - r
			}
			return 0
		}
		return f([]int{5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2}, 12) == d[12] && f([]int{6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2}, 13) == d[13], true
	case "personal.gov_id.mx_curp":
		rs := []rune(v)
		if len(rs) != 18 {
			return false, true
		}
		alpha := []rune("0123456789ABCDEFGHIJKLMNÑOPQRSTUVWXYZ")
		s := 0
		for i := 0; i < 17; i++ {
			for k, c := range alpha {
				if c == rs[i] {
					s += k * (18 - i)
				}
			}
		}
		return int(rs[17]-'0') == (10-s%10)%10, true
	case "personal.gov_id.de_tax_id":
		d, ok := digitsOnly(v)
		if !ok || len(d) != 11 || d[0] == 0 {
			return false, true
		}
		count := map[int]int{}
		for _, x := range d[:10] {
			count[x]++
		}
		twice := 0
		for _, c := range count {
			if c > 3 {
				return false, true
			}
			if c >= 2 {
				twice++
			}
		}
		if twice != 1 || len(count) < 8 {
			return false, true
		}
		p := 10
		for _, x := range d[:10] {
			t := (x + p) % 10
			if t == 0 {
				t = 10
			}
			p = (t * 2) % 11
		}
		c := 11 - p
		if c == 10 {
			c = 0
		}
		return c == d[10], true
	case "personal.gov_id.fr_nir":
		if len(v) != 15 {
			return false, true
		}
		n, ok1 := new(big.Int).SetString(v[:13], 10)
		k, ok2 := new(big.Int).SetString(v[13:], 10)
		if !ok1 || !ok2 {
			return false, true
		}
		n.Add(n, k)
		return n.Mod(n, big.NewInt(97)).Sign() == 0 && (v[0] == '1' || v[0] == '2'), true
	case "personal.gov_id.es_dni":
		const letters = "TRWAGMYFPDXBNJZSQVHLCKE"
		if m := regexp.MustCompile(`^(\d{8})([A-Z])$`).FindStringSubmatch(v); m != nil {
			n, _ := new(big.Int).SetString(m[1], 10)
			return letters[n.Int64()%23] == m[2][0], true
		}
		if m := regexp.MustCompile(`^([XYZ])(\d{7})([A-Z])$`).FindStringSubmatch(v); m != nil {
			full := string(rune('0'+strings.Index("XYZ", m[1]))) + m[2]
			x, _ := new(big.Int).SetString(full, 10)
			return letters[x.Int64()%23] == m[3][0], true
		}
		return false, true
	case "personal.gov_id.it_cf":
		if !regexp.MustCompile(`^[A-Z]{6}\d{2}[ABCDEHLMPRST]\d{2}[A-Z]\d{3}[A-Z]$`).MatchString(v) {
			return false, true
		}
		odd := map[byte]int{}
		for i, c := range "ABCDEFGHIJKLMNOPQRSTUVWXYZ" {
			odd[byte(c)] = []int{1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23}[i]
		}
		for i := 0; i < 10; i++ {
			odd[byte('0'+i)] = odd[byte('A'+i)]
		}
		s := 0
		for pos := 1; pos <= 15; pos++ {
			c := v[pos-1]
			if pos%2 == 1 {
				s += odd[c]
			} else if c >= 'A' {
				s += int(c - 'A')
			} else {
				s += int(c - '0')
			}
		}
		return v[15] == byte('A'+s%26), true
	case "personal.gov_id.nl_bsn":
		d, ok := digitsOnly(v)
		return ok && len(d) == 9 && (dot(d[:8], []int{9, 8, 7, 6, 5, 4, 3, 2})-d[8])%11 == 0, true
	case "personal.gov_id.pl_pesel":
		d, ok := digitsOnly(v)
		if !ok || len(d) != 11 {
			return false, true
		}
		m := d[2]*10 + d[3]
		okMonth := (m >= 1 && m <= 12) || (m >= 21 && m <= 32) || (m >= 81 && m <= 92)
		return okMonth && (10-dot(d[:10], []int{1, 3, 7, 9, 1, 3, 7, 9, 1, 3})%10)%10 == d[10], true
	case "personal.gov_id.se_personnummer":
		if len(v) == 12 {
			v = v[2:]
		}
		return len(v) == 10 && Luhn(v), true
	case "personal.gov_id.ch_ahv":
		d, ok := digitsOnly(v)
		if !ok || len(d) != 13 || v[:3] != "756" {
			return false, true
		}
		s := 0
		for i, x := range d[:12] {
			if i%2 == 0 {
				s += x
			} else {
				s += 3 * x
			}
		}
		return (10-s%10)%10 == d[12], true
	case "personal.gov_id.za_id":
		return len(v) == 13 && Luhn(v), true
	case "personal.gov_id.jp_my_number":
		d, ok := digitsOnly(v)
		if !ok || len(d) != 12 {
			return false, true
		}
		s := 0
		for i := 0; i < 11; i++ {
			n := 11 - i // position counted from the right of the first eleven digits
			q := n + 1
			if n >= 7 {
				q = n - 5
			}
			s += d[i] * q
		}
		want := 11 - s%11
		if s%11 <= 1 {
			want = 0
		}
		return want == d[11], true
	case "personal.gov_id.kr_rrn":
		d, ok := digitsOnly(v)
		if !ok || len(d) != 13 {
			return false, true
		}
		return (11-dot(d[:12], []int{2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5})%11)%10 == d[12], true
	case "personal.gov_id.cn_resident_id":
		if len(v) != 18 {
			return false, true
		}
		d, ok := digitsOnly(v[:17])
		if !ok {
			return false, true
		}
		return v[17] == "10X98765432"[dot(d, []int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2})%11], true
	case "financial.iban":
		if len(v) < 15 || len(v) > 34 {
			return false, true
		}
		r := v[4:] + v[:4]
		var sb strings.Builder
		for _, c := range r {
			if c >= 'A' && c <= 'Z' {
				sb.WriteString(big.NewInt(int64(c - 'A' + 10)).String())
			} else {
				sb.WriteRune(c)
			}
		}
		n, ok := new(big.Int).SetString(sb.String(), 10)
		return ok && n.Mod(n, big.NewInt(97)).Int64() == 1, true
	case "financial.swift_bic":
		return regexp.MustCompile(`^[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}([A-Z0-9]{3})?$`).MatchString(v), true
	case "financial.us_routing":
		d, ok := digitsOnly(v)
		return ok && len(d) == 9 && (3*(d[0]+d[3]+d[6])+7*(d[1]+d[4]+d[7])+d[2]+d[5]+d[8])%10 == 0, true
	case "financial.crypto_wallet":
		return cryptoOK(value), true
	case "health.us_npi":
		return len(v) == 10 && Luhn("80840"+v), true
	case "health.us_dea":
		if !regexp.MustCompile(`^[A-Z]{2}\d{7}$`).MatchString(v) {
			return false, true
		}
		d, _ := digitsOnly(v[2:])
		return (d[0]+d[2]+d[4]+2*(d[1]+d[3]+d[5]))%10 == d[6], true
	case "health.us_medicare_id":
		return regexp.MustCompile(`^[1-9][AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9]\d[AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9]\d[AC-HJKMNP-RT-Y]{2}\d{2}$`).MatchString(v), true
	case "personal.gov_id.passport":
		return mrzOK(value), true
	}
	return false, false
}

func cryptoOK(s string) bool {
	switch {
	case strings.HasPrefix(s, "0x"):
		return regexp.MustCompile(`^0x[0-9a-f]{40}$`).MatchString(s)
	case strings.HasPrefix(s, "bc1"):
		const cs = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
		var data []byte
		for _, c := range s[3:] {
			i := strings.IndexRune(cs, c)
			if i < 0 {
				return false
			}
			data = append(data, byte(i))
		}
		vals := []byte{3, 3, 0, 2, 3} // expansion of the human readable part "bc"
		vals = append(vals, data...)
		chk := uint32(1)
		for _, x := range vals {
			top := chk >> 25
			chk = (chk&0x1ffffff)<<5 ^ uint32(x)
			for i, g := range []uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3} {
				if top>>uint(i)&1 == 1 {
					chk ^= g
				}
			}
		}
		return chk == 1
	}
	n := new(big.Int)
	for _, c := range s {
		i := strings.IndexRune("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz", c)
		if i < 0 {
			return false
		}
		n.Mul(n, big.NewInt(58))
		n.Add(n, big.NewInt(int64(i)))
	}
	raw := n.Bytes()
	for _, c := range s {
		if c != '1' {
			break
		}
		raw = append([]byte{0}, raw...)
	}
	if len(raw) != 25 {
		return false
	}
	return sha2d(raw[:21]) == [4]byte(raw[21:])
}

func mrzOK(line string) bool {
	if len(line) != 44 {
		return false
	}
	val := func(c byte) int {
		switch {
		case c >= '0' && c <= '9':
			return int(c - '0')
		case c >= 'A' && c <= 'Z':
			return int(c-'A') + 10
		}
		return 0
	}
	chk := func(s string) byte {
		t := 0
		for i := 0; i < len(s); i++ {
			t += val(s[i]) * []int{7, 3, 1}[i%3]
		}
		return byte('0' + t%10)
	}
	return line[9] == chk(line[:9]) && line[19] == chk(line[13:19]) && line[27] == chk(line[21:27]) &&
		line[42] == chk(line[28:42]) && line[43] == chk(line[:10]+line[13:20]+line[21:43])
}
