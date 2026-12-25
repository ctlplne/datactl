package synth

import (
	"crypto/sha256"
	"fmt"
	"math/big"
	"strings"
)

// Date is a calendar date. Days are capped at 28 so every month is valid.
type Date struct{ Y, M, D int }

// BirthDate returns an adult birth date between 1940 and 2004.
func BirthDate(r *Rand) Date { return Date{r.Range(1940, 2004), r.Range(1, 12), r.Range(1, 28)} }

func two(n int) string { return fmt.Sprintf("%02d", n) }

// LuhnDigit returns the check digit that completes payload.
func LuhnDigit(payload string) int {
	sum, double := 0, true
	for i := len(payload) - 1; i >= 0; i-- {
		d := int(payload[i] - '0')
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return (10 - sum%10) % 10
}

func withLuhn(p string) string { return p + fmt.Sprint(LuhnDigit(p)) }

// Brands lists the card brands PAN can produce.
var Brands = []string{"visa", "mastercard", "amex", "discover", "diners", "jcb"}

// PAN returns a card number with a valid Luhn digit and the issuer prefix and
// length of the brand. The body is random, so it is not a real card.
func PAN(r *Rand, brand string) string {
	switch brand {
	case "mastercard":
		if r.Chance(1, 3) {
			return withLuhn(fmt.Sprintf("%d", r.Range(2221, 2720)) + r.Digits(11))
		}
		return withLuhn(fmt.Sprintf("5%d", r.Range(1, 5)) + r.Digits(13))
	case "amex":
		return withLuhn(Pick(r, []string{"34", "37"}) + r.Digits(12))
	case "discover":
		return withLuhn("6011" + r.Digits(11))
	case "diners":
		return withLuhn("36" + r.Digits(11))
	case "jcb":
		return withLuhn(fmt.Sprintf("%d", r.Range(3528, 3589)) + r.Digits(11))
	}
	return withLuhn("4" + r.Digits(14))
}

// TestPANs are card numbers that payment providers publish for testing.
var TestPANs = []string{"4111111111111111", "4242424242424242", "5555555555554444", "378282246310005", "6011111111111117", "4012888888881881", "3530111333300000"}

// CVV returns a 3 digit code (4 for amex).
func CVV(r *Rand, amex bool) string {
	if amex {
		return r.Digits(4)
	}
	return r.Digits(3)
}

// SSN returns nine digits laid out as a US Social Security number.
func SSN(r *Rand) string {
	for {
		a := r.Range(1, 899)
		if a == 666 {
			continue
		}
		return fmt.Sprintf("%03d%02d%04d", a, r.Range(1, 99), r.Range(1, 9999))
	}
}

// ITIN returns a US individual taxpayer number.
func ITIN(r *Rand) string {
	groups := []int{70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 90, 91, 92, 94, 95, 96, 97, 98, 99}
	return fmt.Sprintf("9%02d%02d%04d", r.Range(0, 99), Pick(r, groups), r.Range(0, 9999))
}

// EIN returns a US employer identification number.
func EIN(r *Rand) string {
	return fmt.Sprintf("%02d%07d", Pick(r, []int{10, 12, 20, 27, 30, 35, 45, 47, 52, 61, 65, 81, 83, 91}), r.Range(0, 9999999))
}

// NINO returns a UK National Insurance number.
func NINO(r *Rand) string {
	const first, second = "ABCEGHJKLMNPRSTWXYZ", "ABCEGHJKLMNPRSTWXYZ"
	for {
		p := string(first[r.Intn(len(first))]) + string(second[r.Intn(len(second))])
		switch p {
		case "BG", "GB", "NK", "KN", "TN", "NT", "ZZ":
			continue
		}
		return p + r.Digits(6) + string("ABCD"[r.Intn(4)])
	}
}

// NHS returns a 10 digit NHS number with a valid modulus 11 check digit.
func NHS(r *Rand) string {
	for {
		p := r.Digits(9)
		sum := 0
		for i := 0; i < 9; i++ {
			sum += int(p[i]-'0') * (10 - i)
		}
		c := 11 - sum%11
		if c == 11 {
			c = 0
		}
		if c != 10 {
			return p + fmt.Sprint(c)
		}
	}
}

// SIN returns a Canadian Social Insurance Number.
func SIN(r *Rand) string {
	return withLuhn(Pick(r, []string{"1", "2", "3", "4", "5", "6", "7", "9"}) + r.Digits(7))
}

// TFN returns an Australian tax file number.
func TFN(r *Rand) string {
	w := []int{1, 4, 3, 7, 5, 8, 6, 9, 10}
	for {
		p := r.Digits(8)
		s := 0
		for i := 0; i < 8; i++ {
			s += int(p[i]-'0') * w[i]
		}
		if d := s % 11; d <= 9 {
			return p + fmt.Sprint(d)
		}
	}
}

// AUMedicare returns a 10 digit Medicare number and a one digit issue number.
func AUMedicare(r *Rand) string {
	w := []int{1, 3, 7, 9, 1, 3, 7, 9}
	p := fmt.Sprint(r.Range(2, 6)) + r.Digits(7)
	s := 0
	for i := 0; i < 8; i++ {
		s += int(p[i]-'0') * w[i]
	}
	return p + fmt.Sprint(s%10) + fmt.Sprint(r.Range(1, 9))
}

var (
	verD = [10][10]int{{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {1, 2, 3, 4, 0, 6, 7, 8, 9, 5}, {2, 3, 4, 0, 1, 7, 8, 9, 5, 6}, {3, 4, 0, 1, 2, 8, 9, 5, 6, 7}, {4, 0, 1, 2, 3, 9, 5, 6, 7, 8},
		{5, 9, 8, 7, 6, 0, 4, 3, 2, 1}, {6, 5, 9, 8, 7, 1, 0, 4, 3, 2}, {7, 6, 5, 9, 8, 2, 1, 0, 4, 3}, {8, 7, 6, 5, 9, 3, 2, 1, 0, 4}, {9, 8, 7, 6, 5, 4, 3, 2, 1, 0}}
	verP = [8][10]int{{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {1, 5, 7, 6, 2, 8, 3, 0, 9, 4}, {5, 8, 0, 3, 7, 9, 6, 1, 4, 2}, {8, 9, 1, 6, 0, 4, 3, 5, 2, 7},
		{9, 4, 5, 3, 1, 2, 6, 8, 7, 0}, {4, 2, 8, 6, 5, 7, 3, 9, 0, 1}, {2, 7, 9, 3, 8, 0, 6, 4, 1, 5}, {7, 0, 4, 6, 9, 1, 3, 2, 5, 8}}
	verInv = [10]int{0, 4, 3, 2, 1, 5, 6, 7, 8, 9}
)

// Aadhaar returns a 12 digit number with a Verhoeff check digit.
func Aadhaar(r *Rand) string {
	p := fmt.Sprint(r.Range(2, 9)) + r.Digits(10)
	c := 0
	for i := 0; i < len(p); i++ {
		c = verD[c][verP[(i+1)%8][p[len(p)-1-i]-'0']]
	}
	return p + fmt.Sprint(verInv[c])
}

// IndiaPAN returns an Indian permanent account number.
func IndiaPAN(r *Rand) string {
	return r.Chars(3, Upper) + string("PCHFATBLJG"[r.Intn(10)]) + r.Chars(1, Upper) + r.Digits(4) + r.Chars(1, Upper)
}

// NRIC returns a Singapore NRIC or FIN with its checksum letter.
func NRIC(r *Rand) string {
	pre := Pick(r, []string{"S", "T", "F", "G"})
	d := r.Digits(7)
	w := []int{2, 7, 6, 5, 4, 3, 2}
	s := 0
	for i := range w {
		s += int(d[i]-'0') * w[i]
	}
	if pre == "T" || pre == "G" {
		s += 4
	}
	tab := "JZIHGFEDCBA"
	if pre == "F" || pre == "G" {
		tab = "XWUTRQPNMLK"
	}
	return pre + d + string(tab[s%11])
}

func cpfDigit(d string, from int) int {
	s := 0
	for i := 0; i < len(d); i++ {
		s += int(d[i]-'0') * (from - i)
	}
	return (s * 10 % 11) % 10
}

// CPF returns a Brazilian CPF with its two check digits.
func CPF(r *Rand) string {
	for {
		d := r.Digits(9)
		if strings.Count(d, d[:1]) == 9 {
			continue
		}
		d += fmt.Sprint(cpfDigit(d, 10))
		return d + fmt.Sprint(cpfDigit(d, 11))
	}
}

// CNPJ returns a Brazilian company number with its two check digits.
func CNPJ(r *Rand) string {
	d := r.Digits(8) + "0001"
	for _, w := range [][]int{{5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2}, {6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2}} {
		s := 0
		for i := range d {
			s += int(d[i]-'0') * w[i]
		}
		c := 0
		if rem := s % 11; rem >= 2 {
			c = 11 - rem
		}
		d += fmt.Sprint(c)
	}
	return d
}

const curpChars = "0123456789ABCDEFGHIJKLMNÑOPQRSTUVWXYZ"

// CURP returns a Mexican CURP with its check digit.
func CURP(r *Rand) string {
	d := BirthDate(r)
	cons := "BCDFGHJKLMNPQRSTVWXYZ"
	home := r.Chars(1, Num)
	if d.Y >= 2000 {
		home = r.Chars(1, Upper)
	}
	body := r.Chars(4, Upper) + two(d.Y%100) + two(d.M) + two(d.D) + Pick(r, []string{"H", "M"}) +
		Pick(r, []string{"AS", "BC", "CL", "CM", "DF", "GT", "JC", "MC", "NL", "OC", "PL", "QT", "SP", "VZ", "YN", "ZS"}) + r.Chars(3, cons) + home
	s := 0
	table := []rune(curpChars)
	for i, c := range []rune(body) {
		for v, t := range table {
			if t == c {
				s += v * (18 - i)
			}
		}
	}
	return body + fmt.Sprint((10-s%10)%10)
}

// DETaxID returns an 11 digit German Steuer-ID. Exactly one digit occurs twice
// among the first ten, as the format requires.
func DETaxID(r *Rand) string {
	for {
		digits := []byte(Num)
		r.Shuffle(10, func(i, j int) { digits[i], digits[j] = digits[j], digits[i] })
		p := digits[:9]
		p = append(p, p[r.Intn(9)])
		r.Shuffle(10, func(i, j int) { p[i], p[j] = p[j], p[i] })
		if p[0] == '0' {
			continue
		}
		prod := 10
		for _, c := range p {
			s := (int(c-'0') + prod) % 10
			if s == 0 {
				s = 10
			}
			prod = s * 2 % 11
		}
		chk := (11 - prod) % 10
		return string(p) + fmt.Sprint(chk)
	}
}

// FRNIR returns a 15 digit French social security number with its key.
func FRNIR(r *Rand) string {
	d := BirthDate(r)
	body := fmt.Sprintf("%d%02d%02d%02d%03d%03d", r.Range(1, 2), d.Y%100, d.M, r.Range(1, 95), r.Range(1, 999), r.Range(1, 999))
	n, _ := new(big.Int).SetString(body, 10)
	key := 97 - int(new(big.Int).Mod(n, big.NewInt(97)).Int64())
	return body + two(key)
}

const dniLetters = "TRWAGMYFPDXBNJZSQVHLCKE"

// DNI returns a Spanish DNI.
func DNI(r *Rand) string {
	n := r.Range(10000000, 99999999)
	return fmt.Sprintf("%08d%c", n, dniLetters[n%23])
}

// NIE returns a Spanish foreigner number.
func NIE(r *Rand) string {
	k := r.Intn(3)
	n := r.Range(1000000, 9999999)
	return fmt.Sprintf("%c%07d%c", "XYZ"[k], n, dniLetters[(k*10000000+n)%23])
}

var cfOdd = [26]int{1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23}

// CodiceFiscale returns an Italian tax code with its control character.
func CodiceFiscale(r *Rand) string {
	d := BirthDate(r)
	day := d.D
	if r.Chance(1, 2) {
		day += 40
	}
	body := r.Chars(6, "BCDFGHJKLMNPQRSTVWXYZ") + two(d.Y%100) + string("ABCDEHLMPRST"[d.M-1]) + two(day) +
		r.Chars(1, "ABCDEFGHLMZ") + r.Digits(3)
	s := 0
	for i, c := range body {
		var v int
		switch {
		case c >= '0' && c <= '9':
			v = int(c - '0')
			if i%2 == 0 {
				v = cfOdd[v]
			}
		default:
			v = int(c - 'A')
			if i%2 == 0 {
				v = cfOdd[v]
			}
		}
		s += v
	}
	return body + string(rune('A'+s%26))
}

// BSN returns a Dutch citizen service number that passes the 11 test.
func BSN(r *Rand) string {
	w := []int{9, 8, 7, 6, 5, 4, 3, 2}
	for {
		p := fmt.Sprint(r.Range(1, 9)) + r.Digits(7)
		s := 0
		for i := range w {
			s += int(p[i]-'0') * w[i]
		}
		if d := s % 11; d <= 9 {
			return p + fmt.Sprint(d)
		}
	}
}

// PESEL returns a Polish national number.
func PESEL(r *Rand) string {
	d := BirthDate(r)
	m := d.M
	if d.Y >= 2000 {
		m += 20
	}
	p := two(d.Y%100) + two(m) + two(d.D) + r.Digits(4)
	w := []int{1, 3, 7, 9, 1, 3, 7, 9, 1, 3}
	s := 0
	for i := range w {
		s += int(p[i]-'0') * w[i]
	}
	return p + fmt.Sprint((10-s%10)%10)
}

// Personnummer returns the ten digit YYMMDDNNNC form of a Swedish number.
func Personnummer(r *Rand) string {
	d := BirthDate(r)
	return withLuhn(two(d.Y%100) + two(d.M) + two(d.D) + r.Digits(3))
}

// AHV returns a 13 digit Swiss AHV number with an EAN-13 check digit.
func AHV(r *Rand) string {
	p := "756" + r.Digits(9)
	s := 0
	for i := 0; i < 12; i++ {
		w := 1
		if i%2 == 1 {
			w = 3
		}
		s += int(p[i]-'0') * w
	}
	return p + fmt.Sprint((10-s%10)%10)
}

// ZAID returns a South African identity number.
func ZAID(r *Rand) string {
	d := BirthDate(r)
	return withLuhn(two(d.Y%100) + two(d.M) + two(d.D) + r.Digits(4) + fmt.Sprint(r.Range(0, 1)) + fmt.Sprint(Pick(r, []int{8, 9})))
}

// MyNumber returns a Japanese individual number.
func MyNumber(r *Rand) string {
	p := r.Digits(11)
	s := 0
	for n := 1; n <= 11; n++ {
		q := n + 1
		if n > 6 {
			q = n - 5
		}
		s += int(p[11-n]-'0') * q
	}
	c := 0
	if rem := s % 11; rem > 1 {
		c = 11 - rem
	}
	return p + fmt.Sprint(c)
}

// RRN returns a Korean resident registration number.
func RRN(r *Rand) string {
	d := BirthDate(r)
	g := 1 + r.Intn(2)
	if d.Y >= 2000 {
		g += 2
	}
	p := two(d.Y%100) + two(d.M) + two(d.D) + fmt.Sprint(g) + r.Digits(5)
	w := []int{2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5}
	s := 0
	for i := range w {
		s += int(p[i]-'0') * w[i]
	}
	return p + fmt.Sprint((11-s%11)%10)
}

// ChinaID returns an 18 character resident identity number.
func ChinaID(r *Rand) string {
	d := BirthDate(r)
	p := Pick(r, []string{"110105", "310104", "440106", "510104", "330102", "420102", "320106", "610103"}) +
		fmt.Sprintf("%04d%02d%02d", d.Y, d.M, d.D) + r.Digits(3)
	w := []int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}
	s := 0
	for i := range w {
		s += int(p[i]-'0') * w[i]
	}
	return p + string("10X98765432"[s%11])
}

func mrzCheck(s string) string {
	w := []int{7, 3, 1}
	sum := 0
	for i, c := range s {
		v := 0
		switch {
		case c >= '0' && c <= '9':
			v = int(c - '0')
		case c >= 'A' && c <= 'Z':
			v = int(c-'A') + 10
		}
		sum += v * w[i%3]
	}
	return fmt.Sprint(sum % 10)
}

// PassportNumber returns a nine character passport number.
func PassportNumber(r *Rand) string { return r.Chars(2, Upper) + r.Digits(7) }

// MRZ returns the two lines of an ICAO 9303 passport machine readable zone
// for the invented state UTO. Both lines are 44 characters.
func MRZ(r *Rand, surname, given string) (string, string) {
	pad := func(s string, n int) string { return s + strings.Repeat("<", n-len(s)) }
	up := func(s string) string { return strings.ToUpper(fold(s)) }
	l1 := pad("P<UTO"+strings.ReplaceAll(up(surname), " ", "<")+"<<"+strings.ReplaceAll(up(given), " ", "<"), 44)[:44]
	num := PassportNumber(r)
	dob := BirthDate(r)
	dobS := two(dob.Y%100) + two(dob.M) + two(dob.D)
	expS := two(r.Range(27, 35)) + two(r.Range(1, 12)) + two(r.Range(1, 28))
	personal := pad(r.Digits(6), 14)
	l2 := num + mrzCheck(num) + "UTO" + dobS + mrzCheck(dobS) + Pick(r, []string{"F", "M"}) + expS + mrzCheck(expS) + personal + mrzCheck(personal)
	l2 += mrzCheck(l2[0:10] + l2[13:20] + l2[21:43])
	return l1, l2
}

// IBAN returns an IBAN with valid mod 97 check digits for the country.
func IBAN(r *Rand, country string) string {
	var bban string
	switch country {
	case "FR":
		bban = r.Digits(23)
	case "GB":
		bban = r.Chars(4, Upper) + r.Digits(14)
	case "ES":
		bban = r.Digits(20)
	case "IT":
		bban = r.Chars(1, Upper) + r.Digits(22)
	case "NL":
		bban = r.Chars(4, Upper) + r.Digits(10)
	case "CH":
		bban = r.Digits(17)
	case "BE":
		bban = r.Digits(12)
	case "AT":
		bban = r.Digits(16)
	case "IE":
		bban = r.Chars(4, Upper) + r.Digits(14)
	default:
		country, bban = "DE", r.Digits(18)
	}
	return country + two(98-ibanMod(bban+country+"00")) + bban
}

// IBANCountries lists the countries IBAN supports.
var IBANCountries = []string{"DE", "FR", "GB", "ES", "IT", "NL", "CH", "BE", "AT", "IE"}

func ibanMod(s string) int {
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

// BIC returns an invented bank identifier code.
func BIC(r *Rand) string {
	b := r.Chars(4, Upper) + Pick(r, []string{"DE", "FR", "GB", "ES", "IT", "NL", "US", "CH"}) + r.Chars(2, UpperNum)
	if r.Chance(1, 2) {
		b += r.Chars(3, UpperNum)
	}
	return b
}

// Routing returns an ABA routing number with a valid checksum.
func Routing(r *Rand) string {
	for {
		p := fmt.Sprintf("%02d", Pick(r, []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 21, 22, 26, 31, 32, 61, 71})) + r.Digits(6)
		g := func(i int) int { return int(p[i] - '0') }
		s := 3*(g(0)+g(3)+g(6)) + 7*(g(1)+g(4)+g(7)) + g(2) + g(5)
		return p + fmt.Sprint((10-s%10)%10)
	}
}

// BankAccount returns a domestic account number of 8 to 12 digits.
func BankAccount(r *Rand) string { return r.Digits(r.Range(8, 12)) }

const b58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// BitcoinLegacy returns a base58check pay-to-pubkey-hash address.
func BitcoinLegacy(r *Rand) string {
	payload := append([]byte{0}, r.Bytes(20)...)
	h := sha256.Sum256(payload)
	h = sha256.Sum256(h[:])
	full := append(payload, h[:4]...)
	n := new(big.Int).SetBytes(full)
	var out []byte
	base, mod := big.NewInt(58), new(big.Int)
	for n.Sign() > 0 {
		n.DivMod(n, base, mod)
		out = append(out, b58[mod.Int64()])
	}
	for _, b := range full {
		if b != 0 {
			break
		}
		out = append(out, '1')
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return string(out)
}

const bech = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

func bechPolymod(v []byte) uint32 {
	gen := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, x := range v {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(x)
		for i := 0; i < 5; i++ {
			if (top>>i)&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

// BitcoinBech32 returns a native segwit v0 address with a valid checksum.
func BitcoinBech32(r *Rand) string {
	prog := r.Bytes(20)
	data := []byte{0}
	acc, bits := 0, 0
	for _, b := range prog {
		acc = acc<<8 | int(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			data = append(data, byte(acc>>bits)&31)
		}
	}
	if bits > 0 {
		data = append(data, byte(acc<<(5-bits))&31)
	}
	hrp := "bc"
	exp := []byte{}
	for _, c := range hrp {
		exp = append(exp, byte(c>>5))
	}
	exp = append(exp, 0)
	for _, c := range hrp {
		exp = append(exp, byte(c&31))
	}
	pm := bechPolymod(append(append(exp, data...), 0, 0, 0, 0, 0, 0)) ^ 1
	var sb strings.Builder
	sb.WriteString(hrp + "1")
	for _, d := range data {
		sb.WriteByte(bech[d])
	}
	for i := 0; i < 6; i++ {
		sb.WriteByte(bech[(pm>>(5*(5-i)))&31])
	}
	return sb.String()
}

// Ethereum returns a 0x address in lower case, which carries no checksum.
func Ethereum(r *Rand) string { return "0x" + r.Chars(40, Hex) }

// NPI returns a US provider number with the Luhn check over the 80840 prefix.
func NPI(r *Rand) string {
	p := fmt.Sprint(r.Range(1, 2)) + r.Digits(8)
	return p + fmt.Sprint(LuhnDigit("80840"+p))
}

// DEA returns a US DEA registration number.
func DEA(r *Rand) string {
	d := r.Digits(6)
	g := func(i int) int { return int(d[i] - '0') }
	return Pick(r, []string{"A", "B", "F", "G", "M", "P", "R"}) + r.Chars(1, Upper) + d + fmt.Sprint((g(0)+g(2)+g(4)+2*(g(1)+g(3)+g(5)))%10)
}

// MBI returns an 11 character US Medicare beneficiary identifier.
func MBI(r *Rand) string {
	const l = "ACDEFGHJKMNPQRTUVWXY"
	return fmt.Sprint(r.Range(1, 9)) + r.Chars(1, l) + r.Chars(1, l+Num) + r.Digits(1) + r.Chars(1, l) + r.Chars(1, l+Num) + r.Digits(1) + r.Chars(2, l) + r.Digits(2)
}

// FailLuhn returns digits of the given length that fail the Luhn test.
func FailLuhn(r *Rand, n int) string { return FailLuhnFrom(r, "", n) }

// FailLuhnFrom is FailLuhn for numbers that begin with a prefix. The prefix
// takes part in the test, so it cannot be put in front afterwards.
func FailLuhnFrom(r *Rand, prefix string, n int) string {
	for {
		s := prefix + r.Digits(n-len(prefix))
		if LuhnDigit(s[:n-1]) != int(s[n-1]-'0') {
			return s
		}
	}
}
