package detect

import (
	"math/big"
	"strings"
)

// Check digit and structure validators for identifier classes. Each function
// takes the compact form (no separators) and reports whether the value is
// internally consistent. They never see or return anything but a verdict.

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isUpperAlpha(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	return s != ""
}

// luhn reports whether the digit string passes the Luhn mod-10 check.
func luhn(s string) bool {
	if len(s) < 2 || !isDigits(s) {
		return false
	}
	sum, alt := 0, false
	for i := len(s) - 1; i >= 0; i-- {
		d := int(s[i] - '0')
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

// luhnCheckDigit returns the digit that makes body+digit pass luhn.
func luhnCheckDigit(body string) byte {
	for d := byte('0'); d <= '9'; d++ {
		if luhn(body + string(d)) {
			return d
		}
	}
	return '0'
}

// ibanLengths holds the registered IBAN length per country (SWIFT registry).
var ibanLengths = map[string]int{
	"AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22, "BH": 22, "BR": 29,
	"BY": 28, "CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22, "DK": 18, "DO": 28, "EE": 20, "EG": 29,
	"ES": 24, "FI": 18, "FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27, "GT": 28,
	"HR": 21, "HU": 28, "IE": 22, "IL": 23, "IQ": 23, "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20,
	"LB": 28, "LC": 32, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "LY": 25, "MC": 27, "MD": 24, "ME": 22,
	"MK": 19, "MR": 27, "MT": 31, "MU": 30, "NL": 18, "NO": 15, "PK": 24, "PL": 28, "PS": 29, "PT": 25,
	"QA": 29, "RO": 24, "RS": 22, "SA": 24, "SC": 31, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "ST": 25,
	"SV": 28, "TL": 23, "TN": 24, "TR": 26, "UA": 29, "VA": 22, "VG": 24, "XK": 20,
}

// ibanValid checks length for the country and the ISO 7064 mod 97-10 check.
func ibanValid(s string) bool {
	if len(s) < 15 || len(s) > 34 {
		return false
	}
	want, ok := ibanLengths[s[:2]]
	if !ok || want != len(s) {
		return false
	}
	if s[2] < '0' || s[2] > '9' || s[3] < '0' || s[3] > '9' {
		return false
	}
	rem := 0
	feed := func(c byte) {
		switch {
		case c >= '0' && c <= '9':
			rem = (rem*10 + int(c-'0')) % 97
		case c >= 'A' && c <= 'Z':
			rem = (rem*100 + int(c-'A') + 10) % 97
		default:
			rem = -1 << 20
		}
	}
	for i := 4; i < len(s); i++ {
		feed(s[i])
	}
	for i := 0; i < 4; i++ {
		feed(s[i])
	}
	return rem == 1
}

// abaValid checks the ABA routing number checksum and the Federal Reserve
// district range of the first two digits.
func abaValid(s string) bool {
	if len(s) != 9 || !isDigits(s) {
		return false
	}
	p := int(s[0]-'0')*10 + int(s[1]-'0')
	if p > 12 && (p < 21 || p > 32) && (p < 61 || p > 72) && p != 80 {
		return false
	}
	d := func(i int) int { return int(s[i] - '0') }
	sum := 3*(d(0)+d(3)+d(6)) + 7*(d(1)+d(4)+d(7)) + (d(2) + d(5) + d(8))
	return sum%10 == 0
}

var (
	verhoeffD = [10][10]byte{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {1, 2, 3, 4, 0, 6, 7, 8, 9, 5}, {2, 3, 4, 0, 1, 7, 8, 9, 5, 6},
		{3, 4, 0, 1, 2, 8, 9, 5, 6, 7}, {4, 0, 1, 2, 3, 9, 5, 6, 7, 8}, {5, 9, 8, 7, 6, 0, 4, 3, 2, 1},
		{6, 5, 9, 8, 7, 1, 0, 4, 3, 2}, {7, 6, 5, 9, 8, 2, 1, 0, 4, 3}, {8, 7, 6, 5, 9, 3, 2, 1, 0, 4},
		{9, 8, 7, 6, 5, 4, 3, 2, 1, 0},
	}
	verhoeffP = [8][10]byte{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {1, 5, 7, 6, 2, 8, 3, 0, 9, 4}, {5, 8, 0, 3, 7, 9, 6, 1, 4, 2},
		{8, 9, 1, 6, 0, 4, 3, 5, 2, 7}, {9, 4, 5, 3, 1, 2, 6, 8, 7, 0}, {4, 2, 8, 6, 5, 7, 3, 9, 0, 1},
		{2, 7, 9, 3, 8, 0, 6, 4, 1, 5}, {7, 0, 4, 6, 9, 1, 3, 2, 5, 8},
	}
	verhoeffInv = [10]byte{0, 4, 3, 2, 1, 5, 6, 7, 8, 9}
)

// verhoeff reports whether the digit string, check digit included, is valid.
func verhoeff(s string) bool {
	if len(s) < 2 || !isDigits(s) {
		return false
	}
	var c byte
	for i := 0; i < len(s); i++ {
		c = verhoeffD[c][verhoeffP[i%8][s[len(s)-1-i]-'0']]
	}
	return c == 0
}

func verhoeffCheckDigit(body string) byte {
	var c byte
	for i := 0; i < len(body); i++ {
		c = verhoeffD[c][verhoeffP[(i+1)%8][body[len(body)-1-i]-'0']]
	}
	return '0' + verhoeffInv[c]
}

// aadhaarValid: 12 digits, first digit 2-9, Verhoeff check.
func aadhaarValid(s string) bool {
	return len(s) == 12 && s[0] >= '2' && s[0] <= '9' && verhoeff(s)
}

// nhsValid: 10 digits, weights 10..2, mod 11, check digit 10 is invalid.
func nhsValid(s string) bool {
	if len(s) != 10 || !isDigits(s) {
		return false
	}
	sum := 0
	for i := 0; i < 9; i++ {
		sum += int(s[i]-'0') * (10 - i)
	}
	c := 11 - sum%11
	if c == 11 {
		c = 0
	}
	return c != 10 && c == int(s[9]-'0')
}

// ninoValid applies the HMRC prefix rules to a compact NINO such as AB123456C.
func ninoValid(s string) bool {
	if len(s) != 9 || !isUpperAlpha(s[:2]) || !isDigits(s[2:8]) || s[8] < 'A' || s[8] > 'D' {
		return false
	}
	if strings.IndexByte("DFIQUV", s[0]) >= 0 || strings.IndexByte("DFIOQUV", s[1]) >= 0 {
		return false
	}
	switch s[:2] {
	case "BG", "GB", "NK", "KN", "TN", "NT", "ZZ":
		return false
	}
	return true
}

// sinValid: 9 digits, Luhn, first digit not 0 or 8.
func sinValid(s string) bool {
	return len(s) == 9 && s[0] != '0' && s[0] != '8' && luhn(s)
}

// tfnValid: 9 digits weighted 1,4,3,7,5,8,6,9,10 (or 8 digits weighted
// 10,7,8,4,6,3,5,1), sum divisible by 11.
func tfnValid(s string) bool {
	var w []int
	switch len(s) {
	case 9:
		w = []int{1, 4, 3, 7, 5, 8, 6, 9, 10}
	case 8:
		w = []int{10, 7, 8, 4, 6, 3, 5, 1}
	default:
		return false
	}
	if !isDigits(s) {
		return false
	}
	sum := 0
	for i, c := range w {
		sum += c * int(s[i]-'0')
	}
	return sum%11 == 0
}

// auMedicareValid: 10 digits (an 11th issue digit is ignored), first digit
// 2-6, weights 1,3,7,9 repeated over the first eight digits, check digit 9th.
func auMedicareValid(s string) bool {
	if len(s) < 10 || len(s) > 11 || !isDigits(s) || s[0] < '2' || s[0] > '6' {
		return false
	}
	w := []int{1, 3, 7, 9, 1, 3, 7, 9}
	sum := 0
	for i, c := range w {
		sum += c * int(s[i]-'0')
	}
	return sum%10 == int(s[8]-'0') && s[9] != '0'
}

// nricValid: S/T/F/G + 7 digits + check letter.
func nricValid(s string) bool {
	if len(s) != 9 || strings.IndexByte("STFG", s[0]) < 0 || !isDigits(s[1:8]) || s[8] < 'A' || s[8] > 'Z' {
		return false
	}
	w := []int{2, 7, 6, 5, 4, 3, 2}
	sum := 0
	for i, c := range w {
		sum += c * int(s[1+i]-'0')
	}
	if s[0] == 'T' || s[0] == 'G' {
		sum += 4
	}
	var table string
	if s[0] == 'S' || s[0] == 'T' {
		table = "JZIHGFEDCBA"
	} else {
		table = "XWUTRQPNMLK"
	}
	return table[sum%11] == s[8]
}

// cpfValid: 11 digits, two mod-11 check digits, not a repeated digit.
func cpfValid(s string) bool {
	if len(s) != 11 || !isDigits(s) || allSame(s) {
		return false
	}
	for n := 9; n <= 10; n++ {
		sum := 0
		for i := 0; i < n; i++ {
			sum += int(s[i]-'0') * (n + 1 - i)
		}
		d := sum * 10 % 11
		if d == 10 {
			d = 0
		}
		if d != int(s[n]-'0') {
			return false
		}
	}
	return true
}

// cnpjValid: 14 digits, two mod-11 check digits, not a repeated digit.
func cnpjValid(s string) bool {
	if len(s) != 14 || !isDigits(s) || allSame(s) {
		return false
	}
	w1 := []int{5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2}
	w2 := []int{6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2}
	chk := func(w []int, n int) bool {
		sum := 0
		for i, c := range w {
			sum += c * int(s[i]-'0')
		}
		r := sum % 11
		d := 0
		if r >= 2 {
			d = 11 - r
		}
		return d == int(s[n]-'0')
	}
	return chk(w1, 12) && chk(w2, 13)
}

func allSame(s string) bool {
	for i := 1; i < len(s); i++ {
		if s[i] != s[0] {
			return false
		}
	}
	return len(s) > 0
}

const curpAlphabet = "0123456789ABCDEFGHIJKLMNÑOPQRSTUVWXYZ"

// curpValid checks structure, birth date and the check digit of a CURP.
func curpValid(s string) bool {
	if len(s) != 18 || !isUpperAlpha(s[:4]) || !isDigits(s[4:10]) || (s[10] != 'H' && s[10] != 'M') ||
		!isUpperAlpha(s[11:16]) || !isDigits(s[17:]) {
		return false
	}
	mm, dd := atoi(s[6:8]), atoi(s[8:10])
	if mm < 1 || mm > 12 || dd < 1 || dd > 31 || dd > daysIn(2000, mm) {
		return false
	}
	sum := 0
	runes := []rune(curpAlphabet)
	for i := 0; i < 17; i++ {
		v := -1
		for k, r := range runes {
			if r == rune(s[i]) {
				v = k
				break
			}
		}
		if v < 0 {
			return false
		}
		sum += v * (18 - i)
	}
	return (10-sum%10)%10 == int(s[17]-'0')
}

func atoi(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		n = n*10 + int(s[i]-'0')
	}
	return n
}

func leap(y int) bool { return y%4 == 0 && (y%100 != 0 || y%400 == 0) }

func daysIn(y, m int) int {
	switch m {
	case 2:
		if leap(y) {
			return 29
		}
		return 28
	case 4, 6, 9, 11:
		return 30
	}
	return 31
}

func validDate(y, m, d int) bool {
	return y >= 1 && m >= 1 && m <= 12 && d >= 1 && d <= daysIn(y, m)
}

// deTaxIDValid implements the digit-frequency rule and ISO 7064 MOD 11,10.
func deTaxIDValid(s string) bool {
	if len(s) != 11 || !isDigits(s) || s[0] == '0' {
		return false
	}
	var cnt [10]int
	for i := 0; i < 10; i++ {
		cnt[s[i]-'0']++
	}
	twos, threes := 0, 0
	for _, c := range cnt {
		switch c {
		case 2:
			twos++
		case 3:
			threes++
		}
	}
	// Ten digits drawn from 0-9 where exactly one digit repeats (twice or
	// three times) and the rest appear once, so 9 or 8 distinct digits.
	if twos+threes != 1 {
		return false
	}
	for i := 0; i+2 < 10; i++ {
		if s[i] == s[i+1] && s[i+1] == s[i+2] {
			return false
		}
	}
	prod := 10
	for i := 0; i < 10; i++ {
		sum := (int(s[i]-'0') + prod) % 10
		if sum == 0 {
			sum = 10
		}
		prod = sum * 2 % 11
	}
	c := 11 - prod
	if c == 10 {
		c = 0
	}
	return c == int(s[10]-'0')
}

// nirValid: sex digit, month, 13-digit body and the 97 - (n mod 97) key.
func nirValid(s string) bool {
	if len(s) != 15 {
		return false
	}
	body := s[:13]
	sub := int64(0)
	switch body[5:7] {
	case "2A":
		body = body[:5] + "00" + body[7:]
		sub = 1000000
	case "2B":
		body = body[:5] + "00" + body[7:]
		sub = 2000000
	}
	if !isDigits(body) || !isDigits(s[13:]) || strings.IndexByte("1234", s[0]) < 0 && s[0] != '7' && s[0] != '8' {
		return false
	}
	mm := atoi(s[3:5])
	if (mm < 1 || mm > 12) && (mm < 20 || mm > 42) && (mm < 50 || mm > 99) {
		return false
	}
	n := new(big.Int)
	n.SetString(body, 10)
	n.Sub(n, big.NewInt(sub))
	r := new(big.Int).Mod(n, big.NewInt(97)).Int64()
	return int(97-r) == atoi(s[13:])
}

const dniLetters = "TRWAGMYFPDXBNJZSQVHLCKE"

// dniValid checks a DNI (8 digits + letter) or NIE (X/Y/Z + 7 digits + letter).
func dniValid(s string) bool {
	if len(s) != 9 {
		return false
	}
	body := s[:8]
	switch s[0] {
	case 'X':
		body = "0" + s[1:8]
	case 'Y':
		body = "1" + s[1:8]
	case 'Z':
		body = "2" + s[1:8]
	}
	if !isDigits(body) || s[8] < 'A' || s[8] > 'Z' {
		return false
	}
	return dniLetters[atoi(body)%23] == s[8]
}

var cfOdd = map[byte]int{
	'0': 1, '1': 0, '2': 5, '3': 7, '4': 9, '5': 13, '6': 15, '7': 17, '8': 19, '9': 21,
	'A': 1, 'B': 0, 'C': 5, 'D': 7, 'E': 9, 'F': 13, 'G': 15, 'H': 17, 'I': 19, 'J': 21,
	'K': 2, 'L': 4, 'M': 18, 'N': 20, 'O': 11, 'P': 3, 'Q': 6, 'R': 8, 'S': 12, 'T': 14,
	'U': 16, 'V': 10, 'W': 22, 'X': 25, 'Y': 24, 'Z': 23,
}

// cfValid checks an Italian codice fiscale including omocodia substitutions.
func cfValid(s string) bool {
	if len(s) != 16 || !isUpperAlpha(s[:6]) || !isUpperAlpha(string(s[8])) || !isUpperAlpha(string(s[11])) || !isUpperAlpha(string(s[15])) {
		return false
	}
	const omo = "LMNPQRSTUV"
	for _, i := range []int{6, 7, 9, 10, 12, 13, 14} {
		c := s[i]
		if (c < '0' || c > '9') && strings.IndexByte(omo, c) < 0 {
			return false
		}
	}
	if strings.IndexByte("ABCDEHLMPRST", s[8]) < 0 {
		return false
	}
	sum := 0
	for i := 0; i < 15; i++ {
		c := s[i]
		if i%2 == 0 {
			sum += cfOdd[c]
		} else if c >= '0' && c <= '9' {
			sum += int(c - '0')
		} else {
			sum += int(c - 'A')
		}
	}
	return byte('A'+sum%26) == s[15]
}

// bsnValid: 8 or 9 digits passing the "11 test".
func bsnValid(s string) bool {
	if len(s) == 8 {
		s = "0" + s
	}
	if len(s) != 9 || !isDigits(s) || allSame(s) && s[0] == '0' {
		return false
	}
	sum := 0
	for i := 0; i < 8; i++ {
		sum += int(s[i]-'0') * (9 - i)
	}
	sum -= int(s[8] - '0')
	return sum%11 == 0
}

// peselValid checks the weights, the check digit and the encoded birth date.
func peselValid(s string) bool {
	if len(s) != 11 || !isDigits(s) {
		return false
	}
	w := []int{1, 3, 7, 9, 1, 3, 7, 9, 1, 3}
	sum := 0
	for i, c := range w {
		sum += c * int(s[i]-'0')
	}
	if (10-sum%10)%10 != int(s[10]-'0') {
		return false
	}
	yy, mm, dd := atoi(s[0:2]), atoi(s[2:4]), atoi(s[4:6])
	century := map[int]int{0: 1900, 1: 2000, 2: 2100, 3: 2200, 4: 1800}[mm/20]
	return validDate(century+yy, mm%20, dd)
}

// personnummerValid takes 10 digits (YYMMDDNNNC) and the full year when known.
func personnummerValid(s string) bool {
	if len(s) != 10 || !isDigits(s) || !luhn(s) {
		return false
	}
	mm, dd := atoi(s[2:4]), atoi(s[4:6])
	if dd > 60 {
		dd -= 60 // samordningsnummer
	}
	return mm >= 1 && mm <= 12 && dd >= 1 && dd <= daysIn(2000, mm)
}

// ean13Valid checks the EAN-13 check digit.
func ean13Valid(s string) bool {
	if len(s) != 13 || !isDigits(s) {
		return false
	}
	sum := 0
	for i := 0; i < 12; i++ {
		d := int(s[i] - '0')
		if i%2 == 1 {
			d *= 3
		}
		sum += d
	}
	return (10-sum%10)%10 == int(s[12]-'0')
}

// ahvValid: Swiss AHV number 756 + 9 digits + EAN-13 check digit.
func ahvValid(s string) bool { return len(s) == 13 && s[:3] == "756" && ean13Valid(s) }

// zaIDValid: South African ID with date, citizenship digit and Luhn check.
func zaIDValid(s string) bool {
	if len(s) != 13 || !isDigits(s) || !luhn(s) {
		return false
	}
	mm, dd := atoi(s[2:4]), atoi(s[4:6])
	if mm < 1 || mm > 12 || dd < 1 || dd > daysIn(2000, mm) {
		return false
	}
	return (s[10] == '0' || s[10] == '1') && (s[11] == '8' || s[11] == '9')
}

// myNumberValid: Japanese individual number, 12 digits with mod-11 check.
func myNumberValid(s string) bool {
	if len(s) != 12 || !isDigits(s) || allSame(s) {
		return false
	}
	sum := 0
	for n := 1; n <= 11; n++ {
		p := int(s[11-n] - '0')
		q := n + 1
		if n >= 7 {
			q = n - 5
		}
		sum += p * q
	}
	r := sum % 11
	c := 0
	if r > 1 {
		c = 11 - r
	}
	return c == int(s[11]-'0')
}

// rrnValid: Korean resident registration number, 13 digits.
func rrnValid(s string) bool {
	if len(s) != 13 || !isDigits(s) {
		return false
	}
	g := s[6]
	if g == '0' {
		return false
	}
	mm, dd := atoi(s[2:4]), atoi(s[4:6])
	if mm < 1 || mm > 12 || dd < 1 || dd > daysIn(2000, mm) {
		return false
	}
	w := []int{2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5}
	sum := 0
	for i, c := range w {
		sum += c * int(s[i]-'0')
	}
	return (11-sum%11)%10 == int(s[12]-'0')
}

var cnProvinces = map[string]bool{
	"11": true, "12": true, "13": true, "14": true, "15": true, "21": true, "22": true, "23": true, "31": true, "32": true,
	"33": true, "34": true, "35": true, "36": true, "37": true, "41": true, "42": true, "43": true, "44": true, "45": true,
	"46": true, "50": true, "51": true, "52": true, "53": true, "54": true, "61": true, "62": true, "63": true, "64": true,
	"65": true, "71": true, "81": true, "82": true,
}

// cnIDValid: 18-character resident identity card number.
func cnIDValid(s string) bool {
	if len(s) != 18 || !isDigits(s[:17]) || !cnProvinces[s[:2]] {
		return false
	}
	y, m, d := atoi(s[6:10]), atoi(s[10:12]), atoi(s[12:14])
	if y < 1900 || y > 2100 || !validDate(y, m, d) {
		return false
	}
	w := []int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}
	sum := 0
	for i, c := range w {
		sum += c * int(s[i]-'0')
	}
	return "10X98765432"[sum%11] == s[17]
}

// npiValid: 10 digits starting with 1 or 2, Luhn over the 80840 prefix.
func npiValid(s string) bool {
	return len(s) == 10 && isDigits(s) && (s[0] == '1' || s[0] == '2') && luhn("80840"+s)
}

// deaValid: two letters and seven digits with the DEA check digit.
func deaValid(s string) bool {
	if len(s) != 9 || !isUpperAlpha(s[:2]) || !isDigits(s[2:]) || strings.IndexByte("ABCDEFGHJKLMPRSTUX", s[0]) < 0 {
		return false
	}
	d := func(i int) int { return int(s[2+i] - '0') }
	sum := d(0) + d(2) + d(4) + 2*(d(1)+d(3)+d(5))
	return sum%10 == d(6)
}

// mbiValid checks the Medicare Beneficiary Identifier layout (11 characters).
func mbiValid(s string) bool {
	if len(s) != 11 {
		return false
	}
	const al = "ACDEFGHJKMNPQRTUVWXY"
	isA := func(c byte) bool { return strings.IndexByte(al, c) >= 0 }
	isN := func(c byte) bool { return c >= '0' && c <= '9' }
	return s[0] >= '1' && s[0] <= '9' && isA(s[1]) && (isA(s[2]) || isN(s[2])) && isN(s[3]) &&
		isA(s[4]) && (isA(s[5]) || isN(s[5])) && isN(s[6]) && isA(s[7]) && isA(s[8]) && isN(s[9]) && isN(s[10])
}

const b58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// base58CheckValid decodes a Bitcoin-style address and verifies its checksum
// and version byte (0x00 P2PKH or 0x05 P2SH, plus testnet).
func base58CheckValid(s string) bool {
	if len(s) < 26 || len(s) > 35 {
		return false
	}
	n := new(big.Int)
	base := big.NewInt(58)
	for i := 0; i < len(s); i++ {
		k := strings.IndexByte(b58, s[i])
		if k < 0 {
			return false
		}
		n.Mul(n, base)
		n.Add(n, big.NewInt(int64(k)))
	}
	raw := n.Bytes()
	zeros := 0
	for zeros < len(s) && s[zeros] == '1' {
		zeros++
	}
	full := append(make([]byte, zeros), raw...)
	if len(full) != 25 {
		return false
	}
	switch full[0] {
	case 0x00, 0x05, 0x6f, 0xc4:
	default:
		return false
	}
	h := sha256Sum(full[:21])
	h = sha256Sum(h[:])
	return h[0] == full[21] && h[1] == full[22] && h[2] == full[23] && h[3] == full[24]
}

const bech32Chars = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

func bech32Polymod(values []int) int {
	gen := [5]int{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := 1
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ v
		for i := 0; i < 5; i++ {
			if (top>>i)&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

// bech32Valid verifies a segwit address (BIP 173 / BIP 350).
func bech32Valid(s string) bool {
	if len(s) < 14 || len(s) > 90 || strings.ToLower(s) != s && strings.ToUpper(s) != s {
		return false
	}
	s = strings.ToLower(s)
	pos := strings.LastIndexByte(s, '1')
	if pos < 1 || pos+7 > len(s) {
		return false
	}
	hrp := s[:pos]
	if hrp != "bc" && hrp != "tb" && hrp != "bcrt" {
		return false
	}
	var vals []int
	for i := 0; i < len(hrp); i++ {
		vals = append(vals, int(hrp[i])>>5)
	}
	vals = append(vals, 0)
	for i := 0; i < len(hrp); i++ {
		vals = append(vals, int(hrp[i])&31)
	}
	for i := pos + 1; i < len(s); i++ {
		k := strings.IndexByte(bech32Chars, s[i])
		if k < 0 {
			return false
		}
		vals = append(vals, k)
	}
	p := bech32Polymod(vals)
	return p == 1 || p == 0x2bc830a3
}

// ethValid verifies an Ethereum address. Mixed-case addresses must satisfy
// EIP-55; single-case addresses carry no checksum, which the second result
// reports so that callers can weigh them lower.
func ethValid(s string) (ok, checksummed bool) {
	if len(s) != 42 || s[:2] != "0x" {
		return false, false
	}
	h := s[2:]
	lower, upper := false, false
	for i := 0; i < len(h); i++ {
		c := h[i]
		switch {
		case c >= '0' && c <= '9':
		case c >= 'a' && c <= 'f':
			lower = true
		case c >= 'A' && c <= 'F':
			upper = true
		default:
			return false, false
		}
	}
	if !lower || !upper {
		return true, false
	}
	sum := keccak256([]byte(strings.ToLower(h)))
	for i := 0; i < 40; i++ {
		c := h[i]
		if c >= '0' && c <= '9' {
			continue
		}
		nib := sum[i/2] >> 4
		if i%2 == 1 {
			nib = sum[i/2] & 0xf
		}
		if (nib >= 8) != (c >= 'A' && c <= 'F') {
			return false, true
		}
	}
	return true, true
}

func mrzValue(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'A' && c <= 'Z':
		return int(c-'A') + 10
	}
	return 0
}

// mrzCheck computes the ICAO 9303 check digit of s (weights 7,3,1).
func mrzCheck(s string) int {
	w := [3]int{7, 3, 1}
	sum := 0
	for i := 0; i < len(s); i++ {
		sum += mrzValue(s[i]) * w[i%3]
	}
	return sum % 10
}

func mrzDigit(c byte) (int, bool) {
	if c == '<' {
		return 0, true
	}
	if c >= '0' && c <= '9' {
		return int(c - '0'), true
	}
	return 0, false
}

func mrzField(data string, check byte) bool {
	v, ok := mrzDigit(check)
	return ok && mrzCheck(data) == v
}

// mrzTD3Valid verifies the second line of a passport MRZ (44 characters).
func mrzTD3Valid(l2 string) bool {
	if len(l2) != 44 {
		return false
	}
	if !mrzField(l2[0:9], l2[9]) || !mrzField(l2[13:19], l2[19]) || !mrzField(l2[21:27], l2[27]) {
		return false
	}
	comp := l2[0:10] + l2[13:20] + l2[21:43]
	return mrzField(comp, l2[43])
}

// mrzTD1Valid verifies lines 1 and 2 of an ID card MRZ (30 characters each).
func mrzTD1Valid(l1, l2 string) bool {
	if len(l1) != 30 || len(l2) != 30 {
		return false
	}
	if !mrzField(l1[5:14], l1[14]) || !mrzField(l2[0:6], l2[6]) || !mrzField(l2[8:14], l2[14]) {
		return false
	}
	comp := l1[5:30] + l2[0:7] + l2[8:15] + l2[18:29]
	return mrzField(comp, l2[29])
}

// mrzTD2Valid verifies the second line of a TD2 MRZ (36 characters).
func mrzTD2Valid(l2 string) bool {
	if len(l2) != 36 {
		return false
	}
	if !mrzField(l2[0:9], l2[9]) || !mrzField(l2[13:19], l2[19]) || !mrzField(l2[21:27], l2[27]) {
		return false
	}
	comp := l2[0:10] + l2[13:20] + l2[21:35]
	return mrzField(comp, l2[35])
}

// itinGroupValid reports whether the middle two digits fall in an ITIN range.
func itinGroupValid(g int) bool {
	return g >= 50 && g <= 65 || g >= 70 && g <= 88 || g >= 90 && g <= 92 || g >= 94 && g <= 99
}

// ssnShapeValid applies the SSA allocation rules (no 000, 666 or 9xx area).
func ssnShapeValid(area, group, serial int) bool {
	return area >= 1 && area != 666 && area < 900 && group >= 1 && serial >= 1
}

// isbn10Valid and isbn13Valid let hard negatives be recognised.
func isbn10Valid(s string) bool {
	if len(s) != 10 {
		return false
	}
	sum := 0
	for i := 0; i < 10; i++ {
		var v int
		switch {
		case s[i] >= '0' && s[i] <= '9':
			v = int(s[i] - '0')
		case s[i] == 'X' && i == 9:
			v = 10
		default:
			return false
		}
		sum += v * (10 - i)
	}
	return sum%11 == 0
}
