package detect

import (
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
)

// Documented examples come from the specifications or vendor documentation of
// each scheme. Generated values are built with the scheme's own check-digit
// rule and then must validate; one-digit corruption must not.

func TestHashVectors(t *testing.T) {
	s := sha256Sum([]byte("abc"))
	if got := hex.EncodeToString(s[:]); got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Errorf("sha256(abc) = %s", got)
	}
	k := keccak256(nil)
	if got := hex.EncodeToString(k[:]); got != "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470" {
		t.Errorf("keccak256(empty) = %s", got)
	}
}

func TestValidatorsDocumentedExamples(t *testing.T) {
	cases := []struct {
		name string
		f    func(string) bool
		ok   []string
		bad  []string
	}{
		{"luhn", luhn, []string{"4111111111111111", "378282246310005", "79927398713"}, []string{"4111111111111112", "79927398710", "1"}},
		{"iban", ibanValid, []string{"DE89370400440532013000", "GB82WEST12345698765432", "FR1420041010050500013M02606", "NL91ABNA0417164300", "CH9300762011623852957", "ES9121000418450200051332", "IT60X0542811101000000123456", "BE68539007547034", "AT611904300234573201"}, []string{"DE89370400440532013001", "DE8937040044053201300", "XX89370400440532013000"}},
		{"aba", abaValid, []string{"021000021", "011401533", "121000358"}, []string{"021000022", "999999999"}},
		{"verhoeff", verhoeff, []string{"2363", "123451"}, []string{"2364", "123456"}},
		{"nhs", nhsValid, []string{"9434765919", "4010232137"}, []string{"9434765918", "1234567890"}},
		{"nino", ninoValid, []string{"AB123456C", "JG103759A"}, []string{"QQ123456C", "BG123456C", "AB123456E", "AB12345C"}},
		{"sin", sinValid, []string{"130692544"}, []string{"046454286", "046454287", "000000000"}},
		{"tfn", tfnValid, []string{"123456782", "37118629"}, []string{"123456783"}},
		{"medicare", auMedicareValid, []string{"2123456701", "21234567011"}, []string{"2123456711", "1123456701"}},
		{"nric", nricValid, []string{"S1234567D", "S0000001I"}, []string{"S1234567A", "A1234567D"}},
		{"cpf", cpfValid, []string{"52998224725", "11144477735"}, []string{"52998224726", "11111111111"}},
		{"cnpj", cnpjValid, []string{"11222333000181", "11444777000161"}, []string{"11222333000182", "00000000000000"}},
		{"deTax", deTaxIDValid, []string{"65929970489", "86095742719"}, []string{"65929970488", "00000000000"}},
		{"nir", nirValid, []string{"184127645108946"}, []string{"184127645108947"}},
		{"dni", dniValid, []string{"12345678Z", "X1234567L", "00000000T"}, []string{"12345678A"}},
		{"cf", cfValid, []string{"RSSMRA85T10A562S"}, []string{"RSSMRA85T10A562T"}},
		{"bsn", bsnValid, []string{"111222333", "123456782"}, []string{"111222334"}},
		{"pesel", peselValid, []string{"44051401359", "02070803628"}, []string{"44051401358"}},
		{"personnummer", personnummerValid, []string{"8112189876", "6403273813"}, []string{"8112189877"}},
		{"ahv", ahvValid, []string{"7569217076985"}, []string{"7569217076986"}},
		{"za", zaIDValid, []string{"8001015009087"}, []string{"8001015009088"}},
		{"cn", cnIDValid, []string{"11010519491231002X"}, []string{"11010519491231002Y"}},
		{"npi", npiValid, []string{"1234567893", "1245319599"}, []string{"1234567890"}},
		{"dea", deaValid, []string{"AB1234563"}, []string{"AB1234564"}},
		{"mbi", mbiValid, []string{"1EG4TE5MK73"}, []string{"1EG4TE5MK7"}},
		{"base58", base58CheckValid, []string{"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"}, []string{"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"}},
		{"bech32", bech32Valid, []string{"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"}, []string{"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5"}},
		{"mrzTD3", mrzTD3Valid, []string{"L898902C36UTO7408122F1204159ZE184226B<<<<<10"}, []string{"L898902C37UTO7408122F1204159ZE184226B<<<<<10"}},
		{"isbn10", isbn10Valid, []string{"0306406152", "080442957X"}, []string{"0306406153"}},
	}
	for _, c := range cases {
		for _, s := range c.ok {
			if !c.f(s) {
				t.Errorf("%s: documented example %q rejected", c.name, s)
			}
		}
		for _, s := range c.bad {
			if c.f(s) {
				t.Errorf("%s: invalid value %q accepted", c.name, s)
			}
		}
	}
}

func TestMyNumberRRNCurp(t *testing.T) {
	// Built with each scheme's published rule, then checked by the validator.
	rng := rand.New(rand.NewPCG(1, 2))
	for i := 0; i < 200; i++ {
		var b strings.Builder
		for j := 0; j < 11; j++ {
			b.WriteByte(byte('0' + rng.IntN(10)))
		}
		body := b.String()
		sum := 0
		for n := 1; n <= 11; n++ {
			p := int(body[11-n] - '0')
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
		v := fmt.Sprintf("%s%d", body, c)
		if !allSame(v) && !myNumberValid(v) {
			t.Fatalf("my number rejected generated value (%d)", i)
		}
		if !allSame(v) && myNumberValid(body+string(rune('0'+(c+1)%10))) {
			t.Fatalf("my number accepted corrupted value (%d)", i)
		}
	}
	// RRN: 900101-1 + 5 digits + check
	body := "900101123456"
	w := []int{2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5}
	sum := 0
	for i, x := range w {
		sum += x * int(body[i]-'0')
	}
	rrn := fmt.Sprintf("%s%d", body, (11-sum%11)%10)
	if !rrnValid(rrn) {
		t.Errorf("generated RRN rejected")
	}
	// CURP generated with the published algorithm.
	base := "BADD110313HCMLNS0"
	total := 0
	for i, r := range []rune(base) {
		total += slicesIndexRune([]rune(curpAlphabet), r) * (18 - i)
	}
	curp := base + string(rune('0'+(10-total%10)%10))
	if !curpValid(curp) {
		t.Errorf("generated CURP rejected")
	}
}

func TestEIP55(t *testing.T) {
	for _, a := range []string{"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359", "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB", "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb"} {
		if ok, cs := ethValid(a); !ok || !cs {
			t.Errorf("EIP-55 vector rejected: %s", a)
		}
	}
	if ok, _ := ethValid("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD"); ok {
		t.Errorf("corrupted EIP-55 accepted")
	}
	if ok, cs := ethValid("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"); !ok || cs {
		t.Errorf("lower-case address must be valid but unchecked")
	}
}

func TestLuhnGenerated(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	for i := 0; i < 500; i++ {
		n := 12 + rng.IntN(7)
		var b strings.Builder
		for j := 0; j < n; j++ {
			b.WriteByte(byte('0' + rng.IntN(10)))
		}
		body := b.String()
		v := body + string(luhnCheckDigit(body))
		if !luhn(v) {
			t.Fatalf("generated luhn value rejected")
		}
		bad := body + string('0'+(luhnCheckDigit(body)-'0'+1)%10)
		if luhn(bad) {
			t.Fatalf("corrupted luhn value accepted")
		}
	}
	for i := 0; i < 300; i++ {
		var b strings.Builder
		for j := 0; j < 11; j++ {
			b.WriteByte(byte('0' + rng.IntN(10)))
		}
		body := b.String()
		v := body + string(verhoeffCheckDigit(body))
		if !verhoeff(v) {
			t.Fatalf("generated verhoeff value rejected")
		}
	}
}

func slicesIndexRune(rs []rune, r rune) int {
	for i, x := range rs {
		if x == r {
			return i
		}
	}
	return -1
}
