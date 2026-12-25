package detect

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/classify"
)

func TestLocaleFormats(t *testing.T) {
	corsicaBody := "184122A451089"
	n := int64(184120045108)*10 + 9 // 2A -> 00 in the body, then 1,000,000 is taken off
	_ = n
	adj := "1841200451089"
	var v int64
	fmt.Sscan(adj, &v)
	key := 97 - (v-1000000)%97
	corsica := fmt.Sprintf("%s%02d", corsicaBody, key)
	if !nirValid(corsica) {
		t.Fatalf("test setup: generated Corsican NIR rejected")
	}
	td1l1 := "I<UTOD231458907<<<<<<<<<<<<<<<"
	td1l2 := "7408122F1204159UTO<<<<<<<<<<<6"
	td2l2 := "D231458907UTO7408122F1204159<<<<<<<6"
	if !mrzTD1Valid(td1l1, td1l2) {
		t.Fatalf("ICAO TD1 specimen rejected")
	}
	if !mrzTD2Valid(td2l2) {
		t.Fatalf("TD2 specimen rejected")
	}
	runPos(t, []posCase{
		{"nir corsica", classify.Input{Text: "N° de sécurité sociale " + corsica}, "personal.gov_id.fr_nir", 0.5, ""},
		{"td1 id card", classify.Input{Text: td1l1 + "\n" + td1l2 + "\nERIKSSON<<ANNA<MARIA<<<<<<<<<<"}, "personal.gov_id.passport", 0.5, classify.StateTest},
		// Phones in many countries.
		{"phone it", classify.Input{Text: "Chiama +39 333 1234567"}, "personal.phone", 0.5, ""},
		{"phone es", classify.Input{Text: "Llame al +34 612 345 678"}, "personal.phone", 0.5, ""},
		{"phone pt", classify.Input{Text: "Ligue +351 912 345 678"}, "personal.phone", 0.5, ""},
		{"phone nl", classify.Input{Text: "Bel +31 6 12345678"}, "personal.phone", 0.5, ""},
		{"phone se", classify.Input{Text: "Ring +46 70 123 45 67"}, "personal.phone", 0.5, ""},
		{"phone pl", classify.Input{Text: "Zadzwoń +48 601 234 567"}, "personal.phone", 0.5, ""},
		{"phone nl national", classify.Input{Field: "telefoon", Text: "06-12345678"}, "personal.phone", 0.5, ""},
		{"phone fr e164", classify.Input{Text: "Appelez le +33 1 42 68 53 00"}, "personal.phone", 0.5, ""},
		{"phone cn e164", classify.Input{Text: "电话 +86 138 0013 8000"}, "personal.phone", 0.5, ""},
		// Dates of birth.
		{"dob it", classify.Input{Text: "nato il 14 marzo 1985 a Roma"}, "personal.dob", 0.6, ""},
		{"dob pt", classify.Input{Text: "nascido em 14 de março de 1985"}, "personal.dob", 0.6, ""},
		{"dob nl", classify.Input{Text: "geboren op 14 maart 1985"}, "personal.dob", 0.6, ""},
		{"dob sv", classify.Input{Text: "född 14 mars 1985"}, "personal.dob", 0.6, ""},
		{"dob pl", classify.Input{Text: "data urodzenia: 14.03.1985"}, "personal.dob", 0.6, ""},
		{"dob us slash", classify.Input{Field: "dob", Text: "03/14/1985"}, "personal.dob", 0.6, ""},
		{"dob zh", classify.Input{Text: "出生日期：1985年3月14日"}, "personal.dob", 0.6, ""},
		// Addresses.
		{"address pt", classify.Input{Text: "Morada: Rua das Flores, 25, 1200-195 Lisboa"}, "personal.address", 0.6, ""},
		{"address se", classify.Input{Text: "Adress: Storgatan 5, 111 29 Stockholm"}, "personal.address", 0.6, ""},
		{"address zh", classify.Input{Text: "地址：北京市朝阳区建国路88号"}, "personal.address", 0.5, ""},
		{"address us", classify.Input{Text: "Mail to 1600 Pennsylvania Avenue, Washington, DC 20500"}, "personal.address", 0.6, ""},
		// Names in other scripts and languages.
		{"name zh field", classify.Input{Field: "姓名", Text: "王小明"}, "personal.name", 0.5, ""},
		{"name jp field", classify.Input{Field: "氏名", Text: "山田 太郎"}, "personal.name", 0.5, ""},
		{"name hi field", classify.Input{Field: "नाम", Text: "अनिल कुमार"}, "personal.name", 0.5, ""},
		{"name de field", classify.Input{Field: "nachname", Text: "Müller"}, "personal.name", 0.5, ""},
		{"name sv field", classify.Input{Field: "efternamn", Text: "Johansson"}, "personal.name", 0.5, ""},
	})
}

func TestNamesWithoutContextStayBelowThreshold(t *testing.T) {
	for _, tx := range []string{"Anna Schmidt went to the market.", "We met Maria Garcia and Pedro Sanchez yesterday."} {
		ms := findAll(classify.Input{Text: tx})
		m, ok := best(ms, "personal.name")
		if !ok {
			t.Fatalf("%q: names without context should still be reported at low confidence", tx)
		}
		if m.Confidence >= DefaultThreshold {
			t.Errorf("%q: free-text name reported at %.2f", tx, m.Confidence)
		}
	}
	if m := best1(t, classify.Input{Text: "Dear Anna Schmidt,"}, "personal.name"); m.Confidence < DefaultThreshold {
		t.Errorf("salutation should lift the name above the threshold, got %.2f", m.Confidence)
	}
}

func TestEvidenceIsExplained(t *testing.T) {
	m := best1(t, classify.Input{Text: "SSN: 536-90-4399"}, "personal.gov_id.us_ssn")
	if len(m.Signals) < 2 {
		t.Fatalf("expected format and context signals, got %v", m.Signals)
	}
	kinds := map[string]bool{}
	for _, s := range m.Signals {
		kinds[s.Kind] = true
		if s.Detail == "" {
			t.Error("signal without detail")
		}
	}
	if !kinds["context_term"] && !kinds["field_name"] || !kinds["structure"] {
		t.Errorf("signal kinds %v", kinds)
	}
	c := best1(t, classify.Input{Field: "order_id", Text: "SSN 536-90-4399"}, "personal.gov_id.us_ssn")
	if len(c.Contrary) == 0 {
		t.Errorf("a look-alike column must produce contrary evidence")
	}
	for _, s := range c.Contrary {
		if s.Weight >= 0 {
			t.Errorf("contrary weight %v must be negative", s.Weight)
		}
	}
	for _, s := range m.Signals {
		if s.Weight < 0 {
			t.Errorf("positive signal with weight %v", s.Weight)
		}
	}
	if !strings.Contains(strings.ToLower(c.Contrary[0].Detail), "field") {
		t.Errorf("unexpected contrary detail %q", c.Contrary[0].Detail)
	}
}

func TestTokenisedValuesAndHeaders(t *testing.T) {
	runPos(t, []posCase{
		{"vault token in card field", classify.Input{Field: "card_number", Text: "tok_" + randomish(alnum62, 24, 41)}, "payment.pan", 0.3, classify.StateTokenized},
		{"processor token in prose", classify.Input{Text: "card number token pm_" + randomish(alnum62, 24, 42) + " stored"}, "payment.pan", 0.3, classify.StateTokenized},
	})
	// A header cell names a column; it is not a value.
	for _, f := range []string{"ssn", "card_number", "date_of_birth", "password"} {
		if ms := findAll(classify.Input{Text: f, Field: f, Kind: "header"}); len(ms) != 0 {
			t.Errorf("header %q produced %d matches", f, len(ms))
		}
	}
}
