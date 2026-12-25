package detect

import (
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/taxonomy"
)

// corpus returns inputs that exercise every detector, in several scripts, plus
// structured documents. It is also the seed set for the fuzz target.
func corpus() []classify.Input {
	cards := gen2("453914", 16)
	return []classify.Input{
		{Text: "Contact John Smith at john.smith@corp-mail.org or +1 (415) 867-5309. SSN: 536-90-4399. Born on 14 March 1985."},
		{Text: "Card " + spaced(cards, 4) + " expires 12/27 CVV 123. IBAN DE44 5001 0517 5407 3249 31 ."},
		{Text: "Please ship to 221B Baker Street, London NW1 6XE or 12 rue de la Paix, 75002 Paris. Hauptstraße 12, 10115 Berlin."},
		{Text: "住所: 〒100-0005 東京都千代田区丸の内1-1-1 電話 ０３－１２３４－５６７８ 生年月日 1985年3月14日"},
		{Text: "जन्म तिथि 14 मार्च 1985 मोबाइल +91 98765 43210 आधार 2345 6789 0124"},
		{Field: "ssn", Text: "536-90-4399"},
		{Field: "full_name", Text: "Maria Gonzalez"},
		{Field: "date_of_birth", Text: "1985-03-14"},
		{Field: "password", Text: "k9#Vd2!qLm8Z"},
		{Field: "客户姓名", Text: "王小明"},
		{Text: "-----BEGIN " + "PRIVATE KEY-----\n" + randomish(alnum62, 100, 3) + "\n-----END " + "PRIVATE KEY-----"},
		{Text: "postgres://svc:" + "Zk3x9Lm2Q" + "@db.internal:5432/app and 10.1.2.3 2001:db8::1 3c:22:fb:1a:9e:07"},
		{Text: privilegedMail}, {Text: contractText}, {Text: forecastText}, {Text: ciscoConfig}, {Text: goCode, Kind: "code"},
		{Text: "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<\nL898902C36UTO7408122F1204159ZE184226B<<<<<10"},
		{Text: "4111 1111 1111 1111 ****1111 XXX-XX-1234 tok_4242424242424242 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"},
		{Text: strings.Repeat("9", 400) + " " + strings.Repeat("-", 100) + " " + strings.Repeat("a@", 100)},
		{Text: "ñandú Ünïcödé 𝔘𝔫𝔦𝔠𝔬𝔡𝔢 \xff\xfe broken \xc3 utf8 and \u200b zero width ａｂｃ １２３４"},
	}
}

func gen2(prefix string, n int) string {
	for i := 0; ; i++ {
		v := prefix + randomish("0123456789", n-len(prefix)-1, i)
		v += string(luhnCheckDigit(v))
		if luhn(v) {
			return v
		}
	}
}

func checkOffsets(t *testing.T, id string, in classify.Input, m classify.Match) {
	t.Helper()
	if m.Start < 0 || m.End > len(in.Text) || m.Start >= m.End {
		t.Fatalf("%s: span %d-%d outside text of %d bytes", id, m.Start, m.End, len(in.Text))
	}
	if utf8.ValidString(in.Text) {
		if !utf8.RuneStart(in.Text[m.Start]) || m.End < len(in.Text) && !utf8.RuneStart(in.Text[m.End]) {
			t.Fatalf("%s: span %d-%d splits a UTF-8 sequence", id, m.Start, m.End)
		}
	}
	if m.Confidence < 0 || m.Confidence > 1 || m.Confidence != m.Confidence {
		t.Fatalf("%s: confidence %v", id, m.Confidence)
	}
	if !taxonomy.ValidID(m.Class) {
		t.Fatalf("%s: invalid class %q", id, m.Class)
	}
}

func runAll(t *testing.T, in classify.Input) []string {
	t.Helper()
	var sums []string
	for _, d := range Builtin() {
		info := d.Info()
		in := in
		d.Find(&in, func(m classify.Match) {
			checkOffsets(t, info.ID, in, m)
			if !sliceHas(info.Classes, m.Class) {
				t.Fatalf("%s emitted undeclared class %s", info.ID, m.Class)
			}
			if info.MaxSpan > 0 && m.End-m.Start > info.MaxSpan {
				t.Fatalf("%s: match of %d bytes exceeds declared MaxSpan %d", info.ID, m.End-m.Start, info.MaxSpan)
			}
			sums = append(sums, info.ID+"|"+m.Class+"|"+itoa(m.Start)+"-"+itoa(m.End)+"|"+string(m.State))
		})
	}
	return sums
}

func TestMaxSpanAndOffsetsOnCorpus(t *testing.T) {
	for _, in := range corpus() {
		runAll(t, in)
	}
	// Long, adversarial values stress the declared limits.
	long := []string{
		strings.Repeat("a", 90) + "@" + strings.Repeat("b", 300) + ".com",
		"+" + strings.Repeat("1 ", 40),
		strings.Repeat("*", 100) + "1111",
		strings.Repeat("Hauptstraße ", 40) + " 12, 10115 Berlin",
		strings.Repeat("Anna ", 100),
		"gh" + "p_" + strings.Repeat("A", 500),
		"postgres://u:" + strings.Repeat("p", 3000) + "@h/db",
		strings.Repeat("1.", 200) + "5",
		strings.Repeat("sub.", 100) + "corp.internal",
		strings.Repeat("12.3456789, ", 40),
	}
	for _, s := range long {
		runAll(t, classify.Input{Text: s})
		runAll(t, classify.Input{Text: s, Field: "address"})
		runAll(t, classify.Input{Text: s, Field: "medical_condition"})
		runAll(t, classify.Input{Text: s, Field: "nationality"})
	}
}

func TestDetectorsAreDeterministic(t *testing.T) {
	for _, in := range corpus() {
		a := runAll(t, in)
		b := runAll(t, in)
		if !reflect.DeepEqual(a, b) {
			t.Fatalf("detector output differs between runs for %q", clip(in.Text))
		}
	}
	// Matches themselves (signals, confidence) are stable too.
	in := corpus()[0]
	collect := func() []classify.Match {
		var out []classify.Match
		for _, d := range Builtin() {
			x := in
			d.Find(&x, func(m classify.Match) { out = append(out, m) })
		}
		return out
	}
	if !reflect.DeepEqual(collect(), collect()) {
		t.Fatal("matches differ between runs")
	}
}

func clip(s string) string {
	if len(s) > 40 {
		return s[:40]
	}
	return s
}

func TestArbitraryBytesNeverPanic(t *testing.T) {
	rng := rand.New(rand.NewPCG(11, 13))
	frags := []string{"@", "+", "-", "(", ")", "0x", "eyJ", "-----BEGIN ", "$2b$", "://", "***", "１２３", "年", "月", "号", "\xff", "\xc3", "\x00", " ", "\n", "SSN", "IBAN", "password=", "9", "A", "x", "é", "ß", "😀"}
	for i := 0; i < 400; i++ {
		var b strings.Builder
		n := rng.IntN(120)
		for j := 0; j < n; j++ {
			switch rng.IntN(3) {
			case 0:
				b.WriteByte(byte(rng.IntN(256)))
			case 1:
				b.WriteString(frags[rng.IntN(len(frags))])
			default:
				b.WriteByte(byte('0' + rng.IntN(10)))
			}
		}
		runAll(t, classify.Input{Text: b.String()})
		runAll(t, classify.Input{Text: b.String(), Field: "ssn"})
	}
	// Mutations of the corpus.
	for _, in := range corpus() {
		for k := 0; k < 30; k++ {
			b := []byte(in.Text)
			if len(b) == 0 {
				continue
			}
			for m := 0; m < 3; m++ {
				b[rng.IntN(len(b))] = byte(rng.IntN(256))
			}
			if k%2 == 0 {
				b = b[:rng.IntN(len(b))+0]
			}
			x := in
			x.Text = string(b)
			runAll(t, x)
		}
	}
}

func TestEveryTaxonomyClassHasADetector(t *testing.T) {
	// Classes with no detector in this package, and why.
	exceptions := map[string]string{
		"personal.identity_bundle": "computed by the aggregation engine from BundleEvidence, which looks at the classes found in one record",
	}
	covered := map[string]bool{}
	ids := map[string]bool{}
	for _, d := range Builtin() {
		info := d.Info()
		if ids[info.ID] {
			t.Errorf("duplicate detector ID %s", info.ID)
		}
		ids[info.ID] = true
		if info.Title == "" || info.Explain == "" || info.Version == "" || info.ID == "" {
			t.Errorf("%s: incomplete DetectorInfo", info.ID)
		}
		switch info.Kind {
		case "pattern", "checksum", "dictionary", "context", "structure":
		default:
			t.Errorf("%s: unexpected kind %q", info.ID, info.Kind)
		}
		if len(info.Classes) == 0 {
			t.Errorf("%s declares no classes", info.ID)
		}
		for _, c := range info.Classes {
			if _, ok := taxonomy.Lookup(c); !ok {
				t.Errorf("%s declares unknown class %s", info.ID, c)
			}
			covered[c] = true
		}
	}
	for _, c := range taxonomy.Builtin() {
		_, excepted := exceptions[c.ID]
		switch {
		case covered[c.ID] && excepted:
			t.Errorf("%s is listed as an exception but has a detector", c.ID)
		case !covered[c.ID] && !excepted:
			t.Errorf("taxonomy class %s has no detector and no documented exception", c.ID)
		}
	}
	for id := range exceptions {
		if _, ok := taxonomy.Lookup(id); !ok {
			t.Errorf("exception %s is not a taxonomy class", id)
		}
	}
}

func TestConcurrentUse(t *testing.T) {
	dets := Builtin()
	ins := corpus()
	done := make(chan struct{})
	for g := 0; g < 8; g++ {
		go func(g int) {
			defer func() { done <- struct{}{} }()
			for i := 0; i < 20; i++ {
				in := ins[(g+i)%len(ins)]
				for _, d := range dets {
					x := in
					d.Find(&x, func(classify.Match) {})
				}
			}
		}(g)
	}
	for g := 0; g < 8; g++ {
		<-done
	}
}

func TestNoSignalQuotesAValue(t *testing.T) {
	for _, in := range corpus() {
		for _, d := range Builtin() {
			x := in
			d.Find(&x, func(m classify.Match) {
				val := x.Text[m.Start:m.End]
				if len(val) < 6 {
					return
				}
				for _, s := range append(append([]classify.Signal{}, m.Signals...), m.Contrary...) {
					if strings.Contains(s.Detail, val) || strings.Contains(s.Kind, val) {
						t.Errorf("%s: signal quotes the value", d.Info().ID)
					}
				}
			})
		}
	}
}

func FuzzDetectors(f *testing.F) {
	for _, in := range corpus() {
		f.Add(in.Text, in.Field)
	}
	f.Add("", "")
	f.Add("\x00\xff", "ssn")
	f.Fuzz(func(t *testing.T, text, field string) {
		if len(text) > 1<<16 {
			t.Skip()
		}
		in := classify.Input{Text: text, Field: field}
		a := runAll(t, in)
		b := runAll(t, in)
		if !reflect.DeepEqual(a, b) {
			t.Fatalf("non-deterministic output")
		}
	})
}
