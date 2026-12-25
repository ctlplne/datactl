package detect

import (
	"strings"

	"github.com/ctlplne/datactl/internal/classify"
)

// digitIDSpec describes an identifier made of digits with a check digit or a
// documented structure.
type digitIDSpec struct {
	class, id, title, explain string
	ns                        []int   // digit counts accepted
	shapes                    [][]int // grouped layouts accepted besides one bare group
	seps                      string  // separators accepted inside a grouped layout
	priorBare                 float64
	check                     func(digits string) bool
	checkName                 string
	mod                       float64 // 1/mod is the chance that a random value passes; 0 when check is structural only
	tests                     map[string]bool
	locales                   []string
	wideChars                 int // longest match in characters
	// weak marks a check digit that one number in ten passes by chance on a
	// bare digit string of a common length.
	weak bool
}

func (sp digitIDSpec) detector() *detector {
	maxChars := sp.wideChars
	return newDetector(sp.id, "checksum", sp.title, sp.explain, wide(maxChars), []string{sp.class}, func(c *ctx, emit func(classify.Match)) {
		for _, d := range c.digitCands() {
			if !intIn(d.n, sp.ns) || d.slice && !c.field.hasClass(sp.class) {
				continue
			}
			grouped := d.gk != d.gi
			if grouped {
				ok := false
				for _, sh := range sp.shapes {
					if c.shape(d, sh...) {
						ok = true
						break
					}
				}
				if !ok || d.sep == 'm' && !allSepsIn(c.seps(d), sp.seps) || d.sep != 'm' && !strings.ContainsRune(sp.seps, rune(d.sep)) {
					continue
				}
			}
			digits := c.digitsOf(d)
			pass := sp.check == nil || sp.check(digits)
			if !pass && !c.field.hasClass(sp.class) && !c.near(ctxSet(sp.class), d.start, d.end) {
				continue
			}
			prior := sp.priorBare
			if grouped && sp.class == "personal.gov_id.ch_ahv" {
				prior = priorBareDigits // the dotted layout is the Swiss one
			}
			e := newEv(prior)
			if grouped {
				e.pos("format", "grouping follows the usual layout", wGrouping+0.6)
			}
			if sp.check != nil {
				if pass {
					if sp.mod > 0 {
						e.pos("checksum", sp.checkName+" passed", checkWeight(sp.mod))
					} else {
						e.pos("structure", sp.checkName+" passed", wStructure)
					}
					e.checked = true
				} else {
					e.neg("checksum", sp.checkName+" failed", wChecksumFail)
				}
			}
			if sp.class == "personal.gov_id.ch_ahv" && grouped {
				e.pos("format", "the 756.xxxx.xxxx.xx layout, which a product barcode is never written in", 2.6)
			}
			if sp.class == "personal.gov_id.ch_ahv" {
				// Every EAN-13 barcode starting 756 passes the same check, so a
				// column of passing values proves nothing about the class.
				e.sig = append(e.sig, classify.Signal{Kind: "shared_shape", Detail: "the check digit is the EAN-13 check that every product barcode passes", Weight: 0})
			}
			c.fieldEv(e, sp.class, true)
			c.ctxEv(e, sp.class, d.start, d.end)
			c.gluedEv(e, d)
			c.testValueEv(e, digits, sp.tests)
			c.testFieldEv(e)
			c.stateContext(e, d.start, d.end)
			if sp.weak && !e.labelled && c.in.Field == "" && len(c.text) > documentSize && !c.addressAttributed(d.start, d.end) {
				e.untied = true // one number in ten passes: without a label or a person it may be any number
			}
			c.report(emit, sp.class, d.start, d.end, e, 0)
		}
	})
}

func intIn(n int, ns []int) bool {
	for _, x := range ns {
		if x == n {
			return true
		}
	}
	return false
}

func allSepsIn(seps, allowed string) bool {
	for i := 0; i < len(seps); i++ {
		if !strings.ContainsRune(allowed, rune(seps[i])) {
			return false
		}
	}
	return true
}

func (f *fieldInfo) hasClass(class string) bool {
	if f == nil {
		return false
	}
	_, ok := f.get(class)
	return ok
}

var digitIDSpecs = []digitIDSpec{
	{class: "personal.gov_id.uk_nhs", id: "personal.gov_id.uk_nhs/mod11", title: "UK NHS number", explain: "Ten digits whose weighted mod 11 check digit is correct.",
		ns: []int{10}, shapes: [][]int{{3, 3, 4}}, seps: " -.", priorBare: priorBareDigits, check: nhsValid, checkName: "NHS mod 11 check", mod: 11, wideChars: 12, locales: []string{"en-GB"}},
	{class: "personal.gov_id.ca_sin", id: "personal.gov_id.ca_sin/luhn", title: "Canadian SIN", explain: "Nine digits that pass the Luhn check and start with a digit SIN uses.",
		ns: []int{9}, shapes: [][]int{{3, 3, 3}}, seps: " -.", priorBare: priorBareDigits, check: sinValid, checkName: "SIN Luhn check", mod: 10, tests: testSINs, wideChars: 11, locales: []string{"en-CA", "fr-CA"}},
	{class: "personal.gov_id.au_tfn", id: "personal.gov_id.au_tfn/weights", title: "Australian TFN", explain: "Eight or nine digits whose weighted sum is divisible by 11.",
		ns: []int{8, 9}, shapes: [][]int{{3, 3, 3}, {3, 3, 2}}, seps: " -.", priorBare: priorBareDigits - 0.3, check: tfnValid, checkName: "TFN weighted check", mod: 11, tests: testTFNs, wideChars: 11, locales: []string{"en-AU"}},
	{class: "personal.gov_id.au_medicare", id: "personal.gov_id.au_medicare/weights", title: "Australian Medicare number", explain: "Ten digits with a valid Medicare check digit.",
		ns: []int{10, 11}, shapes: [][]int{{4, 5, 1}, {4, 5, 1, 1}, {4, 5, 2}}, seps: " -.", priorBare: priorBareDigits - 0.3, check: auMedicareValid, checkName: "Medicare check digit", mod: 10, tests: testMedicare, wideChars: 14, locales: []string{"en-AU"}},
	{class: "personal.gov_id.in_aadhaar", id: "personal.gov_id.in_aadhaar/verhoeff", title: "Indian Aadhaar", explain: "Twelve digits with a valid Verhoeff check digit.",
		ns: []int{12}, shapes: [][]int{{4, 4, 4}}, seps: " -.", priorBare: priorBareDigits, check: aadhaarValid, checkName: "Verhoeff check", mod: 10, wideChars: 14, locales: []string{"en-IN", "hi"}},
	{class: "personal.gov_id.br_cpf", id: "personal.gov_id.br_cpf/mod11", title: "Brazilian CPF", explain: "Eleven digits with two valid mod 11 check digits.",
		ns: []int{11}, shapes: [][]int{{3, 3, 3, 2}}, seps: " -.", priorBare: priorBareDigits, check: cpfValid, checkName: "CPF check digits", mod: 100, wideChars: 14, locales: []string{"pt-BR"}},
	{class: "personal.gov_id.br_cnpj", id: "personal.gov_id.br_cnpj/mod11", title: "Brazilian CNPJ", explain: "Fourteen digits with two valid mod 11 check digits.",
		ns: []int{14}, shapes: [][]int{{2, 3, 3, 4, 2}}, seps: " -./", priorBare: priorBareDigits, check: cnpjValid, checkName: "CNPJ check digits", mod: 100, wideChars: 18, locales: []string{"pt-BR"}},
	{class: "personal.gov_id.de_tax_id", id: "personal.gov_id.de_tax_id/mod11-10", title: "German tax ID", explain: "Eleven digits with the digit-frequency rule and an ISO 7064 check digit.",
		ns: []int{11}, shapes: [][]int{{2, 3, 3, 3}, {3, 3, 5}}, seps: " -./", priorBare: priorBareDigits - 0.3, check: deTaxIDValid, checkName: "tax ID digit rule and check digit", mod: 11, wideChars: 14, locales: []string{"de"}},
	{class: "personal.gov_id.fr_nir", id: "personal.gov_id.fr_nir/key97", title: "French NIR", explain: "Fifteen digits whose two-digit key equals 97 minus the body modulo 97.",
		ns: []int{15}, shapes: [][]int{{1, 2, 2, 2, 3, 3, 2}, {1, 2, 2, 2, 3, 3}}, seps: " -.", priorBare: priorBareDigits, check: nirValid, checkName: "NIR key", mod: 97, wideChars: 21, locales: []string{"fr"}},
	{class: "personal.gov_id.nl_bsn", id: "personal.gov_id.nl_bsn/11test", title: "Dutch BSN", explain: "Nine digits that pass the elfproef (11 test).",
		ns: []int{8, 9}, shapes: [][]int{{3, 3, 3}, {4, 4}}, seps: " -.", priorBare: priorBareDigits - 0.3, check: bsnValid, checkName: "BSN 11 test", mod: 11, wideChars: 11, locales: []string{"nl"}},
	{class: "personal.gov_id.pl_pesel", id: "personal.gov_id.pl_pesel/weights", title: "Polish PESEL", weak: true, explain: "Eleven digits with a valid check digit and an encoded birth date.",
		ns: []int{11}, shapes: [][]int{{6, 5}}, seps: " -.", priorBare: priorBareDigits, check: peselValid, checkName: "PESEL check digit and date", mod: 10 * 12, wideChars: 11, locales: []string{"pl"}},
	{class: "personal.gov_id.ch_ahv", id: "personal.gov_id.ch_ahv/ean13", title: "Swiss AHV number", explain: "Thirteen digits starting 756 with a valid EAN-13 check digit.",
		ns: []int{13}, shapes: [][]int{{3, 4, 4, 2}}, seps: " -.", priorBare: priorBareDigits - 3.5, check: ahvValid, checkName: "AHV EAN-13 check", mod: 10 * 20, wideChars: 16, locales: []string{"de-CH", "fr-CH", "it-CH"}},
	{class: "personal.gov_id.za_id", id: "personal.gov_id.za_id/luhn", title: "South African ID", explain: "Thirteen digits with a birth date, citizenship digit and Luhn check.",
		ns: []int{13}, shapes: [][]int{{6, 4, 3}}, seps: " -.", priorBare: priorBareDigits, check: zaIDValid, checkName: "ID date, citizenship and Luhn check", mod: 10 * 12, wideChars: 13, locales: []string{"en-ZA", "af"}},
	{class: "personal.gov_id.jp_my_number", id: "personal.gov_id.jp_my_number/mod11", title: "Japanese My Number", explain: "Twelve digits with a valid mod 11 check digit.",
		ns: []int{12}, shapes: [][]int{{4, 4, 4}}, seps: " -.", priorBare: priorBareDigits, check: myNumberValid, checkName: "My Number check digit", mod: 11, wideChars: 14, locales: []string{"ja"}},
	{class: "personal.gov_id.kr_rrn", id: "personal.gov_id.kr_rrn/mod11", title: "Korean RRN", explain: "Thirteen digits with a birth date, gender digit and valid check digit.",
		ns: []int{13}, shapes: [][]int{{6, 7}}, seps: " -.", priorBare: priorBareDigits, check: rrnValid, checkName: "RRN date and check digit", mod: 11 * 6, wideChars: 14, locales: []string{"ko"}},
	{class: "personal.gov_id.cn_resident_id", id: "personal.gov_id.cn_resident_id/digits", title: "Chinese resident ID (digits)", explain: "Eighteen digits with region, birth date and a valid weighted check digit.",
		ns: []int{18}, seps: "", priorBare: priorCodeShape - 1.0, check: cnIDValid, checkName: "ID region, birth date and check digit", mod: 11 * 8, wideChars: 18, locales: []string{"zh"}},
	{class: "health.us_npi", id: "health.us_npi/luhn", title: "US NPI", explain: "Ten digits that pass the Luhn check with the 80840 prefix.",
		ns: []int{10}, seps: "", priorBare: priorBareDigits - 1.0, check: npiValid, checkName: "NPI Luhn check with 80840 prefix", mod: 10, wideChars: 10, locales: []string{"en-US"}},
	{class: "financial.us_routing", id: "financial.us_routing/aba", title: "US ABA routing number", explain: "Nine digits with the ABA 3-7-1 checksum and a valid Federal Reserve prefix.",
		ns: []int{9}, seps: "", priorBare: priorBareDigits - 1.0, check: abaValid, checkName: "ABA checksum and Federal Reserve prefix", mod: 10 * 2, wideChars: 9, locales: []string{"en-US"}},
	{class: "personal.device_id", id: "personal.device_id/imei", title: "IMEI", explain: "Fifteen digits that pass the Luhn check, found with a device label.",
		ns: []int{15}, shapes: [][]int{{2, 6, 6, 1}, {6, 2, 6, 1}, {8, 6, 1}}, seps: " -./", priorBare: priorBareDigits - 0.5, check: luhn, checkName: "IMEI Luhn check", mod: 10, wideChars: 18},
}

// rememberFrom is the text length from which an identity-number detector keeps
// its matches for the bundle detector.
const rememberFrom = 256

func govIDDetectors() []*detector {
	var out []*detector
	for _, sp := range digitIDSpecs {
		d := sp.detector()
		d.info.Locales = sp.locales
		if sp.check != nil && sp.mod > 0 {
			d.withChance(1 / float64(sp.mod))
		}
		out = append(out, d)
	}
	// The shares follow from the allocation rules: 898 of 1000 areas for an SSN,
	// 83 of 100 prefixes for an EIN, one first digit and 56 middle pairs for an
	// ITIN.
	out = append(out, dniDetector(), ssnDetector().withChance(0.889), itinDetector().withChance(0.056), einDetector().withChance(0.83), personnummerDetector(), alnumIDDetector(), mrzDetector())
	for _, sp := range labelSpecs {
		d := labelledDetector(sp)
		d.info.Locales = sp.locales
		out = append(out, d)
	}
	// The identity-number detectors are also read by the bundle detector, so
	// each remembers its matches for the text instead of running twice.
	// In a cell or a short line, running twice costs less than the map that
	// would remember the answer, and most cells have no name to combine.
	for _, d := range out {
		run, remember := d.run, cachedRun(d.info.ID, d.run)
		d.run = func(c *ctx, emit func(classify.Match)) {
			if len(c.text) < rememberFrom {
				run(c, emit)
				return
			}
			remember(c, emit)
		}
	}
	return out
}

func ssnDetector() *detector {
	class := "personal.gov_id.us_ssn"
	return newDetector(class+"/format", "pattern", "US Social Security number", "Nine digits in the SSN layout with allocation rules checked, stronger with a label.", wide(11), []string{class}, func(c *ctx, emit func(classify.Match)) {
		for _, d := range c.digitCands() {
			if d.n != 9 || d.slice {
				continue
			}
			grouped := d.gk != d.gi
			if grouped && (!c.shape(d, 3, 2, 4) || d.sep != '-' && d.sep != ' ' && d.sep != '.') {
				continue
			}
			digits := c.digitsOf(d)
			area, group, serial := atoi(digits[:3]), atoi(digits[3:5]), atoi(digits[5:])
			if area >= 900 && itinGroupValid(group) && serial > 0 {
				continue // an ITIN
			}
			e := newEv(priorBareDigits)
			if grouped {
				e.logit = priorDashedID
				if d.sep == ' ' {
					e.logit -= 0.5
				}
				e.sig = append(e.sig, classify.Signal{Kind: "format", Detail: "grouped as 3-2-4", Weight: 0})
			}
			if ssnShapeValid(area, group, serial) {
				e.pos("structure", "area, group and serial numbers are in issued ranges", wStructure)
			} else {
				e.neg("structure", "area, group or serial number is in a range that is never issued", 3.0)
				e.setState(classify.StateTest)
			}
			c.fieldEv(e, class, true)
			c.ctxEv(e, class, d.start, d.end)
			if !e.labelled && !grouped {
				continue
			}
			if grouped && c.aloneOnLine(d.start, d.end) && ssnShapeValid(area, group, serial) {
				e.selfEvident = true // a lone 3-2-4 number in valid ranges
			}
			c.gluedEv(e, d)
			c.testValueEv(e, digits, testSSNs)
			c.testFieldEv(e)
			c.stateContext(e, d.start, d.end)
			c.report(emit, class, d.start, d.end, e, 0)
		}
		// Masked form: XXX-XX-1234, ***-**-1234.
		for _, g := range c.s.Groups {
			if g.N != 4 || g.Start < 7 {
				continue
			}
			ms, ok := maskedBefore(c.text, g.Start)
			if !ok || g.Start-ms > 12 || g.End < len(c.text) && wordAt(c.text, g.End) {
				continue
			}
			e := newEv(priorDashedID)
			e.pos("format", "masked value with the last four digits visible", 0.5)
			e.setState(classify.StateMasked)
			c.fieldEv(e, class, true)
			c.ctxEv(e, class, ms, g.End)
			if !e.labelled {
				continue
			}
			c.report(emit, class, ms, g.End, e, 0)
		}
	})
}

func itinDetector() *detector {
	class := "personal.gov_id.us_itin"
	return newDetector(class+"/format", "pattern", "US ITIN", "Nine digits starting with 9 and a middle pair in the ITIN ranges.", wide(11), []string{class}, func(c *ctx, emit func(classify.Match)) {
		for _, d := range c.digitCands() {
			if d.n != 9 {
				continue
			}
			grouped := d.gk != d.gi
			if grouped && (!c.shape(d, 3, 2, 4) || d.sep != '-' && d.sep != ' ' && d.sep != '.') {
				continue
			}
			digits := c.digitsOf(d)
			if digits[0] != '9' || !itinGroupValid(atoi(digits[3:5])) || digits[5:] == "0000" {
				continue
			}
			e := newEv(priorBareDigits - 0.5)
			if grouped {
				e.logit = priorDashedID - 0.5
			}
			e.pos("structure", "starts with 9 and the middle digits fall in an ITIN range", wStructure)
			c.fieldEv(e, class, true)
			c.ctxEv(e, class, d.start, d.end)
			c.gluedEv(e, d)
			c.testValueEv(e, digits, testEmpty)
			c.testFieldEv(e)
			c.report(emit, class, d.start, d.end, e, 0)
		}
	})
}

var einPrefixes = func() map[int]bool {
	m := map[int]bool{}
	for _, r := range [][2]int{{1, 6}, {10, 16}, {20, 27}, {30, 39}, {40, 48}, {50, 68}, {71, 77}, {80, 88}, {90, 95}, {98, 99}} {
		for i := r[0]; i <= r[1]; i++ {
			m[i] = true
		}
	}
	return m
}()

func einDetector() *detector {
	class := "personal.gov_id.us_ein"
	return newDetector(class+"/format", "pattern", "US EIN", "Nine digits, written 12-3456789 or in one run, with an IRS prefix, found with a label.", wide(11), []string{class}, func(c *ctx, emit func(classify.Match)) {
		for _, d := range c.digitCands() {
			if d.n != 9 || d.slice {
				continue
			}
			grouped := d.gk != d.gi
			if grouped && !c.shape(d, 2, 7) {
				continue
			}
			digits := c.digitsOf(d)
			e := newEv(priorBareDigits - 0.8)
			if grouped {
				e.logit = priorDashedID - 1.0
			}
			if einPrefixes[atoi(digits[:2])] {
				e.pos("structure", "prefix is an IRS campus code", wStructure)
			} else {
				e.neg("structure", "prefix is not an IRS campus code", wStructure)
			}
			c.fieldEv(e, class, true)
			c.ctxEv(e, class, d.start, d.end)
			if !e.labelled && grouped && einPrefixes[atoi(digits[:2])] && c.wholeValue(d.start, d.end) && c.field != nil && !c.field.empty && c.field.generic == "" && c.field.other == "" {
				e.pos("structure", "a cell that holds only two digits, a dash and seven digits with an IRS prefix", 3.4)
				e.labelled = true
			}
			if !e.labelled {
				continue
			}
			c.gluedEv(e, d)
			c.testValueEv(e, digits, testEmpty)
			c.testFieldEv(e)
			c.report(emit, class, d.start, d.end, e, 0)
		}
	})
}

func personnummerDetector() *detector {
	class := "personal.gov_id.se_personnummer"
	return newDetector(class+"/luhn", "checksum", "Swedish personnummer", "Ten or twelve digits with a plausible date and a valid Luhn check digit.", wide(14), []string{class}, func(c *ctx, emit func(classify.Match)) {
		for _, d := range c.digitCands() {
			if d.n != 10 && d.n != 12 || d.slice {
				continue
			}
			grouped := d.gk != d.gi
			if grouped && (!c.shape(d, 6, 4) && !c.shape(d, 8, 4) || d.sep != '-') {
				continue
			}
			digits := c.digitsOf(d)
			core := digits
			if d.n == 12 {
				if digits[:2] != "19" && digits[:2] != "20" {
					continue
				}
				core = digits[2:]
			}
			pass := personnummerValid(core)
			if !pass && !c.field.hasClass(class) && !c.near(ctxSet(class), d.start, d.end) {
				continue
			}
			e := newEv(priorBareDigits)
			if grouped {
				e.pos("format", "date and serial joined by a hyphen", wGrouping+0.6)
			}
			if pass {
				e.pos("checksum", "personnummer date and Luhn check passed", checkWeight(10)+0.7)
				e.checked = true
			} else {
				e.neg("checksum", "personnummer date or Luhn check failed", wChecksumFail)
			}
			c.fieldEv(e, class, true)
			c.ctxEv(e, class, d.start, d.end)
			c.gluedEv(e, d)
			c.testValueEv(e, digits, testEmpty)
			c.testFieldEv(e)
			c.report(emit, class, d.start, d.end, e, 0)
		}
	})
}

// idCand is an alphanumeric run that could be a code: a token holding letters
// and digits, or a short upper-case prefix followed by digit blocks.
type idCand struct {
	start   int
	compact string
	nb      int
	cl      [10]int // compact length at the end of each block
	be      [10]int // byte end of each block
}

const maxCompactID = 34

func (c *ctx) idCands() []idCand {
	if c.ids != nil {
		return *c.ids
	}
	out := []idCand{}
	c.ids = &out
	t := c.text
	for _, tk := range c.s.Tokens {
		n := tk.Len()
		if tk.Letters+tk.Digits != n || n < 2 || n > maxCompactID {
			continue
		}
		mixed := tk.Digits > 0 && tk.Letters > 0
		prefix := tk.Digits == 0 && tk.Upper == tk.Letters && n <= 4 && tk.End+1 < len(t) && (t[tk.End] == ' ' || t[tk.End] == '-' || t[tk.End] == '.') && isDigit(t[tk.End+1])
		if !mixed && !prefix {
			continue
		}
		var ic idCand
		ic.start = tk.Start
		var buf [maxCompactID + 2]byte
		b := buf[:0]
		p := tk.Start
		for p < len(t) && ic.nb < len(ic.cl) {
			q := p
			for q < len(t) && isAlnum(t[q]) {
				q++
			}
			if q == p || len(b)+q-p > maxCompactID {
				break
			}
			for ; p < q; p++ {
				ch := t[p]
				if ch >= 'a' && ch <= 'z' {
					ch -= 32
				}
				b = append(b, ch)
			}
			ic.cl[ic.nb], ic.be[ic.nb] = len(b), q
			ic.nb++
			if q+1 < len(t) && (t[q] == ' ' || t[q] == '-' || t[q] == '.') && isAlnum(t[q+1]) {
				p = q + 1
			} else {
				break
			}
		}
		if ic.nb == 0 {
			continue
		}
		ic.compact = string(b)
		out = append(out, ic)
	}
	return out
}

// endFor returns the byte end of the candidate when its compact form has n
// characters at a block boundary.
func (ic idCand) endFor(n int) (int, bool) {
	for i := 0; i < ic.nb; i++ {
		if ic.cl[i] == n {
			return ic.be[i], true
		}
	}
	return 0, false
}

type alnumSpec struct {
	class, id, title, explain string
	n                         int
	first                     func(compact string) bool // cheap shape filter
	valid                     func(compact string) bool
	checkName                 string
	mod                       float64 // 0: structural only
	structural                bool    // layout and prefix rules are strong enough to count as validation
	prior                     float64
	tests                     map[string]bool
	locales                   []string
}

var alnumSpecs = []alnumSpec{
	{class: "personal.gov_id.uk_nino", id: "personal.gov_id.uk_nino/prefix", title: "UK National Insurance number", explain: "Two letters, six digits and a suffix letter with HMRC prefix rules applied.",
		n: 9, first: func(s string) bool { return isUpper(s[0]) && isUpper(s[1]) && isDigit(s[2]) }, valid: ninoValid, checkName: "HMRC prefix and suffix rules", structural: true, prior: priorCodeShape - 0.5, tests: testNINOs, locales: []string{"en-GB"}},
	{class: "personal.gov_id.sg_nric", id: "personal.gov_id.sg_nric/letter", title: "Singapore NRIC or FIN", explain: "A prefix letter, seven digits and a check letter that matches the weighted sum.",
		n: 9, first: func(s string) bool { return strings.IndexByte("STFG", s[0]) >= 0 && isDigit(s[1]) }, valid: nricValid, checkName: "NRIC check letter", mod: 11, prior: priorCodeShape - 0.5, locales: []string{"en-SG"}},
	{class: "personal.gov_id.mx_curp", id: "personal.gov_id.mx_curp/digit", title: "Mexican CURP", explain: "Eighteen characters with birth date, sex letter and a valid check digit.",
		n: 18, first: func(s string) bool {
			return isUpper(s[0]) && isUpper(s[1]) && isUpper(s[2]) && isUpper(s[3]) && isDigit(s[4])
		}, valid: curpValid, checkName: "CURP structure and check digit", mod: 10 * 6, prior: priorCodeShape, locales: []string{"es-MX"}},
	{class: "personal.gov_id.es_dni", id: "personal.gov_id.es_dni/letter", title: "Spanish DNI or NIE", explain: "Eight digits (or X/Y/Z and seven digits) with the mod 23 control letter.",
		n: 9, first: func(s string) bool { return isDigit(s[0]) || s[0] == 'X' || s[0] == 'Y' || s[0] == 'Z' }, valid: dniValid, checkName: "DNI/NIE control letter", mod: 23, prior: priorCodeShape - 0.5, locales: []string{"es"}},
	{class: "personal.gov_id.it_cf", id: "personal.gov_id.it_cf/char", title: "Italian codice fiscale", explain: "Sixteen characters with the control character computed from the others.",
		n: 16, first: func(s string) bool { return isUpper(s[0]) && isUpper(s[1]) && isUpper(s[2]) }, valid: cfValid, checkName: "codice fiscale control character", mod: 26, prior: priorCodeShape, locales: []string{"it"}},
	{class: "personal.gov_id.fr_nir", id: "personal.gov_id.fr_nir/corsica", title: "French NIR (Corsica)", explain: "A NIR whose department is 2A or 2B, with the key computed on the adjusted number.",
		n: 15, first: func(s string) bool { return isDigit(s[0]) && (s[5:7] == "2A" || s[5:7] == "2B") }, valid: nirValid, checkName: "NIR key (Corsica rule)", mod: 97, prior: priorBareDigits, locales: []string{"fr"}},
	{class: "personal.gov_id.cn_resident_id", id: "personal.gov_id.cn_resident_id/weights", title: "Chinese resident ID", explain: "Eighteen characters with region, birth date and a weighted check character.",
		n: 18, first: func(s string) bool { return s[0] >= '1' && s[0] <= '8' }, valid: cnIDValid, checkName: "ID region, birth date and check character", mod: 11 * 8, prior: priorCodeShape - 1.0, locales: []string{"zh"}},
	{class: "health.us_dea", id: "health.us_dea/checksum", title: "US DEA number", explain: "Two letters and seven digits with the DEA check digit.",
		n: 9, first: func(s string) bool { return isUpper(s[0]) && isUpper(s[1]) && isDigit(s[2]) }, valid: deaValid, checkName: "DEA check digit", mod: 10, prior: priorCodeShape - 1.5, locales: []string{"en-US"}},
	{class: "health.us_medicare_id", id: "health.us_medicare_id/layout", title: "US Medicare beneficiary ID", explain: "Eleven characters in the MBI layout, which excludes confusable letters.",
		n: 11, first: func(s string) bool { return s[0] >= '1' && s[0] <= '9' && isUpper(s[1]) }, valid: mbiValid, checkName: "MBI layout", structural: true, prior: priorCodeShape - 0.3, locales: []string{"en-US"}},
	{class: "personal.gov_id.in_pan", id: "personal.gov_id.in_pan/layout", title: "Indian PAN", explain: "Five letters, four digits and a letter with a valid holder-type letter.",
		n: 10, first: func(s string) bool {
			return isUpper(s[0]) && isUpper(s[1]) && isUpper(s[2]) && isUpper(s[3]) && isUpper(s[4]) && isDigit(s[5])
		},
		valid: func(s string) bool {
			return len(s) == 10 && isUpperAlpha(s[:5]) && isDigits(s[5:9]) && isUpper(s[9]) && strings.IndexByte("ABCFGHLJPT", s[3]) >= 0
		}, checkName: "PAN layout and holder type", structural: true, prior: priorCodeShape - 0.5, locales: []string{"en-IN"}},
}

func alnumIDDetector() *detector {
	classes := make([]string, 0, len(alnumSpecs)+3)
	for _, sp := range alnumSpecs {
		classes = append(classes, sp.class)
	}
	return newDetector("personal.gov_id.alnum/checksum", "checksum", "Alphanumeric government identifiers",
		"Identifiers with letters (NINO, NRIC, CURP, DNI, codice fiscale, Chinese ID, DEA, MBI, PAN) checked by their published rules.",
		wide(maxCompactID)/3+40, classes, func(c *ctx, emit func(classify.Match)) {
			for _, ic := range c.idCands() {
				for i := range alnumSpecs {
					sp := &alnumSpecs[i]
					if len(ic.compact) < sp.n {
						continue
					}
					end, ok := ic.endFor(sp.n)
					if !ok {
						continue
					}
					v := ic.compact[:sp.n]
					if !sp.first(v) {
						continue
					}
					pass := sp.valid(v)
					if !pass && !c.field.hasClass(sp.class) && !c.near(ctxSet(sp.class), ic.start, end) {
						continue
					}
					if !pass && sp.class == "personal.gov_id.es_dni" {
						continue
					}
					e := newEv(sp.prior)
					if pass {
						if sp.mod > 0 {
							e.pos("checksum", sp.checkName+" passed", checkWeight(sp.mod))
						} else {
							e.pos("structure", sp.checkName+" passed", wStructure+0.6)
						}
						e.checked = sp.mod > 0 || sp.structural
					} else {
						e.neg("checksum", sp.checkName+" failed", wChecksumFail)
					}
					c.fieldEv(e, sp.class, true)
					c.ctxEv(e, sp.class, ic.start, end)
					if wordAt(c.text, ic.start-1) || wordAt(c.text, end) {
						e.neg("format", "value is attached to letters or digits, which suggests a code", wGlued)
					}
					c.testValueEv(e, v, sp.tests)
					c.testFieldEv(e)
					c.report(emit, sp.class, ic.start, end, e, 0)
				}
			}
		})
}

// mrzDetector finds machine readable zones of passports and ID cards, whether
// they start a line or sit inside a quoted message.
func mrzDetector() *detector {
	class := "personal.gov_id.passport"
	return newDetector(class+"/mrz", "checksum", "Passport machine readable zone", "Two or three lines of ICAO 9303 text whose check digits all verify.", 140, []string{class}, func(c *ctx, emit func(classify.Match)) {
		t := c.text
		line := func(p, n int) (string, int) {
			if p+n > len(t) {
				return "", p
			}
			s := t[p : p+n]
			if strings.ContainsAny(s, "\n\r") {
				return "", p
			}
			return s, p + n
		}
		for _, h := range c.hitsOf("pfx.mrz") {
			start := h.Start
			for _, n := range []int{44, 36, 30} {
				l1, p := line(start, n)
				if l1 == "" || strings.Count(l1, "<") < 2 {
					continue
				}
				for p < len(t) && (t[p] == '\n' || t[p] == '\r') {
					p++
				}
				l2, end := line(p, n)
				if l2 == "" {
					continue
				}
				ok := false
				switch n {
				case 44:
					ok = mrzTD3Valid(l2)
				case 36:
					ok = mrzTD2Valid(l2)
				case 30:
					ok = mrzTD1Valid(l1, l2)
					if ok {
						q := end
						for q < len(t) && (t[q] == '\n' || t[q] == '\r') {
							q++
						}
						if l3, e3 := line(q, 30); l3 != "" {
							end = e3
						}
					}
				}
				if !ok {
					continue
				}
				e := newEv(priorCodeShape)
				e.pos("checksum", "ICAO 9303 check digits verify", 5.0)
				e.pos("structure", "fixed-width lines filled with < characters", wStructure)
				e.checked = true
				c.fieldEv(e, class, true)
				if strings.HasPrefix(l1[2:], "UTO") {
					e.test("test_value", "issuing state is the ICAO specimen state UTO")
				}
				c.report(emit, class, start, end, e, 0)
				break
			}
		}
	})
}

// dniDetector reads Spanish DNI numbers written the way people write them:
// digits (optionally grouped with dots or spaces) followed by the control
// letter, with or without a hyphen.
func dniDetector() *detector {
	class := "personal.gov_id.es_dni"
	return newDetector(class+"/spaced", "checksum", "Spanish DNI with separated letter", "Eight digits, grouped or not, followed by the mod 23 control letter after an optional hyphen or space.", wide(14), []string{class}, func(c *ctx, emit func(classify.Match)) {
		t := c.text
		for _, d := range c.digitCands() {
			if d.n != 8 || d.slice {
				continue
			}
			p := d.end
			if p < len(t) && (t[p] == '-' || t[p] == ' ') {
				p++
			}
			if p >= len(t) || !isUpper(t[p]) && (t[p] < 'a' || t[p] > 'z') || wordAt(t, p+1) {
				continue
			}
			digits := c.digitsOf(d)
			letter := t[p]
			if letter >= 'a' {
				letter -= 32
			}
			if dniLetters[atoi(digits)%23] != letter {
				continue
			}
			e := newEv(priorCodeShape - 0.5)
			e.pos("checksum", "DNI control letter passed", checkWeight(23))
			e.checked = true
			c.fieldEv(e, class, true)
			c.ctxEv(e, class, d.start, p+1)
			c.gluedEv(e, d)
			c.testFieldEv(e)
			c.report(emit, class, d.start, p+1, e, 0)
		}
	})
}
