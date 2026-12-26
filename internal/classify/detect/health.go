package detect

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ctlplne/datactl/internal/classify"
)

func healthDetectors() []*detector {
	return []*detector{icd10Detector(), conditionDetector(), compensationDetector()}
}

var icd10Re = regexp.MustCompile(`\b[A-TV-Z][0-9][0-9AB](?:\.[0-9A-TV-Z]{1,4})?\b`)

func icd10Detector() *detector {
	class := "health.icd10"
	return newDetector(class+"/format", "pattern", "ICD-10 diagnosis code", "A code in the ICD-10 layout (letter, two characters, optional dot extension) beside clinical wording or in a diagnosis field.", 12, []string{class}, func(c *ctx, emit func(classify.Match)) {
		t := c.text
		emitCode := func(a, b int) {
			code := t[a:b]
			e := newEv(-2.6)
			if strings.Contains(code, ".") {
				e.pos("format", "dotted ICD-10 layout", 1.0)
			}
			c.fieldEv(e, class, true)
			c.ctxEv(e, class, a, b)
			if strings.Contains(code, ".") && c.wholeValue(a, b) && !e.labelled {
				e.pos("structure", "the whole cell is a dotted ICD-10 code", 2.6)
				e.labelled = true
			}
			if c.near("clinical.context", a, b) {
				e.pos("context_term", "clinical wording nearby", 1.2)
				e.labelled = true
			}
			if !e.labelled {
				return
			}
			c.testFieldEv(e)
			c.report(emit, class, a, b, e, 0)
		}
		for _, sp := range c.valueSpans(class) {
			for _, m := range icd10Re.FindAllStringIndex(t[sp.a:sp.b], 8) {
				emitCode(sp.a+m[0], sp.a+m[1])
			}
		}
		if c.in.Field != "" && len(c.valueSpans(class)) == 0 && (c.in.Kind == "cell" || c.in.Kind == "field") {
			// A column without a telling name whose cells are dotted ICD-10 codes.
			if a, b := c.trimmed(); b-a >= 4 && b-a <= 8 && strings.Contains(t[a:b], ".") {
				if m := icd10Re.FindStringIndex(t[a:b]); m != nil && m[0] == 0 && m[1] == b-a {
					emitCode(a, b)
				}
			}
		}
		if !c.hasHits() {
			return
		}
		seen := map[int]bool{}
		for _, set := range []string{ctxSet(class), "clinical.context"} {
			for _, h := range c.hitsOf(set) {
				lo, hi := max(0, h.Start-60), min(len(t), h.End+60)
				for _, m := range icd10Re.FindAllStringIndex(t[lo:hi], 8) {
					if seen[lo+m[0]] {
						continue
					}
					seen[lo+m[0]] = true
					emitCode(lo+m[0], lo+m[1])
				}
			}
		}
	})
}

func conditionDetector() *detector {
	class := "health.condition"
	return newDetector(class+"/dictionary", "dictionary", "Health condition", "A condition, symptom or medication name in a clinical field or beside clinical wording.", 200, []string{class}, func(c *ctx, emit func(classify.Match)) {
		t := c.text
		for _, sp := range c.valueSpans(class) {
			a, b := sp.a, sp.b
			if b-a > 200 || strings.Count(t[a:b], "@") > 0 {
				continue
			}
			e := newEv(-2.0)
			c.fieldEvInfo(e, class, false, sp.f)
			dict := false
			for _, set := range []string{dictSetName("conditions"), dictSetName("medications")} {
				for _, hh := range c.hitsOf(set) {
					if hh.Start >= a && hh.End <= b {
						dict = true
					}
				}
			}
			if dict {
				e.pos("dictionary", "contains a known condition or medication name", 2.0)
			}
			c.testFieldEv(e)
			c.report(emit, class, a, b, e, 0.95)
		}
		if !c.hasHits() {
			return
		}
		// "Diagnosis: wrist fracture treated with reduction and a cast": what
		// a diagnosis label introduces is a condition, whether or not the
		// words are in a list.
		labels := append(slices.Clone(c.hitsOf(ctxSet(class))), c.hitsOf("health.label")...)
		for _, h := range labels {
			if h.Start > 0 && isAlnum(t[h.Start-1]) {
				continue
			}
			if !diagnosisLabel(c.s.Lower[h.Start:h.End]) && !c.clinicalAround(h.Start, h.End) {
				continue
			}
			p := h.End
			for p < len(t) && (t[p] == '/' || isAlnum(t[p])) {
				p++ // "Diagnose/Verdacht:"
			}
			for p < len(t) && t[p] == ' ' {
				p++
			}
			if p >= len(t) || t[p] != ':' && !strings.HasPrefix(t[p:], "：") {
				continue
			}
			vs := p + 1
			if t[p] != ':' {
				vs = p + len("：")
			}
			for vs < len(t) && (t[vs] == ' ' || t[vs] == '\t') {
				vs++
			}
			ve := vs
			// The clause ends at the sentence, or before a bracket: a code in
			// brackets is the ICD-10 finding's own span.
			for ve < len(t) && ve-vs < 160 && t[ve] != '\n' && t[ve] != '\r' && t[ve] != '(' && !strings.HasPrefix(t[ve:], "（") && (t[ve] != '.' || ve+1 < len(t) && t[ve+1] != ' ' && t[ve+1] != '\n') {
				ve++
			}
			for ve > vs && t[ve-1] == ' ' {
				ve--
			}
			if ve-vs < 5 || strings.Count(t[vs:ve], " ") > 24 || strings.ContainsAny(t[vs:ve], "@") {
				continue
			}
			e := newEv(-2.4)
			e.pos("context_term", "a diagnosis label \""+c.s.Lower[h.Start:h.End]+"\" introduces the text", 3.0)
			e.labelled = true
			c.testFieldEv(e)
			c.report(emit, class, vs, ve, e, 0.9)
		}
		for _, set := range []string{dictSetName("conditions"), dictSetName("medications")} {
			for _, h := range c.hitsOf(set) {
				e := newEv(-3.4)
				e.pos("dictionary", "known condition or medication name", 1.4)
				c.ctxEv(e, class, h.Start, h.End)
				if c.near("clinical.context", h.Start, h.End) {
					e.pos("context_term", "clinical wording nearby", 1.2)
					e.labelled = true
				}
				if !e.labelled {
					continue
				}
				c.testFieldEv(e)
				c.report(emit, class, h.Start, h.End, e, 0.9)
			}
		}
	})
}

var salaryRe = regexp.MustCompile(`(?i)^[^0-9\n]{0,24}?(?:\n[^0-9\n]{0,8}?)?((?:(?:[$€£¥₹]|usd|eur|gbp|chf|inr|jpy|cad|aud)\s?)?(?:[0-9]{1,2}(?:,[0-9]{2})+,[0-9]{3}|[0-9]{1,3}(?:[,. ][0-9]{3})+(?:[.,][0-9]{1,2})?|[0-9]{4,9})\s?(?:k\b|usd|eur|gbp|€|\$|£)?|(?:[$€£¥₹])\s?[0-9]+(?:[.,][0-9]+)?\s?k?|[0-9]{2,3}\s?k\b|[0-9]+(?:[.,][0-9]+)?\s?(?:万元|万円|万|千円|लाख|हज़ार))`)

func compensationDetector() *detector {
	class := "employment.compensation"
	return newDetector(class+"/amount", "context", "Compensation", "A pay amount beside salary, bonus or compensation wording, or in a compensation field.", wide(32), []string{class}, func(c *ctx, emit func(classify.Match)) {
		t := c.text
		for _, sp := range c.valueSpans(class) {
			a, b := sp.a, sp.b
			if strings.ContainsAny(t[a:b], "0123456789") && b-a <= 40 {
				e := newEv(-2.0)
				c.fieldEvInfo(e, class, false, sp.f)
				if c.neighborIs("personal.name", "employment.employee_id") {
					e.pos("structure", "the record also names a person or employee", 0.6)
				}
				if payRange(t[a:b]) {
					e.neg("structure", "a range of pay is what a vacancy or a pay scale offers, not what a person earns", 4.0)
				}
				c.testFieldEv(e)
				c.report(emit, class, a, b, e, 0.95)
			}
		}
		if !c.hasHits() {
			return
		}
		for _, h := range c.hitsOf(ctxSet(class)) {
			end := min(len(t), h.End+48)
			m := salaryRe.FindStringSubmatchIndex(t[h.End:end])
			if m == nil {
				continue
			}
			a, b := h.End+m[2], h.End+m[3]
			e := newEv(-2.8)
			e.pos("format", "an amount directly follows the pay wording", 0.8)
			c.ctxEv(e, class, a, b)
			if !e.labelled {
				continue
			}
			if payRange(t[a:min(len(t), b+40)]) {
				e.neg("structure", "a range of pay is what a vacancy or a pay scale offers, not what a person earns", 4.0)
			}
			c.testFieldEv(e)
			c.report(emit, class, a, b, e, 0.9)
		}
	})
}

// diagnosisLabel reports a label that names the diagnosis, as opposed to the
// wider "condition" or "treatment" words that also stand for things of no
// medical kind.
func diagnosisLabel(term string) bool {
	for _, w := range []string{"diagnos", "diagnóstico", "diagnostic", "diagnoza", "診断", "病名", "诊断", "निदान", "تشخيص", "chief complaint", "presenting complaint", "reason for admission"} {
		if strings.HasPrefix(term, w) {
			return true
		}
	}
	return false
}

// clinicalAround reports clinical wording (patient, hospital, discharge) within
// a short paragraph of the position, which decides whether a heading such as
// "Reason:" or "Assessment:" belongs to a medical text.
func (c *ctx) clinicalAround(start, end int) bool {
	for _, h := range c.hitsOf("clinical.context") {
		if h.End <= start && start-h.End <= 500 || h.Start >= end && h.Start-end <= 300 {
			return true
		}
	}
	return false
}

// rangeWords join the two ends of a range between words in the supported
// languages; rangeMarks join them without spaces.
var rangeWords = []string{"to ", "bis ", "und ", "and ", "à ", "et ", "a ", "y ", "e ", "tot ", "en ", "till ", "och ", "do ", "oraz ", "से ", "إلى ", "و"}

// amountUnits are the currency marks and units that may follow the first
// amount of a range.
var amountUnits = []string{"euros", "euro", "eur", "usd", "gbp", "chf", "inr", "pln", "sek", "brl", "€", "$", "£", "¥", "₹", "zł", "kr", "万円", "万元", "円", "元", "k"}

var rangeMarks = []string{"-", "–", "—", "〜", "～", "から", "至", "~"}

// payRange reports that the text starts with a range of amounts ("₹14,00,000
// to ₹18,00,000", "50000-60000", "45.000 und 55.000 €"): what a vacancy or a pay
// scale offers, not what one person earns. Only the connector that follows the
// first amount counts, so a postcode further on does not make a range.
func payRange(v string) bool {
	// The first amount: from the first digit on, digits and separators, then a
	// currency mark or unit.
	i := strings.IndexFunc(v, unicode.IsDigit)
	if i < 0 || i > 24 {
		return false
	}
	// Separators belong to the amount only between its digits: the comma in
	// "£85,000, rising to £96,000" ends the first amount.
	end := i
	for j := i; j < len(v); {
		r, w := utf8.DecodeRuneInString(v[j:])
		switch {
		case unicode.IsDigit(r):
			end = j + w
		case !strings.ContainsRune(".,' \u00a0\u202f", r):
			j = len(v)
			continue
		}
		j += w
	}
	rest := strings.TrimLeft(v[end:], " \u00a0\u202f")
	connector := ""
	find := func() {
		for _, list := range [][]string{rangeMarks, rangeWords} {
			for _, c := range list {
				if strings.HasPrefix(rest, c) {
					connector = c
				}
			}
		}
	}
	find()
	if connector == "" {
		// Only a currency mark or unit may stand between.
		for _, u := range amountUnits {
			if len(rest) >= len(u) && strings.EqualFold(rest[:len(u)], u) {
				rest = strings.TrimLeft(rest[len(u):], " \u00a0\u202f")
				find()
				break
			}
		}
	}
	if connector == "" {
		return false
	}
	right := strings.TrimLeft(rest[len(connector):], " \u00a0\u202f")
	r, w := utf8.DecodeRuneInString(right)
	if right == "" || !unicode.IsDigit(r) && !strings.ContainsRune("$€£¥₹", r) {
		return false
	}
	if !unicode.IsDigit(r) {
		right = strings.TrimLeft(right[w:], " ")
	}
	digits := 0
	for _, r := range right {
		if r >= '0' && r <= '9' {
			digits++
		} else if !strings.ContainsRune(".,' \u00a0\u202f", r) {
			break
		}
	}
	return digits >= 3 // "and 13 weeks of leave" is no amount
}
