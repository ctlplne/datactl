package detect

import (
	"regexp"
	"strings"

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

var salaryRe = regexp.MustCompile(`(?i)^[^0-9\n]{0,24}?((?:(?:[$€£¥₹]|usd|eur|gbp|chf|inr|jpy|cad|aud)\s?)?(?:[0-9]{1,2}(?:,[0-9]{2})+,[0-9]{3}|[0-9]{1,3}(?:[,. ][0-9]{3})+(?:[.,][0-9]{1,2})?|[0-9]{4,9})\s?(?:k\b|usd|eur|gbp|€|\$|£)?|(?:[$€£¥₹])\s?[0-9]+(?:[.,][0-9]+)?\s?k?|[0-9]{2,3}\s?k\b|[0-9]+(?:[.,][0-9]+)?\s?(?:万元|万円|万|千円|लाख|हज़ार))`)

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
			c.testFieldEv(e)
			c.report(emit, class, a, b, e, 0.9)
		}
	})
}
