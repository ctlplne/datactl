package detect

import (
	"math"
	"slices"
	"strings"

	"github.com/ctlplne/datactl/internal/classify"
)

// bundleRule is one combination of identifying components. Each component
// matches the classes listed (a trailing dot means "any class below").
type bundleRule struct {
	name  string
	parts [][]string
	// logit is the log-odds that the combination identifies a person when every
	// component is certain.
	logit float64
	// floor, when set, is the lowest confidence of any component. A government
	// identifier is a number, and numbers of weak confidence (a barcode that
	// looks like an insurance number) beside a name that is only a guess make
	// a product list into an identity bundle.
	floor float64
}

// bundleRules are documented in the order they are tried; the strongest
// matching rule wins. Reasoning: a name with a date of birth identifies most
// people; adding a postcode removes almost all remaining doubt. A date of birth
// with a full address identifies a household member without the name. A name
// with an address, a phone number or an email is a contact record, not an
// identifying bundle: customer exports and payroll sheets hold such rows by the
// thousand. Quasi-identifiers (age, geolocation) alone never form a bundle.
var bundleRules = []bundleRule{
	{"name, date of birth and address", [][]string{{"personal.name"}, {"personal.dob"}, {"personal.address"}}, 4.2, 0},
	{"name and government identifier", [][]string{{"personal.name"}, {"personal.gov_id."}}, 3.4, 0.5},
	{"name and date of birth", [][]string{{"personal.name"}, {"personal.dob"}}, 2.6, 0},
	{"date of birth and address", [][]string{{"personal.dob"}, {"personal.address"}}, 2.2, 0},
	{"date of birth and government identifier", [][]string{{"personal.dob"}, {"personal.gov_id."}}, 3.0, 0.5},
}

const bundleMinComponent = 0.3 // components below this confidence are ignored

func matchPart(classes map[string]float64, part []string, floor float64) (float64, string) {
	best, bestClass := 0.0, ""
	for cl, conf := range classes {
		if conf < max(bundleMinComponent, floor) {
			continue
		}
		for _, p := range part {
			if strings.HasSuffix(p, ".") && strings.HasPrefix(cl, p) || cl == p {
				if conf > best || conf == best && cl < bestClass {
					best, bestClass = conf, cl
				}
			}
		}
	}
	return best, bestClass
}

// BundleEvidence evaluates the identifying combinations for one record.
// classes maps each class found in the record to its highest confidence. It
// returns the confidence that the record is an identifying bundle (for
// personal.identity_bundle) and the signals that explain it, or zero and nil
// when no rule applies. The aggregation engine calls it once per record.
//
// The confidence is the logistic of the rule's log-odds, shifted by how sure
// the weakest component is: a rule with a component at confidence p
// contributes log(p/(1-p)) in place of its full strength when p is below 0.9,
// so uncertain components cannot add up to a certain bundle.
func BundleEvidence(classes map[string]float64) (float64, []classify.Signal) {
	bestP := 0.0
	var best []classify.Signal
	for _, r := range bundleRules {
		minConf := 1.0
		var sig []classify.Signal
		ok := true
		for _, part := range r.parts {
			conf, cl := matchPart(classes, part, r.floor)
			if conf == 0 {
				ok = false
				break
			}
			if conf < minConf {
				minConf = conf
			}
			sig = append(sig, classify.Signal{Kind: "combination", Detail: shortClass(cl) + " present in the record", Weight: r.logit / float64(len(r.parts))})
		}
		if !ok {
			continue
		}
		logit := r.logit
		if minConf < 0.9 {
			logit = math.Min(logit, math.Log(minConf/(1-minConf))+r.logit/2)
		}
		p := logistic(logit)
		if p > capMax {
			p = capMax
		}
		if p > bestP {
			bestP = p
			best = append([]classify.Signal{{Kind: "combination", Detail: "rule: " + r.name, Weight: logit}}, sig...)
		}
	}
	return bestP, best
}

// bundleDetector reports personal.identity_bundle inline for a line in which a
// name, a date of birth and, when present, a postcode or identifier appear
// together. The aggregation engine still evaluates table records with
// BundleEvidence; this covers running text and key-value lines that the
// engine sees as one value.
func bundleDetector() *detector {
	class := "personal.identity_bundle"
	return newDetector(class+"/inline", "context", "Identifying combination in a line", "A name and a date of birth or an identity number close together, stronger with a postcode, scored with the documented bundle rules.", 200, []string{class}, func(c *ctx, emit func(classify.Match)) {
		if len(c.s.Groups) == 0 {
			return // every part of a combination but the name has digits
		}
		names := c.cached("name", nameRun)
		if len(names) == 0 {
			return
		}
		dobs := c.cached("dob", dobRun)
		var ids []classify.Match
		for _, d := range bundleIDSources {
			ids = append(ids, c.cached(d.info.ID, d.run)...)
		}
		if len(dobs) == 0 && len(ids) == 0 {
			return
		}
		t := c.text
		used := -1
		// near reports that two spans belong to one record: at most eighty
		// bytes apart with no blank line between, so that the lines of a
		// pretty-printed object or of a small form count as one place.
		near := func(aEnd, bStart int) bool {
			return bStart-aEnd <= 80 && !strings.Contains(t[aEnd:bStart], "\n\n")
		}
		type anchor struct {
			m   classify.Match
			dob bool
		}
		var anchors []anchor
		for _, d := range dobs {
			anchors = append(anchors, anchor{d, true})
		}
		for _, m := range ids {
			anchors = append(anchors, anchor{m, false})
		}
		slices.SortFunc(anchors, func(a, b anchor) int { return a.m.Start - b.m.Start })
		for _, an := range anchors {
			d := an.m
			if d.Confidence < bundleMinComponent || d.Start < used {
				continue
			}
			best, bestGap := classify.Match{}, 0
			for _, n := range names {
				if n.Confidence < bundleMinComponent || n.End > len(t) {
					continue
				}
				var gap int
				switch {
				case n.End <= d.Start && near(n.End, d.Start):
					gap = d.Start - n.End
				case n.Start >= d.End && near(d.End, n.Start):
					gap = n.Start - d.End
				default:
					continue
				}
				if best.End == 0 || gap < bestGap {
					best, bestGap = n, gap
				}
			}
			if best.End == 0 {
				continue
			}
			classes := map[string]float64{"personal.name": best.Confidence}
			if an.dob {
				classes["personal.dob"] = d.Confidence
			} else {
				classes[d.Class] = d.Confidence
			}
			start, end := min(best.Start, d.Start), max(best.End, d.End)
			tailStart := 0
			// A postcode or number right after the date completes the record.
			if q := end; an.dob && q < len(t) {
				p := q
				for p < len(t) && (t[p] == ',' || t[p] == ' ') {
					p++
				}
				r := p
				for r < len(t) && isDigit(t[r]) {
					r++
				}
				if r-p >= 4 && r-p <= 6 && p > q && (r >= len(t) || !isAlnum(t[r])) {
					classes["personal.address"] = 0.6
					tailStart = p
					end = r
				}
			}
			ls, le := c.lineOf(d.Start)
			for _, m := range ids {
				if m.Start >= ls && m.End <= le && m.Confidence >= bundleMinComponent {
					classes[m.Class] = m.Confidence
					start, end = min(start, m.Start), max(end, m.End)
					tailStart = 0
				}
			}
			p, sig := BundleEvidence(classes)
			if p == 0 || end-start > 200 {
				continue
			}
			used = end
			// The engine keeps the strongest of overlapping spans, so a span that
			// covered the whole record would hide the name and date it is made
			// of. The finding is anchored on the part of the record that is not
			// already reported: the postcode or number that completes it, or the
			// separator between name and date.
			var anchorStart, anchorEnd int
			if tail := tailStart; tail > 0 {
				anchorStart, anchorEnd = tail, end
			} else {
				lo, hi := best.End, d.Start // the gap between the two parts
				if best.Start >= d.End {
					lo, hi = d.End, best.Start
				}
				anchorStart, anchorEnd = lo, hi
				if anchorStart >= anchorEnd {
					anchorEnd = anchorStart + 1
				}
			}
			// The finding must not sit on another value: that value would lose
			// to it. A pair with a date or number between them is covered by
			// the nearer pairs.
			covers := anchorStart < anchorEnd && tailStart == 0 && strings.ContainsAny(t[anchorStart:anchorEnd], "0123456789@")
			for _, group := range [][]classify.Match{names, dobs, ids} {
				for _, m := range group {
					if m.Confidence >= bundleMinComponent && m.Start < anchorEnd && anchorStart < m.End {
						covers = true
					}
				}
			}
			if covers {
				continue
			}
			start, end = anchorStart, anchorEnd
			e := newEv(0)
			e.logit = math.Log(p / (1 - p))
			e.sig = append(e.sig, sig...)
			e.labelled = true
			c.report(emit, class, start, end, e, 0.95)
		}
	})
}

// bundleIDSources are the identity-number detectors whose matches complete a
// bundle. They are collected at start-up rather than referenced statically so
// that the detector list does not depend on itself.
var bundleIDSources []*detector

func init() {
	for _, d := range govIDDetectors() {
		for _, cl := range d.info.Classes {
			if strings.HasPrefix(cl, "personal.gov_id.") {
				bundleIDSources = append(bundleIDSources, d)
				break
			}
		}
	}
}
