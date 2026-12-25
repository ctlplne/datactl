package detect

import (
	"math"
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
}

// bundleRules are documented in the order they are tried; the strongest
// matching rule wins. Reasoning: a name with a date of birth identifies most
// people; adding a postcode removes almost all remaining doubt. A date of birth
// with a full address identifies a household member without the name. A name
// with an address and a phone number or email is a complete contact record.
// Quasi-identifiers (age, geolocation) alone never form a bundle.
var bundleRules = []bundleRule{
	{"name, date of birth and address", [][]string{{"personal.name"}, {"personal.dob"}, {"personal.address"}}, 4.2},
	{"name and government identifier", [][]string{{"personal.name"}, {"personal.gov_id."}}, 3.4},
	{"name and date of birth", [][]string{{"personal.name"}, {"personal.dob"}}, 2.6},
	{"date of birth and address", [][]string{{"personal.dob"}, {"personal.address"}}, 2.2},
	{"name, address and a contact point", [][]string{{"personal.name"}, {"personal.address"}, {"personal.email", "personal.phone"}}, 2.8},
	{"name, email and phone", [][]string{{"personal.name"}, {"personal.email"}, {"personal.phone"}}, 1.8},
	{"date of birth and government identifier", [][]string{{"personal.dob"}, {"personal.gov_id."}}, 3.0},
}

const bundleMinComponent = 0.3 // components below this confidence are ignored

func matchPart(classes map[string]float64, part []string) (float64, string) {
	best, bestClass := 0.0, ""
	for cl, conf := range classes {
		if conf < bundleMinComponent {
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
			conf, cl := matchPart(classes, part)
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
