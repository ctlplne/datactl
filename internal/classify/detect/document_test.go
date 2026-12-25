package detect

import (
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/classify"
)

const privilegedMail = `PRIVILEGED AND CONFIDENTIAL - ATTORNEY-CLIENT COMMUNICATION

Dear Sam,

Following our call with outside counsel, here is our legal advice on the pending lawsuit. This email is
attorney work product prepared in anticipation of litigation, so please do not forward it. The settlement
position and the deposition schedule are summarised below.`

const contractText = `MASTER SERVICES AGREEMENT

This Agreement is entered into as of the Effective Date by and between the parties. WHEREAS the Supplier
provides services, and WHEREAS the Customer wishes to receive them, the parties hereinafter agree as follows.
This Agreement shall be governed by the laws of the State of New York. The Supplier shall indemnify the
Customer. Force majeure events suspend obligations. This is the entire agreement between the parties and
its severability clause applies. IN WITNESS WHEREOF the parties have signed. Termination requires notice.`

const forecastText = `Preliminary results, unaudited. Internal forecast for Q3: revenue guidance of $41.2 million, EBITDA of
$9.8 million and net income of $4.1 million, ahead of the earnings release. Do not share before the announcement;
the full-year outlook and budget remain under embargo.`

const dealText = `Project Falcon: the board approved a letter of intent for the acquisition of the target company. The
term sheet sets the purchase price at 12x EBITDA. Due diligence in the data room starts Monday; synergies and the
earn-out remain open before the definitive agreement and regulatory approval.`

const ciscoConfig = `hostname core-sw1
enable secret 5 placeholder
interface GigabitEthernet0/1
 switchport mode trunk
 spanning-tree portfast
!
access-list 101 permit ip any any
ip route 0.0.0.0 0.0.0.0 10.0.0.1
router ospf 1
line vty 0 4
snmp-server community public RO
ntp server 10.0.0.5`

const goCode = `package main

import "fmt"

func main() {
	for i := 0; i < 3; i++ {
		if i%2 == 0 {
			fmt.Println(i)
		}
	}
	x := compute(3)
	return
}
`

const exportText = `This document contains technical data controlled under ITAR (USML Category XI). Export license required;
ECCN 3A001 items and EAR99 parts are listed in the annex. Do not release to any foreign person.`

const researchText = `Abstract: unpublished results of the synthesis experiment. The hypothesis and methodology are described,
with patent pending claims on the formula. Trial results and the lab notebook are proprietary; this manuscript
is a trade secret of the laboratory and the prior art search is attached.`

func TestDocumentClasses(t *testing.T) {
	runPos(t, []posCase{
		{"privileged", classify.Input{Text: privilegedMail}, "legal.privileged", 0.7, ""},
		{"contract", classify.Input{Text: contractText}, "legal.contract", 0.7, ""},
		{"forecast", classify.Input{Text: forecastText}, "business.financial_forecast", 0.7, ""},
		{"deal", classify.Input{Text: dealText}, "business.merger_acquisition", 0.7, ""},
		{"network config", classify.Input{Text: ciscoConfig}, "network.device_config", 0.7, ""},
		{"source code text", classify.Input{Text: goCode}, "ip.source_code", 0.6, ""},
		{"source code kind", classify.Input{Text: goCode, Kind: "code"}, "ip.source_code", 0.7, ""},
		{"export controlled", classify.Input{Text: exportText}, "ip.export_controlled", 0.7, ""},
		{"research", classify.Input{Text: researchText}, "ip.research", 0.6, ""},
		{"confidential marking header", classify.Input{Text: "CONFIDENTIAL\n\nQuarterly planning notes for the team."}, "business.confidential_marking", 0.7, ""},
		{"confidential marking footer", classify.Input{Text: "Planning notes for the team.\nInternal Use Only"}, "business.confidential_marking", 0.6, ""},
		{"confidential marking de", classify.Input{Text: "STRENG VERTRAULICH\nProtokoll der Sitzung"}, "business.confidential_marking", 0.7, ""},
		{"performance review", classify.Input{Text: "Annual performance review for J. Doe: rating below expectations; a performance improvement plan and written warning were issued."}, "employment.performance", 0.5, ""},
		{"compensation text", classify.Input{Text: "Her annual salary is $85,000 plus a bonus."}, "employment.compensation", 0.5, ""},
		{"compensation field", classify.Input{Field: "base_salary", Text: "72,500"}, "employment.compensation", 0.7, ""},
		{"employee id", classify.Input{Field: "employee_id", Text: "E-104233"}, "employment.employee_id", 0.5, ""},
		{"mrn", classify.Input{Text: "MRN: 00123456 admitted today"}, "health.mrn", 0.5, ""},
		{"member id", classify.Input{Text: "Member ID: XYZ123456789"}, "health.member_id", 0.5, ""},
		{"icd10", classify.Input{Text: "Diagnosis: E11.9 recorded at discharge"}, "health.icd10", 0.5, ""},
		{"icd10 field", classify.Input{Field: "icd10_code", Text: "J45.909"}, "health.icd10", 0.7, ""},
		{"condition text", classify.Input{Text: "The patient was diagnosed with hypertension and prescribed lisinopril."}, "health.condition", 0.5, ""},
		{"condition field", classify.Input{Field: "medical_condition", Text: "Type 2 diabetes"}, "health.condition", 0.7, ""},
		{"drivers licence", classify.Input{Text: "Driver's license number: D1234567"}, "personal.gov_id.us_drivers_license", 0.5, ""},
		{"passport label", classify.Input{Text: "Passport no. X12345678"}, "personal.gov_id.passport", 0.5, ""},
	})
	runNeg(t, []negCase{
		{"short prose is not a contract", classify.Input{Text: "The parties agreed to meet on Monday for lunch."}, "legal.contract"},
		{"news is not a deal", classify.Input{Text: "The weather forecast says rain on Monday and sun later in the week for the whole region."}, "business.merger_acquisition"},
		{"prose is not code", classify.Input{Text: "If you want to know what happened, return to the place where we met, and then for a while just wait."}, "ip.source_code"},
		{"confidential in a sentence", classify.Input{Text: strings.Repeat("The team agreed that the meeting notes were not secret at all and could be shared widely. ", 12) + "Everything here is confidential only in the sense of manners." + strings.Repeat(" More ordinary text follows in this paragraph about lunch plans for everyone. ", 12)}, "business.confidential_marking"},
		{"not confidential line", classify.Input{Text: "This document is not confidential.\nPlease share."}, "business.confidential_marking"},
		{"config is not network config", classify.Input{Text: "host=localhost\nport=8080\nmode=debug\ntimeout=30\n"}, "network.device_config"},
	})
}

func TestBundleEvidence(t *testing.T) {
	cases := []struct {
		name    string
		classes map[string]float64
		min     float64
		max     float64
	}{
		{"name dob postcode", map[string]float64{"personal.name": 0.9, "personal.dob": 0.9, "personal.address": 0.8}, 0.9, 1},
		{"name dob", map[string]float64{"personal.name": 0.9, "personal.dob": 0.9}, 0.8, 0.97},
		{"name and weak dob", map[string]float64{"personal.name": 0.9, "personal.dob": 0.35}, 0.2, 0.7},
		{"name gov id", map[string]float64{"personal.name": 0.8, "personal.gov_id.us_ssn": 0.9}, 0.8, 1},
		{"weak name and weak identifier", map[string]float64{"personal.name": 0.4, "personal.gov_id.ch_ahv": 0.4}, 0, 0},
		{"sure name and weak identifier", map[string]float64{"personal.name": 0.9, "personal.gov_id.ch_ahv": 0.4}, 0, 0},
		{"name only", map[string]float64{"personal.name": 0.9}, 0, 0},
		{"address only", map[string]float64{"personal.address": 0.9, "personal.age": 0.9}, 0, 0},
		{"below component floor", map[string]float64{"personal.name": 0.1, "personal.dob": 0.1}, 0, 0},
	}
	for _, c := range cases {
		p, sig := BundleEvidence(c.classes)
		if p < c.min || p > c.max {
			t.Errorf("%s: confidence %.2f outside [%.2f, %.2f]", c.name, p, c.min, c.max)
		}
		if (p > 0) != (len(sig) > 0) {
			t.Errorf("%s: signals and confidence disagree", c.name)
		}
	}
	// Deterministic for map iteration order.
	in := map[string]float64{"personal.name": 0.9, "personal.dob": 0.9, "personal.address": 0.8, "personal.email": 0.9, "personal.phone": 0.9}
	p1, s1 := BundleEvidence(in)
	for i := 0; i < 20; i++ {
		p2, s2 := BundleEvidence(in)
		if p1 != p2 || len(s1) != len(s2) {
			t.Fatal("BundleEvidence is not deterministic")
		}
		for j := range s1 {
			if s1[j] != s2[j] {
				t.Fatal("BundleEvidence signals differ between calls")
			}
		}
	}
}
