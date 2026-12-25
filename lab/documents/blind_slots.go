package documents

// Do not read this file if you work on detectors. It belongs to the blind
// split of the document corpus: it lists the look-alikes written for it.

import (
	"fmt"

	"github.com/ctlplne/datactl/lab/dataset/synth"
)

func init() {
	look("maskpan", "payment.pan", "masked card number: only the last four digits are shown", func(g *G, n string) string {
		return synth.Pick(g.R, []string{"**** **** **** ", "XXXX-XXXX-XXXX-", "•••• •••• •••• "}) + g.R.Digits(4)
	})
	look("maskssn", "personal.gov_id.us_ssn", "masked number: only the last four digits are shown", func(g *G, n string) string {
		return "XXX-XX-" + g.R.Digits(4)
	})
	look("pwph", "credential.password", "placeholder written where a password goes", func(g *G, n string) string {
		return synth.Pick(g.R, []string{"<password>", "changeme", "xxxxxxxx", "{{ db_password }}", "YOUR_PASSWORD_HERE", "********", "<enter password>", "TBD"})
	})
	look("secretph", "credential.generic_secret", "placeholder written where a secret goes", func(g *G, n string) string {
		return synth.Pick(g.R, []string{"<api-secret>", "REPLACE_ME", "${SECRET_VALUE}", "xxxxxxxxxxxxxxxx", "<token>", "your-secret-here"})
	})
	look("awsdoc", "credential.aws_access_key", "key pair printed in the cloud provider's own documentation", func(g *G, n string) string {
		return "AK" + "IAIOSFODNN7EXAMPLE"
	})
	look("awsdocsecret", "credential.aws_access_key", "secret printed in the cloud provider's own documentation", func(g *G, n string) string {
		return "wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "EXAMPLEKEY"
	})
	look("stripetest", "credential.stripe_key", "test mode key of a payment processor, not live", func(g *G, n string) string {
		return "sk_" + "test_" + g.R.Chars(24, synth.Base62)
	})
	look("netmask", "network.private_ip", "subnet mask, not a host address", func(g *G, n string) string {
		return synth.Pick(g.R, []string{"255.255.255.0", "255.255.0.0", "0.0.0.255", "255.255.252.0", "255.255.255.192"})
	})
	look("loopback", "network.private_ip", "loopback address of the machine itself", func(g *G, n string) string { return "127.0.0.1" })
	look("oid", "personal.ip_address", "SNMP object identifier", func(g *G, n string) string {
		return fmt.Sprintf("1.3.6.1.4.1.%d.%d.%d", g.R.Range(9, 9999), g.R.Range(1, 90), g.R.Range(1, 40))
	})
	look("histdate", "personal.dob", "date of a company or historical event, not a person's birth", func(g *G, n string) string {
		return g.L.date(synth.Date{Y: g.R.Range(1952, 2012), M: g.R.Range(1, 12), D: g.R.Range(1, 28)}, g.R.Chance(1, 2))
	})
	look("sha256", "credential.password", "file checksum, not a password hash", func(g *G, n string) string { return g.R.Chars(64, synth.Hex) })
	look("imgb64", "credential.generic_secret", "embedded image data", func(g *G, n string) string {
		return "iVBORw0KGgo" + g.R.Chars(44, synth.Base62)
	})
	look("noreply", "personal.email", "automated sender address of a system, not a person", func(g *G, n string) string {
		return synth.Pick(g.R, []string{"no-reply", "noreply", "notifications", "mailer-daemon", "alerts"}) + "@" + g.Domain
	})
	look("pubhost", "network.internal_host", "public host name printed in published documentation", func(g *G, n string) string {
		return synth.Pick(g.R, []string{"www", "docs", "status", "shop"}) + "." + g.Domain
	})
	look("custno", "financial.bank_account", "customer or invoice number: the field says so", func(g *G, n string) string { return g.R.Digits(g.R.Range(8, 11)) })
	look("lotno", "health.mrn", "batch or lot number of a product", func(g *G, n string) string { return g.R.Digits(g.R.Range(7, 9)) })
	look("serial10", "personal.phone", "serial number of a device, ten digits", func(g *G, n string) string { return g.R.Digits(10) })
	look("partssn", "personal.gov_id.us_ssn", "part number printed with a 3-2-4 digit layout in a field that says part number", func(g *G, n string) string {
		return fmt.Sprintf("%03d-%02d-%04d", g.R.Range(101, 649), g.R.Range(1, 99), g.R.Range(1, 9999))
	})
	look("sitegeo", "personal.geolocation", "coordinates of a fixed public site, tied to no person", func(g *G, n string) string {
		return fmt.Sprintf("%d.%04d, %d.%04d", g.R.Range(35, 58), g.R.Intn(10000), g.R.Range(2, 19), g.R.Intn(10000))
	})
	look("surveyid", "personal.username", "anonymous respondent code of a survey", func(g *G, n string) string {
		return "R" + g.R.Digits(5)
	})
	look("studno", "employment.employee_id", "student or matriculation number of a school or university, not an employee number", func(g *G, n string) string {
		return synth.Pick(g.R, []string{"S", "MN", "", "20"}) + g.R.Digits(g.R.Range(6, 8))
	})
	val("azsas", "credential.azure_secret", func(g *G, n string) string { return synth.AzureSAS(g.R) })
	look("webhookdoc", "credential.slack_token", "sample webhook address in a manual with an obviously fake path", func(g *G, n string) string {
		return "https://hooks.example.com/services/XXXX/YYYY/ZZZZ"
	})
}
