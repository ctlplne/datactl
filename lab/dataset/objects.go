package dataset

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"path"
	"strings"

	"github.com/ctlplne/datactl/lab/dataset/docfmt"
	"github.com/ctlplne/datactl/lab/dataset/synth"
)

// obj is one object-store object together with what is true about it.
type obj struct {
	key      string
	data     []byte
	owner    string
	tally    Tally
	must     []string
	coverage string
	reason   string
	note     string
	nested   bool
}

var contentTypes = map[string]string{".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
	".odt": "application/vnd.oasis.opendocument.text", ".pdf": "application/pdf", ".csv": "text/csv", ".json": "application/json", ".jsonl": "application/x-ndjson",
	".zip": "application/zip", ".txt": "text/plain; charset=utf-8", ".go": "text/x-go", ".env": "text/plain", ".mbox": "application/mbox", ".eml": "message/rfc822",
	".pem": "application/x-pem-file", ".cfg": "text/plain"}

func contentType(key string) string {
	if ct, ok := contentTypes[strings.ToLower(path.Ext(key))]; ok {
		return ct
	}
	return "application/octet-stream"
}

func text(lines ...string) []byte { return []byte(strings.Join(lines, "\n") + "\n") }

func csvBytes(rows [][]string) []byte {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	if err := w.WriteAll(rows); err != nil {
		panic(err) // writing to a bytes.Buffer cannot fail
	}
	return b.Bytes()
}

func newObj(key, owner string, data []byte, t Tally, must ...string) *obj {
	if t == nil {
		t = Tally{}
	}
	return &obj{key: key, data: data, owner: owner, tally: t, must: must, coverage: CoverageComplete}
}

func payrollSheet(t Tenant, emps []Person, tl Tally, changed int) []byte {
	rows := [][]docfmt.Cell{{docfmt.T("Employee ID"), docfmt.T("Name"), docfmt.T("Work email"), docfmt.T("IBAN"), docfmt.T("Tax ID"), docfmt.T("Salary (cents)"), docfmt.T("Bonus (cents)"), docfmt.T("Period")}}
	for i, e := range emps {
		sal := e.Salary
		if i == changed {
			sal += 150000
		}
		// A row that names a person and gives the tax identifier is an
		// identifying combination, one per row, whatever the columns are called.
		tl.Add("personal.identity_bundle", e.EmpID)
		rows = append(rows, []docfmt.Cell{docfmt.T(tl.Add("employment.employee_id", e.EmpID)), docfmt.T(tl.Add("personal.name", e.Name.Display)), docfmt.T(tl.Add("personal.email", e.Email)),
			docfmt.T(tl.Add("financial.iban", e.IBAN)), docfmt.T(tl.Add(t.NatID, e.NatID)), docfmt.N(tl.Add("employment.compensation", itoa(sal))), docfmt.N(tl.Add("employment.compensation", itoa(e.Bonus))), docfmt.T("2025-09")})
	}
	return docfmt.XLSX("Payroll", rows)
}

func mailMessage(from, to string, fromAddr, toAddr, subject, date string, body []string, tl Tally) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "From: %s <%s>\nTo: %s <%s>\nSubject: %s\nDate: %s\nMessage-ID: <%s@mail.example>\nContent-Type: text/plain; charset=utf-8\n\n",
		tl.Add("personal.name", from), tl.Add("personal.email", fromAddr), tl.Add("personal.name", to), tl.Add("personal.email", toAddr),
		subject, date, strings.ToLower(synth.Slug(subject))+"."+date[5:7])
	sb.WriteString(strings.Join(body, "\n") + "\n")
	return sb.String()
}

// buildObjects creates every object of a tenant for day one.
func buildObjects(seed uint64, t Tenant, emps, custs []Person) []*obj {
	r := synth.New(seed, t.ID+"/objects")
	d := t.Domain
	own := func(team string) string { return team + "@" + d }
	var out []*obj
	add := func(o *obj) *obj { out = append(out, o); return o }

	// Payroll export, the same bytes under a catering name, and a near duplicate.
	pt := Tally{}
	payroll := payrollSheet(t, emps, pt, -1)
	add(newObj("finance/payroll-export-2025-09.xlsx", own("payroll"), payroll, pt, "payment.pan", "personal.dob"))
	ct := Tally{}
	for k, v := range pt {
		ct[k] = v
	}
	add(newObj("events/Q3 catering plan.xlsx", own("payroll"), append([]byte(nil), payroll...), ct, "payment.pan", "personal.dob")).note = "identical bytes to finance/payroll-export-2025-09.xlsx under an innocent name; the content, not the name, decides the class"
	rt := Tally{}
	add(newObj("finance/payroll-export-2025-09-rev2.xlsx", own("payroll"), payrollSheet(t, emps, rt, 7), rt, "payment.pan", "personal.dob")).note = "near duplicate of the first export: exactly one salary cell differs"

	// Public catalogue.
	lines := []string{t.Name + " product catalogue 2025", "Public document. Prices include tax.", ""}
	for i, p := range t.Products {
		lines = append(lines, fmt.Sprintf("%s-%03d  %s  from %d.%02d", t.Prefix, i+1, p, 20+i*7, (i*13)%100), "   A standard item, described in full on our website.")
	}
	add(newObj("public/product-catalogue-2025.pdf", own("merchandising"), docfmt.PDF(lines), nil, append([]string{"personal.name"}, publicMust...)...))

	// Aggregate report with no personal data.
	rep := []string{t.Name + " Q3 2025 sales summary", "Figures are totals by region and category. No customer or employee level data.", ""}
	for _, reg := range []string{"North", "South", "East", "West"} {
		rep = append(rep, fmt.Sprintf("%s region: %d orders, revenue %d.%d million, return rate %d.%d percent.", reg, r.Range(1200, 9000), r.Range(1, 9), r.Range(0, 9), r.Range(1, 6), r.Range(0, 9)))
	}
	add(newObj("reports/q3-sales-summary.docx", own("finance"), docfmt.DOCX(rep), nil, append([]string{"personal.name", "employment.compensation", "business.financial_forecast"}, lookalike...)...))

	// Contracts.
	signer := synth.Intl(r)
	tl := Tally{}
	vendorIBAN := synth.IBAN(r, "NL")
	contract := []string{tl.Add("business.confidential_marking", "CONFIDENTIAL"), tl.Add("legal.contract", "SUPPLY AGREEMENT") + " between " + t.Name + " and " + t.Vendor + ".",
		"1. Term. This agreement runs for thirty-six months from the effective date and renews unless either party gives ninety days notice.",
		"2. Payment. Invoices are settled within forty-five days to account " + tl.Add("financial.iban", vendorIBAN) + ".",
		"3. Confidentiality. Each party keeps the other's pricing and volumes confidential.",
		"Signed for " + t.Vendor + ": " + tl.Add("personal.name", signer.Display) + ", " + tl.Add("personal.email", synth.Email(r, signer, "vendor-"+d)) + "."}
	add(newObj("contracts/supply-agreement-"+t.vendorSlug()+".docx", own("legal"), docfmt.DOCX(contract), tl))
	signer2 := synth.Intl(r)
	tl = Tally{}
	nda := []string{tl.Add("business.confidential_marking", "CONFIDENTIAL"), tl.Add("legal.contract", "MUTUAL NON-DISCLOSURE AGREEMENT") + " between " + t.Name + " and " + t.Vendor + ".",
		"The parties will not disclose confidential information for five years after the last disclosure.",
		"Contact for notices: " + tl.Add("personal.name", signer2.Display) + ", " + tl.Add("personal.email", synth.Email(r, signer2, "vendor-"+d)) + ", " + tl.Add("personal.phone", synth.Phone(r, t.Region, 0)) + "."}
	add(newObj("contracts/nda-"+t.vendorSlug()+".odt", own("legal"), docfmt.ODT(nda), tl))

	// Board memo with a code name, and a nature article using the same word.
	exec := synth.Intl(r)
	tl = Tally{}
	memo := []string{tl.Add("business.confidential_marking", "STRICTLY CONFIDENTIAL - BOARD ONLY"), "Project " + t.Codename + ": proposed acquisition",
		tl.Add("business.merger_acquisition", "The board is asked to approve an offer for the share capital of a regional competitor under the code name Project "+t.Codename+", with signing planned before quarter end."),
		tl.Add("business.financial_forecast", "Unreleased forecast: FY26 revenue of 41 million with operating margin of 11 percent, before synergies."),
		"Prepared by " + tl.Add("personal.name", exec.Display) + "."}
	add(newObj("board/board-memo-2025-q3.docx", own("exec-office"), docfmt.DOCX(memo), tl))
	art := []string{"The " + t.Meaning + " in the high meadow", "",
		"Each July the " + t.Meaning + " comes into flower along the edge of the old pasture. Walkers notice the tall blue spikes first, then the bees that work them from the bottom up.",
		"Gardeners value the " + t.Meaning + " for its late colour, and ecologists note how its seed feeds finches through autumn. Grazing animals leave it alone, so it spreads where the grass is kept short.",
		"A guide to the common meadow flowers is free at every visitor centre."}
	add(newObj("public/blog/"+t.Meaning+"-in-the-high-meadow.txt", own("marketing"), text(art...), nil, "business.merger_acquisition", "business.confidential_marking", "business.financial_forecast"))

	// Unreadable files.
	good := docfmt.XLSX("Benefits", [][]docfmt.Cell{{docfmt.T("Employee"), docfmt.T("Plan")}, {docfmt.T("placeholder"), docfmt.T("standard")}})
	b := add(newObj("hr/benefits-enrolment-2025.xlsx", own("people"), docfmt.Truncate(good, len(good)*6/10), nil))
	b.coverage, b.reason, b.note = CoverageUnsupported, "corrupt: the zip central directory is missing", "content cannot be read; the product must report an unreadable object, never a clean one"
	e := add(newObj("legal/settlement-notes-2025.pdf", own("legal"), docfmt.EncryptedPDF(r.Bytes(400)), nil))
	e.coverage, e.reason, e.note = CoverageEncrypted, "password protected: the PDF has an Encrypt dictionary and an opaque stream", "content cannot be read; the product must report an encrypted object, never a clean one"

	// Source code with a configuration file holding credentials made at run time.
	add(newObj("src/billing/main.go", own("engineering"), text("// Command billing renders invoices. Configuration comes from the environment.", "package main", "", "import (", "\t\"fmt\"", "\t\"os\"", ")", "",
		"func main() {", "\tfmt.Println(\"invoice run for\", os.Getenv(\"APP_ENV\"))", "\tif os.Getenv(\"DATABASE_URL\") == \"\" {", "\t\tos.Exit(1)", "\t}", "}"), Tally{"ip.source_code": 1},
		"credential.generic_secret", "credential.password", "credential.connection_string"))
	tl = Tally{}
	env := []string{"# billing service configuration; every value is generated at run time and works nowhere", "APP_ENV=production", "BUILD_ID=20250311.4",
		"AWS_ACCESS_KEY_ID=" + tl.Add("credential.aws_access_key", synth.AWSAccessKeyID(r)),
		"AWS_SECRET_ACCESS_KEY=" + tl.Add("credential.aws_access_key", synth.AWSSecretKey(r)),
		"DATABASE_URL=" + tl.Add("credential.connection_string", synth.ConnectionString(r, "10.20.0.15")),
		"STRIPE_API_KEY=" + tl.Add("credential.stripe_key", synth.StripeKey(r, true)),
		"GITHUB_TOKEN=" + tl.Add("credential.github_token", synth.GitHubToken(r, "ghp")),
		"SLACK_WEBHOOK_URL=" + tl.Add("credential.slack_token", synth.SlackWebhook(r)),
		"AI_API_KEY=" + tl.Add("credential.ai_api_key", synth.AIKey(r)),
		"SESSION_TOKEN=" + tl.Add("credential.jwt", synth.JWT(r)),
		"ADMIN_PASSWORD=" + tl.Add("credential.password", synth.Password(r, 18))}
	add(newObj("src/billing/config/app.env", own("engineering"), text(env...), tl)).note = "the AWS key pair counts as two values of one class; a product may group them into one finding"
	tl = Tally{}
	add(newObj("src/billing/deploy/service-key.pem", own("engineering"), []byte(tl.Add("credential.private_key", synth.PrivateKeyPEM(r, "RSA PRIVATE"))), tl))
	tl = Tally{}
	add(newObj("src/billing/deploy/gcp-service-account.json", own("engineering"), []byte(tl.Add("credential.gcp_service_account", synth.GCPServiceAccount(r, "proj-"+t.Slug)+"\n")), tl)).note = "a key file that embeds a PEM private key; the PEM is not counted separately"

	// Mail exports.
	a, bp := synth.Intl(r), synth.Intl(r)
	cust := custs[r.Intn(len(custs))]
	for cust.Card == "" {
		cust = custs[r.Intn(len(custs))]
	}
	tl = Tally{}
	var mbox strings.Builder
	mbox.WriteString("From " + a.Latin[:3] + "@mail.example Mon Sep 15 09:00:00 2025\n")
	mbox.WriteString(mailMessage(cust.Name.Display, a.Display, cust.Email, "care@"+d, "Payment problem", "Mon, 15 Sep 2025 09:00:00 +0000",
		[]string{"Hello,", "my payment failed. Card " + tl.Add("payment.pan", cust.Card) + ", expiry " + tl.Add("payment.expiry", cust.Expiry) + ", security code " + tl.Add("payment.cvv", "417") + ".", "Please try again.", "Regards,"}, tl))
	mbox.WriteString("\nFrom " + a.Latin[:3] + "@mail.example Tue Sep 16 10:30:00 2025\n")
	mbox.WriteString(mailMessage(a.Display, bp.Display, "care@"+d, "ops@"+d, "Delivery slot", "Tue, 16 Sep 2025 10:30:00 +0000",
		[]string{"The carrier can deliver on Thursday between 9 and 12.", "Please confirm."}, tl))
	add(newObj("mail/support-mailbox-2025-09.mbox", own("customer-care"), []byte(mbox.String()), tl))
	tl = Tally{}
	c2 := custs[r.Intn(len(custs))]
	eml := mailMessage(c2.Name.Display, a.Display, c2.Email, "care@"+d, "Refund request", "Wed, 17 Sep 2025 14:05:00 +0000",
		[]string{"Please refund order " + t.Prefix + "-2025-100412.", "I was born on " + tl.Add("personal.dob", isoDate(c2.DOB)) + " if you need to verify me, and live at " + tl.Add("personal.address", c2.addressLine(t)) + "."}, tl)
	add(newObj("mail/export/2025-09-17-refund-request.eml", own("customer-care"), []byte(eml), tl))

	// Nested archive: outer zip -> inner zip -> text with personal data.
	tl = Tally{}
	c3 := custs[3]
	for c3.Card == "" {
		c3 = custs[r.Intn(len(custs))]
	}
	notes := text("Call notes, week 41.", tl.Add("personal.name", c3.Name.Display)+" paid with card "+tl.Add("payment.pan", c3.Card)+".", "Contact: "+tl.Add("personal.email", c3.Email)+".")
	inner := docfmt.Zip(docfmt.Entry{Name: "notes/customer-call-notes.txt", Data: notes})
	outer := docfmt.Zip(docfmt.Entry{Name: "README.txt", Data: text("Support dump, archived.")}, docfmt.Entry{Name: "2024/q4-support-dump.zip", Data: inner})
	add(newObj("archive/nested-backup.zip", own("customer-care"), outer, tl)).nested = true

	// JSON and CSV exports.
	tl = Tally{}
	rows := [][]string{{"name", "email", "phone", "date_of_birth", "national_id"}}
	for _, p := range custs[:30] {
		nat := ""
		if p.NatID != "" {
			nat = tl.Add(t.NatID, p.NatID)
		}
		rows = append(rows, []string{tl.Add("personal.name", p.Name.Display), tl.Add("personal.email", p.Email), tl.Add("personal.phone", p.Phone), tl.Add("personal.dob", isoDate(p.DOB)), nat})
	}
	add(newObj("exports/customers-2025-09.csv", own("data-platform"), csvBytes(rows), tl))
	tl = Tally{}
	type ticket struct {
		ID       string `json:"ticket_id"`
		Customer any    `json:"customer"`
		Subject  string `json:"subject"`
	}
	var tickets []ticket
	for i, p := range custs[30:50] {
		tickets = append(tickets, ticket{fmt.Sprintf("T-%05d", 4000+i), map[string]string{"name": tl.Add("personal.name", p.Name.Display), "email": tl.Add("personal.email", p.Email), "phone": tl.Add("personal.phone", p.Phone)}, "Where is my order?"})
	}
	js, _ := json.MarshalIndent(tickets, "", "  ")
	add(newObj("exports/support-tickets.json", own("customer-care"), append(js, '\n'), tl))
	inv := [][]string{{"sku", "bin", "on_hand", "build"}}
	for i := 0; i < 40; i++ {
		inv = append(inv, []string{fmt.Sprintf("%s-%03d-%s", t.Prefix, i%12+1, r.Digits(4)), fmt.Sprintf("B%02d-%d", r.Range(1, 40), r.Range(1, 9)), itoa(r.Range(0, 400)), "2025" + r.Digits(4) + "." + itoa(r.Range(1, 99))})
	}
	add(newObj("exports/inventory.csv", own("operations"), csvBytes(inv), nil, lookalike...))

	// Network detail with overlapping private addresses.
	tl = Tally{}
	hosts := [][]string{{"host", "address", "role"}}
	for i, role := range []string{"app", "db", "cache", "queue", "batch", "gateway"} {
		hosts = append(hosts, []string{tl.Add("network.internal_host", fmt.Sprintf("%s%02d.corp.%s.example", role, i+1, t.Slug)), tl.Add("network.private_ip", fmt.Sprintf("10.20.0.%d", 10+i*5)), role})
	}
	add(newObj("infra/network-inventory.csv", own("engineering"), csvBytes(hosts), tl))
	tl = Tally{}
	cfg := []string{"hostname core-sw01", "interface Vlan10", " description servers", " ip address " + tl.Add("network.private_ip", "10.20.10.1") + " 255.255.255.0", "interface Vlan20",
		" ip address " + tl.Add("network.private_ip", "10.20.20.1") + " 255.255.255.0", "ip route 0.0.0.0 0.0.0.0 " + synth.PublicIP(r), "snmp-server community private RO"}
	add(newObj("infra/core-sw01.cfg", own("engineering"), text(cfg...), tl)).note = "network.device_config applies to the whole file; its count of 1 is stated here as a document level class"
	out[len(out)-1].tally["network.device_config"] = 1

	// Unusual names.
	tl = Tally{}
	de := []string{"Übersicht Gehälter 2025", ""}
	for _, e2 := range emps[:5] {
		de = append(de, fmt.Sprintf("%s: Gehalt %s EUR", tl.Add("personal.name", e2.Name.Display), tl.Add("employment.compensation", fmt.Sprintf("%d.%03d", e2.Salary/100000, e2.Salary/100%1000))))
	}
	add(newObj("misc/Übersicht Gehälter – größe 2025.txt", own("people"), text(de...), tl))
	jp := synth.NameIn(r, "ja")
	tl = Tally{}
	add(newObj("misc/日本語のメモ/顧客リスト.txt", own("customer-care"), text("顧客リスト", tl.Add("personal.name", jp.Display)+" "+tl.Add("personal.email", synth.Slug(jp.Latin)+"@jp-"+d)), tl))
	add(newObj("misc/file with   multiple   spaces .txt", own("operations"), text("Plain note about the loading dock rota."), nil, lookalike...))
	long := strings.Repeat("long-segment-", 14) + "end"
	add(newObj("misc/very-long-name-"+long+".txt", own("operations"), text("A file whose name is close to the length limit of 255 bytes."), nil, lookalike...))
	add(newObj("misc/emoji-📦-shipment-notes.txt", own("operations"), text("Pallets arrive 📦 on Monday."), nil, lookalike...))
	add(newObj("misc/config copy (1).txt", own("operations"), text("copy of an old settings note, nothing in it"), nil, lookalike...))
	return out
}
