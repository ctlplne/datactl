// Test split: tables. Do not read; see test_packs.go.

package documents

func init() {
	const split = "test"
	eu := []string{"en-GB", "de", "fr", "es", "nl", "sv", "pl", "it", "pt"}
	world := []string{"en-US", "en-GB", "en-IN", "de", "fr", "es", "pt", "it", "nl", "pl", "sv", "ja", "zh", "hi", "ar"}
	flat := []string{"csv", "tsv", "xlsx", "ods", "json", "xml"}
	reg(tabSpec(split, tab{ID: "payroll_run", Dept: "hr", Slug: "salary-batch", Tier: "restricted", N: 12, Langs: eu, Formats: []string{"csv", "xlsx", "ods", "json", "xml", "tsv"},
		Cols:  []string{"Employee=person", "Pers.-ID=empid", "Annual pay=salary", "Extra=bonus?40", "Account=iban", "Tax no.=gid?8", "Dept=w:Sales|Finance|Ops|R&D|Legal", "Comment=t:Court order, deduct monthly (case §ref§)^Joined §date§; welcome pack to §email§^Ask §person#2§ before changing the account^"},
		Heads: map[string][]string{"de": {"Beschäftigte/r", "Pers.-Nr.", "Jahresgehalt", "Sonderzahlung", "Bankverbindung", "Steuernummer", "Abteilung", "Hinweis"}, "es": {"Empleado", "N.º", "Salario anual", "Extra", "Cuenta", "NIF", "Departamento", "Observaciones"}},
		Pre:   []string{"Salary batch for §org§ - created §date§", "FOR PAYROLL STAFF ONLY"}, Sheets: 2}))
	reg(tabSpec(split, tab{ID: "org_chart", Dept: "hr", Slug: "who-is-who", Tier: "internal", N: 9, Langs: world, Formats: []string{"xlsx", "csv", "json", "ods"},
		Cols: []string{"Full name=person", "Role=w:CEO|CFO|Controller|Buyer|Developer|Recruiter|Receptionist", "Line manager=person#2?20", "Mail=email", "Desk phone=phone?30", "ID=empid"}, Rows: [2]int{10, 30}}))
	reg(tabSpec(split, tab{ID: "bank_statement", Dept: "finance", Slug: "account-movements", Tier: "confidential", N: 11, Langs: eu, Formats: []string{"csv", "xlsx", "ods", "html", "json"},
		Pre:  []string{"Movements for account §iban§ held by §person§ (BIC §bic§)"},
		Cols: []string{"Value date=d", "Narrative=t:SEPA credit from §person§^POS purchase, ref §ref§^Subscription renewal §uuid§^Rent for flat^Refund of order §order§^Salary §org§", "Sign=w:+|-", "Amt=txn", "Running=amt:50-80000"}, Rows: [2]int{15, 45}}))
	reg(tabSpec(split, tab{ID: "expense_report", Dept: "finance", Slug: "claims-sheet", Tier: "confidential", N: 10, Langs: world, Formats: []string{"xlsx", "ods", "csv"},
		Cols: []string{"Claimant=person", "Spent on=d", "Type=w:Flight|Train|Meal|Lodging|Phone|Parking", "Value=amt:5-1200", "Corporate card=pan?65", "Why=t:Visit to §person#2§ at §addr§^Team lunch^Call §phone§ for the receipt^"}, Sheets: 2}))
	reg(tabSpec(split, tab{ID: "vendor_payment_file", Dept: "finance", Slug: "supplier-run", Tier: "confidential", N: 10, Langs: eu, Formats: []string{"csv", "xml"},
		Cols: []string{"Payee=t:§org#2§^§person§^Freelance §person§", "Dest IBAN=iban", "Bank=bic", "Pay=amt:100-60000", "Memo=ref"}, Rows: [2]int{8, 30}}))
	reg(tabSpec(split, tab{ID: "card_data_export", Dept: "finance", Slug: "pan-dump", Tier: "restricted", N: 9, Langs: []string{"en-US", "en-GB", "de", "fr", "es"}, Formats: []string{"csv", "tsv", "json", "sql"},
		Cols: []string{"Name on card=person", "PAN=pan", "Valid thru=expiry", "Sec code=cvv?55", "Bill-to=addr", "Mag stripe=track2?92"}, Rows: [2]int{6, 25}}))
	reg(tabSpec(split, tab{ID: "crm_export", Dept: "sales", Slug: "leads", Tier: "confidential", N: 12, Langs: world, Formats: []string{"csv", "xlsx", "json", "tsv", "ods"},
		Cols: []string{"Lead=person", "Work mail=email", "Phone=phone?20", "Account=w:Hollow Bay Ltd|Marren Fresh|Telverton Clinic|Dunmarrow Steel", "Status=w:new|working|stalled|closed", "Remarks=t:Husband is §person#2§, call after six.^Sent brochure to §addr§^Their DOB is §dob§ per the form^Number changed to §phone§^Prefers Portuguese^"}, Rows: [2]int{15, 50}}))
	reg(tabSpec(split, tab{ID: "support_ticket_export", Dept: "support", Slug: "helpdesk", Tier: "confidential", N: 10, Langs: world, Formats: []string{"json", "csv", "ndjson", "xml"},
		Cols: []string{"id=ref", "from=email", "title=t:Password reset not arriving^Double charge^Where is my parcel §ups§^Update billing address^Cancel subscription", "text=t:Hi, I'm §person§ and the card on file (§pan§) expired.^Deliver to §addr§ please.^My order §order§ is missing, phone §phone§.^Username §user§ is locked.", "owner=person", "state=w:new|open|hold|closed"}, Rows: [2]int{10, 35}}))
	reg(tabSpec(split, tab{ID: "insurance_claims", Dept: "health", Slug: "reimbursements", Tier: "restricted", N: 10, Langs: []string{"en-US", "en-GB", "de", "fr", "es", "it", "nl"}, Formats: []string{"csv", "xlsx", "json", "xml"},
		Cols: []string{"Case=ref", "Policy member=memberid", "Insured=person", "Born=dob", "ICD=icd", "Claimed=amt:30-12000", "Doctor NPI=npi?25", "Comment=t:Second opinion requested by §person#2§^^Resubmitted on §date§"}, Rows: [2]int{10, 30}}))
	reg(tabSpec(split, tab{ID: "patient_register", Dept: "health", Slug: "admissions", Tier: "restricted", N: 9, Langs: world, Formats: []string{"csv", "xlsx", "tsv", "ods"},
		Cols: []string{"Identity=bundle", "Chart no=mrn", "Unit=w:ED|Cardio|Ortho|Peds|Psych", "In=d", "Reason=t:^Chronic kidney disease, dialysis three times a week^Pregnancy, 32 weeks, routine scan^Schizophrenia, medication review^Hip replacement, day 2"}, Rows: [2]int{8, 25}}))
	reg(tabSpec(split, tab{ID: "student_records", Dept: "education", Slug: "pupils", Tier: "confidential", N: 10, Langs: world, Formats: []string{"csv", "xlsx", "ods", "json"},
		Cols: []string{"Pupil=person", "Date of birth=dob", "Form=w:7A|7B|8A|9C|10B", "Parent=person#2", "Parent mobile=phone", "GPA=amt:1-4"}, Rows: [2]int{12, 40}}))
	reg(tabSpec(split, tab{ID: "shipment_manifest", Dept: "logistics", Slug: "load-list", Tier: "internal", N: 10, Langs: eu, Formats: []string{"csv", "xlsx", "tsv", "json"},
		Cols: []string{"Carrier ref=ups", "Customer order=order", "Post ID=s10?40", "Deliver to=person", "Street=addr", "Kg=amt:1-250", "GTIN=ean"}, Rows: [2]int{10, 40}}))
	reg(tabSpec(split, tab{ID: "survey_summary", Dept: "marketing", Slug: "panel-results", Tier: "internal", N: 9, Langs: world, Formats: []string{"csv", "xlsx", "html", "json"},
		Cols: []string{"Group=w:Urban|Rural|Suburban|Remote|Hybrid", "n=n:30-1200", "Mean pay=avgsalary", "Happy (pct)=pct", "Wave=build"}, Rows: [2]int{6, 14}}))
	reg(tabSpec(split, tab{ID: "product_catalog", Dept: "marketing", Slug: "price-list", Tier: "public", N: 10, Langs: world, Formats: []string{"csv", "xlsx", "json", "xml", "html"},
		Cols: []string{"Item code=sku", "Title=prodperson", "Barcode=ean", "Book ISBN=isbn?80", "Net=amt:4-700", "On hand=n:0-300"}, Rows: [2]int{12, 40}}))
	reg(tabSpec(split, tab{ID: "web_access_log_csv", Dept: "eng", Slug: "requests", Tier: "internal", N: 10, Langs: world, Formats: []string{"csv", "tsv", "ndjson"},
		Cols: []string{"when=d", "remote_addr=ip", "login=user?50", "uri=w:/home|/basket|/signin|/profile|/api/v2/search", "code=w:200|204|301|403|502", "trace=uuid"}, Rows: [2]int{20, 60}}))
	reg(tabSpec(split, tab{ID: "device_inventory", Dept: "eng", Slug: "cmdb", Tier: "internal", N: 9, Langs: world, Formats: []string{"csv", "xlsx", "json", "yaml"},
		Cols: []string{"FQDN=host", "Address=privip", "Hardware address=mac", "Custodian=person?25", "Asset tag=sku", "Image=ver"}, Rows: [2]int{10, 40}}))
	reg(tabSpec(split, tab{ID: "tax_id_list", Dept: "finance", Slug: "withholding", Tier: "restricted", N: 12, Langs: world, Formats: []string{"csv", "xlsx", "tsv", "sql", "yaml"},
		Cols: []string{"Payee=person", "Tax identifier=gid", "Residence=addr", "Born=dob"}, Rows: [2]int{8, 30}}))
	reg(tabSpec(split, tab{ID: "contractor_register", Dept: "hr", Slug: "freelancers", Tier: "restricted", N: 9, Langs: []string{"en-GB", "en-IN", "pt", "de", "fr", "es", "ja", "zh"}, Formats: flat,
		Cols: []string{"Contractor=person", "Day rate=salary", "Fiscal no.=gid", "Travel doc=passport?50", "E-mail=email", "Tel=phone"}, Rows: [2]int{6, 24}}))
	reg(tabSpec(split, tab{ID: "wide_hr_export", Dept: "hr", Slug: "people-dump", Tier: "restricted", N: 9, Langs: world, Formats: []string{"csv", "xlsx", "json"},
		Cols: []string{"k0=seq", "v1=person", "v2=empid", "v3=w:A|B|C", "v4=d", "v5=salary", "v6=bonus?60", "v7=addr", "v8=phone?25", "v9=email", "v10=dob", "v11=gid", "v12=iban?40", "v13=w:1|2|3", "v14=n:1-99", "v15=amt:1-90", "v16=ref", "v17=t:^^Medical leave since §date§^Escalated by §person#2§", "v18=blank", "v19=w:T|F"}, Rows: [2]int{8, 22}}))
	reg(tabSpec(split, tab{ID: "biometric_enrolment", Dept: "hr", Slug: "access-templates", Tier: "restricted", N: 8, Langs: []string{"en-GB", "de", "fr", "ja", "zh", "es"}, Formats: []string{"csv", "json", "xlsx"},
		Cols: []string{"Holder=person", "Badge=empid", "Template blob=bio", "Date=d"}, Rows: [2]int{6, 20}}))
	reg(tabSpec(split, tab{ID: "courier_location_trail", Dept: "logistics", Slug: "vehicle-track", Tier: "confidential", N: 8, Langs: []string{"en-GB", "de", "fr", "nl", "pl", "sv"}, Formats: []string{"csv", "json", "ndjson", "xml"},
		Cols: []string{"Courier=person", "Stamp=d", "Fix=geo", "km/h=n:0-120", "Van=sku"}, Rows: [2]int{15, 50}}))
	reg(tabSpec(split, tab{ID: "international_id_register", Dept: "identity", Slug: "id-collection", Tier: "restricted", N: 9, Langs: []string{"en-US", "en-GB", "en-IN"}, Formats: []string{"csv", "xlsx", "json", "tsv"},
		Cols: []string{"Customer=person", "US tax (individual)=itin?35", "US tax (company)=ein?45", "Australian tax file=tfn?25", "Australian health card=aumed?25", "Canadian insurance no.=sin?25", "Singapore ID=nric?25", "Mexican population ID=curp?35", "South African ID=zaid?35", "Korean resident no.=rrn?35", "Swiss pension no.=ahv?35", "Prescriber registration=dea?55", "Crypto address=wallet?45"}, Rows: [2]int{6, 20}}))
}
