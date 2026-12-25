package documents

// Tabular documents of the dev split.
func init() {
	const split = "dev"
	eu := []string{"en-GB", "de", "fr", "es", "nl", "sv", "pl", "it", "pt"}
	world := []string{"en-US", "en-GB", "en-IN", "de", "fr", "es", "pt", "it", "nl", "pl", "sv", "ja", "zh", "hi", "ar"}
	flat := []string{"csv", "tsv", "xlsx", "ods", "json", "xml"}
	reg(tabSpec(split, tab{ID: "payroll_run", Dept: "hr", Slug: "payroll-run", Tier: "restricted", N: 12, Langs: eu, Formats: []string{"csv", "xlsx", "ods", "json", "xml", "tsv"},
		Cols:  []string{"Name=person", "Employee ID=empid", "Gross=salary", "Bonus=bonus?35", "IBAN=iban", "Tax ID=gid?6", "Cost centre=w:4100|4200|5100|6200", "Remark=t:Garnishment for §person#2§ in force^Advance paid on §date§^New starter, contract sent to §email§^"},
		Heads: map[string][]string{"de": {"Name", "Personalnr.", "Brutto", "Prämie", "IBAN", "Steuer-ID", "Kostenstelle", "Bemerkung"}, "fr": {"Nom", "Matricule", "Brut", "Prime", "IBAN", "NIR", "Centre de coût", "Remarque"}},
		Pre:   []string{"Payroll run - §org§", "Printed §date§ - strictly confidential"}, Sheets: 2}))
	reg(tabSpec(split, tab{ID: "org_chart", Dept: "hr", Slug: "org-chart", Tier: "internal", N: 9, Langs: world, Formats: []string{"xlsx", "csv", "json", "ods"},
		Cols: []string{"Name=person", "Title=w:Director|Head of Sales|Team lead|Engineer|Analyst|Office manager", "Reports to=person#2?15", "Email=email", "Phone=phone?25", "Staff no=empid"}, Rows: [2]int{10, 30}}))
	reg(tabSpec(split, tab{ID: "bank_statement", Dept: "finance", Slug: "statement", Tier: "confidential", N: 11, Langs: eu, Formats: []string{"csv", "xlsx", "ods", "html", "json"},
		Pre:  []string{"Account statement - holder §person§ - IBAN §iban§ - BIC §bic§"},
		Cols: []string{"Booking date=d", "Details=t:Transfer from §person§ ref §ref§^Card payment order §order§^Standing order rent^Salary §org§^Refund §order§^Direct debit mandate §uuid§", "Debit/Credit=w:D|C", "Amount=txn", "Balance=amt:200-90000"}, Rows: [2]int{15, 45}}))
	reg(tabSpec(split, tab{ID: "expense_report", Dept: "finance", Slug: "expenses", Tier: "confidential", N: 10, Langs: world, Formats: []string{"xlsx", "ods", "csv"},
		Cols: []string{"Employee=person", "Date=d", "Category=w:Travel|Meals|Hotel|Taxi|Software|Training", "Amount=amt:8-900", "Paid with=pan?72", "Comment=t:Client dinner with §person#2§^Taxi to airport^Conference fee, receipt §ref§^Book for §person#2§, phone §phone§^"}, Sheets: 2}))
	reg(tabSpec(split, tab{ID: "vendor_payment_file", Dept: "finance", Slug: "payments", Tier: "confidential", N: 10, Langs: eu, Formats: []string{"csv", "xml", "txt"}[:2],
		Cols: []string{"Beneficiary=t:§org#2§^§person§^Landlord §person§", "IBAN=iban", "BIC=bic", "Amount=amt:200-40000", "Reference=ref"}, Rows: [2]int{8, 30}}))
	reg(tabSpec(split, tab{ID: "card_data_export", Dept: "finance", Slug: "cards", Tier: "restricted", N: 9, Langs: []string{"en-US", "en-GB", "de", "fr", "es"}, Formats: []string{"csv", "tsv", "json", "sql"},
		Cols: []string{"Cardholder=person", "Card number=pan", "Expiry=expiry", "CVV=cvv?60", "Billing address=addr", "Track=track2?90"}, Rows: [2]int{6, 25}}))
	reg(tabSpec(split, tab{ID: "crm_export", Dept: "sales", Slug: "contacts", Tier: "confidential", N: 12, Langs: world, Formats: []string{"csv", "xlsx", "json", "tsv", "ods"},
		Cols: []string{"Contact=person", "Email=email", "Mobile=phone?15", "Company=w:Brisk Logistics|Oakhollow Foods|Tessmer Labs|Varnby Energy|Corvane Textiles", "Stage=w:lead|qualified|proposal|won|lost", "Notes=t:Called on §date§, prefers evenings. Wife is §person#2§.^Left voicemail on §phone§^Moved to §addr§ in spring^Birthday §dob§ - send card^Asked us to stop calling^"}, Rows: [2]int{15, 50}}))
	reg(tabSpec(split, tab{ID: "support_ticket_export", Dept: "support", Slug: "tickets", Tier: "confidential", N: 10, Langs: world, Formats: []string{"json", "csv", "ndjson", "xml"},
		Cols: []string{"ticket_id=ref", "requester=email", "subject=t:Cannot log in^Wrong amount charged^Parcel §ups§ not delivered^Change of address^Invoice copy", "body=t:My card §pan§ was declined twice.^Please send it to §addr§.^Call me back on §phone§, my name is §person§.^Order §order§ arrived damaged.^I am §person§ and my account name is §user§.", "agent=person", "status=w:open|pending|solved"}, Rows: [2]int{10, 35}}))
	reg(tabSpec(split, tab{ID: "insurance_claims", Dept: "health", Slug: "claims", Tier: "restricted", N: 10, Langs: []string{"en-US", "en-GB", "de", "fr", "es", "it", "nl"}, Formats: []string{"csv", "xlsx", "json", "xml"},
		Cols: []string{"Claim=ref", "Member ID=memberid", "Patient=person", "DOB=dob", "Diagnosis=icd", "Billed=amt:40-9000", "Provider NPI=npi?30", "Notes=t:Prior auth by §person#2§^^Follow up on §date§"}, Rows: [2]int{10, 30}}))
	reg(tabSpec(split, tab{ID: "patient_register", Dept: "health", Slug: "register", Tier: "restricted", N: 9, Langs: world, Formats: []string{"csv", "xlsx", "tsv", "ods"},
		Cols: []string{"Person=bundle", "MRN=mrn", "Ward=w:A3|B1|ICU|C2", "Admitted=d", "Condition=t:^Type 2 diabetes, on metformin^Fractured wrist, cast applied^Asthma, inhaler review^Depression, follow up in 6 weeks"}, Rows: [2]int{8, 25}}))
	reg(tabSpec(split, tab{ID: "student_records", Dept: "education", Slug: "students", Tier: "confidential", N: 10, Langs: world, Formats: []string{"csv", "xlsx", "ods", "json"},
		Cols: []string{"Student=person", "Born=dob", "Class=w:5a|5b|6a|7c|8b", "Guardian=person#2", "Guardian phone=phone", "Average=amt:1-6"}, Rows: [2]int{12, 40}}))
	reg(tabSpec(split, tab{ID: "shipment_manifest", Dept: "logistics", Slug: "manifest", Tier: "internal", N: 10, Langs: eu, Formats: []string{"csv", "xlsx", "tsv", "json"},
		Cols: []string{"Waybill=ups", "Order=order", "Postal item=s10?50", "Consignee=person", "Delivery address=addr", "Weight kg=amt:1-400", "Barcode=ean"}, Rows: [2]int{10, 40}}))
	reg(tabSpec(split, tab{ID: "survey_summary", Dept: "marketing", Slug: "survey-results", Tier: "internal", N: 9, Langs: world, Formats: []string{"csv", "xlsx", "html", "json"},
		Cols: []string{"Segment=w:18-24|25-34|35-44|45-54|55+|Retired|Students", "Respondents=n:40-900", "Average income=avgsalary", "Share satisfied (pct)=pct", "Build=build"}, Rows: [2]int{6, 14}}))
	reg(tabSpec(split, tab{ID: "product_catalog", Dept: "marketing", Slug: "catalog", Tier: "public", N: 10, Langs: world, Formats: []string{"csv", "xlsx", "json", "xml", "html"},
		Cols: []string{"SKU=sku", "Name=prodperson", "EAN=ean", "ISBN=isbn?75", "Price=amt:9-900", "Stock=n:0-400"}, Rows: [2]int{12, 40}}))
	reg(tabSpec(split, tab{ID: "web_access_log_csv", Dept: "eng", Slug: "access", Tier: "internal", N: 10, Langs: world, Formats: []string{"csv", "tsv", "ndjson"},
		Cols: []string{"time=d", "client=ip", "user=user?40", "path=w:/index|/cart|/login|/account|/api/v1/items", "status=w:200|200|302|404|500", "request id=uuid"}, Rows: [2]int{20, 60}}))
	reg(tabSpec(split, tab{ID: "device_inventory", Dept: "eng", Slug: "assets", Tier: "internal", N: 9, Langs: world, Formats: []string{"csv", "xlsx", "json", "yaml"},
		Cols: []string{"Hostname=host", "IP=privip", "MAC=mac", "Owner=person?20", "Serial=sku", "Firmware=ver"}, Rows: [2]int{10, 40}}))
	reg(tabSpec(split, tab{ID: "tax_id_list", Dept: "finance", Slug: "tax-ids", Tier: "restricted", N: 12, Langs: world, Formats: []string{"csv", "xlsx", "tsv", "sql", "yaml"},
		Cols: []string{"Taxpayer=person", "National ID=gid", "Address=addr", "Date of birth=dob"}, Rows: [2]int{8, 30}}))
	reg(tabSpec(split, tab{ID: "contractor_register", Dept: "hr", Slug: "contractors", Tier: "restricted", N: 9, Langs: []string{"en-GB", "en-IN", "pt", "de", "fr", "es", "ja", "zh"}, Formats: flat,
		Cols: []string{"Name=person", "Rate=salary", "Tax number=gid", "Passport=passport?60", "Email=email", "Phone=phone"}, Rows: [2]int{6, 24}}))
	reg(tabSpec(split, tab{ID: "wide_hr_export", Dept: "hr", Slug: "hris-export", Tier: "restricted", N: 9, Langs: world, Formats: []string{"csv", "xlsx", "json"},
		Cols: []string{"id=seq", "a=person", "b=empid", "c=w:FT|PT|TEMP", "d=d", "e=salary", "f=bonus?50", "g=addr", "h=phone?20", "i=email", "j=dob", "k=gid", "l=iban?30", "m=w:M|F|X|", "n=w:1|2|3|4", "o=n:1-40", "p=amt:1-9", "q=ref", "r=t:^^See note from §person#2§^On sick leave since §date§", "s=blank", "t=w:Y|N"}, Rows: [2]int{8, 22}}))
	reg(tabSpec(split, tab{ID: "international_id_register", Dept: "identity", Slug: "kyc-ids", Tier: "restricted", N: 9, Langs: []string{"en-US", "en-GB", "en-IN"}, Formats: []string{"csv", "xlsx", "json", "tsv"},
		Cols: []string{"Name=person", "ITIN=itin?30", "EIN=ein?50", "TFN (AU)=tfn?20", "Medicare (AU)=aumed?30", "SIN (CA)=sin?20", "NRIC=nric?30", "CURP=curp?40", "SA ID=zaid?40", "RRN=rrn?40", "AHV=ahv?40", "DEA=dea?60", "Wallet=wallet?50"}, Rows: [2]int{6, 20}}))
}
