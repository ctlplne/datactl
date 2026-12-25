package detect

import (
	"testing"

	"github.com/ctlplne/datactl/internal/classify"
	"github.com/ctlplne/datactl/internal/parse"
)

type docCase struct {
	name, class, text string
	in                classify.Input // optional: field, kind, container
}

func (d docCase) input() classify.Input {
	in := d.in
	in.Text = d.text
	return in
}

func runDocCases(t *testing.T, pos, neg []docCase) {
	t.Helper()
	for _, c := range pos {
		m, ok := best(findAll(c.input()), c.class)
		if !ok || m.Confidence < DefaultThreshold || m.State == classify.StateUnattributed {
			t.Errorf("%s: %s not found (%.2f)", c.name, c.class, m.Confidence)
		}
	}
	for _, c := range neg {
		for _, m := range findAll(c.input()) {
			if m.Class == c.class && m.Confidence >= DefaultThreshold && sensitive(m) {
				t.Errorf("%s: %s reported at %.2f %v", c.name, c.class, m.Confidence, m.Signals)
			}
		}
	}
}

const mailNoise = "\nOn 3 May 2025, Rowan Pike wrote:\n> Could you send the signed copy before Thursday?\nBest regards,\nTess Arden\nOffice Manager\nThis message is confidential and intended only for the addressee. If you received it by mistake, delete it."

// One or two sentences are a document. The text after a reply header or a
// closing line is correspondence and does not count.
func TestShortPassagesAreDocuments(t *testing.T) {
	pos := []docCase{
		{"deal en", "business.merger_acquisition", "Project Osprey: the board will decide on Friday whether to buy Tallow Mills for about 90 million. Do not share before the announcement." + mailNoise, classify.Input{}},
		{"deal de", "business.merger_acquisition", "Streng vertraulich: Der Vorstand prüft den Kauf der Brandt Metallbau GmbH zu einem Kaufpreis von 41 Mio. Euro; die Due Diligence läuft." + mailNoise, classify.Input{}},
		{"deal es", "business.merger_acquisition", "Confidencial. El consejo negocia en exclusiva la adquisición de Vega Logística; el precio de compra será de 30 millones y aún no es público.", classify.Input{}},
		{"deal ja", "business.merger_acquisition", "極秘：当社は北川工業の全株式を取得する方向で独占交渉に入りました。買収価格は未公表です。", classify.Input{}},
		{"forecast en", "business.financial_forecast", "Net sales for the half year are expected at $212 million against $190 million guidance; EBITDA 31 million. These figures have not been published." + mailNoise, classify.Input{}},
		{"forecast it", "business.financial_forecast", "I ricavi del semestre dovrebbero raggiungere 87 milioni di euro, sopra le previsioni, e l'utile netto 11 milioni. I dati non sono ancora pubblici.", classify.Input{}},
		{"forecast nl", "business.financial_forecast", "De omzet over het jaar wordt geraamd op 480 miljoen euro, het bedrijfsresultaat op 62 miljoen; de cijfers zijn nog niet openbaar.", classify.Input{}},
		{"forecast zh", "business.financial_forecast", "本季度营收预计达到48亿元，净利润5亿元，高于业绩指引；财报发布前请勿外传。", classify.Input{}},
		{"research en", "ip.research", "Inventors: R. Calder, M. Ito. Summary: a method to cast the pump housing from magnesium with 14 percent less weight. Do not publish before filing the patent application." + mailNoise, classify.Input{}},
		{"research fr", "ip.research", "Déclaration d'invention : procédé de moulage d'un boîtier en alliage d'aluminium, plus léger de 12 pour cent. Ne pas divulguer avant le dépôt de la demande de brevet.", classify.Input{}},
		{"research pl", "ip.research", "Wynalazcy: A. Nowicka, T. Lis. Opis: sposób wytwarzania stopu o większej wytrzymałości. Nie ujawniać przed zgłoszeniem patentowym.", classify.Input{}},
		{"performance pt", "employment.performance", "Colaborador: Rui Matos. Resultado: desempenho abaixo do esperado, advertência por escrito registrada. Salário atual R$ 61.000,00; sem reajuste." + mailNoise, classify.Input{}},
		{"performance de", "employment.performance", "Mitarbeitergespräch 12. März: Gesamtbewertung: Leistung entspricht den Erwartungen teilweise; Abmahnung wegen wiederholter Verspätung ausgesprochen.", classify.Input{}},
		{"performance zh", "employment.performance", "员工：吴嘉怡。考核结论：未达到预期，已书面警告并制定改进计划，本年度不调薪。", classify.Input{}},
		{"contract nl", "legal.contract", "Verhuurder Joris Bakker verhuurt aan huurder Eline Maas de woning aan de Lindelaan 14 in Zwolle. De huurprijs bedraagt € 1.150 per maand.", classify.Input{}},
		{"contract de", "legal.contract", "Zwischen dem Vermieter Jonas Frei und dem Mieter Lea Brandt wird ein Mietvertrag geschlossen. Die Kaltmiete beträgt 880 € monatlich; die Kündigungsfrist beträgt drei Monate.", classify.Input{}},
		{"privileged en", "legal.privileged", "Without prejudice: our advice is that the prospects at trial are weak, so we recommend settling below £80,000 and asking for a confidentiality clause.", classify.Input{}},
	}
	neg := []docCase{
		{"press release deal", "business.merger_acquisition", "FOR IMMEDIATE RELEASE: Tallow Mills today announced that it has completed the acquisition of Osprey Foods. Media contact: press@example.org.", classify.Input{}},
		{"textbook deal", "business.merger_acquisition", "In this chapter students learn what a merger is. For example, a purchase price and due diligence are explained step by step.", classify.Input{}},
		{"annual report", "business.financial_forecast", "Annual report 2024: audited consolidated financial statements. Revenue for the year was 212 million and net income 31 million, as reported.", classify.Input{}},
		{"weather", "business.financial_forecast", "The forecast for the weekend is sunny; revenue from the bake sale will go to the school.", classify.Input{}},
		{"published paper", "ip.research", "Published in the Journal of Materials, doi:10.1000/xyz, open access. Abstract: we report a method to cast magnesium housings; results and methods follow.", classify.Input{}},
		{"job ad", "employment.performance", "We are looking for a team lead. Responsibilities include performance reviews and coaching. Apply now. Equal opportunity employer.", classify.Input{}},
		{"how to", "employment.performance", "How to write a performance review: tips for managers. In this guide we cover ratings, strengths and goals step by step.", classify.Input{}},
		{"law textbook", "legal.contract", "Droit des obligations : la formation du contrat. Prenons l'exemple d'une vente : l'offre et l'acceptation forment le contrat selon la jurisprudence.", classify.Input{}},
		{"legal blog", "legal.privileged", "This article is not legal advice. In this blog post we explain what a lawsuit is and what a settlement means. Consult a lawyer.", classify.Input{}},
		{"disclaimer alone is no marking", "business.confidential_marking", "Lunch menu for Friday: soup and bread." + mailNoise, classify.Input{}},
		{"disclaimer alone is no contract", "legal.contract", "Lunch menu for Friday: soup and bread." + mailNoise, classify.Input{}},
	}
	runDocCases(t, pos, neg)
}

// Religion, political affiliation and orientation appear in sentences about a person.
func TestSpecialCategoriesInSentences(t *testing.T) {
	pos := []docCase{
		{"religion en", "personal.religion", "I would like to take two days of leave for Eid al-Fitr and Friday prayers.", classify.Input{}},
		{"religion de", "personal.religion", "Ich beantrage Sonderurlaub für das Chanukka-Fest und den Besuch der Synagoge.", classify.Input{}},
		{"religion fr", "personal.religion", "Je demande un congé pour la fête de l'Aïd et la prière du vendredi.", classify.Input{}},
		{"religion hi", "personal.religion", "मैं दीपावली और छठ पूजा के लिए पाँच दिन का अवकाश चाहता हूँ।", classify.Input{}},
		{"religion ar", "personal.religion", "أرجو الموافقة على إجازة لمدة أسبوع بمناسبة عيد الفطر وأداء العمرة.", classify.Input{}},
		{"political en", "personal.political", "Please note that I am a branch representative of the trade union and a delegate at the party congress.", classify.Input{}},
		{"political de", "personal.political", "Ich bitte um Freistellung zur Teilnahme an einem Parteitag, in dem ich Delegierter bin.", classify.Input{}},
		{"political es", "personal.political", "Solicito permiso para asistir al congreso del partido como delegado y por mi cargo sindical.", classify.Input{}},
		{"orientation en", "personal.orientation", "Please note that my husband and I, a same-sex couple, are adopting a child in the spring.", classify.Input{}},
		{"orientation es", "personal.orientation", "Solicito un día libre para acompañar a mi pareja, que es del mismo sexo, a una cita médica.", classify.Input{}},
		{"orientation de", "personal.orientation", "Ich bitte um Urlaub; mein Partner und ich führen eine gleichgeschlechtliche Lebenspartnerschaft.", classify.Input{}},
		{"orientation ja", "personal.orientation", "私は同性のパートナーと暮らしており、休暇を申請します。", classify.Input{}},
	}
	neg := []docCase{
		{"news eid", "personal.religion", "In this article we explain how Eid al-Fitr is celebrated around the world. Read more and subscribe to our newsletter.", classify.Input{}},
		{"tourist mosque", "personal.religion", "How to visit the Blue Mosque: opening hours, tickets and tips step by step.", classify.Input{}},
		{"party news", "personal.political", "The party congress opens on Monday. In this article we explain what the delegates will decide. Read more.", classify.Input{}},
		{"lgbt news", "personal.orientation", "Blog: ten facts about same-sex marriage laws in Europe. Posted by Sam. Share this.", classify.Input{}},
		{"plain leave", "personal.religion", "I would like to take two days of leave next week to move house.", classify.Input{}},
		{"plain leave 2", "personal.orientation", "I would like to take a day off to accompany my partner to a medical appointment.", classify.Input{}},
	}
	runDocCases(t, pos, neg)
}

// Role mailboxes, switchboards and office addresses are the organisation's.
func TestOrganisationContactsAreNotPersonal(t *testing.T) {
	neg := []docCase{
		{"privacy mailbox", "personal.email", "Questions about this notice: privacy@example.net", classify.Input{}},
		{"careers mailbox", "personal.email", "Send your application to careers@brightmill-9x2k.com", classify.Input{}},
		{"info mailbox", "personal.email", "info@brightmill-9x2k.com", classify.Input{}},
		{"press mailbox de", "personal.email", "Pressekontakt: presse@brightmill-9x2k.de", classify.Input{}},
		{"office address", "personal.address", "Visit us: our office is at 12 Market Street, Leeds LS1 4AB, five minutes from the station.", classify.Input{}},
		{"office address es", "personal.address", "Nuestra sede está en Calle Mayor 5, 28013 Madrid; cómo llegar: metro Sol.", classify.Input{}},
		{"switchboard", "personal.phone", "Opening hours Monday to Friday. Switchboard: +44 20 7946 0958", classify.Input{}},
		{"zentrale", "personal.phone", "Sie finden uns in Hannover. Telefon Zentrale: 030 23125654.", classify.Input{}},
		{"fixture name", "personal.name", "CUSTOMER = {\"name\": \"Max Mustermann\"}", classify.Input{Container: "test_fixtures.py"}},
	}
	pos := []docCase{
		{"personal mailbox", "personal.email", "Questions? Write to anna.baker@brightmill-9x2k.com", classify.Input{}},
		{"personal address after a label", "personal.address", "Ship to: 12 Market Street, Leeds LS1 4AB", classify.Input{}},
		{"personal phone", "personal.phone", "Mobile: +44 7911 123456", classify.Input{}},
	}
	runDocCases(t, pos, neg)
}

// Four numbers with dots are a version unless the text says it is an address.
func TestVersionNumbersAreNotAddresses(t *testing.T) {
	neg := []docCase{
		{"release notes", "network.private_ip", "Release notes 10.14.19.39\n- The importer now accepts files from build 21.4.9.100 and later.", classify.Input{}},
		{"image tag", "network.private_ip", "image: registry.example.org/web:172.27.16.24", classify.Input{}},
		{"version column", "network.private_ip", "10.27.3.40", classify.Input{Field: "client.api_version", Kind: "cell"}},
		{"build column", "personal.ip_address", "23.7.7.157", classify.Input{Field: "build", Kind: "cell"}},
		{"date build", "personal.ip_address", "The nightly was cut as 23.9.11.152 yesterday.", classify.Input{}},
		{"script argument", "network.private_ip", "./ship.sh 10.14.10.26", classify.Input{}},
		{"comment", "network.private_ip", "df.head()  # 172.19.0.12", classify.Input{}},
	}
	pos := []docCase{
		{"from", "network.private_ip", "Accepted publickey for deploy from 10.62.250.72 port 40322", classify.Input{}},
		{"gateway", "network.private_ip", "The default gateway is 10.1.2.3.", classify.Input{}},
		{"ten small", "network.private_ip", "connect to 10.0.0.5 on port 22", classify.Input{}},
		{"class E range", "personal.ip_address", "Failed password for invalid user ana from 243.235.49.218 port 52144", classify.Input{}},
		{"documentation range", "personal.ip_address", "The attacker connected from 203.0.113.165 to the jump host", classify.Input{}},
		{"config address", "network.private_ip", "interface Vlan10\n ip address 10.48.196.216 255.255.255.0", classify.Input{}},
		{"cell", "network.private_ip", "192.168.4.20", classify.Input{Field: "address", Kind: "cell"}},
	}
	runDocCases(t, pos, neg)
}

// Phone numbers after the short labels of a signature, with an e-mail address on the line, and national numbers in groups.
func TestPhoneLabelsOfSignatures(t *testing.T) {
	pos := []docCase{
		{"T colon", "personal.phone", "T: 020 0720 1241", classify.Input{}},
		{"T bare", "personal.phone", "Eline Maas\nT 020 0578773 | E eline.maas@brightmill-9x2k.com", classify.Input{}},
		{"tel fr", "personal.phone", "Tél. : 01 99 00 10 58", classify.Input{}},
		{"tel pl", "personal.phone", "tel. 22 0336298, kontakt@brightmill-9x2k.pl", classify.Input{}},
		{"cn", "personal.phone", "电话：021-01421969　邮箱：zhao@brightmill-9x2k.cn", classify.Input{}},
		{"hi", "personal.phone", "मोबाइल: 052625 54390", classify.Input{}},
		{"call him on", "personal.phone", "Please call him on +447700900524.", classify.Input{}},
		{"contact line", "personal.phone", "311-084-7855 | mabel.pemberton@brightmill-9x2k.com", classify.Input{}},
	}
	neg := []docCase{
		{"order number", "personal.phone", "Order 220 0336298 shipped on Monday.", classify.Input{}},
		{"invoice", "personal.phone", "Invoice 4471 0023 for 220 0336298 EUR", classify.Input{}},
		{"dates", "personal.phone", "From 2024-03-05 to 2024-03-12 inclusive", classify.Input{}},
	}
	runDocCases(t, pos, neg)
}

// Birth dates, ICD codes, hospital numbers, accounts, routing numbers, pay and employee numbers in the phrasings of letters and notes.
func TestLabelsOfLettersAndNotes(t *testing.T) {
	pos := []docCase{
		{"dob fr", "personal.dob", "Patient(e) : Manon Duvernay, né(e) le 27/09/1983", classify.Input{}},
		{"dob de", "personal.dob", "Patient/in: Mia Vogelsang, geb. 14.08.1997, Fallnr. 49147955", classify.Input{}},
		{"dob it", "personal.dob", "attesta che Elisa Zanotti, nato/a il 22/08/1940, è affetto/a da gastroenterite", classify.Input{}},
		{"dob ar", "personal.dob", "تاريخ الميلاد: 26 سبتمبر 2003", classify.Input{}},
		{"mrn case", "health.mrn", "Patient/in: Mia Vogelsang, geb. 14.08.1997, Fallnr. 49147955", classify.Input{}},
		{"mrn hospital no", "health.mrn", "Henry Redfern DOB: 05/09/1989 Hospital no.: 85032266", classify.Input{}},
		{"icd label", "health.icd10", "Diagnose Neuropathie, Einstellung auf Insulin (ICD-10 E11.4).", classify.Input{}},
		{"icd cell", "health.icd10", "E78.5", classify.Input{Field: "col5", Kind: "cell"}},
		{"routing", "financial.us_routing", "Pay by ACH: routing 092400139 account 45107465979.", classify.Input{}},
		{"account ending", "financial.bank_account", "paid bi-weekly to the account ending in 6783191920", classify.Input{}},
		{"pay de", "employment.compensation", "Das Bruttojahresgehalt beträgt 167.000,00 €; dazu kommt eine Prämie.", classify.Input{}},
		{"pay ja", "employment.compensation", "第2条 年俸：¥151,000", classify.Input{}},
		{"pay hi", "employment.compensation", "आपका वार्षिक पैकेज ₹1,35,000 होगा।", classify.Input{}},
		{"contractor rate", "employment.compensation", "130 000 €", classify.Input{Field: "rate", Kind: "cell"}},
		{"employee number after a name", "employment.employee_id", "Employee: Amelia Ashdown (EMP240909)", classify.Input{}},
		{"employee number de", "employment.employee_id", "Von Jörg Hartmann (E-711457) an Ilse Gerlach", classify.Input{}},
		{"employee number cell", "employment.employee_id", "MA750041", classify.Input{Field: "b", Kind: "cell"}},
		{"expiry", "payment.expiry", "Pay with card 6011956044549654 exp 07/27.", classify.Input{}},
		{"username", "personal.username", "Failed password for invalid user jbrandl61 from 243.235.49.218 port 52144 ssh2", classify.Input{}},
		{"smtp user", "personal.username", "cbrannigan11", classify.Input{Field: "smtp_user", Kind: "field"}},
		{"password key", "credential.password", "PGPASSWORD='z6p5vh!fZlJWf#aPK0' pg_dump -h db -U backup appdb", classify.Input{}},
		{"snmp community", "credential.generic_secret", "snmp-server community Y2X6WfahGqthaHH2xtGCayz2uBkfeFsc RO", classify.Input{}},
	}
	neg := []docCase{
		{"plain number as account", "financial.bank_account", "We have 45107465979 views this year.", classify.Input{}},
		{"version as icd", "health.icd10", "v2.4", classify.Input{Field: "col5", Kind: "cell"}},
		{"year as expiry", "payment.expiry", "The offer is valid until 07/2027 in all shops.", classify.Input{}},
		{"manager name", "employment.employee_id", "Anna Baker", classify.Input{Field: "manager_id", Kind: "cell"}},
	}
	runDocCases(t, pos, neg)
}

// Names in the header of a quoted reply, with a space in Japanese, in Arabic cells and positional columns; years are not names.
func TestMoreNameForms(t *testing.T) {
	pos := []docCase{
		{"reply en", "personal.name", "On 3 May 2025, Lena Strohmeier wrote:", classify.Input{}},
		{"reply de", "personal.name", "Am 22. April 2025 schrieb Lena Strohmeier:", classify.Input{}},
		{"reply fr", "personal.name", "Le 22/09/2025, Pilar Cisneros a écrit :", classify.Input{}},
		{"reply ja", "personal.name", "2024年4月9日 近藤 彩花 さんのメール：", classify.Input{}},
		{"jp list", "personal.name", "出席者：近藤 美咲、久保田 健太", classify.Input{}},
		{"cn cell", "personal.name", "张嘉怡", classify.Input{Field: "rows", Kind: "field"}},
		{"ar cell", "personal.name", "ليلى الشمري", classify.Input{Field: "rows", Kind: "field"}},
		{"positional", "personal.name", "Felix Schwarzkopf", classify.Input{Field: "column_1", Kind: "cell"}},
		{"account holder", "personal.name", "Account statement - holder Fleur Haverkamp - IBAN NL46 YRMT 4912 9565 96", classify.Input{}},
		{"beneficiary", "personal.name", "Landlord Lukas Kellner", classify.Input{Field: "beneficiary", Kind: "cell"}},
		{"nested name key", "personal.name", "Sunita Kapoor", classify.Input{Field: "data.user.name", Kind: "field"}},
		{"edited by", "personal.name", "legacy service configuration, last edited by Maja Sjöberg", classify.Input{}},
	}
	neg := []docCase{
		{"weekday", "personal.name", "On Tuesday, Lena wrote to the team.", classify.Input{}},
		{"letter grade", "personal.name", "12 percent of students received an A. Office hours by appointment.", classify.Input{}},
		{"product", "personal.name", "Clara Bell bookcase", classify.Input{Field: "name", Kind: "cell", Container: "catalog", Neighbors: []string{"sku", "ean", "price", "stock"}}},
	}
	runDocCases(t, pos, neg)
}

// A test value counts as data unless the file, table or key says it is a fixture.
func TestTestValuesAreFixturesOnlyByName(t *testing.T) {
	card := "4242424242424242"
	fixture := classify.Input{Text: "card = \"" + card + "\"", Container: "test_fixtures_2024.py"}
	if m, ok := best(findAll(fixture), "payment.pan"); ok && m.Confidence >= DefaultThreshold {
		t.Errorf("a card in a fixture file is a finding at %.2f", m.Confidence)
	}
	field := classify.Input{Field: "card_number", Text: card, Kind: "cell", Container: "payments"}
	if m, ok := best(findAll(field), "payment.pan"); !ok || m.Confidence < DefaultThreshold {
		t.Errorf("a documented test card in a payment table must stay a finding (%.2f)", m.Confidence)
	}
	prose := classify.Input{Text: "Card: " + card + " expires 07/29"}
	if m, ok := best(findAll(prose), "payment.pan"); !ok || m.Confidence < DefaultThreshold {
		t.Errorf("a documented test card in a letter must stay a finding (%.2f)", m.Confidence)
	}
}

// The check digit of a Swiss number is the one of every EAN-13 barcode.
func TestSwissNumberNeedsMoreThanTheCheckDigit(t *testing.T) {
	ean := "7566426310442"
	if m, ok := best(findAll(classify.Input{Field: "barcode", Text: ean, Kind: "cell"}), "personal.gov_id.ch_ahv"); ok && m.Confidence >= DefaultThreshold {
		t.Errorf("a barcode column read as AHV numbers at %.2f", m.Confidence)
	}
	if m, ok := best(findAll(classify.Input{Field: "col7", Text: ean, Kind: "cell"}), "personal.gov_id.ch_ahv"); ok && m.Confidence >= DefaultThreshold {
		t.Errorf("an unnamed column of barcodes read as AHV numbers at %.2f", m.Confidence)
	}
	for _, c := range []docCase{
		{"label", "personal.gov_id.ch_ahv", "AHV-Nr.: 756.9217.0769.85", classify.Input{}},
		{"dotted", "personal.gov_id.ch_ahv", "Sozialversicherungsnummer 756.9217.0769.85", classify.Input{}},
		{"fr label", "personal.gov_id.ch_ahv", "Numéro AVS : 7569217076985", classify.Input{}},
	} {
		if m, ok := best(findAll(c.input()), c.class); !ok || m.Confidence < DefaultThreshold {
			t.Errorf("%s: %.2f", c.name, m.Confidence)
		}
	}
}

// Statement rows with a date, an amount and a balance are transactions.
func TestAccountStatementRows(t *testing.T) {
	text := "Account statement - holder Tobias Berger\nBooking date  Details  Debit/Credit  Amount  Balance\n" +
		"12.03.2023  Direct debit mandate  D  2572,69  48551,29\n07.04.2023  Refund 889849024423226  C  1637,73  29049,93\n25.06.2024  Transfer from Lena Hahn  C  4933,66  59337,20\n"
	if m, ok := best(findAll(classify.Input{Text: text}), "financial.transaction"); !ok || m.Confidence < DefaultThreshold {
		t.Errorf("statement rows: %.2f", m.Confidence)
	}
	few := "Booking date  Details\n12.03.2023  Direct debit mandate  D  2572,69  48551,29\n"
	if m, ok := best(findAll(classify.Input{Text: few}), "financial.transaction"); ok && m.Confidence >= DefaultThreshold {
		t.Errorf("one row is not a statement (%.2f)", m.Confidence)
	}
}

// A file that carries its own header row gives the engine the neighbours of
// each value: a bare "name" in a table of goods is a product.
func TestHeaderNamesAreNeighboursInFiles(t *testing.T) {
	run := func(container string, headers []string, rows [][]string) classify.Report {
		eng := classify.NewEngine(classify.Options{Detectors: Builtin(), Bundle: BundleEvidence})
		insp := eng.Inspect(container, nil)
		for _, h := range headers {
			insp.Segment(parse.Segment{Kind: parse.KindHeader, Field: h, Text: h, Loc: parse.Location{Part: "body"}})
		}
		var rec int64
		for _, r := range rows {
			rec++
			for i, v := range r {
				insp.Segment(parse.Segment{Kind: parse.KindCell, Field: headers[i], Text: v, Record: rec, Loc: parse.Location{Part: "body", Row: rec}})
			}
		}
		return insp.Report()
	}
	has := func(r classify.Report, class string) bool {
		for _, f := range r.Findings {
			if f.Class == class {
				return true
			}
		}
		return false
	}
	goods := run("export.csv", []string{"sku", "name", "price", "stock"}, [][]string{
		{"DX-1", "Clara Bell bookcase", "386,86", "331"}, {"DX-2", "Ivy Rowan side table", "120,00", "12"}, {"DX-3", "Maria Gonzalez lamp", "45,50", "80"}})
	if has(goods, "personal.name") {
		t.Errorf("a name column beside sku, price and stock was read as people: %+v", goods.Findings)
	}
	people := run("export.csv", []string{"id", "name", "email", "phone"}, [][]string{
		{"1", "Clara Bell", "clara.bell@brightmill-9x2k.com", "+44 20 7946 0958"}, {"2", "Ivy Rowan", "ivy.rowan@brightmill-9x2k.com", "+44 20 7946 0959"}})
	if !has(people, "personal.name") {
		t.Errorf("a name column beside email and phone was not read as people: %+v", people.Findings)
	}
}

func TestEINAloneInACell(t *testing.T) {
	cell := func(f, v string) classify.Input { return classify.Input{Field: f, Text: v, Kind: "cell"} }
	for _, c := range []classify.Input{cell("column_3", "10-8825021"), cell("info2", "83-4736571"), cell("ein", "45-9458626")} {
		if m, ok := best(findAll(c), "personal.gov_id.us_ein"); !ok || m.Confidence < DefaultThreshold {
			t.Errorf("%s=%s: %.2f", c.Field, c.Text, m.Confidence)
		}
	}
	for _, c := range []classify.Input{cell("order", "10-8825021"), cell("sku", "00-1234567"), cell("version", "12-3456789")} {
		if m, ok := best(findAll(c), "personal.gov_id.us_ein"); ok && m.Confidence >= DefaultThreshold {
			t.Errorf("%s=%s read as an EIN at %.2f", c.Field, c.Text, m.Confidence)
		}
	}
}

// sensitive reports a match that counts against a text that should hold
// nothing: not sample data, and not a contact point that the text gives to an
// organisation or to nobody.
func sensitive(m classify.Match) bool {
	return m.State != classify.StateTest && m.State != classify.StateUnattributed
}
