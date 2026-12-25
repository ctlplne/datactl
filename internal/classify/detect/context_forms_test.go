package detect

import (
	"slices"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/classify"
)

// classCase is one invented text for a class: it must be found (positive) or
// must stay below the default threshold (negative).
type classCase struct{ lang, text string }

func checkClass(t *testing.T, class string, in classify.Input, pos, neg []classCase) {
	t.Helper()
	for _, c := range pos {
		in.Text = c.text
		if m, ok := best(findAll(in), class); !ok || m.Confidence < DefaultThreshold || m.State == classify.StateUnattributed {
			t.Errorf("%s positive (%s) %q: %.2f", class, c.lang, c.text, m.Confidence)
		}
	}
	for _, c := range neg {
		in.Text = c.text
		for _, m := range findAll(in) {
			if m.Class == class && m.Confidence >= DefaultThreshold && sensitive(m) {
				t.Errorf("%s negative (%s) %q reported at %.2f: %v", class, c.lang, c.text, m.Confidence, m.Signals)
			}
		}
	}
}

func TestNamesIntroducedByAWord(t *testing.T) {
	pos := []classCase{
		{"en", "# cron job kept by Thomas Winslow"},
		{"en", "2025-10-01 13:00:00 INFO build healthy; contact Mabel Harlow"},
		{"en", "key generated for Lucas Roscoe on 06/14/2024"},
		{"de", "Angelegt von Matthias Neumaier am 3. Mai"},
		{"de", "Rückfragen bitte an Jörg Kellner"},
		{"fr", "Dossier suivi par Mathis Duvernay depuis mars"},
		{"es", "Revisado por Mateo Cisneros antes del cierre"},
		{"it", "Pratica seguita da Tommaso Cortesi in sede"},
		{"pt", "Pedido registado por João Pimentel hoje"},
		{"nl", "Aangemaakt door Femke Zandvliet vorige week"},
		{"sv", "Ärendet hanteras av Åsa Bergström"},
		{"pl", "Wniosek przygotowany przez Joanna Sadowski wczoraj"},
	}
	neg := []classCase{
		{"en", "We met Maria Garcia and Pedro Sanchez yesterday."},
		{"en", "Sent to Mount Everest Base Camp"},
		{"en", "Written by hand for Rose Garden Tours"},
		{"de", "Beschlossen durch Hauptstraße Nord"},
		{"fr", "Livré par Colissimo Express"},
	}
	checkClass(t, "personal.name", classify.Input{}, pos, neg)
}

func TestNamesAfterAnyShortLabel(t *testing.T) {
	pos := []classCase{
		{"en", "Presenter: Ruth Brannigan"},
		{"en", "Adviser: Mabel Harlow."},
		{"fr", "Facturé à : Margaux Duvernay, 10 rue du Moulin"},
		{"sv", "Mottagare: Sofia Ekström, Björkgatan 27"},
		{"es", "Persona solicitante: Álvaro Olmedo"},
		{"nl", "Medewerker: Femke Zandvliet (E-718720)"},
	}
	neg := []classCase{
		{"en", "Note: Mark the box below"},
		{"en", "Venue: Palm Springs Convention Center"},
		{"de", "Hinweis: Die Route der Pride-Parade sperrt die Hauptstraße."},
		{"en", "Total 2025: Rose Garden"},
	}
	checkClass(t, "personal.name", classify.Input{}, pos, neg)
}

func TestNamesAfterARole(t *testing.T) {
	pos := []classCase{
		{"de", "Patient/in Sophie Brandl, geb. 08.01.1954, versichert"},
		{"de", "Beschäftigte/r: Florian Zielinski, Nr. MA961381"},
		{"de", "Vermieter Maximilian Eichhorn überlässt Mieterin Lena Köhler die Wohnung"},
		{"it", "Paziente Giulia Sartorelli, nato il 25/11/1965"},
		{"nl", "Patiënt Sanne Lindeboom (geb. 04-11-1974)"},
		{"pt", "o fornecedor Gabriel Pimentel celebram o presente contrato"},
		{"pl", "Pacjent Michał Pawlak jest niezdolny do pracy"},
		{"fr", "Patient Julien Marchetti, né le 17/07/1986"},
	}
	neg := []classCase{
		{"en", "The patient Care Plan was reviewed"},
		{"de", "Der Vermieter Haus Sonnenschein ist erreichbar"},
	}
	checkClass(t, "personal.name", classify.Input{}, pos, neg)
}

func TestReplyHeaderWithTheNameFirst(t *testing.T) {
	pos := []classCase{
		{"de", "Tobias Fiedler schrieb am 05.12.2023:\n> Bitte um Rückmeldung."},
		{"nl", "Megan Winslow schreef op 10 februari 2023:\n> ok"},
		{"en", "Thomas Holloway wrote on 21/12/2025:\n> thanks"},
		{"en", "On July 11, 2025 Grace Hargrove <ghargrove@tessmer.example.net> wrote:"},
	}
	checkClass(t, "personal.name", classify.Input{}, pos, nil)
}

func TestSurnameParticleNeedsAKnownName(t *testing.T) {
	neg := []classCase{
		{"de", "Die Route der Pride-Parade sperrt die Hauptstraße von zehn bis vierzehn Uhr."},
	}
	pos := []classCase{
		{"nl", "Please forward this to Pieter van der Berg tomorrow."},
		{"en", "Ludwig van Beethoven wrote to Maria de la Cruz"},
	}
	checkClass(t, "personal.name", classify.Input{}, pos, neg)
}

func TestChatSpeakerIsNotAName(t *testing.T) {
	neg := []classCase{
		{"ja", "[18:16] お客様: お世話になっております。\n[13:58] 担当者: お待たせして申し訳ありません。"},
		{"ja", "[13:07] お客様: ゲートは指紋登録に対応しています。"},
		{"zh", "[10:02] 客户: 您好，请问发货了吗\n[10:03] 客服: 已发货"},
	}
	checkClass(t, "personal.name", classify.Input{}, nil, neg)
}

func TestProductNamesThatReadLikePeople(t *testing.T) {
	neg := []docCase{
		{"cell with a noun", "personal.name", "Clara Bell bookcase", classify.Input{Field: "name", Kind: "cell"}},
		{"cell, anonymous column", "personal.name", "Margot Finch kettle", classify.Input{Field: "code1", Kind: "cell"}},
		{"listing as text", "personal.name", " SKU  Name  EAN  Price  Stock \n KR-6242-OAK  Ivy Rowan side table  7568026758037  317,14  14 \n JL-8342-WHT  Oscar Wilde-Brook oak shelf  7567568538503  291,75  17 ", classify.Input{}},
	}
	pos := []docCase{
		{"cell that is a person", "personal.name", "Clara Bell", classify.Input{Field: "name", Kind: "cell"}},
	}
	runDocCases(t, pos, neg)
}

func TestBusinessPremisesAreNotPersonal(t *testing.T) {
	neg := []classCase{
		{"sv", "Besöksadress\n\nVi finns på Ringvägen 22, 118 60 Stockholm. Telefonväxel: +46 8 080 84 72."},
		{"de", "Besuchsadresse: Hauptstraße 5, 10115 Berlin. Zentrale: +49 30 23125870."},
		{"en", "Visiting address: 14 Mill Lane, Leeds LS1 4AB. Switchboard: +44 113 496 0123."},
		{"fr", "Adresse de visite : 8 rue du Port, 44000 Nantes. Standard téléphonique : +33 2 40 00 00 00."},
	}
	checkClass(t, "personal.phone", classify.Input{}, nil, neg[:])
	checkClass(t, "personal.address", classify.Input{}, nil, neg[:])
	pos := []classCase{{"en", "Call me back on +44 20 7946 0958"}}
	checkClass(t, "personal.phone", classify.Input{}, pos, nil)
}

func TestEmailEndsBeforeIdeographicStop(t *testing.T) {
	neg := []classCase{{"zh", "请在周五前确认参考编号 icon-hyx@3x.webp。"}}
	pos := []classCase{{"ja", "連絡先は anna.berger@example.org。よろしくお願いします。"}}
	checkClass(t, "personal.email", classify.Input{}, pos, neg)
	if ms := findAll(classify.Input{Text: "連絡先は anna.berger@example.org。"}); true {
		for _, m := range ms {
			if m.Class == "personal.email" && strings.Contains(m.Detector, "format") {
				if got := "連絡先は anna.berger@example.org。"[m.Start:m.End]; strings.Contains(got, "。") {
					t.Errorf("the address swallowed the full stop: %q", got)
				}
			}
		}
	}
}

func TestCardShapedNumberBesideAnIdentityLabel(t *testing.T) {
	neg := []classCase{
		{"de", "Bitte bestätigen Sie Personalausweisnummer 4108601186114 bis Freitag."},
		{"en", "Please confirm identity card number 4108601186114 by Friday."},
		{"fr", "Merci de confirmer le numéro de carte d'identité 4108601186114."},
	}
	pos := []classCase{
		{"en", "Please confirm card number 4532015112830366 by Friday."},
		{"de", "Die Kartennummer 4532015112830366 wurde belastet."},
	}
	checkClass(t, "payment.pan", classify.Input{}, pos, neg)
}

func TestPhoneWritingsOfTheSupportedLanguages(t *testing.T) {
	pos := []classCase{
		{"de", "Tel. +49 (0)30 / 23125-870"},
		{"de", "Ansprechpartner: Hannah Büchner, +49 (0)30 / 23125-818."},
		{"en", "Call me back on 859-005-8775, my name is Jack Harlow."},
		{"nl", "Mobiel: (020) 0605427"},
		{"fr", "Mon numéro : +33 1 00 18 75 81. Référence de commande 908769259494."},
		{"ja", "連絡先：06-0871-9882"},
		{"hi", "मोबाइल: 052625 54390"},
		{"es", "Llámeme al +34 069120724"},
		{"sv", "Ring mig på 08-090 73 23"},
	}
	neg := []classCase{
		{"en", "Order 5 / 7 of 2025 shipped on 12 - 14 March"},
		{"en", "Version 2024.10.1 build 20251001"},
	}
	checkClass(t, "personal.phone", classify.Input{}, pos, neg)
}

func TestSecretsPassedOnACommandLine(t *testing.T) {
	pw := "gl2waZ0" + "%wv68"
	tok := strings.Repeat("aB3dE5gH7j", 4)
	pos := []struct{ class, text string }{
		{"credential.password", "command: redis-server --requirepass " + pw},
		{"credential.password", "mysql -h 192.168.54.15 -u root -p'" + pw + "' -e \"CREATE DATABASE app\""},
		{"credential.password", "tool --password=" + pw + " --verbose"},
		{"credential.generic_secret", "curl " + "-u deploy:" + tok + " https://cache10.internal/hooks/reload"},
		{"credential.generic_secret", "dsn: https://" + tok + "@errors.example.com/4"},
		{"credential.generic_secret", "agent --api-key " + tok},
	}
	for _, c := range pos {
		if m, ok := best(findAll(classify.Input{Text: c.text}), c.class); !ok || m.Confidence < DefaultThreshold {
			t.Errorf("%s not found in %q: %.2f", c.class, c.text, m.Confidence)
		}
	}
	neg := []string{
		"redis-server --requirepass ${REDIS_PASSWORD}",
		"tool --password-file /run/secrets/pw",
		"tool --password-stdin",
		"tool --password changeme",
		"mysql -u root -p -e 'select 1'",
		"curl -u admin https://host/",
		"app --token-ttl 3600 --secret-name db",
		"mysql -p'x'",
	}
	for _, text := range neg {
		for _, m := range findAll(classify.Input{Text: text}) {
			if strings.HasPrefix(m.Class, "credential.") && m.Confidence >= DefaultThreshold && m.State != classify.StateTest {
				t.Errorf("%q: %s reported at %.2f %v", text, m.Class, m.Confidence, m.Signals)
			}
		}
	}
}

func TestShortValueUnderASecretKeyIsAPassword(t *testing.T) {
	pw := "cowgL!v" + "=kdPkj9l"
	in := classify.Input{Text: pw, Field: "smtp.secret", Kind: "field"}
	if m, ok := best(findAll(in), "credential.password"); !ok || m.Confidence < DefaultThreshold {
		t.Errorf("a password under a key named secret: %.2f", m.Confidence)
	}
	long := classify.Input{Text: strings.Repeat("Qr7tY2uIo9", 4), Field: "smtp.secret", Kind: "field"}
	if m, ok := best(findAll(long), "credential.password"); ok && m.Confidence >= DefaultThreshold {
		t.Errorf("a long random value is a machine secret, not a password: %.2f", m.Confidence)
	}
	if m, ok := best(findAll(long), "credential.generic_secret"); !ok || m.Confidence < DefaultThreshold {
		t.Errorf("a long random value under secret: %.2f", m.Confidence)
	}
}

func TestGivenNamesOfTheSupportedLanguages(t *testing.T) {
	nd := names()
	for _, n := range []string{"mathis", "jörg", "étienne", "marit", "åsa", "mateo", "tommaso", "margaux", "joaquín", "anouk", "fabrizio", "iván", "owen", "mabel", "femke", "wojciech", "łukasz", "priya", "yusuf"} {
		if !nd.first[n] {
			t.Errorf("%s is missing from the given names", n)
		}
	}
	for _, n := range []string{"will", "may", "june", "hope", "faith", "per"} {
		if nd.first[n] {
			t.Errorf("%s is a common word and stays out of the given names", n)
		}
	}
}

func TestInlineBundleNeedsNoSingleLine(t *testing.T) {
	pos := []classCase{
		{"json", "{\n  \"customer\": \"Hugo Perrault\",\n  \"date_of_birth\": \"14/03/1984\",\n  \"status\": \"pending\"\n}"},
		{"csv", "ORD-2025-1,Anna Berger,1980-01-02,shipped"},
		{"de", "Name: Lukas Meyer\nGeboren am: 14.03.1984"},
	}
	neg := []classCase{
		{"two paragraphs", "Anna Berger visited the site.\n\nThe report is dated 14/03/1984 and was filed late."},
		{"far apart", "Anna Berger" + strings.Repeat(" and some filler words that carry no data", 6) + " dated 14/03/1984"},
	}
	checkClass(t, "personal.identity_bundle", classify.Input{}, pos, neg)
}

func TestInlineBundleOfNameAndNationalNumber(t *testing.T) {
	ssn := "078-05" + "-1120" // a number that is on record as a specimen, built at run time
	pos := []classCase{
		{"en", "Customer: Anna Berger, Social Security number " + ssn},
		{"en", "Employee Ben Okafor (SSN: " + ssn + ") joined in March"},
	}
	neg := []classCase{
		{"no name", "Social Security number " + ssn + " was issued in 1936"},
		{"no number", "Customer: Anna Berger, Social Security office hours are 9 to 5"},
	}
	checkClass(t, "personal.identity_bundle", classify.Input{}, pos, neg)
}

func TestBundleFindingDoesNotHideItsParts(t *testing.T) {
	text := "Name: Grace Ashdown\nDate of birth: 14 December 1940\nNational Insurance number: WT868685C\nAddress: 18 Priory Gardens, Sheffield S8 7EA"
	ms := findAll(classify.Input{Text: text})
	for _, class := range []string{"personal.dob", "personal.gov_id.uk_nino", "personal.name"} {
		if m, ok := best(ms, class); !ok || m.Confidence < DefaultThreshold {
			t.Errorf("%s is hidden or missing: %.2f", class, m.Confidence)
		}
	}
	// No bundle finding overlaps a value that is reported on its own.
	for _, b := range ms {
		if b.Class != "personal.identity_bundle" || b.Confidence < DefaultThreshold {
			continue
		}
		for _, m := range ms {
			if m.Class != b.Class && m.Confidence >= DefaultThreshold && m.Start < b.End && b.Start < m.End && strings.HasPrefix(m.Class, "personal.") {
				t.Errorf("the bundle %q covers %s %q", text[b.Start:b.End], m.Class, text[m.Start:m.End])
			}
		}
	}
}

func TestClausesUnderADiagnosisLabel(t *testing.T) {
	pos := []classCase{
		{"sv", "Patient Sofia Holmgren, född 27 augusti 1980.\nDiagnos: blindtarmsinflammation som opererades akut (H25.9).\nMvh Viktor"},
		{"it", "Paziente Giulia Rossi, nata il 25/11/1965.\nDiagnosi: frattura di polso destro trattata con riduzione e gesso."},
		{"de", "Patient Anna Berger, geboren am 06.09.1943.\nDiagnose: Eisenmangelanämie mit Substitution begonnen."},
		{"ja", "患者 田中太郎\n傷病名：急性虫垂炎、腹腔鏡下虫垂切除術を施行（ICD-10 N39.0）"},
		{"pt", "Paciente Miguel Figueiredo, nascimento 18 de maio de 1976.\nMotivo: crises convulsivas recorrentes em acompanhamento neurológico."},
		{"en", "Referral for patient Ben Okafor.\nReason for admission: acute pancreatitis secondary to gallstones; managed with fluids."},
	}
	neg := []classCase{
		{"en", "Assessment: Q3 sales grew by four percent against the plan."},
		{"pt", "Motivo: atraso na entrega do fornecedor de embalagens."},
		{"de", "Beurteilung: Die Lieferung erfolgte termingerecht und vollständig."},
		{"en", "Conclusion: we recommend renewing the supplier contract."},
	}
	checkClass(t, "health.condition", classify.Input{}, pos, neg)
}

func TestBankCodesInAColumnWithoutALabel(t *testing.T) {
	codes := []string{"DEUTDEFF", "BNPAFRPP", "INGBNL2A", "CITIUS33", "UBSWCHZH80A", "BARCGB22", "SOGEFRPP", "RABONL2U", "CRESCHZZ80A", "HSBCGB2L",
		"NDEAFIHH", "DABADKKK", "BSCHESMM", "BCITITMM", "KREDBEBB", "ABNANL2A", "COBADEFF", "BKCHCNBJ", "SCBLSGSG", "CHASUS33"}
	r := columnReport("Bank", codes)
	if got := classesOf(r); !slices.Contains(got, "financial.swift_bic:20") {
		t.Errorf("a column of valid bank identifiers: %v", got)
	}
	words := []string{"ABSOLUTE", "OVERRIDE", "CHILDREN", "STANDARD", "PRODUCTS", "ELEVATED", "DOCUMENT", "REGISTER", "SEQUENCE", "PROVIDER",
		"PRESSURE", "TERMINAL", "MATERIAL", "FRACTION", "GENERATE", "HOLIDAYS", "INTERIOR", "JUDGMENT", "KEYBOARD", "LANGUAGE"}
	if got := classesOf(columnReport("Bank", words)); slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, "financial.swift_bic") }) {
		t.Errorf("a column of upper-case words: %v", got)
	}
	// One such value alone is not a finding.
	if got := classesOf(columnReport("Bank", codes[:1])); len(got) != 0 {
		t.Errorf("a single value: %v", got)
	}
}

func TestAPayRangeIsNotAPersonsPay(t *testing.T) {
	neg := []classCase{
		{"en", "Compensation: ₹14,00,000 to ₹18,00,000 per year, as per experience."},
		{"fr", "Salaire annuel : entre 34 000 et 40 000 euros brut."},
		{"de", "Gehalt: zwischen 45.000 und 55.000 € brutto"},
		{"en", "Salary 52000-61000 USD depending on experience"},
		{"es", "Salario: de 30.000 a 36.000 euros anuales"},
	}
	pos := []classCase{
		{"en", "Salary: €58,000 per year, paid monthly."},
		{"de", "Das Jahresgehalt beträgt 171.000,00 € und 13 Wochen Urlaub."},
		{"en", "Gross salary 4200.00 and 13 weeks of leave are agreed."},
		{"en", "An annual salary of £85,000, rising to £96,000 after probation."},
	}
	checkClass(t, "employment.compensation", classify.Input{}, pos, neg)
	if !payRange("120 000 – 140 000 kr") || payRange("5000 and 13 weeks") || payRange("4200") {
		t.Error("payRange misreads a range, a count or a single amount")
	}
}

func TestCompletedDealsOfThe15Languages(t *testing.T) {
	neg := []docCase{
		{"zh", "business.merger_acquisition", "成都鹤鸣物流有限公司宣布已经完成对成都鹤鸣物流有限公司全部股权的收购，交易已于上月公告。", classify.Input{}},
		{"en", "business.merger_acquisition", "Tallow Mills is pleased to announce that the acquisition of Brandt Metal was completed on 3 March; the transaction closed and the price was published in the annual report.", classify.Input{}},
		{"de", "business.merger_acquisition", "Die Brandt Gruppe freut sich bekannt zu geben, dass die Übernahme der Vega Logistik abgeschlossen wurde; der Kaufpreis wurde im Geschäftsbericht veröffentlicht.", classify.Input{}},
		{"fr", "business.merger_acquisition", "Vega Logistique a le plaisir d'annoncer que l'acquisition de Brandt est finalisée; le prix d'acquisition a été publié dans le rapport annuel.", classify.Input{}},
	}
	runDocCases(t, nil, neg)
}

func TestIdentifierColumnsNamedInOtherWords(t *testing.T) {
	cells := []struct{ class, field, value string }{
		{"health.mrn", "chart_no", "98229542"},
		{"health.mrn", "journalnummer", "375512146"},
		{"personal.gov_id.passport", "travel_doc", "ZC6281121"},
		{"personal.gov_id.passport", "reisedokument", "CT0572651"},
		{"health.member_id", "policy_member", "JQX300067677"},
		{"health.member_id", "versichertennr", "HBU944149849"},
	}
	for _, c := range cells {
		in := classify.Input{Text: c.value, Field: c.field, Kind: "cell"}
		if m, ok := best(findAll(in), c.class); !ok || m.Confidence < DefaultThreshold {
			t.Errorf("%s under %q: %.2f", c.class, c.field, m.Confidence)
		}
	}
	for _, c := range cells {
		in := classify.Input{Text: c.value, Field: "column_3", Kind: "cell"}
		if m, ok := best(findAll(in), c.class); ok && m.Confidence >= DefaultThreshold {
			t.Errorf("%s under an anonymous column: %.2f", c.class, m.Confidence)
		}
	}
	text := classify.Input{Text: "Patient/in Sophie Brandl, geb. 08.01.1954, versichert unter GHA590674186."}
	if m, ok := best(findAll(text), "health.member_id"); !ok || m.Confidence < DefaultThreshold {
		t.Errorf("a member number after \"versichert unter\": %.2f", m.Confidence)
	}
}

func TestNamesDescribedByTheWordsAfterThem(t *testing.T) {
	pos := []classCase{
		{"de", "Zwischen der Oakhollow Advisory GmbH und Florian Schwarzkopf, wohnhaft Kirchgasse 38, 75668 Dresden, wird folgender Vertrag geschlossen."},
		{"en", "The tenant Ben Okafor (born 12 May 1980) agrees to the terms."},
		{"fr", "Entre la société Vega SAS et Julien Marchetti, domicilié à Lyon, il est convenu ce qui suit."},
		{"es", "De una parte Brannock Labs S.L. y de otra Mateo Cisneros, residente en Valencia, acuerdan el suministro."},
		{"it", "Il signor Tommaso Cortesi, nato a Bari il 4 marzo 1970, dichiara quanto segue."},
		{"sv", "Hyresgästen Åsa Bergström, född 1980, bor i Umeå."},
	}
	neg := []classCase{
		{"en", "Rose Garden, born from a long tradition, opens in spring."},
		{"en", "Mark Twain wrote the book in two years."},
		{"de", "Hauptstraße Nord, wohnhaft in der Nähe des Bahnhofs."},
	}
	checkClass(t, "personal.name", classify.Input{}, pos, neg)
}
