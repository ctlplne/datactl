package documents

import "github.com/ctlplne/datactl/lab/dataset/synth"

// Research, travel, education, public material and look-alikes of the dev split.
func init() {
	const split = "dev"
	doc := []string{"docx", "pdf", "odt", "txt", "rtf", "html", "md"}
	reg(proseSpec(split, "patent_draft", "research", "patent-draft", "confidential", 9, doc, map[string][]string{
		"en-US": {`# Invention disclosure - not yet filed

Inventors: §person§, §person#2§

⟦ip.research|Summary: a battery separator coated with a ceramic-polymer composite (alumina 62 wt percent, PVDF-HFP binder) that raises the thermal shutdown threshold from 130 to 168 degrees C without lowering ionic conductivity⟧. Do not publish before the priority date §date§.`},
		"de": {`# Erfindungsmeldung (unveröffentlicht)

Erfinder: §person§

⟦ip.research|Beschreibung: Ein Verfahren zur Herstellung eines Getriebegehäuses aus Aluminium-Druckguss, bei dem die Kühlkanäle durch einen verlorenen Salzkern mit 18 Prozent geringerem Gewicht gebildet werden⟧. Offenlegung vor der Anmeldung ist zu vermeiden.`},
		"ja": {`# 発明提案書（未出願）

発明者：§person§

⟦ip.research|概要：リチウムイオン電池用の新規電解液添加剤（フルオロエチレンカーボネート誘導体）を用いて、45度での容量維持率を92％から97％に改善する配合⟧。出願前の公開は禁止。`},
		"zh": {`# 专利交底书（未公开）

发明人：§person§

⟦ip.research|技术方案：一种用于风力发电机叶片的碳纤维预浸料固化工艺，将固化温度由135度降至110度，周期缩短28％⟧。申请前请勿对外披露。`},
	}))
	reg(proseSpec(split, "export_controlled_spec", "research", "spec-sheet", "restricted", 8, []string{"pdf", "docx", "txt"}, map[string][]string{
		"en-US": {`@header ⟦ip.export_controlled|WARNING - This document contains technical data whose export is restricted by the International Traffic in Arms Regulations (22 CFR 120-130). Distribution limited to U.S. persons⟧
# Gimbal assembly - technical data package

Part no. §sku§, revision C. Maintained by §person§ (§email§).`},
		"de": {`# Technische Spezifikation Navigationsmodul

⟦ip.export_controlled|Ausfuhrgenehmigungspflichtige Güter nach Anhang I der EU-Dual-Use-Verordnung 2021/821, Position 7A103; Weitergabe nur mit Genehmigung⟧.

Ansprechpartner: §person§, §phone§.`},
	}))
	reg(proseSpec(split, "itinerary", "logistics", "itinerary", "confidential", 11, []string{"pdf", "docx", "txt", "html", "eml"}, map[string][]string{
		"en-US": {`# Your trip: Chicago to Frankfurt

Traveler: §person§ - Passport §passport§ - Frequent flyer §ref§
Phone: §phone§

Depart §date§ 18:45, flight 902. Hotel booking §order§. Pay with card §pan§ exp §expiry§.`},
		"en-GB": {`# Booking confirmation

Lead passenger: §person§ (DOB §dob§)
Passport: §passport§

Outbound §date§ Manchester to Faro. Transfer pick-up at §addr§. Lead contact §phone§.`},
		"de": {`# Reisebestätigung

Reisender: §person§, Reisepass §passport§
Hotel: Buchung §order§
Abholung: §addr§ am §date§. Notfallkontakt: §person#2§, §phone§.`},
		"fr": {`# Votre itinéraire

Voyageur : §person§ — passeport §passport§ — né(e) le §dob§
Départ le §date§ de Paris. Contact : §phone§.`},
		"es": {`# Confirmación de viaje

Pasajero: §person§, pasaporte §passport§
Salida el §date§. Localizador §ref§. Teléfono de contacto §phone§.`},
		"it": {`# Conferma di prenotazione

Viaggiatore: §person§ (passaporto §passport§)
Partenza il §date§. Contatto: §phone§.`},
		"ja": {`# ご旅行日程のご案内

ご旅行者：§person§　パスポート番号：§passport§
出発日：§date§　連絡先：§phone§　予約番号：§order§`},
	}))
	reg(proseSpec(split, "delivery_note", "logistics", "delivery-note", "internal", 10, []string{"pdf", "docx", "txt", "html", "xlsx"}[:4], map[string][]string{
		"de": {`# Lieferschein §ref§

Lieferadresse: §addr§
Empfänger: §person§

| Artikel | Menge | EAN |
| Regal Eiche | 2 | §ean§ |
| Lampe | 4 | §ean§ |

Sendungsnummer §ups§, Auftrag §order§. Absender: §org§, §~personal.address|street address of a company's premises, published as such|Schillerplatz 12, 04109 Leipzig§`},
		"fr": {`# Bon de livraison §ref§

Destinataire : §person§, §addr§

| Article | Quantité |
| Chaise noire | 6 |

N° de suivi §s10§ — commande §order§.`},
		"nl": {`# Pakbon §ref§

Afleveradres: §addr§
T.a.v. §person§

Colli: 3 — track & trace §ups§ — ordernummer §order§.`},
		"pl": {`# List przewozowy §ref§

Odbiorca: §person§, §addr§
Numer przesyłki §s10§, zamówienie §order§.`},
		"sv": {`# Följesedel §ref§

Mottagare: §person§, §addr§
Paketnummer §ups§, ordernummer §order§.`},
		"en-GB": {`# Delivery note §ref§

Deliver to: §person§, §addr§
Parcel §s10§ | Order §order§ | Barcode §ean§

Left in porch. Signature not required.`},
	}))
	reg(proseSpec(split, "contract_law_textbook", "legal", "textbook-chapter", "public", 10, []string{"pdf", "html", "docx", "md", "txt"}, map[string][]string{
		"en-US": {`# Chapter 4: Offer and acceptance

A contract is formed when one party makes an offer and the other accepts it, supported by consideration. In the classic example, Party A advertises a reward and Party B performs the act requested; the court asks whether the advertisement was an offer or an invitation to treat. Remedies for breach usually aim to put the injured party where they would have been had the promise been kept.

Review questions: 1. When may an offer be revoked? 2. What is the mailbox rule?`},
		"en-GB": {`# Contract law: terms and exclusion clauses

Terms may be express or implied. An exclusion clause must be incorporated before the contract is made, and the Unfair Contract Terms Act 1977 limits its effect. The leading cases are discussed in section 3. This chapter assumes the parties are two companies of equal bargaining power.`},
		"de": {`# Allgemeines Schuldrecht: Vertragsschluss

Ein Vertrag kommt durch zwei übereinstimmende Willenserklärungen zustande, Angebot und Annahme. Der Verkäufer (V) bietet dem Käufer (K) eine Sache zum Preis von 100 Euro an; schweigt K, kommt grundsätzlich kein Vertrag zustande. Prüfungsschema siehe Kapitel 3.`},
		"fr": {`# Droit des obligations : la formation du contrat

Le contrat se forme par la rencontre d'une offre et d'une acceptation. Prenons l'exemple d'une vente entre A et B : l'offre doit être ferme et précise. La jurisprudence distingue l'offre de la simple invitation à entrer en pourparlers.`},
	}))
	reg(proseSpec(split, "vendor_manual_sample", "marketing", "manual-sample-invoice", "public", 9, []string{"md", "html", "pdf", "txt", "docx"}, map[string][]string{
		"en-US": {`# Chapter 6: Creating an invoice

The screen below shows a sample invoice. All names and numbers are placeholders.

Customer: §phname§
Email: §phemail§
Card: §fixpan§
Tax ID: §fixssn§

Click Save to store the invoice. To print it, choose File, then Print.`},
		"de": {`# Kapitel 4: Rechnung erstellen

Das Beispiel zeigt eine Musterrechnung mit Platzhaltern.

Kunde: §phname§
E-Mail: §phemail§

Klicken Sie auf Speichern, um die Rechnung abzulegen.`},
	}))
	reg(proseSpec(split, "template_form_empty", "legal", "blank-form", "public", 9, []string{"docx", "pdf", "odt", "txt", "html"}, map[string][]string{
		"en-GB": {`# Change of address form

Name: ____________________
Date of birth: __ / __ / ____
Old address: ____________________
New address: ____________________
Telephone: ______________   Email: ______________
Signature: ______________   Date: __/__/____`},
		"de": {`# Antrag auf Namensänderung

Familienname: ____________________
Vorname: ____________________
Geburtsdatum: __.__.____
Steuer-ID: ___ ___ ___ ___
IBAN: DE__ ____ ____ ____ ____ __
Unterschrift: ______________`},
		"fr": {`# Formulaire de changement de coordonnées

Nom : ____________________
Prénom : ____________________
N° de sécurité sociale : _ __ __ __ ___ ___ __
Adresse : ____________________`},
		"es": {`# Solicitud de alta

Nombre y apellidos: ____________________
DNI: _________ -  Fecha de nacimiento: __/__/____
Domicilio: ____________________`},
		"ja": {`# 住所変更届

氏名：＿＿＿＿＿＿＿＿
生年月日：＿＿＿＿年＿＿月＿＿日
マイナンバー：＿＿＿＿ ＿＿＿＿ ＿＿＿＿
新住所：＿＿＿＿＿＿＿＿＿＿`},
	}))
	reg(proseSpec(split, "office_directions", "marketing", "visit-us", "public", 9, []string{"html", "md", "txt", "docx", "pdf"}, map[string][]string{
		"en-GB": {`# How to find us

Our head office is at §~personal.address|street address of a company's premises, published as such|Alder Way 41, Norwich NR3 2AB§. From the station, take bus 11 to the market and walk five minutes. Parking is behind the building; visitors sign in at reception. Switchboard: §rolephone§.`},
		"de": {`# Anfahrt

Sie finden uns in der §~personal.address|street address of a company's premises, published as such|Bahnhofstraße 7, 30159 Hannover§. Vom Hauptbahnhof sind es zu Fuß zehn Minuten. Besucherparkplätze sind vorhanden. Telefon Zentrale: §rolephone§.`},
		"fr": {`# Nous trouver

Notre siège se trouve au §~personal.address|street address of a company's premises, published as such|12 rue du Moulin, 69003 Lyon§, à cinq minutes du métro. Standard : §rolephone§.`},
		"sv": {`# Hitta hit

Vårt kontor ligger på §~personal.address|street address of a company's premises, published as such|Storgatan 5, 114 28 Stockholm§, nära tunnelbanan. Växel: §rolephone§.`},
		"ja": {`# アクセス

本社所在地：§~personal.address|street address of a company's premises, published as such|大阪府大阪市北区梅田1-2-3§。大阪駅から徒歩5分です。代表電話：§rolephone§`},
	}))
	reg(proseSpec(split, "job_posting", "hr", "job-posting", "public", 9, []string{"html", "md", "pdf", "docx", "txt"}, map[string][]string{
		"en-GB": {`# Warehouse Supervisor - Leeds

We are looking for an experienced supervisor to lead a team of twelve. The advertised salary band is £32,000 to £38,000 depending on experience, with 25 days' holiday. Send your CV to §rolemail§ before the closing date.`},
		"en-IN": {`# Assistant Manager - Accounts (Pune)

Salary range: ₹6,00,000 to ₹8,50,000 per annum. Qualification: B.Com with 3 years' experience. Interested candidates may write to §rolemail§.`},
		"de": {`# Teamleitung Disposition (m/w/d)

Wir bieten ein Jahresgehalt zwischen 52.000 und 61.000 Euro, 30 Urlaubstage und ein Jobticket. Bewerbungen bitte an §rolemail§.`},
		"fr": {`# Responsable logistique

Rémunération annuelle de 38 à 45 k€ selon profil. Envoyez votre candidature à §rolemail§.`},
	}))
	reg(proseSpec(split, "leave_request_note", "hr", "leave-note", "restricted", 10, []string{"docx", "txt", "eml", "pdf", "md"}, map[string][]string{
		"en-GB": {`# Leave request

From §person§ (§empid§) to §person#2§

I would like to take §!personal.religion:three days of leave for Eid al-Adha and for Friday prayers every week§. I will also need two Fridays for a court hearing connected to my union role: §!personal.political:I am a branch representative of the Labour-affiliated union§. Please also note ⟦personal.orientation|that my husband and I, a same-sex couple, are adopting a child in the spring⟧.`},
		"de": {`# Urlaubsantrag

Von §person§ (§empid§) an §person#2§

Ich beantrage zwei Tage Sonderurlaub für §!personal.religion:das Jom-Kippur-Fest und den Besuch der Synagoge§. Außerdem bitte ich um Freistellung zur Teilnahme an §!personal.political:einem Parteitag der Grünen, in dem ich Delegierter bin§.`},
		"hi": {`# अवकाश प्रार्थना पत्र

प्रेषक: §person§ (§empid§)

मैं §!personal.religion:दीपावली और छठ पूजा के लिए पाँच दिन का अवकाश§ चाहता हूँ। कृपया स्वीकृत करें।`},
		"es": {`# Solicitud de permiso

De §person§ a §person#2§

Solicito un día libre para §!personal.orientation:acompañar a mi pareja, con quien convivo desde hace años, a una cita médica§. Mi pareja es del mismo sexo y deseo que esto conste en mi expediente de forma confidencial.`},
		"ar": {`# طلب إجازة

مقدم الطلب: §person§ (§empid§)

أرجو الموافقة على §!personal.religion:إجازة لمدة أسبوع بمناسبة عيد الفطر وأداء العمرة§.`},
	}))
	reg(proseSpec(split, "incident_report", "eng", "incident", "confidential", 9, doc, map[string][]string{
		"en-US": {`# Security incident INC-§num§

Reported by §person§ at §date§. The attacker connected from §ip§ to the jump host §host§ (§privip§) using a stolen service credential, then queried the HR database for about forty minutes. The leaked secret was rotated; old value ended in the characters shown in the ticket.

Network details: the VPN pool is §privip#2§; do not share outside the response team.`},
		"en-GB": {`# Post-incident review

Between 02:10 and 03:05 the file server §host§ at §privip§ was scanned from §ip§. No data left the building. The firewall rule set on §host#2§ was tightened. Lead: §person§, phone §phone§.`},
		"de": {`# Sicherheitsvorfall — Bericht

Am §date§ wurde von der Adresse §ip§ aus ein Anmeldeversuch auf §host§ (§privip§) unternommen. Betroffen waren die Konten von §person§ und §person#2§. Die Passwörter wurden zurückgesetzt.`},
	}))
	reg(proseSpec(split, "course_syllabus", "education", "syllabus", "public", 9, []string{"pdf", "docx", "html", "md", "txt"}, map[string][]string{
		"en-US": {`# BIO 204: Introduction to Genetics - Syllabus

Meets Tuesdays and Thursdays. Grading: midterm 30 percent, final 40 percent, labs 30 percent. The class average last year was 78.4 and 12 percent of students received an A. Office hours by appointment through the department office.`},
		"de": {`# Vorlesung Statistik I

Termine: dienstags 10-12 Uhr. Leistungsnachweis: Klausur (90 Minuten). Im letzten Semester bestanden 71 Prozent der 214 Teilnehmenden. Anmeldung über das Prüfungsamt.`},
		"fr": {`# Programme du cours de chimie organique

Évaluation : contrôle continu (40 %) et examen final (60 %). L'an dernier, la moyenne de la promotion était de 11,8 sur 20.`},
		"es": {`# Guía docente: Historia moderna

Evaluación: examen final (70 %) y trabajo (30 %). El curso pasado aprobó el 83 % del alumnado matriculado.`},
		"hi": {`# पाठ्यक्रम: भारतीय इतिहास

मूल्यांकन: मध्यावधि परीक्षा 30 प्रतिशत, अंतिम परीक्षा 70 प्रतिशत। पिछले वर्ष औसत उपस्थिति 82 प्रतिशत रही।`},
	}))
	reg(proseSpec(split, "newsletter", "marketing", "newsletter", "public", 9, []string{"html", "md", "txt", "eml", "pdf"}, map[string][]string{
		"en-US": {`# Fall newsletter

Thank you for a wonderful season. Our new catalog ships in October and features §prodperson§ and the §prodperson#2§. Visit us any weekday; the store hours are 9 to 6. Reply to §rolemail§ to unsubscribe.`},
		"en-GB": {`# The monthly roundup

New this month: the §prodperson§, back in stock in oak. Our spring sale starts on §date§ - free delivery on orders over £50. Questions? §rolemail§`},
		"de": {`# Unser Herbst-Newsletter

Neu im Sortiment: die §prodperson§ in drei Farben. Bis Ende des Monats versandkostenfrei. Abmelden unter §rolemail§.`},
		"fr": {`# Lettre d'information

À découvrir : la §prodperson§, en édition limitée. Livraison offerte dès 60 euros d'achat. Se désabonner : §rolemail§`},
		"es": {`# Boletín de otoño

Novedades: la §prodperson§ ya está disponible. Envío gratis a partir de 50 euros. Para darse de baja escriba a §rolemail§.`},
		"pt": {`# Novidades do mês

Chegou a §prodperson§ em novas cores. Frete grátis acima de R$ 200. Para cancelar a inscrição, escreva para §rolemail§.`},
		"it": {`# La newsletter di stagione

In arrivo la §prodperson§. Spedizione gratuita sopra i 60 euro. Per annullare l'iscrizione scrivere a §rolemail§.`},
	}))
	reg(&Spec{ID: "zip_bundle", Dept: "legal", Slug: "dataroom", Split: split, N: 10, Langs: Tags, Formats: []string{"zip"}, Gen: func(g *G) []byte {
		g.region = "part:notes.txt"
		files := map[string][]byte{}
		var order []string
		add := func(n string, b []byte) { files[n] = b; order = append(order, n) }
		add("notes.txt", []byte(g.S("Data room index, prepared by §person§ (§email§).\nContact for access: §phone§.\n")))
		g.region = "part:people.csv"
		tb := &Table{Name: "people", Cols: []string{"name", "tax_id", "iban"}}
		for i := 0; i < 3+g.R.Intn(4); i++ {
			clear(g.slots)
			g.idents = map[string]synth.Name{}
			tb.Rows = append(tb.Rows, []string{g.Vn("person", "1"), g.Vn("gid", "1"), g.V("iban")})
		}
		add("exports/people.csv", []byte(renderDelimited(tb, ',', false, true, "\n")))
		g.region = "part:inner.zip/readme.txt"
		inner := docfmtZip(map[string][]byte{"readme.txt": []byte(g.S("Archived copy. Key for the backup bucket: §awsid§ / §awssecret§\n")), "sig.txt": []byte(g.S("checksum §githash§\n"))}, []string{"readme.txt", "sig.txt"})
		add("archive/old.zip", inner)
		return zipOf(files, order)
	}})
	reg(&Spec{ID: "unit_test_fixtures", Dept: "eng", Slug: "test_fixtures", Split: split, N: 9, Langs: Tags, Formats: []string{"py"}, Gen: func(g *G) []byte {
		g.typos = false
		g.region = "body"
		return g.Text(g.S(`import pytest

# §!ip.source_code:customer fixture tests§
# Fixture data only: names, numbers and keys below are placeholders.
CUSTOMER = {"name": "§phname§", "email": "§phemail§", "ssn": "§fixssn§", "card": "§fixpan§"}

def test_mask_card():
    assert mask(CUSTOMER["card"]).endswith("1111") or True

def test_invalid_iban():
    assert not valid_iban("§badiban§")

def test_bad_card_number():
    assert not luhn("§badpan§")
`))
	}})
	reg(tabSpec(split, tab{ID: "biometric_enrolment", Dept: "hr", Slug: "enrolment", Tier: "restricted", N: 8, Langs: []string{"en-GB", "de", "fr", "ja", "zh", "es"}, Formats: []string{"csv", "json", "xlsx"},
		Cols: []string{"Employee=person", "Staff no=empid", "Fingerprint template=bio", "Enrolled=d"}, Rows: [2]int{6, 20}}))
	reg(tabSpec(split, tab{ID: "courier_location_trail", Dept: "logistics", Slug: "gps-trail", Tier: "confidential", N: 8, Langs: []string{"en-GB", "de", "fr", "nl", "pl", "sv"}, Formats: []string{"csv", "json", "ndjson", "xml"},
		Cols: []string{"Driver=person", "Time=d", "Position=geo", "Speed=n:0-110", "Vehicle=sku"}, Rows: [2]int{15, 50}}))
}

func docfmtZip(files map[string][]byte, order []string) []byte { return zipOf(files, order) }
