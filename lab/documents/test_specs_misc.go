// Test split: research, travel, public material and look-alikes. Do not read; see test_packs.go.

package documents

import "github.com/ctlplne/datactl/lab/dataset/synth"

func init() {
	const split = "test"
	doc := []string{"docx", "pdf", "odt", "txt", "rtf", "html", "md"}
	reg(proseSpec(split, "patent_draft", "research", "invention-record", "confidential", 9, doc, map[string][]string{
		"en-US": {`# Pre-filing description

Named inventors: §person§ and §person#2§.

⟦ip.research|The claimed device is a microfluidic chip in which a serpentine channel of 40 micron width mixes a plasma sample with a lyophilised reagent in under four seconds, enabling a point-of-care troponin assay⟧. Not to be shown to outside parties before filing on §date§.`},
		"de": {`# Beschreibung der Erfindung (vor Anmeldung)

Erfinder: §person§, §person#2§

⟦ip.research|Neu ist ein Rotorblatt, dessen Hinterkante durch eingespritzte Zackenprofile den Lärm um sieben Dezibel senkt, ohne den Ertrag zu mindern⟧. Vertraulich bis zur Offenlegung.`},
		"ja": {`# 特許出願前の技術メモ

発明者：§person§

⟦ip.research|本発明は、ペロブスカイト太陽電池の封止層に自己修復型ポリマーを用いることで、湿度85％下での劣化速度を従来の三分の一に抑える⟧。公開前は社外秘とする。`},
		"zh": {`# 未公开技术方案

发明人：§person§

⟦ip.research|本方案采用石墨烯复合散热层，使手机芯片在满载条件下的温度降低11摄氏度，且不增加厚度⟧。申请前严禁外泄。`},
	}))
	reg(proseSpec(split, "export_controlled_spec", "research", "controlled-datasheet", "restricted", 8, []string{"pdf", "docx", "txt"}, map[string][]string{
		"en-US": {`# Radar module datasheet

⟦ip.export_controlled|EXPORT CONTROLLED: this technical data is subject to the Export Administration Regulations, ECCN 6A008; do not release to foreign nationals without a licence⟧.

Product owner: §person§, §email§. Part §sku§.`},
		"de": {`# Datenblatt Sensorik

⟦ip.export_controlled|Ausfuhrgenehmigungspflichtig nach Anhang I der Dual-Use-Verordnung (EU) 2021/821, Güternummer 6A002; Weitergabe nur nach Genehmigung⟧.

Ansprechpartner: §person§.`},
	}))
	reg(proseSpec(split, "itinerary", "logistics", "booking-summary", "confidential", 11, []string{"pdf", "docx", "txt", "html", "eml"}, map[string][]string{
		"en-US": {`# E-ticket receipt

Passenger name: §person§
Passport: §passport§
Booking §ref§, paid with §pan§ (exp §expiry§)
Outbound §date§ Boston - Dublin. Mobile §phone§`},
		"en-GB": {`# Holiday booking

Traveller: §person§ (born §dob§), passport §passport§.
Villa address: §addr#2§ - collection point §addr§.
Emergency contact: §person#2§ on §phone§.`},
		"de": {`# Buchungsbestätigung Flug

Fluggast: §person§, Pass-Nr. §passport§
Hinflug am §date§. Kontakt vor Ort: §phone§. Rechnungsadresse §addr§.`},
		"fr": {`# Récapitulatif de réservation

Passager : §person§ — n° de passeport §passport§
Départ le §date§. Téléphone : §phone§. Référence §ref§.`},
		"es": {`# Resumen de la reserva

Viajero: §person§, pasaporte §passport§, tel. §phone§
Salida §date§, localizador §ref§.`},
		"it": {`# Riepilogo del viaggio

Passeggero: §person§, passaporto §passport§
Partenza §date§. Telefono §phone§.`},
		"ja": {`# 航空券予約確認書

搭乗者：§person§　旅券番号：§passport§
出発日：§date§　連絡先：§phone§`},
	}))
	reg(proseSpec(split, "delivery_note", "logistics", "consignment-slip", "internal", 10, []string{"pdf", "docx", "txt", "html"}, map[string][]string{
		"de": {`# Warenbegleitschein §ref§

Empfänger: §person§, §addr§

| Ware | Stück | Strichcode |
| Schrank | 1 | §ean§ |

Paket §ups§; Referenz §order§. Versender: §org§, §~personal.address|street address of a company's premises, published as such|Industriestraße 3, 20095 Hamburg§.`},
		"fr": {`# Bordereau de livraison §ref§

À livrer à : §person§, §addr§

| Produit | Qté |
| Table basse | 2 |

Colis §s10§ — commande §order§.`},
		"nl": {`# Afleverbon §ref§

Bezorgen bij §person§, §addr§
Pakket §ups§, bestelling §order§.`},
		"pl": {`# Dokument dostawy §ref§

Dla: §person§, §addr§
Przesyłka §s10§, zamówienie §order§.`},
		"sv": {`# Leveranskvitto §ref§

Till: §person§, §addr§
Kolli §ups§, order §order§.`},
		"en-GB": {`# Dispatch slip §ref§

To: §person§, §addr§
Consignment §s10§, ref §order§, barcode §ean§. Leave with neighbour if out.`},
	}))
	reg(proseSpec(split, "contract_law_textbook", "legal", "casebook-extract", "public", 10, []string{"pdf", "html", "docx", "md", "txt"}, map[string][]string{
		"en-US": {`# Unit 7: Remedies for breach

When a promise is broken the law offers damages, specific performance or rescission. Expectation damages try to give the plaintiff the benefit of the bargain; reliance damages cover costs incurred in trusting the promise. Suppose Seller fails to deliver goods to Buyer: Buyer may cover and recover the difference in price. Study problems follow.`},
		"en-GB": {`# Misrepresentation

A false statement of fact that induces a contract may entitle the innocent party to rescind. The Misrepresentation Act 1967 allows damages unless the maker proves reasonable belief. Consider whether silence can ever amount to a representation.`},
		"de": {`# Der Kaufvertrag im BGB

Beim Kaufvertrag verpflichtet sich der Verkäufer, die Sache zu übergeben und das Eigentum zu verschaffen; der Käufer muss den Kaufpreis zahlen. Mängelrechte bestehen, wenn die Sache bei Gefahrübergang nicht die vereinbarte Beschaffenheit hat.`},
		"fr": {`# La responsabilité contractuelle

L'inexécution d'une obligation engage la responsabilité du débiteur, sauf force majeure. Le créancier peut demander l'exécution forcée, la réduction du prix ou des dommages et intérêts.`},
	}))
	reg(proseSpec(split, "vendor_manual_sample", "marketing", "software-guide-example", "public", 9, []string{"md", "html", "pdf", "txt", "docx"}, map[string][]string{
		"en-US": {`# Section 12: Sample records

The demo company in this guide uses fictitious data.

Name: §phname§
Mail: §phemail§
Test card: §fixpan§
SSN field: §fixssn§

To follow along, import the sample file from the installation folder.`},
		"de": {`# Abschnitt 9: Beispieldaten

In der Demo-Firma sind alle Angaben erfunden.

Kontakt: §phname§
Mail: §phemail§

Importieren Sie die Beispieldatei aus dem Installationsordner.`},
	}))
	reg(proseSpec(split, "template_form_empty", "legal", "form-blank", "public", 9, []string{"docx", "pdf", "odt", "txt", "html"}, map[string][]string{
		"en-GB": {`# Direct debit mandate (blank)

Account holder: ......................................
Sort code: .. - .. - ..    Account number: ........
IBAN: ................................
Signed: ..............   Date: ..../..../......`},
		"de": {`# Vollmacht (Muster)

Hiermit bevollmächtige ich, ______________________, geboren am ____________, wohnhaft in ______________________, Herrn/Frau ______________________.

Ort, Datum: ____________   Unterschrift: ____________`},
		"fr": {`# Procuration (modèle vierge)

Je soussigné(e) ______________ né(e) le ___/___/_____ à ____________ donne pouvoir à ______________.
Fait à ________, le ___/___/_____.`},
		"es": {`# Autorización (modelo en blanco)

D./Dña. ____________________, con DNI ____________, autoriza a ____________________ para realizar el trámite.`},
		"ja": {`# 委任状（様式）

私は、＿＿＿＿＿＿（生年月日＿＿＿＿）を代理人と定め、下記の事項を委任します。

＿＿＿＿年＿＿月＿＿日　署名＿＿＿＿＿＿`},
	}))
	reg(proseSpec(split, "office_directions", "marketing", "find-the-office", "public", 9, []string{"html", "md", "txt", "docx", "pdf"}, map[string][]string{
		"en-GB": {`# Visiting our offices

We are at §~personal.address|street address of a company's premises, published as such|Chantry Close 9, Bristol BS1 4DJ§, five minutes from the bus station. Visitors should ask at the front desk. Phone the main line on §rolephone§ if you are lost.`},
		"de": {`# So kommen Sie zu uns

Unser Büro befindet sich in der §~personal.address|street address of a company's premises, published as such|Kirchgasse 18, 80331 München§. Die nächste U-Bahn-Station ist zwei Minuten entfernt. Zentrale: §rolephone§.`},
		"fr": {`# Accès

Nos bureaux sont situés au §~personal.address|street address of a company's premises, published as such|8 avenue du Maréchal Leclerc, 44000 Nantes§. Accueil : §rolephone§.`},
		"sv": {`# Besöksadress

Vi finns på §~personal.address|street address of a company's premises, published as such|Ringvägen 22, 118 60 Stockholm§. Telefonväxel: §rolephone§.`},
		"ja": {`# 本社へのアクセス

所在地：§~personal.address|street address of a company's premises, published as such|東京都世田谷区桜丘2-4-6§。小田急線駅から徒歩3分。代表：§rolephone§`},
	}))
	reg(proseSpec(split, "job_posting", "hr", "vacancy-notice", "public", 9, []string{"html", "md", "pdf", "docx", "txt"}, map[string][]string{
		"en-GB": {`# Customer Service Advisor

Full time, Manchester. Pay: £24,500 to £27,000 plus shift allowance. Apply with a short covering note to §rolemail§ by the end of the month.`},
		"en-IN": {`# Senior Analyst - Compliance

Compensation: ₹14,00,000 to ₹18,00,000 per year, as per experience. Send your resume to §rolemail§.`},
		"de": {`# Sachbearbeitung Buchhaltung (m/w/d)

Vergütung: 3.400 bis 3.900 Euro brutto im Monat, 30 Tage Urlaub, betriebliche Altersvorsorge. Bewerbung an §rolemail§.`},
		"fr": {`# Chargé de recrutement

Salaire annuel : entre 34 000 et 40 000 euros brut. Candidatures à §rolemail§.`},
	}))
	reg(proseSpec(split, "leave_request_note", "hr", "absence-request", "restricted", 10, []string{"docx", "txt", "eml", "pdf", "md"}, map[string][]string{
		"en-GB": {`# Request for time off

Employee: §person§ (§empid§). Line manager: §person#2§.

I need ⟦personal.religion|a week off for Passover and time to attend synagogue on Saturdays⟧. Separately, ⟦personal.political|I will be standing as a candidate for the Green Party in the council election⟧ and may need leave for hustings.`},
		"de": {`# Antrag auf Freistellung

Antragsteller/in: §person§ (§empid§)

Ich bitte um Freistellung für ⟦personal.religion|die Teilnahme am Freitagsgebet und für die Feiertage des Opferfestes⟧.`},
		"hi": {`# छुट्टी का आवेदन

कर्मचारी: §person§ (§empid§)

मैं ⟦personal.religion|गुरुपर्व और बैसाखी के अवसर पर तीन दिन की छुट्टी⟧ लेना चाहता हूँ।`},
		"es": {`# Permiso solicitado

De: §person§ (§empid§)

Solicito un permiso para ⟦personal.orientation|acompañar a mi marido en su proceso médico; soy un hombre gay y deseo discreción⟧.`},
		"ar": {`# طلب إذن

مقدم الطلب §person§ (§empid§)

أرجو منحي ⟦personal.religion|إجازة لأداء فريضة الحج لمدة أسبوعين⟧.`},
	}))
	reg(proseSpec(split, "incident_report", "eng", "breach-summary", "confidential", 9, doc, map[string][]string{
		"en-US": {`# Incident write-up

At 03:12 UTC a scan from §ip§ hit the staging box §host§ (§privip§), which still held an old admin login for §user§. Nothing sensitive was downloaded. We rotated credentials, closed port 22 and added §privip#2§ to the allow list. Owner: §person§, §phone§.`},
		"en-GB": {`# Security event

A staff laptop at §privip§ contacted a command server at §ip§. The device belongs to §person§. It was isolated and reimaged; host §host§ remains under watch.`},
		"de": {`# Vorfallsmeldung

Der Server §host§ (§privip§) wurde von §ip§ aus mit dem Benutzernamen §user§ angegriffen. Die Zugangsdaten von §person§ wurden gesperrt.`},
	}))
	reg(proseSpec(split, "course_syllabus", "education", "module-outline", "public", 9, []string{"pdf", "docx", "html", "md", "txt"}, map[string][]string{
		"en-US": {`# CS 310 - Algorithms

Lectures MW 11:00. Assessment: four problem sets (40 percent), a midterm (25 percent), final project (35 percent). Last year 91 students enrolled, and the median score was 82. Textbook ISBN §isbn§.`},
		"de": {`# Modul Betriebswirtschaftslehre

Prüfung: Klausur und Hausarbeit. Im Vorjahr haben 64 Prozent der 150 Studierenden bestanden. Lehrbuch ISBN §isbn§.`},
		"fr": {`# Syllabus d'histoire contemporaine

Contrôle continu et examen terminal. L'an dernier, 78 % des 120 inscrits ont validé l'unité. Manuel : ISBN §isbn§.`},
		"es": {`# Programa de Álgebra lineal

Evaluación continua y examen final. El curso anterior se matricularon 210 estudiantes y aprobó el 69 %.`},
		"hi": {`# पाठ्यक्रम रूपरेखा: हिंदी साहित्य

परीक्षा: लिखित (60 प्रतिशत) और परियोजना (40 प्रतिशत)। पिछले सत्र में 140 विद्यार्थियों ने नामांकन कराया था।`},
	}))
	reg(proseSpec(split, "newsletter", "marketing", "customer-update", "public", 9, []string{"html", "md", "txt", "eml", "pdf"}, map[string][]string{
		"en-US": {`# October news

Say hello to the §prodperson§, our first piece made from recycled oak. Orders placed this week ship free. Manage preferences or leave the list by mailing §rolemail§.`},
		"en-GB": {`# Autumn at the shop

The §prodperson§ is back, and we have a clear-out sale from §date§. Unsubscribe any time: §rolemail§.`},
		"de": {`# Neues aus dem Laden

Ab sofort erhältlich: die §prodperson§. Versandkostenfrei ab 50 Euro. Abmeldung per Mail an §rolemail§.`},
		"fr": {`# Les nouveautés d'automne

Découvrez la §prodperson§ en chêne recyclé. Livraison gratuite cette semaine. Désinscription : §rolemail§.`},
		"es": {`# Novedades de otoño

Ya puedes comprar la §prodperson§. Envío gratuito esta semana. Para borrarte de la lista escribe a §rolemail§.`},
		"pt": {`# Novidades de outono

A §prodperson§ chegou. Frete grátis nesta semana. Para sair da lista, escreva para §rolemail§.`},
		"it": {`# Le novità di stagione

È arrivata la §prodperson§. Spedizione gratuita questa settimana. Per disiscriversi: §rolemail§.`},
	}))
	reg(&Spec{ID: "zip_bundle", Dept: "legal", Slug: "evidence-pack", Split: split, N: 10, Langs: Tags, Formats: []string{"zip"}, Gen: func(g *G) []byte {
		files := map[string][]byte{}
		var order []string
		add := func(n string, b []byte) { files[n] = b; order = append(order, n) }
		g.region = "part:cover.md"
		add("cover.md", []byte(g.S("# Evidence pack\n\nCustodian: §person§, §email§. Reach the custodian on §phone§.\n")))
		g.region = "part:accounts/ledger.tsv"
		tb := &Table{Name: "ledger", Cols: []string{"holder", "iban", "dob"}}
		for i := 0; i < 3+g.R.Intn(4); i++ {
			clear(g.slots)
			g.idents = map[string]synth.Name{}
			tb.Rows = append(tb.Rows, []string{g.Vn("person", "1"), g.V("iban"), g.V("dob")})
		}
		add("accounts/ledger.tsv", []byte(renderDelimited(tb, '\t', false, true, "\n")))
		g.region = "part:old/secrets.zip/keys.env"
		add("old/secrets.zip", zipOf(map[string][]byte{"keys.env": []byte(g.S("TOKEN=§ghtoken§\nSECRET=§secret§\n")), "build.txt": []byte(g.S("build §build§\n"))}, []string{"keys.env", "build.txt"}))
		return zipOf(files, order)
	}})
	reg(&Spec{ID: "unit_test_fixtures", Dept: "eng", Slug: "fixtures_test", Split: split, N: 9, Langs: Tags, Formats: []string{"json"}, Gen: func(g *G) []byte {
		g.typos = false
		g.region = "key:fixtures"
		return []byte(g.S(`{
  "_comment": "synthetic users for the signup tests, none of this is real",
  "fixtures": [
    {"name": "§phname§", "email": "§phemail§", "ssn": "§fixssn§", "card": "§fixpan§"},
    {"name": "§phname#2§", "email": "§phemail#2§", "iban": "§badiban§", "card": "§badpan§"}
  ],
  "suite": "signup"
}
`))
	}})
}
