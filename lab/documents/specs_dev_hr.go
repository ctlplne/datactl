package documents

// People and money documents of the dev split.
func init() {
	const split = "dev"
	doc := []string{"docx", "pdf", "odt", "txt", "rtf", "html", "eml"}
	reg(proseSpec(split, "offer_letter", "hr", "offer-letter", "restricted", 12, doc, map[string][]string{
		"en-US": {`@header §org§ - Human Resources
# Offer of employment

§date§

§person§
§addr§

Dear §person§,

We are delighted to offer you the position of Senior Accountant, reporting to §person#2§. Your starting base salary will be §salary§ per year, plus a signing bonus of §bonus§ payable with your second paycheck. Your employee number is §empid§.

Please sign and return a copy by the end of next week. Questions go to §person#2§ at §email#2§ or §phone#2§.

Sincerely,
§person#2§`, `# Re: your offer

Hi §person§ - great talking to you yesterday. As promised, here are the numbers: base §salary§, bonus target §bonus§, start date §date§. HR will send your onboarding link to §email§. We still need your SSN-equivalent for payroll, so bring your Social Security card (§ssn§) on day one.

- Benefits begin after 30 days
- 15 days PTO

Talk soon, §person#2§`},
		"en-GB": {`# Offer of employment

Private & confidential

Dear §person§

Following your interviews with §person#2§ and the team, I am pleased to confirm our offer of the role of Customer Operations Lead at an annual salary of §salary§, rising to §salary#2§ after probation. Your National Insurance number on our file is §nino§; please tell us at once if that is wrong. You will be paid monthly into account §acct§, sort code 20-45-17.

Yours sincerely
§person#2§, Head of People`},
		"de": {`# Angebot zur Anstellung

Sehr geehrte Frau, sehr geehrter Herr §person§,

wir freuen uns, Ihnen die Stelle als Sachbearbeitung Einkauf anzubieten. Das Bruttojahresgehalt beträgt §salary§; dazu kommt eine jährliche Prämie von bis zu §bonus§. Für die Lohnabrechnung benötigen wir Ihre Steuer-Identifikationsnummer (§detax§) und Ihre Kontoverbindung (§iban§).

Bitte senden Sie uns das unterschriebene Exemplar bis zum §date§ zurück.

Mit freundlichen Grüßen
§person#2§, Personalabteilung`},
		"fr": {`# Proposition d'embauche

Madame, Monsieur §person§,

Nous avons le plaisir de vous proposer un poste de chargé de clientèle en CDI, avec une rémunération annuelle brute de §salary§. Votre numéro de sécurité sociale (§nir§) figure dans notre dossier ; merci de vérifier qu'il est exact. Le virement se fera sur le compte §iban§.

Veuillez agréer, Madame, Monsieur, nos salutations distinguées.
§person#2§`},
		"es": {`# Oferta de empleo

Estimado/a §person§:

Le ofrecemos el puesto de técnico administrativo con un salario bruto anual de §salary§. Para tramitar el alta necesitamos su DNI (§dni§) y su cuenta bancaria (§iban§). La fecha de incorporación será el §date§.

Un cordial saludo,
§person#2§ — Recursos Humanos`},
		"ja": {`# 採用内定のご通知

§person§ 様

このたびは弊社の選考にご参加いただき、誠にありがとうございました。つきましては、下記の条件で正式に内定をお知らせいたします。

- 年収：§salary§
- 入社予定日：§date§
- マイナンバーのご提出：§mynum§（入社手続きの際にご持参ください）

§org§ 人事部　§person#2§`},
		"hi": {`# नियुक्ति प्रस्ताव

प्रिय §person§,

हमें आपको वरिष्ठ सहायक के पद के लिए चुनने की खुशी है। आपका वार्षिक पैकेज §salary§ होगा। वेतन खाते के लिए अपना आधार (§aadhaar§) और पैन (§inpan§) जमा करें। कृपया §date§ तक स्वीकृति भेजें।

भवदीय,
§person#2§, मानव संसाधन`},
	}))
	reg(proseSpec(split, "performance_review", "hr", "review", "restricted", 11, doc, map[string][]string{
		"en-US": {`# Annual performance review - §date§

Employee: §person§ (§empid§)
Manager: §person#2§

Overall rating: §!employment.performance:3 - Meets expectations, with a documented improvement plan for missed deadlines§

§person§ has been late on three quarter-end closes. We agreed on a 60-day plan, and compensation will stay at §salary§ until the next cycle. Merit increase: none this year.`,
			`## Mid-year check-in

Notes from the conversation with §person§: strong on customer calls, weak on documentation. ⟦employment.performance|Written warning issued on §date§ for repeated absence without notice⟧. Please keep this in the personnel file; do not discuss with the team. Target bonus §bonus§ is at risk.`},
		"de": {`# Mitarbeitergespräch §date§

Mitarbeiter/in: §person§, Personalnummer §empid§
Führungskraft: §person#2§

Gesamtbewertung: §!employment.performance:Leistung entspricht den Erwartungen teilweise; Abmahnung wegen wiederholter Verspätung ausgesprochen§

Die Gehaltsentwicklung (aktuell §salary§) wird bis zur nächsten Runde ausgesetzt. Vertraulich behandeln.`},
		"nl": {`# Beoordelingsgesprek

Medewerker: §person§ — personeelsnummer §empid§

Beoordeling: §!employment.performance:onvoldoende, verbetertraject van drie maanden§. Het huidige salaris is §salary§; een bonus van §bonus§ vervalt als het traject niet slaagt.

Opgesteld door §person#2§, afdeling HR.`},
		"pt": {`# Avaliação de desempenho

Colaborador: §person§ (matrícula §empid§)

Resultado: §!employment.performance:desempenho abaixo do esperado, advertência por escrito registrada§. Salário atual §salary§; sem reajuste neste ciclo.

Gestor responsável: §person#2§`},
		"zh": {`# 年度绩效考核

员工：§person§（工号 §empid§）
上级：§person#2§

考核结论：§!employment.performance:未达到预期，已书面警告并制定改进计划§。年薪保持 §salary§，本年度不调薪。`},
	}))
	reg(proseSpec(split, "sick_note", "hr", "sick-note", "restricted", 11, doc, map[string][]string{
		"en-GB": {`# Fit note

Patient: §person§   DOB §dob§   NHS no. §nhs§

I assessed this patient on §date§ and advise that they are not fit for work because of §!health.condition:acute lumbar disc prolapse with sciatica, prescribed naproxen and physiotherapy§ (ICD-10 §icd§) for 3 weeks.

Dr §person#2§
§phone#2§`},
		"de": {`# Arbeitsunfähigkeitsbescheinigung

Patient/in: §person§, geb. am §dob§
Anschrift: §addr§

Die Patientin / der Patient ist wegen §!health.condition:einer akuten Bronchitis mit Fieber und Antibiotikatherapie§ (Diagnose §icd§) voraussichtlich bis zum §date§ arbeitsunfähig.

Praxis §person#2§, Telefon §phone#2§`},
		"fr": {`# Certificat d'arrêt de travail

Je soussigné(e) Dr §person#2§ certifie que l'état de santé de §person§, né(e) le §dob§, nécessite §!health.condition:un arrêt de travail de dix jours pour dépression réactionnelle avec traitement antidépresseur§.

Fait le §date§. N° de sécurité sociale : §nir§`},
		"it": {`# Certificato di malattia

Si certifica che §person§ (codice fiscale §cf§), nato/a il §dob§, è affetto/a da §!health.condition:gastroenterite acuta con disidratazione, terapia reidratante§ e deve restare a riposo fino al §date§.

Dott. §person#2§`},
		"pl": {`# Zaświadczenie lekarskie

Pacjent: §person§, PESEL §pesel§, ur. §dob§.

Rozpoznanie: §!health.condition:zapalenie zatok z gorączką, leczenie antybiotykiem§ (kod §icd§). Niezdolność do pracy do dnia §date§.

lek. §person#2§`},
		"ar": {`# تقرير طبي

المريض: §person§
تاريخ الميلاد: §dob§

يحتاج المريض إلى راحة لمدة أسبوعين بسبب §!health.condition:التهاب حاد في الحلق مع حمى وعلاج بالمضاد الحيوي§ (رمز التشخيص §icd§).

الطبيب: §person#2§، هاتف §phone#2§`},
	}))
	reg(proseSpec(split, "employment_contract", "hr", "employment-contract", "confidential", 11, doc, map[string][]string{
		"en-US": {`# Employment Agreement

This ⟦legal.contract|Employment Agreement is made on §date§ between §org§ (the Company) and §person§ (the Employee)⟧.

1. Position. The Employee will serve as Director of Logistics.
2. Compensation. Base salary of §salary§ per year, paid bi-weekly to the account ending in §acct§. Annual bonus up to §bonus§.
3. Confidentiality. The Employee shall not disclose Company information during or after employment.
4. Termination. Either party may terminate on thirty days written notice.

Employee address: §addr§. SSN on file: §ssn§.`},
		"de": {`# Arbeitsvertrag

⟦legal.contract|Zwischen der §org§ (Arbeitgeber) und §person§, wohnhaft §addr§ (Arbeitnehmer), wird folgender Arbeitsvertrag geschlossen⟧:

§§ 1 Tätigkeit: Der Arbeitnehmer wird als Teamleiter eingestellt.
§§ 2 Vergütung: Das monatliche Bruttogehalt beträgt §salary§ jährlich, zahlbar auf das Konto §iban§.
§§ 3 Probezeit: sechs Monate.
§§ 4 Verschwiegenheit: Betriebsgeheimnisse sind auch nach Beendigung zu wahren.

Steuer-ID: §detax§`},
		"fr": {`# Contrat de travail à durée indéterminée

⟦legal.contract|Entre la société §org§ et §person§, demeurant §addr§, il est convenu ce qui suit⟧.

Article 1 — Fonction : responsable administratif.
Article 2 — Rémunération : §salary§ brut par an, versé sur le compte §iban§.
Article 3 — Période d'essai : quatre mois renouvelable une fois.

Numéro de sécurité sociale du salarié : §nir§.`},
		"pl": {`# Umowa o pracę

⟦legal.contract|Umowa zawarta w dniu §date§ pomiędzy §org§ a §person§, zamieszkałym §addr§⟧.

§§1 Pracownik zostaje zatrudniony na stanowisku specjalisty ds. księgowości.
§§2 Wynagrodzenie roczne brutto wynosi §salary§.
§§3 PESEL pracownika: §pesel§.`},
		"ja": {`# 雇用契約書

⟦legal.contract|株式会社と§person§（住所：§addr§）は、次のとおり雇用契約を締結する⟧。

第1条 職務内容：経理担当
第2条 年俸：§salary§
第3条 マイナンバー：§mynum§`},
	}))
	reg(proseSpec(split, "invoice", "finance", "invoice", "confidential", 12, []string{"pdf", "docx", "txt", "html", "odt"}, map[string][]string{
		"en-GB": {`# INVOICE §ref§

From: §org§, VAT GB§num§482910
To: §person§, §addr§

| Item | Qty | Net |
| Consulting, October | 12 | §money§ |
| Travel expenses | 1 | §money§ |

Payment by bank transfer to IBAN §iban§ (BIC §bic§), reference order §order§.
Please pay within 30 days.`},
		"en-US": {`INVOICE
Invoice # §ref§      Date: §date§

Bill to: §person§, §addr§
Phone §phone§

Description                    Amount
Annual maintenance             §money§
Setup fee                      §money§

Pay by ACH: routing §routing§ account §acct§. Card payments: tracking order no. §ordercard§.`},
		"de": {`# Rechnung Nr. §ref§

Rechnungsempfänger: §person§, §addr§

| Pos. | Leistung | Betrag |
| 1 | Beratung Oktober | §money§ |
| 2 | Reisekosten | §money§ |

Bitte überweisen Sie auf IBAN §iban§ (BIC §bic§). Verwendungszweck: Bestellung §order§.
USt-IdNr. DE§num§4455071`},
		"fr": {`# FACTURE n° §ref§

Client : §person§
Adresse : §addr§

| Désignation | Quantité | Montant HT |
| Maintenance annuelle | 1 | §money§ |

Règlement par virement : IBAN §iban§ — BIC §bic§. Commande §order§.`},
		"es": {`# Factura §ref§

Cliente: §person§ (DNI §dni§)
Dirección: §addr§

| Concepto | Importe |
| Servicios de consultoría | §money§ |

Pago por transferencia a la cuenta §iban§. Pedido §order§.`},
		"it": {`# Fattura n. §ref§

Cliente: §person§, codice fiscale §cf§
Indirizzo: §addr§

| Descrizione | Importo |
| Assistenza tecnica | §money§ |

Bonifico su IBAN §iban§. Ordine §order§.`},
		"nl": {`# Factuur §ref§

Aan: §person§, §addr§
Rekeningnummer: §iban§

| Omschrijving | Bedrag |
| Advieswerk | §money§ |

Betaling binnen 14 dagen. Ordernummer §order§.`},
		"sv": {`# Faktura §ref§

Kund: §person§, §addr§

| Beskrivning | Belopp |
| Konsulttjänster | §money§ |

Betala till bankgiro eller IBAN §iban§. Ordernummer §order§.`},
	}))
	reg(proseSpec(split, "forecast_memo", "finance", "forecast", "restricted", 10, doc, map[string][]string{
		"en-US": {`@header ⟦business.confidential_marking|CONFIDENTIAL - DO NOT FORWARD⟧
# Q4 outlook (draft)

Team, ahead of the earnings call: §!business.financial_forecast:we now expect Q4 revenue of $48.2 million, about 6 percent above the guidance we gave investors, and operating income of $9.1 million§. Nothing here has been released. Please keep it inside the finance group until §date§.

Questions to §person§, §email§.`,
			`# Re: flash numbers

Flash for the quarter is in. §!business.financial_forecast:Net sales 112.4m vs. 104.0m plan; EBITDA margin 17.9 percent, unaudited and not yet published§. We will brief the board on §date§. Please do not put this in the shared tracker.`},
		"de": {`# Prognose Geschäftsjahr — intern

§!business.financial_forecast:Für das Geschäftsjahr erwarten wir einen Umsatz von 212 Mio. Euro und ein EBIT von 31 Mio. Euro, deutlich über der veröffentlichten Prognose§. Die Zahlen sind noch nicht veröffentlicht und unterliegen der Ad-hoc-Pflicht.

Ansprechpartner: §person§, §phone§`},
		"fr": {`# Note — résultats provisoires

§!business.financial_forecast:Le chiffre d'affaires du semestre atteindrait 87 millions d'euros, soit 8 % de plus que l'objectif communiqué au marché, et le résultat net 11 millions§. Ces éléments ne sont pas publics.

Contact : §person§`},
		"ja": {`# 業績見通し（社外秘）

§!business.financial_forecast:今期の売上高は前年比12％増の480億円、営業利益は52億円となる見込みで、公表済みの予想を上回る§。決算発表前のため、取り扱いに注意してください。

担当：§person§`},
	}))
}
