package documents

// Public authorities, schools, charities and the courts.
func init() {
	prDoc("benefit_application", "public_sector", "restricted", 10, prOffi, map[string][]string{
		"en-GB": {`# Housing support application

| Applicant | §person§ |
| Date of birth | §dob§ |
| National Insurance | §nino§ |
| Address | §addr§ |
| Telephone | §phone§ |
| Nationality | ⟦personal.nationality|Eritrean, with settled status⟧ |
| Monthly income | §txn§ |

⟦health.condition|I cannot climb stairs because of severe arthritis in both knees⟧.

Payments to §acct§, please.`},
		"nl": {`# Aanvraag toeslag

Aanvrager: §person§, BSN §bsn§, geboren op §dob§.
Adres: §addr§. Telefoon §phone§.
Partner: §person#2§, BSN §bsn#2§.

Uitbetaling op §iban§.`},
		"pl": {`# Wniosek o świadczenie

Wnioskodawca: §person§, PESEL §pesel§, urodzony(-a) §dob§.
Adres zamieszkania: §addr§, telefon §phone§.
Dziecko: §person#2§, PESEL §pesel#2§.
Rachunek bankowy: §iban§.`},
	})
	prDoc("tax_assessment_notice", "public_sector", "restricted", 9, prOffi, map[string][]string{
		"de": {`# Bescheid über Einkommensteuer

Herrn/Frau §person§
§addr§

Identifikationsnummer §detax§

Nach Prüfung Ihrer Erklärung ergibt sich eine Erstattung von §txn§ Euro auf das Konto §iban§.

Rückfragen: §pr_hotline§`},
		"fr": {`# Avis d'impôt

§person§
§addr§

N° fiscal §num§§num#2§ · N° SS §nir§

Le remboursement de §txn§ euros sera versé sur le compte §iban§.`},
	})
	prPlain("civil_registry_export", "public_sector", "restricted", "xml", 9, "es", `<?xml version="1.0" encoding="UTF-8"?>
<padron municipio="‹Ribera|Almendral|Castrillo›">
«3-9
  <habitante>
    <nombre>§person§</nombre>
    <dni>§dni§</dni>
    <nacimiento>§dob§</nacimiento>
    <domicilio>§addr§</domicilio>
  </habitante>
»
</padron>`)
	prDoc("residence_permit_letter", "public_sector", "restricted", 9, prOffi, map[string][]string{
		"en-GB": {`Dear §person§,

Your application for leave to remain has been received. We note your passport §passport§, nationality ⟦personal.nationality|Nepalese⟧, date of birth §dob§ and address §addr§.

Biometric enrolment reference §pr_voice§.

Casework team`},
		"sv": {`Hej §person§,

Din ansökan om uppehållstillstånd är registrerad. Passnummer §passport§, medborgarskap ⟦personal.nationality|brasilianskt⟧, född §dob§, adress §addr§.`},
	})
	prDoc("parking_penalty_notice", "public_sector", "internal", 9, prOffi, map[string][]string{
		"en-GB": {`# Penalty charge notice §pr_docnum§

Keeper: §person§, §addr§

Vehicle seen on §pr_street§ on §date§. Pay §money§ within fourteen days, or §money#2§ after that.

Appeals: §pr_hotline§ · §pr_rolebox§`},
	})
	prDoc("school_enrolment", "education", "restricted", 10, prOffi, map[string][]string{
		"en-US": {`# Enrolment form

Student: §person§ · born §dob§ · age §pr_age§
Home: §addr§
Parent or guardian: §person#2§, §phone#2§, §email#2§

Religion (optional): ⟦personal.religion|Muslim, fasting during Ramadan⟧
Health: ⟦health.condition|peanut allergy, carries an adrenaline pen⟧`},
		"fr": {`# Fiche d'inscription

Élève : §person§, né(e) le §dob§
Adresse : §addr§
Responsable légal : §person#2§, §phone#2§, §email#2§

Santé : ⟦health.condition|asthme d'effort, traitement à l'école⟧`},
		"de": {`# Anmeldung

Schülerin/Schüler: §person§, geboren am §dob§
Anschrift: §addr§
Erziehungsberechtigt: §person#2§, §phone#2§
Konfession: ⟦personal.religion|alevitisch⟧`},
	})
	prGridSpec(prTab{ID: "class_register", Dept: "education", Tier: "confidential", Lang: "en-GB it es", Formats: prSheet, N: 9, Cols: []string{
		"Pupil=person", "Date of birth=dob", "Guardian phone=phone", "Free meals=w:yes|no", "Support need=t:⟦health.condition|dyslexia, extra time in exams⟧^^^⟦health.condition|hearing loss in the left ear⟧^^"}})
	prDoc("student_support_plan", "education", "restricted", 9, prWide, map[string][]string{
		"en-GB": {`@header §!business.confidential_marking:CONFIDENTIAL§
# Individual support plan

Pupil: §person§

⟦health.condition|§person§ has a diagnosis of attention deficit hyperactivity disorder⟧. ⟦health.condition|Medication is taken at lunchtime under supervision⟧.

Coordinator §person#2§, parent contact §email#3§.`},
		"nl": {`# Ondersteuningsplan

Leerling: §person§

⟦health.condition|Bij de leerling is autisme vastgesteld; prikkels in de kantine zijn lastig⟧.

Mentor: §person#2§. Ouders: §phone§.`},
	})
	prDoc("donor_followup_letter", "charity", "confidential", 9, prOffi, map[string][]string{
		"en-GB": {`Dear §person§,

Thank you for your regular gift of §txn§ from account §iban§. We hold your address as §addr§ and your email as §email§.

If you would like the receipt elsewhere, call §pr_hotline§.`},
	})
	prDoc("charity_case_note", "charity", "restricted", 9, prNotes, map[string][]string{
		"en-GB": {`# Case note

Client §person§, age §pr_age§, currently sleeping at §addr§.

⟦health.condition|Says they stopped their schizophrenia medication a month ago⟧. ⟦personal.orientation|Disclosed that family threw them out after learning they are gay⟧.

Key worker §person#2§, client phone §phone§.`},
		"es": {`# Nota de seguimiento

Usuaria §person§, §pr_age§ años, NIE §nie§.

⟦health.condition|Refiere ansiedad y ataques de pánico desde la pérdida del empleo⟧. Teléfono §phone§.`},
	})
	prDoc("court_claim_form", "legal", "confidential", 10, prOffi, map[string][]string{
		"en-GB": {`# In the county court — claim §pr_docnum§

Claimant: §person§ of §addr§
Defendant: §person#2§ of §addr#2§

The claimant says the defendant owes §money§ for work done in §date§ and asks for judgment with interest.

Claimant's solicitor: §person#3§, §email#3§`},
		"fr": {`# Assignation

Demandeur : §person§, demeurant §addr§, né(e) le §dob§
Défendeur : §person#2§, demeurant §addr#2§

Il est demandé au tribunal de condamner le défendeur au paiement de §money§.`},
		"it": {`# Ricorso

Ricorrente: §person§, C.F. §cf§, residente in §addr§
Resistente: §pr_firm§

Il ricorrente chiede il pagamento di §money§ a titolo di differenze retributive.`},
	})
	prDoc("witness_statement", "legal", "confidential", 9, prOffi, map[string][]string{
		"en-GB": {`# Witness statement

I am §person§, born on §dob§, living at §addr§.

On §date§ I saw §person#2§ leave the loading bay. ⟦health.condition|I wear glasses for short sight and had them on⟧.

I believe the facts in this statement are true.`},
		"de": {`# Zeugenaussage

Ich heiße §person§, bin §pr_age§ Jahre alt und wohne §addr§.

Am §date§ habe ich §person#2§ an der Laderampe gesehen. Telefonisch erreichbar unter §phone§.`},
	})
	prDoc("police_style_incident_log", "public_sector", "restricted", 9, prNotes, map[string][]string{
		"en-US": {`# Incident §pr_docnum§

Reporting party §person§, DOB §dob§, DL §pr_dlic§, cell §phone§.

Subject §person#2§ last seen near §pr_placename§ Street; approx §pr_age§ years. Phone location at §pr_geo§.

Officer notes entered by §user§.`},
	})
}
