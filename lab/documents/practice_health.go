package documents

// Hospital and practice paperwork.
func init() {
	prDoc("discharge_summary", "health", "restricted", 10, prOffi, map[string][]string{
		"en-GB": {`@header §org§ · Discharge summary
# Discharge summary

Patient: §person§, DOB §dob§, NHS No. §nhs§
Hospital number §mrn§ · Address: §addr§

Consultant: Dr §person#2§

⟦health.condition|Admitted with community acquired pneumonia and treated with intravenous antibiotics⟧. Diagnosis coded §icd§.

## Medication on leaving

- ⟦health.condition|Amoxicillin 500 mg three times daily for five days⟧

GP to review in ‹two|six› weeks. Next of kin: §person#3§, §phone#3§.`},
		"de": {`@header §org§ · Entlassbrief
# Vorläufiger Entlassbrief

Patient: §person§, geboren am §dob§, wohnhaft §addr§
Fallnummer §mrn§ · Versichertennummer §memberid§

⟦health.condition|Stationäre Aufnahme bei akuter Appendizitis, laparoskopisch operiert⟧. Diagnose §icd§.

Weiterbehandlung durch den Hausarzt. Behandelnde Ärztin: Dr. §person#2§.`},
	})
	prDoc("referral_letter", "health", "restricted", 9, prOffi, map[string][]string{
		"en-GB": {`Dear Dr §person#2§,

Re: §person§, born §dob§, NHS §nhs§, of §addr§

Thank you for seeing this ‹gentleman|lady|patient›. ⟦health.condition|Over three months there has been worsening knee pain with swelling, not helped by physiotherapy⟧. ⟦health.condition|Past history includes hypertension treated with ramipril⟧.

Contact number §phone§.

With kind regards
§person#3§`},
		"fr": {`Cher confrère, Dr §person#2§,

Je vous adresse §person§, né(e) le §dob§, n° de sécurité sociale §nir§, demeurant §addr§.

⟦health.condition|La patiente présente une insuffisance thyroïdienne et une fatigue persistante depuis le printemps⟧.

Bien confraternellement,
Dr §person#3§`},
	})
	prPlain("lab_result_message", "health", "restricted", "txt", 10, "en-US", `MSH|^~\&|LAB|§org§|EHR|CLINIC|20250‹3|6|9›1‹2|4|8›||ORU^R01|§num§|P|2.5
PID|1||§mrn§^^^MR||§person§||§dob§|‹F|M|U›|||§addr§||§phone§
OBR|1|§pr_order§||57021-8^CBC
OBX|1|NM|718-7^Hemoglobin||‹9.1|11.4|14.8›|g/dL|12.0-16.0|‹L|N›
OBX|2|NM|4548-4^HbA1c||‹5.4|7.9|9.6›|%|4.0-5.6|‹N|H›
DG1|1||§icd§^^ICD10
ORC|RE|§pr_order§|||||||||§npi§^§person#2§`)
	prDoc("prescription_record", "health", "restricted", 10, prOffi, map[string][]string{
		"en-US": {`# Prescription

Patient: §person§ · DOB §dob§
Address: §addr§
Insurance member ID: §memberid§

⟦health.condition|Metformin 850 mg twice daily for type 2 diabetes⟧

Prescriber: Dr §person#2§ · NPI §npi§ · DEA §dea§
Pharmacy phone §pr_hotline§`},
		"nl": {`# Recept

Patiënt: §person§, geboren §dob§, BSN §bsn§
Adres: §addr§

⟦health.condition|Salbutamol inhalator bij astma, zo nodig twee pufjes⟧

Voorschrijver: dr. §person#2§`},
	})
	prMail("appointment_bulk_notice", "health", 8, "en-GB", "Changes to clinic opening hours", `Dear patients,

From §date§ the clinic at §pr_shopaddr§ opens at ‹7:30|8:30›. ⟦~health.condition~seasonal advice about nobody in particular|Flu vaccinations are available for anyone with a long-term condition⟧.

Reception: §pr_hotline§`)
	prDoc("appointment_letter", "health", "restricted", 9, prOffi, map[string][]string{
		"en-GB": {`Dear §person§,

§addr§

An appointment has been booked for you in the ‹cardiology|oncology|renal› clinic on §date§. Your hospital number is §mrn§ and NHS number §nhs§.

⟦health.condition|This follows your recent scan, which showed a small mass in the left kidney⟧.

If you cannot attend, telephone §pr_hotline§.`},
		"es": {`Estimado/a §person§:

§addr§

Tiene cita el §date§. DNI §dni§, historia clínica §mrn§, teléfono de contacto §phone§.

⟦health.condition|La revisión es por su diagnóstico de glaucoma en ambos ojos⟧.

Atentamente,
Admisión`},
	})
	prGridSpec(prTab{ID: "ward_census", Dept: "health", Tier: "restricted", Lang: "en-GB de fr es", Formats: prSheet, N: 10, Rows: [2]int{8, 18},
		Pre: []string{"Ward census, ‹night|day› shift"}, Cols: []string{
			"Bed=n:1-30", "Patient=person", "DOB=dob", "MRN=mrn", "Diagnosis code=icd", "Note=t:⟦health.condition|nil by mouth before surgery⟧^⟦health.condition|on insulin sliding scale⟧^review bloods^^⟦health.condition|falls risk after a stroke⟧"}})
	prScan("scanned_consent_form", "health", "restricted", "en-GB", 10, `CONSENT TO TREATMENT

Full name: §person§
Date of birth: §dob§
NHS number: §nhs§
Address: §addr§

Procedure: ⟦health.condition|removal of gallbladder under general anaesthetic⟧

I confirm that the risks have been explained to me and that I may withdraw at any time.

Signature ______________   Witness: §person#2§`)
	prPlain("imaging_report_json", "health", "restricted", "json", 9, "en-US", `{
  "study_uid": "1.2.840.§num§.§num#2§.§num#3§",
  "patient": {"name": "§person§", "birthDate": "§dob§", "mrn": "§mrn§"},
  "referrer": {"name": "§person#2§", "npi": "§npi§"},
  "impression": "⟦health.condition|Fracture of the distal radius without displacement⟧",
  "codes": ["§icd§"],
  "software": "§ver§"
}`)
	prDoc("occupational_health_report", "hr", "restricted", 9, prOffi, map[string][]string{
		"en-GB": {`# Occupational health report

Employee §person§ (staff number §empid§), seen at the request of §person#2§.

⟦health.condition|There is a diagnosis of multiple sclerosis; fatigue is worse in the afternoons⟧. We advise later starts and no night work.

This report is shared with consent. Review in six months.`},
		"sv": {`# Utlåtande från företagshälsovården

Medarbetare §person§, personnummer §pnr§, anställningsnummer §empid§.

⟦health.condition|Medarbetaren har ryggbesvär efter ett diskbråck och behöver höj- och sänkbart bord⟧.

Kontakt: §email§, §phone§.`},
	})
}
