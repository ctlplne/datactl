package documents

// Personnel files, pay rounds and recruitment.
func init() {
	prDoc("cv_applicant", "hr", "confidential", 12, prOffi, map[string][]string{
		"en-GB": {`# Curriculum vitae

§person§

§addr§ · §phone§ · §email§ · born §dob§

## Profile

‹Nine|Four|Fifteen› years in ‹logistics|catering|field service|accounts›.

## Experience

- 2019 to now: team lead, §pr_firm§
- 2015 to 2019: assistant, §pr_firm#2§

## Referees

§person#2§, §email#2§, §phone#2§`},
		"de": {`# Lebenslauf

§person§
§addr§
Telefon: §phone§ · E-Mail: §email§
Geboren am §dob§ · Staatsangehörigkeit: ⟦personal.nationality|deutsch⟧

## Berufserfahrung

- seit 2020: Disponentin bei §pr_firm§
- 2016–2020: Sachbearbeitung`},
		"fr": {`# Curriculum vitae

§person§, §pr_age§ ans
§addr§
§email§ — §phone§

## Parcours

- Responsable de rayon chez §pr_firm§
- Permis B, mobile dans toute la région`},
		"es": {`# Currículum

§person§, DNI §dni§
§addr§ · §email§ · §phone§
Fecha de nacimiento: §dob§

## Experiencia

- Jefe de almacén en §pr_firm§`},
	})
	prDoc("employment_contract", "hr", "confidential", 10, prOffi, map[string][]string{
		"en-GB": {`# Contract of employment

⟦legal.contract|This contract is made between §org§ (the Employer) and §person§ of §addr§ (the Employee)⟧.

⟦legal.contract|The Employee's gross salary is §salary§ per year, paid monthly in arrears⟧.

⟦legal.contract|After a probation of six months either party may end the employment on one month's notice⟧.

Start date §date§ · NI number §nino§ · Staff number §empid§

Signed: §person§ / §person#2§`},
		"it": {`# Contratto di lavoro

⟦legal.contract|Tra la società §org§ e §person§, codice fiscale §cf§, si stipula il presente contratto di lavoro subordinato⟧.

⟦legal.contract|La retribuzione annua lorda è pari a §salary§, corrisposta in tredici mensilità⟧.

Residenza: §addr§. Data di nascita: §dob§.`},
		"nl": {`# Arbeidsovereenkomst

⟦legal.contract|De ondergetekenden, §org§ en §person§, wonend §addr§, komen het volgende overeen⟧.

⟦legal.contract|Het brutojaarsalaris bedraagt §salary§ en de proeftijd is twee maanden⟧.

BSN: §bsn§ · geboortedatum: §dob§`},
	})
	prDoc("offer_email", "hr", "restricted", 9, prMails, map[string][]string{
		"en-US": {`Hi §person§,

Delighted to confirm: we would like you to join §org§ as ‹analyst|planner|technician›. Base pay is §salary§ with a sign-on of §bonus§.

Please send your SSN through the portal, not by reply. Your start is §date§.

§person#2§`},
		"sv": {`Hej §person§,

Vi erbjuder dig tjänsten. Månadslönen motsvarar en årslön på §salary§ och tillträde sker §date§.

Skicka ditt personnummer via portalen.

§person#2§`},
	})
	prGridSpec(prTab{ID: "salary_review_sheet", Dept: "hr", Tier: "restricted", Lang: "en-GB de fr nl en-US", Formats: prSheet, N: 12,
		Pre: []string{"Pay review ‹2025|2026›, ‹draft|for calibration›"}, Cols: []string{
			"Employee number=empid", "Name=person", "Grade=w:G4|G5|G6|G7", "Current salary=salary", "Proposed=salary#2", "Bonus=bonus",
			"Rating=t:⟦employment.performance|strong year⟧^⟦employment.performance|below expectations⟧^⟦employment.performance|meets expectations⟧"}})
	prGridSpec(prTab{ID: "staff_directory_export", Dept: "hr", Tier: "internal", Lang: "en-GB de es pl sv", Formats: prGrid, N: 12, Bare: true, Cols: []string{
		"mail=email", "full_name=person", "mobile=phone", "site=w:HQ|Depot 2|Lab|Remote", "cost_centre=n:1000-9999"}})
	prGridSpec(prTab{ID: "emergency_contacts", Dept: "hr", Tier: "confidential", Lang: "en-US fr it", Formats: prSheet, N: 8, Cols: []string{
		"Employee=person", "Employee ID=empid", "Home address=addr", "Contact person=person#2", "Contact phone=phone#2", "Medical note=t:⟦health.condition|severe penicillin allergy⟧^^^⟦health.condition|type 1 diabetic, carries glucose⟧^"}})
	prDoc("disciplinary_letter", "hr", "restricted", 10, prOffi, map[string][]string{
		"en-GB": {`§person§
§addr§

Dear §person§,

Following the meeting on §date§, attended by §person#2§, ⟦employment.performance|you are issued with a final written warning for unauthorised absence on three occasions⟧.

⟦employment.performance|The warning stays on your record for twelve months⟧. You may appeal within five working days.

Payroll number §empid§`},
		"de": {`Frau/Herr §person§
§addr§

Abmahnung

⟦employment.performance|Sie sind am §date§ erneut ohne Entschuldigung zu spät zur Schicht erschienen⟧. ⟦employment.performance|Im Wiederholungsfall müssen Sie mit der Kündigung rechnen⟧.

Personalnummer §pr_empno§ · i. A. §person#2§`},
		"es": {`§person§
§addr§

Carta de sanción

⟦employment.performance|Se le comunica una sanción de suspensión por incumplir de forma reiterada las normas de seguridad⟧.

DNI §dni§ · Nº de empleado §pr_empno§`},
	})
	prDoc("reference_letter", "hr", "confidential", 9, prOffi, map[string][]string{
		"en-US": {`To whom it may concern,

§person§ reported to me for ‹two|three› years. ⟦employment.performance|Their work was consistently above what the role required, and they were rated in the top tier both years⟧.

Reach me at §email#2§ or §phone#2§.

§person#2§`},
		"pl": {`Referencje

§person§ pracował(a) w naszym dziale. ⟦employment.performance|Oceny roczne były bardzo dobre, a terminy zawsze dotrzymane⟧.

W razie pytań: §email#2§, tel. §phone#2§.
§person#2§`},
	})
	prPlain("hris_api_dump", "hr", "restricted", "json", 9, "en-US", `{"page":1,"workers":[
«3-9
 {"workerId":"§empid§","displayName":"§person§","workEmail":"§email§","birthDate":"§dob§","ssn":"§ssn§","annualSalary":"§salary§","homeAddress":"§addr§"},
»
 null],"next":null}`)
	prDoc("sickness_absence_thread", "hr", "restricted", 9, prMails, map[string][]string{
		"en-GB": {`Morning §person#2§,

§person§ rang in. ⟦health.condition|They have shingles and the doctor has signed them off for two weeks⟧. Cover for the Friday run is needed.

Their number if you must: §phone§

§person#3§`},
		"de": {`Hallo §person#2§,

§person§ fällt aus. ⟦health.condition|Verdacht auf Lungenentzündung, krankgeschrieben bis Monatsende⟧.

Gruß
§person#3§`},
	})
	prOne("interview_feedback", "hr", "confidential", "en-US", 9, prNotes, `# Interview panel notes

Candidate: §person§ (§email§). Panel: §person#2§, §person#3§.

- Technical: ‹strong|uneven|good›
- They expect §salary§; current package is §salary#2§.
- Lives at §addr§, would need relocation.

Recommendation: ‹hire|second round|decline›.`)
}
