package documents

// Do not read this file if you work on detectors. It holds prose of the blind
// split of the document corpus: personnel documents.

func init() {
	blind(
		bt{ID: "handover_note", Dept: "hr", Tier: "confidential", N: 12, Fmts: fm("txt md docx eml"), Fr: F{
			"en-GB": {`# Handover - back on §date§
Hi all,
I'm off from tomorrow till the end of the month, everything urgent is below.
- Payroll queries go to §person#2§ (§email#2§, desk §phone#2§)
- The supplier portal login is shared: user §user§ and password §passwd§ - change it after your first week please
- Mum's mobile if you really cannot reach me, emergencies only: §phone§
Thursday call with the auditors stays in the diary, don't move it.
§person§`},
			"de": {`# Übergabe Urlaubsvertretung
Hallo zusammen,
ab Montag bin ich bis zum §date§ nicht erreichbar. Die Vertretung macht §person#2§ (§email#2§).
Offen ist noch die Reisekostenabrechnung von §person#3§, für die Erstattung bitte diese IBAN nehmen: §iban#3§.
Das Passwort für den gemeinsamen Scanner-Account lautet §passwd§, bitte nicht weitergeben.
Im Notfall privat: §phone§
Viele Grüße
§person§`},
			"fr": {`# Passation de dossiers
Objet : absence du §date§ au retour
Merci de traiter les points suivants pendant mon absence :
- relance des factures clients : voir avec §person#2§, joignable au §phone#2§ ;
- le compte partagé de la plateforme d'achats est §user§, mot de passe §passwd§ ;
- clé USB de sauvegarde dans le tiroir du bas, rien d'autre à signaler.
Cordialement,
§person§`},
			"ja": {`# 引き継ぎメモ
休暇中の引き継ぎです。
- 経理のお問い合わせは §person#2§ さん（§email#2§、直通 §phone#2§）へお願いします。
- 共有フォルダの管理アカウントは §user§、パスワードは §passwd§ です。戻り次第変更します。
- 緊急時の私用連絡先：§phone§
よろしくお願いいたします。
§person§`},
		}},
		bt{ID: "shift_schedule", Dept: "hr", Tier: "internal", N: 12, Fmts: fm("txt docx html pdf"), Fr: F{
			"en-GB": {`# Night shift rota, ward B - week 14
| Day | Name | Mobile | Bleep |
| Mon | §person#1§ | §phone#1§ | 4412 |
| Tue | §person#2§ | §phone#2§ | 4413 |
| Wed | §person#3§ | §phone#3§ | 4412 |
Swaps only through the ward clerk. If the lift is out use the back stairs, security desk is §rolephone§.`},
			"es": {`# Turnos de reparto, semana 23
| Día | Conductor | Móvil |
| lunes | §person#1§ | §phone#1§ |
| martes | §person#2§ | §phone#2§ |
| miércoles | §person#3§ | §phone#3§ |
Quien no pueda venir avisa al jefe de almacén (§person#4§, §phone#4§) antes de las 6.
Central de la empresa: §rolephone§`},
			"pt": {`# Escala de plantão
Equipe de sobreaviso do fim de semana:
- §person#1§ - celular §phone#1§
- §person#2§ - celular §phone#2§
Troca de plantão só com autorização da coordenação. Ramal geral: §rolephone§.`},
			"hi": {`# रात्रि पाली सूची
| दिन | नाम | मोबाइल |
| सोमवार | §person#1§ | §phone#1§ |
| मंगलवार | §person#2§ | §phone#2§ |
पाली बदलने के लिए सुपरवाइज़र §person#3§ को §phone#3§ पर बताएं। मुख्य कार्यालय: §rolephone§`},
		}},
		bt{ID: "union_notice", Dept: "hr", Tier: "internal", N: 12, Fmts: fm("txt pdf docx html"), Fr: F{
			"en-US": {`# Notice to members - works council election
The ballot box will be in the canteen on §date§ from 11 to 14h.
Your representatives for the shop floor are §person#1§ (§phone#1§) and §person#2§ (§email#2§).
Questions about overtime pay: ask us, not the line manager. Please do not discuss the ballot on the shared drive.`},
			"de": {`# Betriebsratswahl - Hinweise an die Belegschaft
Die Wahl findet am §date§ im Pausenraum statt. Wahlvorstand: §person#1§ (Tel. §phone#1§), §person#2§ (§email#2§).
Wer Briefwahl möchte, meldet sich bitte bis Freitag bei uns. Fragen zu Schichtzulagen bitte nicht an die Abteilungsleitung, sondern an den Betriebsrat.`},
			"fr": {`# Information du comité social et économique
Réunion d'information syndicale le §date§ à 12 h 30, salle Mistral.
Vos élus : §person#1§ (§email#1§) et §person#2§ (poste §phone#2§).
Sujet : calendrier des congés d'été et prime de fin d'année.`},
			"it": {`# Comunicato RSU
Assemblea retribuita giovedì §date§ in mensa. Referenti: §person#1§ (§phone#1§), §person#2§ (§email#2§).
Ordine del giorno: turni, banca ore, premio di risultato.`},
		}},
		bt{ID: "whistleblower_report", Dept: "hr", Tier: "restricted", N: 12, Fmts: fm("txt docx pdf eml"), Fr: F{
			"en-GB": {`# Report through the speak-up channel
@footer ⟦business.confidential_marking|Confidential - speak-up office only⟧
Submitted anonymously, reference §ref§.
I am writing about §person#1§, head of purchasing. Since spring orders above the approval limit are split in two so that nobody else has to sign. Two suppliers are owned by the cousin of §person#1§, §person#2§.
My manager knows. When I asked, I was told to focus on my own work.
⟦employment.performance|§person#1§ received a written warning in 2022 for the same pattern, according to the finance team.⟧
You can reach me through the portal only. Do not try to find out who I am.`},
			"de": {`# Hinweis über das Hinweisgebersystem
Eingang: §date§, Aktenzeichen §ref§
Ich möchte auf Unregelmäßigkeiten bei den Reisekosten von §person#1§ hinweisen. Mehrere Belege wurden doppelt eingereicht, die Erstattung ging auf das Konto §iban#1§.
⟦employment.performance|§person#1§ ist laut Personalakte bereits einmal abgemahnt worden.⟧
Bitte behandeln Sie meine Angaben vertraulich.`},
			"nl": {`# Melding vertrouwenspersoon
Ik meld een vermoeden van ongewenst gedrag door §person#1§ op de afdeling inkoop. Getuigen zijn §person#2§ (§email#2§) en §person#3§.
⟦employment.performance|§person#1§ kreeg vorig jaar een officiële waarschuwing na eerdere klachten.⟧
Graag vertrouwelijk behandelen, ik wil niet dat mijn leidinggevende dit weet.`},
			"sv": {`# Visselblåsarrapport
Jag vill anmäla misstänkta oegentligheter kring §person#1§ som ansvarar för inköp. Ärendet gäller fakturor som godkänts utan beställning.
⟦employment.performance|§person#1§ fick en skriftlig varning förra året enligt personalavdelningen.⟧
Du når mig på §email#2§ men svara inte från jobbmejlen.`},
		}},
		bt{ID: "minutes_personnel_matter", Dept: "hr", Tier: "restricted", N: 12, Fmts: fm("txt docx md pdf"), Fr: F{
			"en-IN": {`# Minutes - management meeting, §date§
Present: §person#1§, §person#2§, §person#3§.
1. Budget: agreed to hold the hiring freeze until September.
2. Facilities: new coffee machine approved, 400 max.
3. Personnel (not for circulation): ⟦employment.performance|§person#4§ will be put on a formal performance improvement plan after three missed targets.⟧ HR to prepare the letter. §person#2§ to inform §person#4§ on Monday.
4. AOB: Christmas party booked for the 12th.`},
			"fr": {`# Compte rendu du comité de direction
Présents : §person#1§, §person#2§.
1. Budget formation : reporté au prochain trimestre.
2. Point RH (confidentiel) : ⟦employment.performance|§person#3§ fait l'objet d'un avertissement écrit pour retards répétés.⟧ Entretien préalable fixé au §date§.
3. Divers : renouvellement du parc d'imprimantes.`},
			"pl": {`# Protokół zarządu
Obecni: §person#1§, §person#2§.
Punkt 3 (poufny): ⟦employment.performance|§person#3§ otrzymał naganę z wpisem do akt za nieprzestrzeganie procedur bezpieczeństwa.⟧
Punkt 4: zakup nowych laptopów odroczony do kwietnia.`},
			"es": {`# Acta de la reunión de dirección
Asistentes: §person#1§ y §person#2§.
Se trató la reorganización de turnos. Asunto personal: ⟦employment.performance|§person#3§ recibirá una amonestación escrita por incumplimiento reiterado de objetivos.⟧
Próxima reunión: §date§.`},
		}},
		bt{ID: "disciplinary_letter", Dept: "hr", Tier: "restricted", N: 12, Fmts: fm("docx pdf txt rtf"), Fr: F{
			"en-US": {`§person#1§
§addr#1§
§date§
Dear §person#1§,
⟦employment.performance|Following the hearing on 3 March we confirm a final written warning for repeated breaches of the attendance policy.⟧
The warning stays on your file for twelve months. You may appeal in writing within five working days to §person#2§, Head of People.
Yours sincerely,
§person#3§`},
			"de": {`§person#1§
§addr#1§
Abmahnung
Sehr geehrte(r) §person#1§,
⟦employment.performance|wir mahnen Sie wegen unentschuldigten Fehlens am 14. und 15. des Monats ab.⟧
Im Wiederholungsfall müssen wir mit arbeitsrechtlichen Konsequenzen bis zur Kündigung rechnen.
Mit freundlichen Grüßen
§person#2§`},
			"it": {`Spett.le §person#1§, residente in §addr#1§
Oggetto: contestazione disciplinare
⟦employment.performance|Le contestiamo l'assenza ingiustificata dei giorni 8 e 9 e Le comminiamo la sospensione di due giorni senza retribuzione.⟧
Può presentare le sue giustificazioni entro cinque giorni.
§person#2§, Ufficio del personale`},
			"pt": {`À senhora/ao senhor §person#1§, CPF §cpf#1§
Assunto: advertência por escrito
⟦employment.performance|Fica registrada advertência por atrasos reiterados nos últimos três meses.⟧
Solicitamos ciência no verso.
§person#2§ - Recursos Humanos`},
		}},
		bt{ID: "absence_report", Dept: "hr", Tier: "restricted", N: 12, Fmts: fm("txt eml pdf docx"), Fr: F{
			"de": {`# Krankmeldung
Mitarbeiter: §person#1§, Personalnummer §empid#1§
⟦health.condition|§person#1§ ist wegen einer Bandscheibenvorfall-Operation bis zum §date§ krankgeschrieben.⟧
Die AU-Bescheinigung liegt bei. Rückfragen an §person#2§ in der Personalabteilung.`},
			"pl": {`# Zgłoszenie nieobecności
Pracownik: §person#1§ (nr §empid#1§), PESEL §pesel#1§
⟦health.condition|§person#1§ przebywa na zwolnieniu lekarskim z powodu zapalenia płuc i antybiotykoterapii.⟧
Dalsze informacje: §person#2§, dział kadr.`},
			"sv": {`# Sjukanmälan
Anställd: §person#1§, personnummer §pnr#1§
⟦health.condition|§person#1§ är sjukskriven på grund av utmattningssyndrom och står under behandling.⟧
Läkarintyg skickas via post. Kontakt: §person#2§, HR.`},
			"nl": {`# Ziekmelding
Medewerker §person#1§, BSN §bsn#1§
⟦health.condition|§person#1§ is thuis wegens een burn-out en onder behandeling van de bedrijfsarts.⟧
Verwacht herstel: §date§. Contact: §person#2§.`},
		}},
		bt{ID: "job_offer", Dept: "hr", Tier: "restricted", N: 12, Fmts: fm("docx pdf txt odt"), Fr: F{
			"en-US": {`§date§
§person#1§
§addr#1§
Dear §person#1§,
We are delighted to offer you the position of Senior Analyst. Your base salary will be §salary#1§ per year and you are eligible for a bonus of up to §bonus#1§. Please return the signed copy together with your SSN §ssn#1§ for the payroll set-up.
Sincerely,
§person#2§`},
			"en-IN": {`Date: §date§
To, §person#1§, §addr#1§
Subject: Offer of employment
We are pleased to offer you the role of Manager - Operations at a CTC of §salary#1§ per annum. Please submit your PAN §inpan#1§ and Aadhaar §aadhaar#1§ on joining.
Authorised signatory: §person#2§`},
			"ja": {`§person#1§ 様
雇用条件のご案内
基本給は年額 §salary#1§、賞与は §bonus#1§ を上限とします。入社手続きにはマイナンバー §mynum#1§ をご用意ください。
人事部 §person#2§`},
			"zh": {`§person#1§ 先生/女士：
我们很高兴通知您已被录用。年薪为 §salary#1§，另有最高 §bonus#1§ 的年终奖金。入职时请携带身份证（§cnid#1§）。
人力资源部 §person#2§`},
			"en-GB": {`Private and confidential
§person#1§, §addr#1§
We are pleased to offer you the post of Finance Officer on a salary of §salary#1§ a year. Please bring your passport and your NI number §nino#1§ to your first day.
§person#2§, People Team`},
		}},
		bt{ID: "exit_interview", Dept: "hr", Tier: "restricted", N: 6, Fmts: fm("txt docx md"), Fr: F{
			"en-GB": {`# Exit interview notes
Employee: §person#1§ (§empid#1§)  Interviewer: §person#2§
Reason for leaving: better pay elsewhere. Current salary §salary#1§, new offer is about 20 percent higher.
Said the manager plays favourites. ⟦employment.performance|Rated "needs improvement" in the last review, which §person#1§ called unfair.⟧
Would not recommend us to a friend. Forwarding address §addr#1§.`},
			"es": {`# Entrevista de salida
Empleado: §person#1§, DNI §dni#1§. Entrevistadora: §person#2§
Motivo: sueldo. Cobraba §salary#1§ brutos al año. ⟦employment.performance|Su última evaluación fue "por debajo de lo esperado".⟧
Tras la baja envía correspondencia a §addr#1§.`},
		}},
		bt{ID: "interview_scorecard", Dept: "hr", Tier: "restricted", N: 9, Fmts: fm("txt docx pdf"), Fr: F{
			"en-IN": {`# Interview scorecard - Data engineer
Candidate: §person#1§  DOB §dob#1§  mobile §phone#1§
Panel: §person#2§, §person#3§
Technical 4/5, communication 3/5. ⟦employment.performance|Reference from the previous employer mentions two disciplinary warnings and a weak probation review.⟧
Salary expectation §salary#1§. Recommend: second interview.`},
			"sv": {`# Intervjubedömning - utvecklare
Sökande: §person#1§, född §dob#1§, tel §phone#1§
Intervjuare: §person#2§
Tekniskt 4/5. ⟦employment.performance|Referensen från förra arbetsgivaren nämner en varning och dåliga omdömen efter provanställningen.⟧
Löneanspråk §salary#1§.`},
			"ja": {`# 面接評価シート
応募者：§person#1§（生年月日 §dob#1§、携帯 §phone#1§）
面接官：§person#2§
技術力：4、コミュニケーション：3。⟦employment.performance|前職の照会で懲戒処分を一度受けていたことが判明した。⟧
希望年収 §salary#1§。`},
		}},
		bt{ID: "onboarding_checklist", Dept: "hr", Tier: "confidential", N: 8, Fmts: fm("md txt docx"), Fr: F{
			"en-US": {`# New starter checklist
New starter: §person#1§
- [x] Contract signed, personal email §email#1§, home phone §phone#1§
- [x] Employee number §empid#1§
- [ ] Laptop collected from IT (serial §sku§)
- [x] Temporary network password: §passwd§ (must be changed at first login)
- [ ] Buddy assigned: §person#2§
- [ ] Bank details received: IBAN §iban#1§
Notes: starts §date§, parking space 14.`},
			"de": {`# Checkliste Neueintritt
Neu im Team: §person#1§
- Vertrag unterschrieben, Privatmail §email#1§
- Personalnummer §empid#1§, Steuer-ID §detax#1§
- Startpasswort fürs Intranet: §passwd§ (Änderung beim ersten Login)
- Pate: §person#2§
- Laptop-Seriennummer §sku§`},
		}},
		bt{ID: "birthday_collection", Dept: "hr", Tier: "confidential", N: 9, Fmts: fm("txt docx"), Fr: F{
			"en-GB": {`# Birthdays 2025 (office kitty)
§person#1§ - §dob#1§
§person#2§ - §dob#2§
§person#3§ - §dob#3§
§person#4§ - §dob#4§
Put 5 in the jar on the day, cards are in the cupboard. Don't tell §person#5§, surprise cake on §date§.`},
			"pt": {`# Aniversariantes do setor
§person#1§ - nascimento §dob#1§
§person#2§ - nascimento §dob#2§
§person#3§ - nascimento §dob#3§
Contribuição de R$ 10 por cabeça, falar com §person#4§.`},
			"it": {`# Compleanni in ufficio
§person#1§: §dob#1§
§person#2§: §dob#2§
§person#3§: §dob#3§
Colletta di 5 euro, responsabile §person#4§ (§phone#4§).`},
		}},
		bt{ID: "staff_announcement_public", Dept: "hr", Tier: "public", N: 9, Fmts: fm("html md txt"), Note: "no person is named: a published notice", Fr: F{
			"en-IN": {`# We are hiring
§org§ is looking for a warehouse team leader and two customer support agents. Applications close on §date§.
Send your CV to §rolemail§ or call our switchboard on §rolephone§. We are an equal opportunity employer and our offices are at §officestreet§.`},
			"de": {`# Wir stellen ein
Für unseren Standort suchen wir Verstärkung im Lager und im Kundenservice. Bewerbungen bitte bis zum §date§ an §rolemail§.
Unsere Zentrale erreichen Sie unter §rolephone§, Sitz der Firma: §officestreet§.`},
			"fr": {`# Offres d'emploi
Nous recrutons un gestionnaire de stock et un conseiller clientèle. Candidatures avant le §date§ à §rolemail§.
Standard : §rolephone§ - adresse de l'entreprise : §officestreet§.`},
		}},
		bt{ID: "hr_policy_template", Dept: "hr", Tier: "internal", N: 9, Fmts: fm("docx md txt"), Fr: F{
			"en-US": {`# Remote work agreement (template)
Between [Employer name] and [Employee name], address [street, city].
1. Eligibility: employees with more than six months of service.
2. The employee will work from home on up to two days per week.
3. Equipment: employer provides a laptop and a headset.
Signed: ____________ Date: ____________
Example for HR staff: §phname§, §phemail§`},
			"fr": {`# Charte du télétravail (modèle)
Entre [Société] et [Nom du salarié], domicilié [adresse].
Article 1 : le télétravail est ouvert après six mois d'ancienneté.
Article 2 : deux jours par semaine au maximum.
Exemple à titre d'illustration : §phname§, §phemail§`},
			"zh": {`# 远程办公协议（模板）
甲方：[公司名称]；乙方：[员工姓名]，住址 [地址]。
第一条：入职满六个月后可申请远程办公。
第二条：每周最多两天。
示例：§phname§，邮箱 §phemail§`},
		}},
		bt{ID: "headcount_statistics", Dept: "hr", Tier: "internal", N: 9, Fmts: fm("txt md html"), Note: "aggregates only: no person is identifiable", Fr: F{
			"en-GB": {`# Workforce statistics, year end
Headcount 412, of which 38 percent women. Average tenure 6.2 years. Median age 41.
Average salary across all grades: §avgsalary§. Average bonus pool per employee about 3 percent.
Sickness absence 3.1 percent of working days, down from 3.8.
Source: HR information system, extract of §date§.`},
			"sv": {`# Personalstatistik
Antal anställda 212, varav 44 procent kvinnor. Medellön för hela företaget: §avgsalary§. Sjukfrånvaro 2,9 procent.
Underlag: personalsystemet, §date§.`},
			"nl": {`# Personeelscijfers
Totaal 305 medewerkers, 41 procent vrouw. Gemiddeld salaris alle schalen: §avgsalary§. Verzuim 4,1 procent.
Bron: HR-systeem, §date§.`},
		}},
		bt{ID: "privacy_training_slides", Dept: "hr", Tier: "internal", N: 12, Fmts: fm("pptx md txt docx"), Note: "teaching material with invented example values", Fr: F{
			"en-IN": {`# Personal data in daily work
Personal data is anything that relates to an identifiable person. Examples used in this course are made up.
Name: §phname§, email: §phemail§, card: §fixpan§, social security number: §fixssn§.
Rule of thumb: if you would not like it on a poster in the lift, do not put it in a chat. Questions go to §rolemail§.`},
			"de": {`# Datenschutz im Alltag
Beispiele in dieser Schulung sind erfunden: §phname§, §phemail§, Testkarte §fixpan§.
Merksatz: Personenbezogene Daten gehören nicht in den Gruppenchat. Fragen an §rolemail§.`},
			"it": {`# Protezione dei dati - corso base
Gli esempi sono inventati: §phname§, §phemail§, carta di prova §fixpan§.
Per domande scrivere a §rolemail§.`},
			"pl": {`# Ochrona danych w pracy
Przykłady w tym szkoleniu są zmyślone: §phname§, §phemail§, karta testowa §fixpan§.
Pytania kieruj na §rolemail§.`},
		}},
	)
}
