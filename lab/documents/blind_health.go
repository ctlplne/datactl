package documents

// Do not read this file if you work on detectors. It holds prose of the blind
// split of the document corpus: health, identity and school documents.

func init() {
	blind(
		bt{ID: "referral_letter", Dept: "health", Tier: "restricted", N: 16, Fmts: fm("docx pdf txt rtf"), Fr: F{
			"en-GB": {`§addr#2§
§date§
Dear Dr §person#2§,
Re: §person#1§, DOB §dob#1§, NHS number §nhs#1§
Thank you for seeing this gentleman who has a six month history of exertional chest tightness. ⟦health.condition|§person#1§ is on bisoprolol and atorvastatin for hypertension and raised cholesterol.⟧ ECG was normal. Please consider an exercise test.
Yours sincerely, §person#3§, GP`},
			"de": {`Überweisungsschein
Patient: §person#1§, geb. §dob#1§, Versichertennr. §memberid#1§
Diagnose: ⟦health.condition|§person#1§ leidet an einer Typ-2-Diabetes-Erkrankung mit beginnender Nephropathie und wird mit Metformin behandelt.⟧ (ICD §icd§)
Bitte um nephrologische Mitbeurteilung. Praxis §person#2§`},
			"nl": {`Verwijsbrief
Betreft: §person#1§, geboren §dob#1§, BSN §bsn#1§
⟦health.condition|De patiënt heeft sinds een jaar astma en gebruikt dagelijks een inhalator met corticosteroïden.⟧
Graag longfunctieonderzoek. Met vriendelijke groet, §person#2§, huisarts`},
			"fr": {`Lettre d'adressage
Patient : §person#1§, né le §dob#1§, n° de sécurité sociale §nir#1§
⟦health.condition|§person#1§ présente une dépression modérée traitée par sertraline depuis trois mois.⟧
Je vous remercie de bien vouloir le recevoir. Dr §person#2§`},
		}},
		bt{ID: "discharge_dictation", Dept: "health", Tier: "restricted", N: 9, Fmts: fm("txt docx pdf"), Note: "dictated: little punctuation", Fr: F{
			"en-US": {`discharge summary dictated by doctor §person#2§ comma patient name §person#1§ comma medical record number §mrn#1§ comma date of birth §dob#1§ period
⟦health.condition|patient is a fifty four year old with congestive heart failure and type two diabetes admitted with shortness of breath treated with furosemide and discharged on lisinopril⟧
follow up with cardiology in two weeks new paragraph insurance id §memberid#1§ period`},
		}},
		bt{ID: "school_trip_consent", Dept: "education", Tier: "restricted", N: 20, Fmts: fm("docx pdf txt html"), Fr: F{
			"en-GB": {`# Year 6 residential trip - consent list
Trip leader: §person#1§ (mobile §phone#1§)
| Pupil | Parent contact | Medical or dietary |
| §person#2§ | §phone#2§ | ⟦health.condition|§person#2§ has asthma and carries a blue inhaler⟧ |
| §person#3§ | §phone#3§ | ⟦health.condition|§person#3§ is allergic to peanuts and has an adrenaline pen⟧ |
| §person#4§ | §phone#4§ | none |
Return slips by §date§.`},
			"de": {`# Klassenfahrt Klasse 7b - Einverständnis
Begleitperson: §person#1§, erreichbar unter §phone#1§
| Schüler | Eltern erreichbar | Gesundheit |
| §person#2§ | §phone#2§ | ⟦health.condition|§person#2§ hat Zöliakie und darf nichts mit Gluten essen⟧ |
| §person#3§ | §phone#3§ | keine |
Unterschrift der Eltern bitte bis §date§.`},
			"sv": {`# Skolresa åk 5 - samtycke
Ansvarig lärare: §person#1§, mobil §phone#1§
| Elev | Vårdnadshavare | Hälsa |
| §person#2§ | §phone#2§ | ⟦health.condition|§person#2§ har typ 1-diabetes och behöver insulin vid måltider⟧ |
| §person#3§ | §phone#3§ | - |`},
			"pl": {`# Wycieczka klasy 6 - zgoda rodziców
Opiekun: §person#1§, tel. §phone#1§
| Uczeń | Telefon do rodzica | Zdrowie |
| §person#2§ | §phone#2§ | ⟦health.condition|§person#2§ ma padaczkę i przyjmuje leki przeciwdrgawkowe⟧ |
| §person#3§ | §phone#3§ | brak |`},
			"en-US": {`# 4th grade field trip permission list
Chaperone: §person#1§ - cell §phone#1§
| Student | Guardian cell | Notes |
| §person#2§ | §phone#2§ | ⟦health.condition|§person#2§ has a severe bee sting allergy and carries an EpiPen⟧ |
| §person#3§ | §phone#3§ | none |
Bring the signed form by §date§.`},
		}},
		bt{ID: "clinic_appointment_list", Dept: "health", Tier: "restricted", N: 20, Fmts: fm("txt docx pdf html"), Fr: F{
			"es": {`# Citas del día - consulta de medicina familiar
08:30 ⟦health.condition|§person#1§ - control de hipertensión y revisión de la medicación⟧ - tel. §phone#1§
09:00 §person#2§ - análisis de sangre - tel. §phone#2§
09:30 ⟦health.condition|§person#3§ - seguimiento de depresión en tratamiento⟧ - tel. §phone#3§`},
			"pt": {`# Agenda da clínica
08h00 ⟦health.condition|§person#1§ - retorno por diabetes tipo 2⟧ - fone §phone#1§
08h30 §person#2§ - atestado - fone §phone#2§
09h00 ⟦health.condition|§person#3§ - acompanhamento de ansiedade⟧ - fone §phone#3§`},
			"it": {`# Appuntamenti ambulatorio
08:30 ⟦health.condition|§person#1§ - controllo della pressione e terapia anticoagulante⟧ - tel. §phone#1§
09:00 §person#2§ - certificato - tel. §phone#2§`},
			"hi": {`# क्लिनिक की आज की सूची
10:00 ⟦health.condition|§person#1§ - मधुमेह की जाँच और इंसुलिन की खुराक⟧ - फोन §phone#1§
10:30 §person#2§ - सामान्य जाँच - फोन §phone#2§`},
			"en-US": {`# Clinic list Tuesday
9.00 ⟦health.condition|§person#1§ - follow-up after knee replacement, on painkillers⟧ - mob §phone#1§
9.20 §person#2§ - flu jab - mob §phone#2§
9.40 ⟦health.condition|§person#3§ - HIV test results review⟧ - mob §phone#3§`},
		}},
		bt{ID: "prescription_note", Dept: "health", Tier: "restricted", N: 9, Fmts: fm("txt pdf docx"), Fr: F{
			"fr": {`Ordonnance
Patient : §person#1§, né le §dob#1§
⟦health.condition|§person#1§ doit prendre de la metformine 850 mg deux fois par jour pour son diabète.⟧
Dr §person#2§
Renouvelable trois fois.`},
			"it": {`Ricetta medica
Paziente: §person#1§, C.F. §cf#1§
⟦health.condition|Al paziente è prescritto litio carbonato 300 mg due volte al giorno per il disturbo bipolare.⟧
Dott. §person#2§`},
			"en-US": {`Rx
Patient: §person#1§   DOB §dob#1§
⟦health.condition|§person#1§ is prescribed buprenorphine 8 mg daily for opioid dependence.⟧
Prescriber: Dr. §person#2§, DEA §dea#2§, NPI §npi#2§`},
		}},
		bt{ID: "lab_results_email", Dept: "health", Tier: "restricted", N: 12, Fmts: fm("eml txt docx"), Fr: F{
			"en-GB": {`# Your results
Dear §person#1§,
Your blood test of §date§ is back. ⟦health.condition|Your HbA1c is 58 mmol/mol, which confirms type 2 diabetes, and we would like to start you on treatment.⟧
Please call §phone#2§ to book a review with §person#2§. Patient ID §mrn#1§.`},
			"de": {`# Ihre Laborwerte
Guten Tag §person#1§,
⟦health.condition|bei Ihnen wurde eine Schilddrüsenunterfunktion festgestellt, die mit Levothyroxin behandelt werden soll.⟧
Termin zur Besprechung: §date§. Telefon der Praxis: §phone#2§.`},
			"ja": {`# 検査結果のお知らせ
§person#1§ 様
⟦health.condition|血液検査の結果、高血圧と脂質異常症が認められ、服薬治療を開始します。⟧
ご予約は §phone#2§ まで。患者番号 §mrn#1§`},
		}},
		bt{ID: "health_article_clean", Dept: "marketing", Tier: "public", N: 15, Fmts: fm("html md txt"), Note: "general health information: no person", Fr: F{
			"en-IN": {`# Living well with type 2 diabetes
Type 2 diabetes is a long-term condition in which the body does not use insulin properly. Many people manage it with diet, exercise and tablets such as metformin.
Asthma, high blood pressure and depression are also common, and people who live with them can lead full lives.
§~health.condition|general health information that names no person|§Talk to your doctor before you change any medication. Questions to §rolemail§.`},
			"de": {`# Leben mit Bluthochdruck
Bluthochdruck bleibt oft lange unbemerkt. Bewegung, wenig Salz und gegebenenfalls Medikamente helfen. Auch Depressionen und Asthma sind häufige Erkrankungen. §~health.condition|allgemeine Gesundheitsinformation ohne Personenbezug|§
Sprechen Sie mit Ihrer Ärztin, bevor Sie Medikamente absetzen.`},
			"fr": {`# Mieux vivre avec l'asthme
L'asthme touche des millions de personnes. Un traitement de fond et un bon suivi permettent de mener une vie normale. §~health.condition|information générale de santé sans personne identifiée|§
Parlez-en à votre médecin.`},
			"pt": {`# Entenda a hipertensão
A hipertensão arterial costuma não dar sintomas. Alimentação, exercício e remédios ajudam no controle. §~health.condition|informação geral de saúde, sem pessoa identificada|§
Converse com o seu médico.`},
			"pl": {`# Cukrzyca typu 2 - podstawy
Cukrzyca typu 2 to choroba przewlekła. Dieta, ruch i leki, np. metformina, pomagają utrzymać dobry poziom cukru. §~health.condition|ogólna informacja zdrowotna bez wskazania osoby|§
Skonsultuj się z lekarzem.`},
		}},
		bt{ID: "drug_leaflet", Dept: "health", Tier: "public", N: 9, Fmts: fm("pdf html txt"), Note: "package leaflet: no patient", Fr: F{
			"en-US": {`# Package leaflet: information for the user
Ibuprofen 400 mg tablets. Take one tablet up to three times a day with food. Do not use if you have a stomach ulcer or are allergic to aspirin.
Batch §lotno§. Marketing authorisation holder: §org§, §officestreet§. Report side effects to §rolemail§.
§~health.condition|medicine information, no patient|§`},
			"de": {`# Gebrauchsinformation
Ibuprofen 400 mg Filmtabletten. Nehmen Sie bis zu dreimal täglich eine Tablette zu den Mahlzeiten. Chargennummer §lotno§.
Zulassungsinhaber: §org§, §officestreet§. Nebenwirkungen an §rolemail§. §~health.condition|Arzneimittelinformation ohne Patient|§`},
			"nl": {`# Bijsluiter
Paracetamol 500 mg tabletten. Maximaal vier keer per dag één tot twee tabletten. Lotnummer §lotno§. Houder: §org§, §officestreet§. §~health.condition|geneesmiddeleninformatie zonder patiënt|§`},
		}},
		bt{ID: "occupational_health_report", Dept: "health", Tier: "restricted", N: 9, Fmts: fm("docx pdf txt"), Fr: F{
			"sv": {`# Företagshälsovård - bedömning
Patient: §person#1§, personnummer §pnr#1§
Arbetsgivare: §org§
⟦health.condition|§person#1§ har kroniska ryggbesvär och bör undvika tunga lyft samt arbeta i vilande ställning.⟧
Rekommendation: anpassat arbete i sex månader. Läkare: §person#2§`},
			"en-GB": {`# Occupational health report
Employee: §person#1§, DOB §dob#1§, employer ref §empid#1§
⟦health.condition|§person#1§ has a diagnosed anxiety disorder and is receiving counselling; a phased return to work is advised.⟧
Adviser: §person#2§`},
		}},
		bt{ID: "vaccination_record", Dept: "health", Tier: "restricted", N: 12, Fmts: fm("txt pdf docx html"), Fr: F{
			"pt": {`# Caderneta de vacinação
Nome: §person#1§  Nascimento: §dob#1§  CPF: §cpf#1§
Responsável: §person#2§, tel. §phone#2§
⟦health.condition|A criança tem alergia grave a ovo e fez a vacina da febre amarela sob observação médica.⟧`},
			"hi": {`# टीकाकरण कार्ड
नाम: §person#1§  जन्म तिथि: §dob#1§  आधार: §aadhaar#1§
अभिभावक: §person#2§, फोन §phone#2§
⟦health.condition|बच्चे को जन्म से दमा है और डॉक्टर की सलाह पर टीके दिए गए।⟧`},
			"ar": {`# سجل التطعيم
الاسم: §person#1§  تاريخ الميلاد: §dob#1§
ولي الأمر: §person#2§، هاتف §phone#2§
⟦health.condition|الطفل مصاب بالسكري من النوع الأول ويحتاج إلى الأنسولين⟧`},
			"en-GB": {`# Immunisation record
Name §person#1§, born §dob#1§, NHS number §nhs#1§
Parent/guardian §person#2§ §phone#2§
MMR dose 1 given §date§, no reaction.`},
		}},
		bt{ID: "patient_survey_aggregate", Dept: "health", Tier: "internal", N: 9, Fmts: fm("md html txt"), Note: "survey summary: percentages only", Fr: F{
			"en-GB": {`# Patient satisfaction survey - summary
412 patients replied. 87 percent were satisfied with waiting times; 9 percent reported a long wait. Common free-text themes: parking, phone queue, kind staff.
About 14 percent of respondents said they live with a long-term condition such as diabetes or asthma. §~health.condition|aggregate statistics, no individual|§
Average satisfaction score 4.3 of 5. Contact: §rolemail§`},
			"fr": {`# Enquête de satisfaction des patients
380 réponses. 82 % de satisfaits. Thèmes cités : parking, accueil téléphonique. Environ 12 % des répondants déclarent une maladie chronique. §~health.condition|statistiques agrégées, aucune personne|§`},
		}},
		bt{ID: "therapy_session_note", Dept: "health", Tier: "restricted", N: 9, Fmts: fm("txt docx md"), Fr: F{
			"en-IN": {`# Session 7
Client: §person#1§ (DOB §dob#1§)
⟦health.condition|§person#1§ reports panic attacks twice a week and has been on sertraline since March.⟧
Homework: breathing log. Mentioned conflict with the partner, §person#2§. Next session §date§.`},
			"de": {`# Sitzung 12
Klient: §person#1§, geb. §dob#1§
⟦health.condition|§person#1§ berichtet von einer posttraumatischen Belastungsstörung nach dem Unfall und Schlafproblemen.⟧
Nächster Termin: §date§.`},
		}},
		bt{ID: "health_insurance_letter", Dept: "health", Tier: "restricted", N: 9, Fmts: fm("pdf docx txt"), Fr: F{
			"de": {`§person#1§
§addr#1§
Versichertennummer §memberid#1§
Betreff: Ihr Antrag auf Kostenübernahme
⟦health.condition|Die Kosten für die Reha-Maßnahme nach Ihrer Hüftoperation und die Behandlung der Osteoporose werden übernommen.⟧
Ihre Ansprechpartnerin: §person#2§, Tel. §phone#2§`},
			"nl": {`§person#1§, §addr#1§
Polisnummer §memberid#1§
⟦health.condition|Uw behandeling voor reuma en de bijbehorende medicatie wordt vergoed.⟧
Contact: §person#2§`},
		}},
		bt{ID: "passport_scan_description", Dept: "identity", Tier: "restricted", N: 12, Fmts: fm("txt md docx"), Note: "description of a scan", Fr: F{
			"en-US": {`# Scan 0041 - passport, data page
Image: colour scan of a passport data page, slightly rotated, a thumb at the lower left corner.
Text read from the page:
Surname/given names: §person#1§
Date of birth: §dob#1§
Machine readable zone:
§mrz#1§
Scanned for the visa file of §org§.`},
			"ar": {`# مسح ضوئي - صفحة جواز السفر
وصف الصورة: صورة ملونة لصفحة البيانات في جواز السفر، مائلة قليلاً.
الاسم: §person#1§
تاريخ الميلاد: §dob#1§
رقم الجواز: §passport#1§`},
			"hi": {`# स्कैन - पासपोर्ट का पहला पन्ना
चित्र का विवरण: पासपोर्ट के डेटा पेज की रंगीन स्कैन, थोड़ी तिरछी।
नाम: §person#1§
जन्म तिथि: §dob#1§
पासपोर्ट संख्या: §passport#1§`},
			"es": {`# Escáner - pasaporte, página de datos
Imagen: foto de la página de datos del pasaporte con reflejos.
Titular: §person#1§, nacido el §dob#1§
Zona de lectura mecánica:
§mrz#1§`},
		}},
		bt{ID: "visa_application", Dept: "identity", Tier: "restricted", N: 12, Fmts: fm("pdf docx txt"), Fr: F{
			"en-GB": {`VISA APPLICATION FORM (copy)
Family name / given name: §person#1§
Date of birth: §dob#1§   Passport no.: §passport#1§
Home address: §addr#1§   Telephone: §phone#1§   E-mail: §email#1§
Purpose of travel: conference. Inviting organisation: §org§, §officestreet§.`},
			"zh": {`签证申请表（复印件）
姓名：§person#1§　出生日期：§dob#1§
护照号码：§passport#1§
家庭住址：§addr#1§　电话：§phone#1§
邀请单位：§org§`},
			"ja": {`査証申請書（控え）
氏名：§person#1§　生年月日：§dob#1§
旅券番号：§passport#1§
住所：§addr#1§　電話：§phone#1§`},
		}},
		bt{ID: "id_card_ocr", Dept: "identity", Tier: "restricted", N: 20, Fmts: fm("txt md docx"), Note: "OCR output with noise", Fr: F{
			"de": {`[OCR Seite 1 | Konfidenz 0,91]
BUNDESREPUBLIK DEUTSCHLAND  PERSONALAUSWEIS
Name: §person#1§ ~~ geboren am §dob#1§
Anschrift lt. Rückseite: §addr#1§
Steuer-ID auf beigelegtem Schreiben: §detax#1§`},
			"es": {`[OCR página 1 - confianza 0.88]
DOCUMENTO NACIONAL DE IDENTIDAD
Nombre: §person#1§  Nacimiento: §dob#1§
DNI §dni#1§
Domicilio: §addr#1§`},
			"it": {`[OCR pag.1]
CARTA D'IDENTITA' - COMUNE DI BOLOGNA
Cognome e nome: §person#1§ nato il §dob#1§
Codice fiscale §cf#1§
Residenza §addr#1§`},
			"pl": {`[OCR str. 1]
DOWÓD OSOBISTY
Nazwisko i imię: §person#1§  Data urodzenia: §dob#1§
PESEL §pesel#1§
Adres: §addr#1§`},
			"fr": {`[OCR page 1 / qualité moyenne]
CARTE NATIONALE D'IDENTITE
Nom, prénom : §person#1§ - né(e) le §dob#1§
Domicile : §addr#1§
N° de sécurité sociale (carte vitale) : §nir#1§`},
		}},
		bt{ID: "contact_list_picture", Dept: "sales", Tier: "confidential", N: 20, Fmts: fm("txt md html docx"), Note: "a picture described and its text read out", Fr: F{
			"en-IN": {`# Photo from the whiteboard (IMG_2231)
[Image description: a whiteboard with handwritten names and numbers in blue marker, a coffee cup in the foreground.]
Transcribed text:
§person#1§ §phone#1§
§person#2§ §phone#2§
§person#3§ §email#3§
call back before Friday!!`},
			"ja": {`# ホワイトボードの写真
[画像の説明：青いマーカーで名前と電話番号が書かれたホワイトボード。]
読み取ったテキスト：
§person#1§　§phone#1§
§person#2§　§phone#2§
§person#3§　§email#3§`},
			"zh": {`# 白板照片
[图片说明：白板上用蓝色笔写着几个姓名和号码。]
识别出的文字：
§person#1§ §phone#1§
§person#2§ §phone#2§
§person#3§ §email#3§`},
			"ar": {`# صورة اللوح الأبيض
[وصف الصورة: لوح أبيض عليه أسماء وأرقام مكتوبة بقلم أزرق.]
النص المقروء:
§person#1§ §phone#1§
§person#2§ §phone#2§`},
			"hi": {`# व्हाइटबोर्ड की फोटो
[चित्र विवरण: नीले मार्कर से लिखे नाम और नंबर वाला व्हाइटबोर्ड।]
पढ़ा गया पाठ:
§person#1§ §phone#1§
§person#2§ §phone#2§`},
		}},
	)
}
