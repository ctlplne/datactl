// Test split: customer, health and identity prose. Do not read; see test_packs.go.

package documents

func init() {
	const split = "test"
	doc := []string{"docx", "pdf", "odt", "txt", "rtf", "html", "md"}
	reg(proseSpec(split, "chat_transcript", "support", "web-chat", "confidential", 11, []string{"txt", "md", "html", "docx", "log"}, map[string][]string{
		"en-US": {`Chat started 14:02 - visitor id §uuid§

Visitor: Is anyone there? I was billed twice for invoice §ref§.
Rep: I'm here! Could you give me the name on the account?
Visitor: §person§. Email is §email§.
Rep: Got it. Which card was charged, the one ending 0044 or §pan§?
Visitor: the long one
Rep: Refunded. Your parcel is §ups§.`},
		"en-GB": {`Webchat extract

17:44 Customer: hello, moving house - new address is §addr§
17:45 Adviser: thanks, I'll update that. Can I take a contact number?
17:45 Customer: §phone§ (that's me, §person§)
17:47 Adviser: all done, case §ref§.`},
		"de": {`Chatprotokoll

[11:20] §person§: Hallo, ich habe meine Kontoverbindung gewechselt.
[11:21] Berater: Kein Problem, wie lautet die neue?
[11:21] §person§: §iban§
[11:22] Berater: Eingetragen. Bestellung §order§ geht an §addr§.`},
		"es": {`Registro del chat

[20:10] Usuario: Buenas, soy §person§ y no me llega el pedido §order§.
[20:11] Agente: ¿Puede indicarme su correo?
[20:11] Usuario: §email§
[20:13] Agente: Reenviado. Seguimiento §s10§.`},
		"pt": {`Transcrição do atendimento

[09:30] Cliente: Bom dia, sou §person§ (CPF §cpf§), quero alterar meu telefone para §phone§.
[09:31] Atendente: Alterado. O protocolo é §ref§.`},
		"hi": {`चैट का प्रतिलेख

[12:15] §person§: मेरा ऑर्डर §order§ देर से आया है।
[12:16] प्रतिनिधि: क्षमा करें। कृपया अपना ईमेल बताएँ।
[12:16] §person§: §email§
[12:18] प्रतिनिधि: धन्यवाद, पार्सल §ups§ भेज दिया गया है।`},
		"ja": {`チャット記録

[15:31] §person§：先日購入した商品§order§に不具合があります。
[15:32] 担当：ご連絡先の電話番号を教えてください。
[15:32] §person§：§phone§です。
[15:35] 担当：交換品を§addr§へ発送いたします。`},
	}))
	reg(proseSpec(split, "call_notes", "sales", "call-log", "confidential", 10, doc, map[string][]string{
		"en-US": {`# Discovery call

Date §date§. Attendee: §person§ of §org#2§, cell §phone§, §email§. Budget around §money§. She is out until June for a surgery and her colleague §person#2§ covers. Next step: send case studies.`},
		"fr": {`# Note de rendez-vous téléphonique

Échange avec §person§ (§email§). Il hésite à renouveler à cause d'un divorce en cours. Rappeler le §date§ au §phone§. Montant évoqué : §money§.`},
		"it": {`# Appunti della chiamata

Contatto: §person§ (§phone§). Non è soddisfatto del servizio, ha minacciato di passare a un concorrente. Decisione attesa dal direttore §person#2§ entro il §date§.`},
		"nl": {`# Telefoonnotitie

Gesproken met §person§ (§phone§): het bedrijf verhuist naar §addr§. Offerte tot §money§ gevraagd; mailen aan §email§.`},
		"zh": {`# 电话沟通要点

联系人：§person§，电话 §phone§，邮箱 §email§。客户预算约 §money§，提到其配偶§person#2§正在住院。下周再联系。`},
	}))
	reg(proseSpec(split, "complaint_letter", "support", "grievance-letter", "confidential", 10, doc, map[string][]string{
		"en-GB": {`# Complaint about a missing delivery

From: §person§, §addr§

To whom it may concern,

I paid £ §money§ with debit card §pan§ on §date§ (order §order§). Nothing has come. I have rung §rolephone§ three times. Please refund or deliver within a week; otherwise I will go to my bank.

§person§`},
		"de": {`# Beanstandung

§person§
§addr§
§email§

Sehr geehrtes Team,

die Abbuchung von §money§ am §date§ von meinem Konto §iban§ war nicht gerechtfertigt (Vorgang §ref§). Bitte erstatten Sie den Betrag umgehend.`},
		"fr": {`# Réclamation

Objet : prélèvement injustifié

Madame, Monsieur, je suis §person§, client depuis des années. Un prélèvement de §money§ a été effectué le §date§ sur le compte §iban§ sans mon accord. Merci de régulariser.`},
		"es": {`# Queja formal

Yo, §person§ (DNI §dni§), reclamo la devolución de §money§ cobrados indebidamente con mi tarjeta §pan§ el §date§. Mi correo: §email§.`},
		"pl": {`# Skarga

§person§, §addr§

Z mojego konta §iban§ pobrano §money§ za usługę, której nie zamawiałem. Proszę o zwrot i potwierdzenie na adres §email§.`},
		"ar": {`# شكوى

مقدم الشكوى: §person§، هاتف §phone§

تم سحب مبلغ §money§ من حسابي §iban§ دون إذن بتاريخ §date§، وأطالب بإعادته.`},
	}))
	reg(proseSpec(split, "customer_mail_thread", "sales", "mail-archive", "confidential", 10, []string{"mbox", "eml"}, map[string][]string{
		"en-US": {`# Fwd: shipping address change

Please ship the replacement to §addr§ instead. My direct line is §phone#7§. The PO is §order§ and the purchasing contact is §person#3§ (§email#3§).`},
		"de": {`# WG: Kontoänderung

Bitte buchen Sie künftig von §iban§ ab. Rückfragen unter §phone#7§. Kundennummer §ref§, Bestellung §order§.`},
		"fr": {`# TR : adresse de livraison

Merci de livrer au §addr§. Mon numéro : §phone#7§. Référence de commande §order§.`},
		"es": {`# RV: cambio de datos

Mi nuevo IBAN es §iban§ y mi teléfono §phone#7§. Un saludo.`},
		"ja": {`# 転送：お届け先変更

お届け先を§addr§に変更してください。注文番号は§order§、連絡先は§phone#7§です。`},
	}))
	reg(proseSpec(split, "discharge_letter", "health", "hospital-summary", "restricted", 12, doc, map[string][]string{
		"en-GB": {`# Summary of hospital stay

Name: §person§  Date of birth: §dob§  NHS no: §nhs§  Case ref: §mrn§

Reason for admission: ⟦health.condition|acute pancreatitis secondary to gallstones; managed with fluids, analgesia and later cholecystectomy⟧ (§icd§). Home on §date§; GP to review.

Signed §person#2§, registrar`},
		"en-US": {`# Hospital Discharge

Pt: §person§, DOB §dob§, MRN §mrn§, Medicare ID §mbi§

Principal diagnosis: ⟦health.condition|congestive heart failure with reduced ejection fraction; furosemide and carvedilol started⟧ - code §icd§.

Attending NPI §npi§.`},
		"de": {`# Arztbrief

Patient/in §person§, geboren am §dob§, Aufnahme-Nr. §mrn§

Diagnose: ⟦health.condition|akuter Myokardinfarkt mit Stent-Implantation, duale Plättchenhemmung⟧ (§icd§).

Mit freundlichen kollegialen Grüßen, §person#2§`},
		"fr": {`# Lettre de sortie

Madame/Monsieur §person§, né(e) le §dob§ (n° de dossier §mrn§).

Diagnostic : ⟦health.condition|crise d'épilepsie inaugurale, traitement par lévétiracétam⟧ (CIM-10 §icd§).`},
		"es": {`# Epicrisis

Paciente §person§, fecha de nacimiento §dob§, NHC §mrn§.

Diagnóstico principal: ⟦health.condition|neumonía bilateral por COVID-19 con oxigenoterapia y dexametasona⟧ (§icd§).`},
		"it": {`# Relazione di dimissione

Paziente §person§, nato il §dob§, cartella §mrn§.

Diagnosi: ⟦health.condition|frattura di polso destro trattata con riduzione e gesso⟧ (§icd§).`},
		"nl": {`# Ontslagbrief

Patiënt §person§ (geb. §dob§), dossier §mrn§.

Diagnose: ⟦health.condition|longontsteking met zuurstoftherapie en antibiotica⟧ (§icd§).`},
		"sv": {`# Slutanteckning

Patient §person§, född §dob§.

Diagnos: ⟦health.condition|blindtarmsinflammation som opererades akut⟧ (§icd§).`},
		"ja": {`# 診療情報提供書

患者名：§person§　生年月日：§dob§　ID：§mrn§

傷病名：⟦health.condition|急性虫垂炎、腹腔鏡下虫垂切除術を施行⟧（ICD-10 §icd§）`},
	}))
	reg(proseSpec(split, "lab_result", "health", "pathology-report", "restricted", 10, []string{"pdf", "docx", "txt", "html"}, map[string][]string{
		"en-US": {`# Pathology and chemistry summary

Name: §person§ | DOB §dob§ | MRN §mrn§

| Analyte | Value | Flag |
| Creatinine | 2.4 | H |
| PSA | 9.8 | H |
| Hemoglobin | 10.1 | L |

Interpretation: ⟦health.condition|findings suggest chronic kidney disease and possible prostate cancer; biopsy recommended⟧.`},
		"de": {`# Befundbericht

Patient §person§, geboren §dob§, Auftrag §mrn§

| Wert | Ergebnis |
| Ferritin | 8 µg/l |
| Hämoglobin | 9,1 g/dl |

Beurteilung: ⟦health.condition|Eisenmangelanämie, Eisensubstitution begonnen⟧.`},
		"fr": {`# Compte rendu biologique

Patient §person§, né le §dob§

| Paramètre | Valeur |
| Glycémie | 2,3 g/l |

Conclusion : ⟦health.condition|diabète déséquilibré nécessitant un ajustement de l'insuline⟧.`},
		"pl": {`# Wyniki laboratoryjne

Pacjent §person§, PESEL §pesel§

| Badanie | Wynik |
| TSH | 0,01 |

Wniosek: ⟦health.condition|nadczynność tarczycy, rozpoczęto leczenie tiamazolem⟧.`},
		"zh": {`# 检查报告单

姓名：§person§　出生日期：§dob§　病案号：§mrn§

| 项目 | 结果 |
| 血压 | 168/104 mmHg |

结论：⟦health.condition|原发性高血压3级，开始服用氨氯地平⟧。`},
	}))
	reg(proseSpec(split, "referral_letter", "health", "specialist-request", "restricted", 9, doc, map[string][]string{
		"en-GB": {`# Request for specialist opinion

Dear Dr §person#2§,

Patient: §person§ (§dob§, NHS §nhs§), §addr§. Mobile §phone§.

She has had ⟦health.condition|three months of bloody stools, weight loss and a family history of bowel cancer⟧. Please see within two weeks.`},
		"de": {`# Überweisungsschein

Patient/in §person§, geb. §dob§, versichert unter §memberid§.

Diagnose/Verdacht: ⟦health.condition|Verdacht auf Multiple Sklerose nach Sehstörungen und Taubheitsgefühl⟧ (§icd§). Bitte um neurologische Abklärung.`},
		"es": {`# Hoja de interconsulta

Paciente §person§ (DNI §dni§, nacido el §dob§).

Motivo: ⟦health.condition|dolor torácico de esfuerzo y diabetes mal controlada⟧.`},
		"pt": {`# Pedido de parecer

Paciente §person§ (CPF §cpf§, nascimento §dob§).

Motivo: ⟦health.condition|crises convulsivas recorrentes em acompanhamento neurológico⟧.`},
		"hi": {`# विशेषज्ञ परामर्श हेतु पत्र

रोगी §person§, जन्म §dob§।

कारण: ⟦health.condition|लंबे समय से अस्थमा और साँस फूलने की शिकायत, इन्हेलर पर निर्भर⟧।`},
	}))
	reg(proseSpec(split, "blog_health_general", "marketing", "wellness-article", "public", 10, []string{"html", "md", "txt", "docx"}, map[string][]string{
		"en-US": {`# Five myths about asthma

Asthma affects millions of people and is often misunderstood. It is not caused by weak lungs, children do not always grow out of it, and exercise is usually good for people who manage it well. Inhalers work best with a spacer. If you think you have symptoms, see a clinician instead of guessing.`},
		"en-GB": {`# Looking after your mental health in winter

Short days can lower mood for many of us. Daylight walks, regular meals and keeping in touch with friends make a real difference. The NHS website has tools for anyone who needs more support.`},
		"de": {`# Impfen im Herbst: Was Sie wissen sollten

Jedes Jahr empfehlen Fachgesellschaften die Grippeimpfung für ältere Menschen und Risikogruppen. Nebenwirkungen sind meist mild. Lassen Sie sich in der Hausarztpraxis beraten.`},
		"fr": {`# Comprendre le cholestérol

Le cholestérol n'est pas toujours un ennemi : l'organisme en a besoin. Une alimentation variée et une activité régulière aident à maintenir de bons taux. Parlez-en à votre pharmacien.`},
		"es": {`# La importancia de la hidratación

Beber agua suficiente mejora la concentración y el rendimiento. Los expertos sugieren entre uno y dos litros al día, según el clima y la actividad.`},
	}))
	reg(proseSpec(split, "passport_form", "identity", "travel-document-scan", "restricted", 10, []string{"pdf", "txt", "docx", "html"}, map[string][]string{
		"en-US": {`APPLICATION FOR TRAVEL DOCUMENT - page 1 (scan)

Applicant: §person§
Born: §dob§
Present passport: §passport§
SSN: §ssn§
Home: §addr§
Daytime phone: §phone§

MRZ
§mrz§`},
		"de": {`ANTRAG: Reisepass

Antragsteller/in: §person§
Geburtsdatum: §dob§
Letzte Passnummer: §passport§
Meldeadresse: §addr§
Steuer-ID (freiwillig): §detax§

§mrz§`},
		"fr": {`FORMULAIRE DE DEMANDE DE PASSEPORT

Nom, prénoms : §person§
Date de naissance : §dob§
Ancien passeport : §passport§
Adresse : §addr§
Tél. : §phone§`},
		"es": {`SOLICITUD DE EXPEDICIÓN DE PASAPORTE

Solicitante: §person§
DNI: §dni§
Fecha de nacimiento: §dob§
Pasaporte caducado: §passport§
Domicilio: §addr§`},
		"pt": {`REQUERIMENTO DE PASSAPORTE

Requerente: §person§ (CPF §cpf§)
Data de nascimento: §dob§
Passaporte anterior: §passport§
Endereço: §addr§

§mrz§`},
		"it": {`RICHIESTA DI PASSAPORTO

Richiedente: §person§
Codice fiscale: §cf§
Nato/a il §dob§
Passaporto scaduto n. §passport§
Residenza: §addr§`},
	}))
	reg(proseSpec(split, "id_application_form", "identity", "applicant-record", "restricted", 14, doc, map[string][]string{
		"en-US": {`# Loan applicant details

Applicant: §person§
Social Security Number: §ssn§
Birth date: §dob§
Residence: §addr§
Licence: §dl§
Reachable at §phone§ or §email§
Employer income: §salary§
⟦personal.nationality|Nationality: Kenyan⟧ ⟦personal.age|Age: 34 years⟧`},
		"en-GB": {`# New member registration

Member: §person§
Born: §dob§
NI no.: §nino§
Home address: §addr§
Contact: §email§ / §phone§
Previous address: §addr#2§`},
		"en-IN": {`# Customer Due Diligence Form

Customer name: §person§
DOB: §dob§
Permanent Account Number: §inpan§
UID (Aadhaar): §aadhaar§
Residential address: §addr§
Contact: §phone§`},
		"de": {`# Personalbogen

Beschäftigte/r: §person§
Geburtsdatum: §dob§
Identifikationsnummer: §detax§
Wohnort: §addr§
Erreichbar: §phone§ / §email§`},
		"fr": {`# Dossier d'inscription

Identité : §person§
Date de naissance : §dob§
Numéro INSEE : §nir§
Domicile : §addr§
Courriel : §email§`},
		"es": {`# Datos del solicitante

Persona solicitante: §person§
DNI/NIE: §dni§
Nacimiento: §dob§
Dirección: §addr§
Móvil: §phone§`},
		"pt": {`# Ficha cadastral

Nome: §person§
Documento CPF: §cpf§
Data de nascimento: §dob§
Residência: §addr§
Celular: §phone§`},
		"it": {`# Dati anagrafici

Nominativo: §person§
Codice fiscale: §cf§
Data di nascita: §dob§
Domicilio: §addr§`},
		"nl": {`# Inschrijfformulier

Naam: §person§
Burgerservicenummer: §bsn§
Geboren: §dob§
Woonadres: §addr§
Mobiel: §phone§`},
		"pl": {`# Karta zgłoszeniowa

Imię i nazwisko: §person§
Numer PESEL: §pesel§
Urodzony/a: §dob§
Adres zamieszkania: §addr§
Telefon: §phone§`},
		"sv": {`# Anmälningsblankett

Namn: §person§
Personnummer: §pnr§
Folkbokföringsadress: §addr§
Mejl: §email§`},
		"ja": {`# 申込者情報

氏名：§person§
生年月日：§dob§
個人番号：§mynum§
現住所：§addr§
連絡先：§phone§`},
		"zh": {`# 申请人信息表

申请人：§person§
公民身份号码：§cnid§
出生：§dob§
居住地址：§addr§
联系电话：§phone§`},
		"hi": {`# आवेदक विवरण

आवेदक: §person§
आधार संख्या: §aadhaar§
जन्मतिथि: §dob§
निवास: §addr§
फ़ोन: §phone§`},
	}))
}
