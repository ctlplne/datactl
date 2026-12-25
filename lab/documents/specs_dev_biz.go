package documents

// Sales, support, health and identity documents of the dev split.
func init() {
	const split = "dev"
	doc := []string{"docx", "pdf", "odt", "txt", "rtf", "html", "md"}
	reg(proseSpec(split, "chat_transcript", "support", "chat", "confidential", 11, []string{"txt", "md", "html", "docx", "log"}, map[string][]string{
		"en-US": {`# Chat transcript - session §uuid§

[10:02] Customer (§person§): hi, my order §order§ never arrived
[10:03] Agent: Sorry to hear that. Can you confirm the email on the account?
[10:03] Customer: sure, it's §email§
[10:05] Agent: Thanks. I also see a card ending 4242 - was the refund meant for that one or for §pan§?
[10:06] Customer: the second one please
[10:07] Agent: Done. Tracking for the replacement is §ups§.`},
		"en-GB": {`Live chat with §org§ support

[14:21] §person§: I'm trying to update my address to §addr§ but the page keeps timing out
[14:22] Support: no problem, I can do that for you. What's the best number to ring if we get cut off?
[14:22] §person§: §phone§
[14:24] Support: all updated. Your reference is §ref§.`},
		"de": {`Chatverlauf Kundendienst

[09:14] Kunde §person§: Guten Morgen, ich möchte meine Bankverbindung ändern.
[09:15] Mitarbeiter: Gern. Bitte nennen Sie die neue IBAN.
[09:15] Kunde: §iban§
[09:16] Mitarbeiter: Danke, ist eingetragen. Bestellung §order§ geht an §addr§.`},
		"es": {`Conversación de chat

[18:40] Cliente: Hola, soy §person§. Mi pedido §order§ llegó roto.
[18:41] Agente: Lamento oírlo. ¿Me confirma un teléfono de contacto?
[18:41] Cliente: §phone§
[18:43] Agente: Gracias, le enviamos otro a §addr§.`},
		"pt": {`Atendimento por chat

[11:05] Cliente: oi, sou §person§, CPF §cpf§. Preciso mudar meu cadastro.
[11:06] Atendente: claro! Qual o novo e-mail?
[11:06] Cliente: §email§
[11:08] Atendente: pronto, atualizado. Protocolo §ref§.`},
		"hi": {`चैट लॉग

[16:10] ग्राहक: नमस्ते, मेरा नाम §person§ है, मेरा ऑर्डर §order§ अभी तक नहीं आया।
[16:11] एजेंट: जी, कृपया अपना मोबाइल नंबर बताइए।
[16:11] ग्राहक: §phone§
[16:13] एजेंट: धन्यवाद, ट्रैकिंग नंबर §ups§ है।`},
		"ja": {`チャットログ

[13:02] お客様（§person§）：注文番号§order§の商品がまだ届いていません。
[13:03] 担当者：申し訳ございません。ご登録のメールアドレスを教えていただけますか。
[13:03] お客様：§email§です。
[13:05] 担当者：確認いたしました。追跡番号は§ups§です。`},
	}))
	reg(proseSpec(split, "call_notes", "sales", "call-notes", "confidential", 10, doc, map[string][]string{
		"en-US": {`# Call notes - §date§

Spoke with §person§ (§org#2§), direct line §phone§. Interested in the enterprise plan but wants a quote under §money§. Mentioned she is on maternity leave from March. Follow up by email §email§ next Tuesday.

Action: send quote, copy §person#2§.`},
		"fr": {`# Compte rendu d'appel

Appel avec §person§ (§phone§). Le client souhaite résilier à cause d'un litige de facturation (§ref§). Il a mentionné sa situation personnelle : §!personal.religion:il ne travaille pas le vendredi pour des raisons religieuses (musulman pratiquant)§. Rappeler après le §date§.`},
		"it": {`# Note telefonata

Parlato con §person§ della §org#2§. Numero diretto §phone§, email §email§. Vuole un preventivo per 40 licenze. Ha detto che il capo, §person#2§, decide entro fine mese.`},
		"nl": {`# Gespreksnotitie

Gebeld met §person§ over de verlenging. Mobiel: §phone§. Gaf aan dat hij volgende maand verhuist naar §addr§. Offerte versturen naar §email§.`},
		"zh": {`# 通话记录

与§person§（§org#2§）通话，手机号 §phone§，邮箱 §email§。客户希望将报价降到 §money§ 以内，下周三前回复。备注：对方提到家人最近住院。`},
	}))
	reg(proseSpec(split, "complaint_letter", "support", "complaint", "confidential", 10, doc, map[string][]string{
		"en-GB": {`# Formal complaint

§person§
§addr§
§email§

Dear Sir or Madam

On §date§ I ordered a mattress (order §order§) and paid £ §money§ by card §pan§. It has not been delivered and nobody answers the phone. If I do not hear from you within 14 days I shall refer the matter to the ombudsman.

Yours faithfully
§person§`},
		"de": {`# Beschwerde

§person§
§addr§
Tel. §phone§

Sehr geehrte Damen und Herren,

meine Bestellung §order§ vom §date§ ist bis heute nicht geliefert worden. Der Betrag von §money§ wurde bereits von meinem Konto (§iban§) abgebucht. Ich bitte um Erstattung innerhalb von sieben Tagen.

Mit freundlichen Grüßen`},
		"fr": {`# Lettre de réclamation

§person§, §addr§

Madame, Monsieur,

Je conteste le prélèvement de §money§ effectué le §date§ sur mon compte §iban§. Je n'ai jamais souscrit ce contrat (dossier §ref§). Merci de me répondre sous huit jours.`},
		"es": {`# Reclamación

§person§ — DNI §dni§ — §addr§

Muy señores míos: el día §date§ se me cobró en la tarjeta §pan§ un importe de §money§ que no reconozco. Solicito su devolución inmediata.`},
		"pl": {`# Reklamacja

§person§, §addr§, tel. §phone§

Zamówienie §order§ z dnia §date§ nie zostało zrealizowane, a z mojego rachunku §iban§ pobrano §money§. Żądam zwrotu pieniędzy w ciągu 14 dni.`},
		"ar": {`# شكوى رسمية

مقدم الشكوى: §person§
العنوان: §addr§
الهاتف: §phone§

تم خصم مبلغ §money§ من بطاقتي §pan§ دون وجه حق بتاريخ §date§. أطلب إعادة المبلغ فوراً.`},
	}))
	reg(proseSpec(split, "customer_mail_thread", "sales", "thread", "confidential", 10, []string{"mbox", "eml"}, map[string][]string{
		"en-US": {`# Re: invoice question

Hi, could you resend the invoice for order §order§? Our accountant, §person#3§, needs it by Friday. Please send it to §email#3§. You can reach me at §phone#7§.

Thanks!`},
		"de": {`# AW: Lieferung verspätet

Guten Tag, die Lieferung §order§ ist noch nicht eingetroffen. Bitte informieren Sie mich unter §phone#7§. Rechnungsadresse: §addr§.`},
		"fr": {`# RE : changement de coordonnées

Bonjour, voici mes nouvelles coordonnées bancaires : IBAN §iban§. Merci de mettre à jour le dossier §ref§.`},
		"es": {`# RE: factura duplicada

Hola, me han cobrado dos veces el pedido §order§. Mi cuenta: §iban§. Gracias.`},
		"ja": {`# Re: 請求書の件

お世話になっております。注文番号§order§の請求書を再送していただけますか。経理担当の§person#3§に送ってください。`},
	}))
	reg(proseSpec(split, "discharge_letter", "health", "discharge", "restricted", 12, doc, map[string][]string{
		"en-GB": {`@header Royal Marlowe Infirmary - Department of Medicine
# Discharge summary

Patient: §person§   DOB: §dob§   NHS: §nhs§   Hospital no.: §mrn§

Admitted §date§ with §!health.condition:chest pain; troponin negative; diagnosed with stable angina and started on bisoprolol and a GTN spray§ (I20.8 and §icd§). Discharged home with cardiology follow-up in six weeks.

Dr §person#2§, Consultant`},
		"en-US": {`# Discharge Instructions

Patient: §person§ | MRN §mrn§ | DOB §dob§ | Member ID §memberid§ | Medicare ID §mbi§

Diagnosis: §!health.condition:community-acquired pneumonia treated with IV ceftriaxone, now on oral amoxicillin-clavulanate for five more days§ (ICD-10 §icd§).

Follow up with your primary care physician (NPI §npi§) within one week.`},
		"de": {`# Entlassbrief

Patient/in: §person§, geb. §dob§, Fallnummer §mrn§

Diagnose: §!health.condition:Typ-2-Diabetes mellitus mit diabetischer Neuropathie, Einstellung auf Metformin und Insulin glargin§ (ICD-10 §icd§).

Wir bitten um hausärztliche Kontrolle in einer Woche.
§person#2§, Oberarzt`},
		"fr": {`# Compte rendu d'hospitalisation

Patient(e) : §person§, né(e) le §dob§, N° sécurité sociale §nir§

Motif : §!health.condition:fracture du col du fémur opérée, traitement anticoagulant par enoxaparine§ (code CIM-10 §icd§).

Retour à domicile avec kinésithérapie.`},
		"es": {`# Informe de alta

Paciente: §person§, nacido el §dob§, historia clínica §mrn§

Diagnóstico: §!health.condition:crisis asmática grave, tratada con corticoides y broncodilatadores§ (CIE-10 §icd§).

Revisión en consultas externas en 15 días.`},
		"it": {`# Lettera di dimissione

Paziente: §person§, nato il §dob§, codice fiscale §cf§

Diagnosi: §!health.condition:appendicite acuta, intervento di appendicectomia laparoscopica, terapia antibiotica§ (ICD-10 §icd§).`},
		"nl": {`# Ontslagbrief

Patiënt: §person§, geboren §dob§, BSN §bsn§

Diagnose: §!health.condition:depressieve stoornis, gestart met sertraline en wekelijkse gesprekken§ (ICD-10 §icd§).`},
		"sv": {`# Epikris

Patient: §person§, född §dob§, personnummer §pnr§

Diagnos: §!health.condition:akut njurbäckeninflammation behandlad med ciprofloxacin§ (ICD-10 §icd§).`},
		"ja": {`# 退院サマリー

患者：§person§　生年月日：§dob§　カルテ番号：§mrn§

診断：§!health.condition:2型糖尿病、インスリン導入およびメトホルミン併用§（ICD-10：§icd§）`},
	}))
	reg(proseSpec(split, "lab_result", "health", "lab-result", "restricted", 10, []string{"pdf", "docx", "txt", "html"}, map[string][]string{
		"en-US": {`# Laboratory report

Patient: §person§   DOB: §dob§   MRN: §mrn§

| Test | Result | Reference |
| HbA1c | 8.1 % | 4.0-5.6 |
| Fasting glucose | 162 mg/dL | 70-99 |
| LDL | 131 mg/dL | < 100 |

§!health.condition:Results consistent with poorly controlled type 2 diabetes; metformin dose to be increased§. Ordering provider NPI §npi§.`},
		"de": {`# Laborbefund

Patient/in: §person§, geb. §dob§, Fallnr. §mrn§

| Parameter | Wert | Referenz |
| Kreatinin | 1,9 mg/dl | 0,6-1,1 |
| eGFR | 38 ml/min | > 90 |

§!health.condition:Befund vereinbar mit chronischer Niereninsuffizienz Stadium 3b§ (ICD-10 §icd§).`},
		"fr": {`# Résultats d'analyses

Patient(e) : §person§, né(e) le §dob§

| Examen | Résultat | Valeurs usuelles |
| TSH | 7,8 mUI/L | 0,4-4,0 |

§!health.condition:Hypothyroïdie confirmée, début de lévothyroxine§.`},
		"pl": {`# Wynik badania

Pacjent: §person§, PESEL §pesel§

| Badanie | Wynik |
| CRP | 48 mg/l |
| Leukocyty | 14,2 tys./µl |

§!health.condition:Wynik wskazuje na stan zapalny, włączono antybiotyk§.`},
		"zh": {`# 检验报告

患者：§person§　出生日期：§dob§　病历号：§mrn§

| 项目 | 结果 |
| 空腹血糖 | 9.8 mmol/L |

§!health.condition:结果提示2型糖尿病，需调整胰岛素用量§。`},
	}))
	reg(proseSpec(split, "referral_letter", "health", "referral", "restricted", 9, doc, map[string][]string{
		"en-GB": {`# Referral to cardiology

Dear Dr §person#2§,

Re: §person§, DOB §dob§, NHS §nhs§, of §addr§.

Thank you for seeing this gentleman, who has §!health.condition:exertional breathlessness, a family history of cardiomyopathy and a new murmur§. Current medication: ramipril 5 mg. Please call him on §phone§.`},
		"de": {`# Überweisung

Sehr geehrte Frau Kollegin, sehr geehrter Herr Kollege,

ich überweise §person§, geb. §dob§, wegen §!health.condition:anhaltender Rückenschmerzen mit Taubheitsgefühl im linken Bein, V. a. Bandscheibenvorfall§ (ICD-10 §icd§) zur MRT-Diagnostik.`},
		"es": {`# Derivación a neurología

Paciente: §person§, DNI §dni§, nacido el §dob§.
Motivo: §!health.condition:cefaleas migrañosas de repetición con aura, sin respuesta a ibuprofeno§.`},
		"pt": {`# Encaminhamento

Paciente §person§, nascido em §dob§, CPF §cpf§. Encaminho para avaliação psiquiátrica por §!health.condition:episódios de ansiedade e insônia há três meses§.`},
		"hi": {`# रेफ़रल पत्र

रोगी: §person§, जन्म तिथि §dob§।
कारण: §!health.condition:पिछले दो महीने से बार-बार सीने में जलन और मधुमेह की दवा लेना§। कृपया विशेषज्ञ से परामर्श कराएँ।`},
	}))
	reg(proseSpec(split, "blog_health_general", "marketing", "blog-diabetes", "public", 10, []string{"html", "md", "txt", "docx"}, map[string][]string{
		"en-US": {`# Eating well with type 2 diabetes

Living with diabetes does not mean giving up everything you enjoy. Most guidelines suggest spreading carbohydrates through the day, choosing whole grains, and walking after meals. About one in ten adults in many countries lives with the condition, and early screening helps. Talk with your own doctor before changing any medication.`},
		"en-GB": {`# What is hypertension?

High blood pressure often has no symptoms. It is usually defined as readings above 140/90 mmHg on repeated measurement. Reducing salt, staying active and limiting alcohol can all help. Anyone worried should ask their GP for a check.`},
		"de": {`# Rückenschmerzen vorbeugen

Viele Menschen leiden irgendwann unter Rückenschmerzen. Regelmäßige Bewegung, ein gutes Sitzkissen und kurze Pausen am Schreibtisch helfen. Bei starken oder anhaltenden Beschwerden sollte eine Ärztin oder ein Arzt aufgesucht werden.`},
		"fr": {`# Mieux dormir

Un adulte sur trois dit mal dormir. Se coucher à heure fixe, éviter les écrans le soir et limiter la caféine sont des conseils simples. Si l'insomnie dure, parlez-en à votre médecin.`},
		"es": {`# Cuidar la salud del corazón

La actividad física moderada, una dieta rica en verduras y dejar de fumar reducen el riesgo cardiovascular. Las estadísticas muestran que las enfermedades del corazón siguen siendo una de las principales causas de muerte.`},
	}))
	reg(proseSpec(split, "passport_form", "identity", "passport-scan", "restricted", 10, []string{"pdf", "txt", "docx", "html"}, map[string][]string{
		"en-US": {`PASSPORT APPLICATION - DS FORM (scanned, page 1)

1. Surname / Given names: §person§
2. Date of birth: §dob§
3. Passport no.: §passport§
4. Mailing address: §addr§
5. Telephone: §phone§
6. Social Security no.: §ssn§

Machine readable zone:
§mrz§`},
		"de": {`ANTRAG AUF AUSSTELLUNG EINES REISEPASSES

Name, Vorname: §person§
Geburtsdatum: §dob§
Anschrift: §addr§
Reisepassnummer: §passport§
Steuer-ID: §detax§

§mrz§`},
		"fr": {`DEMANDE DE PASSEPORT — Cerfa

Nom et prénoms : §person§
Né(e) le : §dob§
Domicile : §addr§
Numéro de passeport précédent : §passport§
Téléphone : §phone§`},
		"es": {`SOLICITUD DE PASAPORTE

Nombre y apellidos: §person§
DNI: §dni§   Fecha de nacimiento: §dob§
Domicilio: §addr§
Pasaporte anterior nº: §passport§`},
		"pt": {`PEDIDO DE PASSAPORTE

Nome: §person§
CPF: §cpf§   Nascimento: §dob§
Endereço: §addr§
Passaporte nº §passport§

§mrz§`},
		"it": {`DOMANDA DI PASSAPORTO

Cognome e nome: §person§
Codice fiscale: §cf§   Data di nascita: §dob§
Residenza: §addr§
Passaporto precedente n. §passport§`},
	}))
	reg(proseSpec(split, "id_application_form", "identity", "id-form", "restricted", 14, doc, map[string][]string{
		"en-US": {`# Account opening - individual

Full legal name: §person§
SSN: §ssn§
Date of birth: §dob§
Home address: §addr§
Driver licence no.: §dl§
Mobile: §phone§   Email: §email§
Occupation: Pharmacist   Annual income: §salary§
⟦personal.nationality|Citizenship: Nigerian⟧   ⟦personal.age|Age: 47⟧`},
		"en-GB": {`# Customer details form

Name: §person§
Date of birth: §dob§
National Insurance number: §nino§
Address: §addr§
Email: §email§   Telephone: §phone§
Previous address: §addr#2§`},
		"en-IN": {`# KYC Application Form

Name of applicant: §person§
Date of birth: §dob§
PAN: §inpan§
Aadhaar: §aadhaar§
Address: §addr§
Mobile: §phone§`},
		"de": {`# Kundenstammblatt

Name: §person§
Geburtsdatum: §dob§
Steuer-ID: §detax§
Anschrift: §addr§
E-Mail: §email§   Telefon: §phone§`},
		"fr": {`# Fiche client

Nom : §person§
Date de naissance : §dob§
N° de sécurité sociale : §nir§
Adresse : §addr§
Courriel : §email§`},
		"es": {`# Ficha de cliente

Nombre completo: §person§
DNI/NIE: §dni§
Fecha de nacimiento: §dob§
Domicilio: §addr§
Teléfono: §phone§`},
		"pt": {`# Cadastro de cliente

Nome completo: §person§
CPF: §cpf§
Nascimento: §dob§
Endereço: §addr§
E-mail: §email§`},
		"it": {`# Scheda anagrafica

Cognome e nome: §person§
Codice fiscale: §cf§
Data di nascita: §dob§
Residenza: §addr§`},
		"nl": {`# Klantgegevens

Naam: §person§
BSN: §bsn§
Geboortedatum: §dob§
Adres: §addr§
Telefoon: §phone§`},
		"pl": {`# Formularz klienta

Imię i nazwisko: §person§
PESEL: §pesel§
Data urodzenia: §dob§
Adres: §addr§
Telefon: §phone§`},
		"sv": {`# Kunduppgifter

Namn: §person§
Personnummer: §pnr§
Adress: §addr§
E-post: §email§`},
		"ja": {`# お客様情報登録票

お名前：§person§
生年月日：§dob§
マイナンバー：§mynum§
ご住所：§addr§
電話番号：§phone§`},
		"zh": {`# 客户登记表

姓名：§person§
身份证号：§cnid§
出生日期：§dob§
住址：§addr§
手机：§phone§`},
		"hi": {`# ग्राहक पंजीकरण फ़ॉर्म

नाम: §person§
आधार: §aadhaar§
जन्म तिथि: §dob§
पता: §addr§
मोबाइल: §phone§`},
	}))
}
