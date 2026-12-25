package documents

// Do not read this file if you work on detectors. It holds prose of the blind
// split of the document corpus: research, school and logistics documents.

func init() {
	blind(
		bt{ID: "lab_notebook", Dept: "research", Tier: "confidential", N: 16, Fmts: fm("txt md docx pdf"), Fr: F{
			"en-US": {`# Notebook p. 41 - §date§
Run by §person#1§, bench 3. Sample series C, buffer pH 7.4.
⟦ip.research|Adding 0.8 percent of the stabiliser to the polymer blend raised tensile strength by 23 percent without losing transparency, which has not been reported anywhere.⟧
Repeat with the second batch tomorrow. Do not tell the partner lab before the patent filing. Freezer key with §person#2§.`},
			"de": {`# Laborbuch Seite 17
Bearbeiter: §person#1§, Messreihe 5
⟦ip.research|Durch Zugabe von 1,2 Prozent des neuen Katalysators sinkt die Reaktionstemperatur um 40 Grad bei unveränderter Ausbeute; diese Beobachtung ist noch nicht veröffentlicht.⟧
Wiederholung mit frischem Lösungsmittel am Montag.`},
			"ja": {`# 実験ノート 第23ページ
実施者：§person#1§
⟦ip.research|新しい添加剤を0.5%加えることで電池の充放電サイクル寿命が約30%延びることを確認した。未発表。⟧
再現実験は来週。特許出願前のため社外に出さないこと。`},
			"zh": {`# 实验记录 第12页
操作人：§person#1§
⟦ip.research|添加0.3%的新型催化剂后，反应温度降低35度而产率不变，该结果尚未发表。⟧
下周重复实验，专利申请前不得外传。`},
		}},
		bt{ID: "patent_disclosure_draft", Dept: "research", Tier: "confidential", N: 9, Fmts: fm("docx pdf txt"), Fr: F{
			"en-GB": {`# Invention disclosure form (draft)
Inventors: §person#1§, §person#2§. Filing not yet made.
⟦ip.research|The invention is a heat exchanger with a spiral inner channel whose pitch varies along the length, which reduces pressure drop by about 18 percent compared with straight channels.⟧
Possible prior art: none known. Contact §email#1§.`},
			"fr": {`# Déclaration d'invention (brouillon)
Inventeurs : §person#1§ et §person#2§. Aucun dépôt effectué.
⟦ip.research|L'invention concerne un capteur de pression dont la membrane est gravée en spirale, ce qui double la sensibilité sans augmenter la taille du boîtier.⟧
Contact : §email#1§`},
		}},
		bt{ID: "paper_abstract_public", Dept: "research", Tier: "public", N: 15, Fmts: fm("html md txt pdf"), Note: "published abstract, no person named", Fr: F{
			"en-IN": {`# Abstract
We study the effect of mild heating on the tensile strength of polymer blends and report a 23 percent improvement at 60 degrees. The data are available under an open licence at the repository of the journal (DOI 10.0000/example.0001).
§~ip.research|published result, already public|§Keywords: polymers, strength, temperature.`},
			"de": {`# Zusammenfassung
Wir untersuchen den Einfluss leichter Erwärmung auf die Zugfestigkeit von Polymermischungen und berichten von einer Verbesserung um 23 Prozent. Die Daten sind frei verfügbar. §~ip.research|veröffentlichtes Ergebnis|§`},
			"pl": {`# Streszczenie
Badamy wpływ temperatury na wytrzymałość mieszanin polimerów; wynik opublikowano w czasopiśmie, dane są dostępne publicznie. §~ip.research|wynik opublikowany|§`},
			"sv": {`# Sammanfattning
Vi undersöker hur måttlig uppvärmning påverkar draghållfastheten hos polymerblandningar. Resultaten är publicerade och data finns öppet tillgängliga. §~ip.research|publicerat resultat|§`},
		}},
		bt{ID: "export_classification_sheet", Dept: "research", Tier: "restricted", N: 12, Fmts: fm("docx pdf txt html"), Fr: F{
			"en-US": {`# Export classification sheet
Product: high-precision gyroscope module GM-7. Classified by §person#1§, trade compliance.
⟦ip.export_controlled|ECCN 7A103 - controlled under the EAR, licence required for all destinations except Canada; technical data carries the marking EXPORT CONTROLLED.⟧
Customs tariff 9014 20. End-use statement required.`},
			"de": {`# Ausfuhrliste - Einstufung
Erzeugnis: Präzisionskreisel GM-7. Bearbeiter: §person#1§, Exportkontrolle.
⟦ip.export_controlled|Güter der Position 7A003 der Ausfuhrliste, genehmigungspflichtig nach EG-Dual-Use-Verordnung; Zeichnungen tragen den Vermerk AUSFUHRGENEHMIGUNGSPFLICHTIG.⟧
Verwendungszweck prüfen.`},
		}},
		bt{ID: "dataset_readme_clean", Dept: "research", Tier: "public", N: 12, Fmts: fm("md txt html"), Note: "public documentation of a dataset", Fr: F{
			"en-GB": {`# Open air-quality dataset v2.3.1.7
Hourly particulate readings from 40 public stations, released under an open licence.
Columns: station, timestamp, pm25, pm10. Checksums: §sha256§.
Build §build§ of the converter; station coordinates (public sites): §sitegeo§. Questions: §rolemail§
§~ip.research|published open data|§`},
			"fr": {`# Jeu de données ouvert - qualité de l'air
Mesures horaires de 40 stations publiques, licence ouverte. Somme de contrôle : §sha256§.
Version de l'outil §build§. Contact : §rolemail§ §~ip.research|données ouvertes publiées|§`},
			"ja": {`# 大気質オープンデータ
公開観測所40地点の毎時データ。ライセンスはオープン。チェックサム：§sha256§
変換ツールのビルド §build§。問い合わせ §rolemail§ §~ip.research|公開済みのオープンデータ|§`},
		}},
		bt{ID: "formulation_sheet", Dept: "research", Tier: "confidential", N: 9, Fmts: fm("txt docx pdf"), Fr: F{
			"en-IN": {`# Formulation F-19 (internal)
Prepared by §person#1§.
⟦ip.research|Water 62 percent, glycerol 18 percent, cold-pressed oat extract 6 percent and a patented thickener at 1.5 percent give the stable gel texture that competitors cannot reproduce.⟧
Not for the co-packer until the NDA is signed.`},
			"it": {`# Formulazione F-19 (riservata)
Redatta da §person#1§.
⟦ip.research|Acqua 60 per cento, glicerina 20, estratto di avena 5 e addensante brevettato 2 per ottenere la consistenza stabile del gel che i concorrenti non riproducono.⟧`},
		}},
		bt{ID: "class_roster", Dept: "education", Tier: "confidential", N: 20, Fmts: fm("txt docx pdf html"), Fr: F{
			"sv": {`# Klasslista 7B
| Elev | Född | Vårdnadshavare | Telefon |
| §person#1§ | §dob#1§ | §person#2§ | §phone#2§ |
| §person#3§ | §dob#3§ | §person#4§ | §phone#4§ |
Mentor: §person#5§`},
			"pl": {`# Lista uczniów klasy 5c
| Uczeń | Data urodzenia | PESEL | Rodzic - telefon |
| §person#1§ | §dob#1§ | §pesel#1§ | §phone#2§ |
| §person#3§ | §dob#3§ | §pesel#3§ | §phone#4§ |
Wychowawca: §person#5§`},
			"ja": {`# 3年2組 名簿
| 氏名 | 生年月日 | 保護者 | 緊急連絡先 |
| §person#1§ | §dob#1§ | §person#2§ | §phone#2§ |
| §person#3§ | §dob#3§ | §person#4§ | §phone#4§ |
担任：§person#5§`},
			"en-US": {`# Form 4 register
| Student | DOB | Guardian | Contact |
| §person#1§ | §dob#1§ | §person#2§ | §phone#2§ |
| §person#3§ | §dob#3§ | §person#4§ | §phone#4§ |
Form tutor §person#5§ (§email#5§)`},
			"zh": {`# 三年级二班名单
| 姓名 | 出生日期 | 家长 | 电话 |
| §person#1§ | §dob#1§ | §person#2§ | §phone#2§ |
| §person#3§ | §dob#3§ | §person#4§ | §phone#4§ |
班主任：§person#5§`},
		}},
		bt{ID: "report_card", Dept: "education", Tier: "confidential", N: 16, Fmts: fm("pdf docx txt rtf"), Fr: F{
			"de": {`Halbjahreszeugnis
Schüler/in: §person#1§, geboren am §dob#1§
Mathematik 2, Deutsch 3, Englisch 2, Sport 1
Bemerkung: ⟦employment.performance|§person#1§ wurde zweimal wegen Störung des Unterrichts verwarnt.⟧
Erziehungsberechtigte: §person#2§`},
			"nl": {`Rapport periode 2
Leerling: §person#1§, geboren §dob#1§
Wiskunde 6,5; Nederlands 7; Engels 8
Ouders: §person#2§, §phone#2§`},
			"fr": {`Bulletin du deuxième trimestre
Élève : §person#1§, né(e) le §dob#1§
Mathématiques 13, français 12, anglais 15
Responsable légal : §person#2§, §phone#2§`},
			"en-GB": {`Pupil report - Year 9
Name: §person#1§  DOB: §dob#1§
Maths 6, English 5, Science 7
Parent: §person#2§ §email#2§`},
		}},
		bt{ID: "syllabus_clean", Dept: "education", Tier: "public", N: 15, Fmts: fm("html md pdf txt"), Note: "course description with no person", Fr: F{
			"it": {`# Programma del corso di statistica
Il corso introduce probabilità, stima e verifica d'ipotesi. Esame scritto. Ricevimento: §rolemail§. Sede: §officestreet§.
Esempio svolto: §phname§ estrae una carta da un mazzo.`},
			"pt": {`# Ementa - Introdução à economia
O curso apresenta oferta, demanda e política monetária. Avaliação: duas provas. Contato da secretaria: §rolemail§, telefone §rolephone§.`},
			"hi": {`# पाठ्यक्रम - सांख्यिकी की मूल बातें
यह पाठ्यक्रम प्रायिकता और अनुमान का परिचय देता है। संपर्क: §rolemail§, कार्यालय: §rolephone§`},
			"en-GB": {`# Course outline: Introduction to databases
Weeks 1-4 relational model and SQL, weeks 5-8 indexing and transactions. Assessment: project (60 percent), exam (40 percent). Reading list: textbook ISBN §isbn§. Contact the department office: §rolemail§.`},
			"ar": {`# توصيف مقرر مدخل إلى قواعد البيانات
يتناول المقرر النموذج العلائقي ولغة الاستعلام. التقييم: مشروع واختبار نهائي. للتواصل: §rolemail§، هاتف القسم §rolephone§`},
		}},
		bt{ID: "school_newsletter", Dept: "education", Tier: "public", N: 9, Fmts: fm("html txt pdf"), Note: "public school newsletter, no individual named", Fr: F{
			"es": {`# Boletín del colegio - mayo
La feria del libro será el §date§ en el patio. Recordamos que el comedor cierra a las 15:00. Dudas: §rolemail§, teléfono del centro §rolephone§. Dirección: §officestreet§.`},
			"en-IN": {`# School newsletter
Sports day is on §date§, bring a hat. The library has new picture books. Contact the school office: §rolemail§ or §rolephone§, §officestreet§.`},
			"nl": {`# Nieuwsbrief van de school
De schoolreis is op §date§. Meer informatie via §rolemail§ of op §rolephone§.`},
		}},
		bt{ID: "student_complaint", Dept: "education", Tier: "restricted", N: 9, Fmts: fm("docx txt pdf eml"), Fr: F{
			"de": {`# Beschwerde an die Studiengangsleitung
Ich, §person#1§, Matrikelnummer §studno#1§, beschwere mich über die Benotung meiner Klausur.
⟦health.condition|Während der Prüfung hatte ich eine Migräne-Attacke, wie das beiliegende Attest meiner Ärztin bestätigt.⟧
Kontakt: §email#1§, §phone#1§`},
			"en-US": {`# Complaint about my module mark
I am §person#1§ (student no. §studno#1§). I want the mark for the final exam reviewed.
⟦health.condition|I have been diagnosed with dyslexia and should have received extra time, as my learning plan says.⟧
Reach me on §phone#1§ or §email#1§.`},
		}},
		bt{ID: "scholarship_application", Dept: "education", Tier: "restricted", N: 12, Fmts: fm("docx pdf txt"), Fr: F{
			"en-IN": {`Application for merit scholarship
Name: §person#1§   Aadhaar: §aadhaar#1§   DOB: §dob#1§
Address: §addr#1§   Mobile: §phone#1§
Father's occupation: clerk. Annual family income: §salary#1§.
Bank account for transfer: §acct#1§`},
			"hi": {`छात्रवृत्ति के लिए आवेदन
नाम: §person#1§  आधार: §aadhaar#1§  जन्म तिथि: §dob#1§
पता: §addr#1§  फोन: §phone#1§
परिवार की वार्षिक आय: §salary#1§`},
			"en-US": {`Scholarship application
Applicant: §person#1§, SSN §ssn#1§, born §dob#1§
Household income last year: §salary#1§
Mailing address: §addr#1§, phone §phone#1§, email §email#1§`},
		}},
		bt{ID: "delivery_note", Dept: "logistics", Tier: "confidential", N: 16, Fmts: fm("txt pdf docx html"), Fr: F{
			"en-GB": {`DELIVERY NOTE §ref§
Deliver to: §person#1§, §addr#1§
Phone for the driver: §phone#1§ (leave with neighbour if no answer)
1 x wardrobe, 2 boxes
Carrier tracking (not a payment card): §ordercard§
Signature: ______`},
			"de": {`Lieferschein §ref§
Empfänger: §person#1§, §addr#1§
Telefon: §phone#1§
Ware: 1 Sofa, 1 Karton. Sendungsnummer (Paketdienst): §ordercard§
Bitte Ablageort angeben: Garage / Nachbar`},
			"nl": {`Afleverbon §ref§
Geleverd aan §person#1§, §addr#1§, tel. §phone#1§
Zending: 2 dozen. Trackingnummer vervoerder: §ordercard§`},
			"fr": {`Bon de livraison §ref§
Destinataire : §person#1§, §addr#1§, tél. §phone#1§
Colis : 2 cartons. Numéro de suivi transporteur : §ordercard§`},
		}},
		bt{ID: "pick_list_clean", Dept: "logistics", Tier: "internal", N: 12, Fmts: fm("txt html pdf"), Note: "warehouse parts with check-digit numbers, no person", Fr: F{
			"en-IN": {`# Pick list wave 14 - zone C
| Part no. | Description | Bin | Barcode |
| §order#1§ | brake pad set | C-04-2 | §ean#1§ |
| §order#2§ | wheel nut M12 | C-04-5 | §ean#2§ |
| §partssn§ | hinge, stainless | C-07-1 | §ean#3§ |
Pallet label §ordercard§ (carrier consignment number). Questions to the shift office §rolephone§.`},
			"de": {`# Kommissionierliste Welle 7
| Teile-Nr. | Bezeichnung | Lagerplatz |
| §order#1§ | Bremsbeläge | C-04-2 |
| §order#2§ | Radmutter M12 | C-04-5 |
Palette Sendungsnr. §ordercard§. Schichtbüro §rolephone§`},
		}},
		bt{ID: "driver_log", Dept: "logistics", Tier: "restricted", N: 15, Fmts: fm("txt docx pdf"), Fr: F{
			"en-US": {`# Driver vehicle log - van 12
Driver: §person#1§   Licence: §dl#1§   Phone: §phone#1§
06:10 depot -> 06:55 customer 1 (§geo#1§)
09:20 break at §geo#2§
Remarks: brake warning light on again.`},
			"es": {`# Registro del conductor - furgoneta 4
Conductor: §person#1§, DNI §dni#1§, móvil §phone#1§
07:00 salida del almacén; 08:40 parada en §geo#1§
Observación: neumático trasero con poca presión.`},
			"pt": {`# Diário de bordo - caminhão 9
Motorista: §person#1§, CPF §cpf#1§, celular §phone#1§
Saída 05:30; ponto de coleta em §geo#1§.`},
			"de": {`# Fahrtenbuch Transporter 3
Fahrer: §person#1§, Tel. §phone#1§
06:30 Abfahrt, 08:10 Halt bei §geo#1§
Mängel: Scheibenwischer links defekt.`},
		}},
		bt{ID: "incident_report_safety", Dept: "logistics", Tier: "restricted", N: 16, Fmts: fm("docx pdf txt eml"), Fr: F{
			"en-US": {`# Accident report - warehouse
Date §date§. Injured: §person#1§ (employee no. §empid#1§). Witness: §person#2§.
A pallet slipped from the forks. ⟦health.condition|§person#1§ suffered a broken left forearm and was taken to hospital.⟧
Forklift licence checked. Reported to §person#3§, safety officer, §phone#3§.`},
			"de": {`# Unfallanzeige Lager
Verletzte Person: §person#1§, Personalnr. §empid#1§. Zeuge: §person#2§.
⟦health.condition|§person#1§ erlitt einen Bruch des linken Unterarms und wurde im Krankenhaus behandelt.⟧
Meldung an Sicherheitsfachkraft §person#3§.`},
			"ja": {`# 労働災害報告書
被災者：§person#1§（社員番号 §empid#1§）　目撃者：§person#2§
⟦health.condition|§person#1§ は左腕を骨折し、病院で治療を受けた。⟧
報告先：安全衛生担当 §person#3§`},
			"it": {`# Rapporto d'infortunio
Infortunato: §person#1§ (matricola §empid#1§). Testimone: §person#2§.
⟦health.condition|§person#1§ ha riportato la frattura del polso destro ed è stato ricoverato.⟧`},
		}},
		bt{ID: "visitor_log", Dept: "corp", Tier: "confidential", N: 20, Fmts: fm("txt html docx pdf"), Fr: F{
			"en-GB": {`# Reception - visitor book
| Time in | Visitor | Phone | Visiting | Car reg |
| 08:55 | §person#1§ | §phone#1§ | §person#4§ | LK21 TFR |
| 10:20 | §person#2§ | §phone#2§ | §person#4§ | - |
| 14:05 | §person#3§ | §phone#3§ | §person#5§ | MD70 XZB |
Badges returned: yes.`},
			"de": {`# Besucherliste Empfang
| Zeit | Besucher | Telefon | Besuch bei |
| 09:00 | §person#1§ | §phone#1§ | §person#4§ |
| 11:15 | §person#2§ | §phone#2§ | §person#5§ |
Ausweis hinterlegt: ja`},
			"es": {`# Registro de visitas
| Hora | Visitante | Teléfono | Visita a |
| 09:10 | §person#1§ | §phone#1§ | §person#3§ |
| 12:00 | §person#2§ | §phone#2§ | §person#3§ |`},
			"pt": {`# Livro de visitantes
| Hora | Visitante | Documento | Telefone |
| 09:00 | §person#1§ | CPF §cpf#1§ | §phone#1§ |
| 14:30 | §person#2§ | CPF §cpf#2§ | §phone#2§ |`},
			"pl": {`# Książka odwiedzin
| Godzina | Gość | Telefon | Do kogo |
| 09:00 | §person#1§ | §phone#1§ | §person#3§ |
| 13:15 | §person#2§ | §phone#2§ | §person#3§ |`},
		}},
	)
}
