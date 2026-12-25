package documents

// Do not read this file if you work on detectors. It holds prose of the blind
// split of the document corpus: legal and corporate documents.

func init() {
	blind(
		bt{ID: "contract_translation", Dept: "legal", Tier: "confidential", N: 12, Fmts: fm("docx pdf html odt"), Fr: F{
			"en-US": {`# Supply contract - courtesy translation
This translation is for convenience only; the German original prevails.
| German original | English translation |
| ⟦legal.contract|Der Lieferant liefert die Ware binnen dreißig Tagen nach Bestellung, der Kunde zahlt binnen vierzehn Tagen nach Rechnungsdatum.⟧ | ⟦legal.contract|The supplier shall deliver the goods within thirty days of the order and the customer shall pay within fourteen days of the invoice date.⟧ |
Parties: §org§ and §person#1§, §addr#1§.`},
			"de": {`# Kaufvertrag mit Übersetzung
| Spanisch | Deutsch |
| ⟦legal.contract|El vendedor transmite la propiedad del vehículo y el comprador paga el precio de contado en el acto de la firma.⟧ | ⟦legal.contract|Der Verkäufer überträgt das Eigentum am Fahrzeug und der Käufer zahlt den Kaufpreis bei Unterzeichnung in bar.⟧ |
Käufer: §person#1§, §addr#1§, Verkäufer: §person#2§`},
			"fr": {`# Contrat de bail commercial - traduction
| Italien | Français |
| ⟦legal.contract|Il conduttore si impegna a pagare il canone mensile entro il giorno cinque di ogni mese.⟧ | ⟦legal.contract|Le preneur s'engage à payer le loyer mensuel avant le cinq de chaque mois.⟧ |
Preneur : §person#1§, bailleur : §person#2§, locaux : §addr#2§`},
			"es": {`# Contrato de servicios - versión en español
| Inglés | Español |
| ⟦legal.contract|The consultant shall provide the services described in Schedule 1 and shall not subcontract without prior written consent.⟧ | ⟦legal.contract|El consultor prestará los servicios descritos en el Anexo 1 y no podrá subcontratar sin consentimiento previo por escrito.⟧ |
Consultor: §person#1§ (§dni#1§)`},
		}},
		bt{ID: "nda_short", Dept: "legal", Tier: "confidential", N: 12, Fmts: fm("docx pdf txt rtf"), Fr: F{
			"en-GB": {`# Mutual non-disclosure agreement
Between §org§ and §person#1§ of §addr#1§.
⟦legal.contract|Each party shall keep the other party's confidential information secret for five years and use it only to evaluate the proposed cooperation.⟧
Signed §date§ by §person#1§ and §person#2§.`},
			"sv": {`# Sekretessavtal
Mellan §org§ och §person#1§, personnummer §pnr#1§.
⟦legal.contract|Parterna förbinder sig att inte röja den andra partens konfidentiella uppgifter under fem år efter avtalets upphörande.⟧
Underskrifter: §person#1§ och §person#2§`},
			"pl": {`# Umowa o zachowaniu poufności
Strony: §org§ oraz §person#1§, PESEL §pesel#1§.
⟦legal.contract|Strony zobowiązują się do zachowania w tajemnicy wszelkich informacji poufnych przez okres pięciu lat od zakończenia współpracy.⟧
Podpisy: §person#1§, §person#2§`},
		}},
		bt{ID: "lease_extract", Dept: "legal", Tier: "confidential", N: 12, Fmts: fm("docx pdf txt odt"), Fr: F{
			"en-GB": {`# Residential tenancy - key terms
Landlord: §person#1§, §addr#1§. Tenant: §person#2§, phone §phone#2§, NI number §nino#2§.
⟦legal.contract|The tenant shall pay rent monthly in advance by standing order and shall not keep pets or sublet without the landlord's written consent.⟧
Deposit held in a protected scheme. Rent paid to IBAN §iban#1§.`},
			"it": {`# Contratto di locazione ad uso abitativo (estratto)
Locatore: §person#1§, C.F. §cf#1§. Conduttore: §person#2§, residente in §addr#2§.
⟦legal.contract|Il conduttore si obbliga a versare il canone mensile anticipatamente e a non sublocare l'immobile senza il consenso scritto del locatore.⟧
Coordinate bancarie del locatore: §iban#1§`},
			"fr": {`# Bail d'habitation - extrait
Bailleur : §person#1§, locataire : §person#2§ (§email#2§).
⟦legal.contract|Le locataire paie son loyer d'avance le premier de chaque mois et s'interdit toute sous-location sans accord écrit du bailleur.⟧
Virement sur §iban#1§`},
		}},
		bt{ID: "privileged_advice", Dept: "legal", Tier: "restricted", N: 12, Fmts: fm("eml docx pdf txt"), Fr: F{
			"en-IN": {`# Advice on the supplier dispute
@header ⟦business.confidential_marking|Privileged and confidential - attorney-client communication⟧
Dear §person#1§,
⟦legal.privileged|In our view the termination notice of 4 June was ineffective and you should not withhold payment, because that would hand the supplier a counterclaim.⟧
We recommend settling below 150,000 before the hearing. Please do not forward this note to anyone outside the board.
§person#2§, counsel`},
			"nl": {`# Advies over de arbeidszaak
@header ⟦business.confidential_marking|Vertrouwelijk - juridisch advies, niet doorsturen⟧
Geachte §person#1§,
⟦legal.privileged|Naar onze mening heeft de werkgever een goede kans om het ontslag in stand te houden, maar de bewijslast voor het disfunctioneren is zwak.⟧
Wij adviseren een schikking voordat de zitting plaatsvindt.
§person#2§, advocaat`},
			"es": {`# Dictamen sobre la reclamación
@header ⟦business.confidential_marking|Confidencial - comunicación abogado-cliente⟧
Estimado §person#1§:
⟦legal.privileged|En nuestra opinión el plazo de prescripción ya ha vencido y recomendamos rechazar la reclamación sin ofrecer ningún pago.⟧
Le rogamos no reenviar este mensaje.
§person#2§, abogada`},
			"de": {`# Rechtliche Einschätzung
@header ⟦business.confidential_marking|Vertraulich - anwaltliche Beratung⟧
Sehr geehrter Herr §person#1§,
⟦legal.privileged|Aus unserer Sicht ist die Kündigung formell unwirksam; wir raten dazu, die Verhandlung über einen Vergleich vor dem Gütetermin aufzunehmen.⟧
Bitte nicht weiterleiten.
§person#2§, Rechtsanwältin`},
		}},
		bt{ID: "board_memo_divestiture", Dept: "corp", Tier: "restricted", N: 12, Fmts: fm("docx pdf txt eml"), Fr: F{
			"en-US": {`# Board memo - Project Falcon
@header ⟦business.confidential_marking|STRICTLY CONFIDENTIAL - board members and counsel only⟧
To: the Board. From: §person#1§, CFO.
⟦business.merger_acquisition|Management recommends selling the Logistics division to a private equity buyer for 140 million, with signing planned for the week of 10 November and no announcement before then.⟧
Insider lists are being opened. Please do not trade in our shares until the announcement.`},
			"de": {`# Vorstandsvorlage Projekt Adler
@header ⟦business.confidential_marking|STRENG VERTRAULICH - nur Vorstand und Aufsichtsrat⟧
⟦business.merger_acquisition|Der Vorstand schlägt den Verkauf der Sparte Industrieservice an einen Finanzinvestor zu einem Kaufpreis von 95 Millionen Euro vor; die Veröffentlichung ist erst nach der Unterzeichnung vorgesehen.⟧
Eine Insiderliste wird geführt. Verfasser: §person#1§.`},
			"ja": {`# 取締役会資料 プロジェクト・サクラ
@header ⟦business.confidential_marking|極秘 - 取締役および顧問弁護士のみ⟧
⟦business.merger_acquisition|当社は、物流事業部門を投資ファンドに売却する方向で最終交渉に入っており、契約締結までは公表しない。⟧
インサイダーリストを作成済み。担当：§person#1§`},
		}},
		bt{ID: "term_sheet_email", Dept: "corp", Tier: "restricted", N: 9, Fmts: fm("eml mbox txt"), Fr: F{
			"en-GB": {`# Indicative terms
Hi §person#2§,
as promised, our non-binding terms. ⟦business.merger_acquisition|We would acquire 100 percent of §org§ for an enterprise value of 62 million, subject to due diligence, with an exclusivity period of 45 days.⟧
Please keep this between you and your advisers.
§person#1§`},
			"fr": {`# Termes indicatifs
Bonjour §person#2§,
⟦business.merger_acquisition|Nous proposons d'acquérir 100 % de §org§ pour une valeur d'entreprise de 38 millions d'euros, sous réserve d'audit, avec exclusivité de 60 jours.⟧
Merci de garder cela confidentiel.
§person#1§`},
		}},
		bt{ID: "contract_law_teaching", Dept: "legal", Tier: "public", N: 15, Fmts: fm("md html txt pdf"), Note: "teaching text about contracts: no contract of anyone", Fr: F{
			"en-IN": {`# Chapter 4: offer and acceptance
A contract arises when one party makes an offer and the other accepts it without changes. In our running example, Alpha sells a bicycle to Beta. If Beta replies with a counter-offer, the first offer lapses.
Typical clauses students meet: confidentiality, limitation of liability, termination for convenience. A confidentiality clause binds the parties to secrecy; it is not itself a secret.
§~legal.contract|teaching text about contract law, not a contract|§Exercise: draft a short clause for the sale of a second-hand bicycle.`},
			"de": {`# Kapitel 3: Angebot und Annahme
Ein Vertrag kommt durch übereinstimmende Willenserklärungen zustande. Im Beispiel verkauft Firma A an Firma B ein Fahrrad. Antwortet B mit geänderten Bedingungen, gilt das als neues Angebot.
Übung: Formulieren Sie eine Verschwiegenheitsklausel für einen Dienstleistungsvertrag. §~legal.contract|Lehrtext zum Vertragsrecht, kein Vertrag|§`},
			"es": {`# Tema 5: la oferta y la aceptación
El contrato se perfecciona cuando la aceptación coincide con la oferta. Ejemplo: A vende a B una bicicleta. §~legal.contract|texto didáctico sobre derecho de contratos, no un contrato|§
Ejercicio: redacte una cláusula de confidencialidad de ejemplo.`},
			"pl": {`# Rozdział 2: oferta i przyjęcie oferty
Umowa powstaje, gdy oświadczenie o przyjęciu oferty zgadza się z ofertą. W przykładzie spółka A sprzedaje spółce B rower. §~legal.contract|tekst dydaktyczny o prawie umów, nie umowa|§
Zadanie: sformułuj przykładową klauzulę poufności.`},
		}},
		bt{ID: "court_summons", Dept: "legal", Tier: "confidential", N: 9, Fmts: fm("pdf docx txt"), Fr: F{
			"en-GB": {`# Notice of hearing
To: §person#1§, §addr#1§
Claim number §ref§. A hearing in the county court is fixed for §date§ at 10:30.
Claimant: §person#2§. If you do not attend, judgment may be entered against you.`},
			"pl": {`# Wezwanie na rozprawę
Do: §person#1§, zam. §addr#1§, PESEL §pesel#1§
Sygnatura §ref§. Rozprawa odbędzie się w dniu §date§ o godz. 9:00.
Powód: §person#2§.`},
			"it": {`# Atto di citazione (copia)
Al signor §person#1§, residente in §addr#1§
Udienza fissata per il §date§. Attore: §person#2§, C.F. §cf#2§.`},
		}},
		bt{ID: "power_of_attorney", Dept: "legal", Tier: "restricted", N: 12, Fmts: fm("pdf docx txt"), Fr: F{
			"pt": {`# Procuração
Outorgante: §person#1§, CPF §cpf#1§, residente em §addr#1§.
Outorgado: §person#2§, CPF §cpf#2§.
Pelo presente concedo poderes para representar-me junto ao banco, conta §acct#1§, e assinar documentos em meu nome. Data §date§.`},
			"es": {`# Poder notarial
Poderdante: §person#1§, DNI §dni#1§, con domicilio en §addr#1§.
Apoderado: §person#2§, DNI §dni#2§.
Le confiero facultades para gestionar mi cuenta §iban#1§ y vender el inmueble. Fecha §date§.`},
			"it": {`# Procura speciale
Il sottoscritto §person#1§, nato il §dob#1§, C.F. §cf#1§, conferisce procura a §person#2§ (C.F. §cf#2§) per la vendita dell'immobile sito in §addr#1§.`},
			"fr": {`# Procuration
Je soussigné(e) §person#1§, né(e) le §dob#1§, demeurant §addr#1§, donne pouvoir à §person#2§ de gérer mon compte (§iban#1§).`},
		}},
		bt{ID: "tenant_list", Dept: "legal", Tier: "confidential", N: 15, Fmts: fm("txt docx pdf"), Fr: F{
			"en-US": {`# Flats - Marlow House (landlord's own list)
| Flat | Tenant | Phone | Rent | Notes |
| 1 | §person#1§ | §phone#1§ | 850 | pays late, call after the 5th |
| 2 | §person#2§ | §phone#2§ | 910 | |
| 3 | §person#3§ | §phone#3§ | 780 | standing order from §iban#3§ |
Key holder for the cellar: §person#4§.`},
			"de": {`# Mieterliste Lindenweg 12
| Wohnung | Mieter | Telefon | Miete |
| EG links | §person#1§ | §phone#1§ | 640 |
| 1. OG | §person#2§ | §phone#2§ | 710 |
Hausmeister: §person#3§, erreichbar unter §phone#3§. Kaution von §person#2§ noch offen.`},
			"nl": {`# Huurders Kerkstraat
| Appartement | Naam | Telefoon | Huur |
| 1 | §person#1§ | §phone#1§ | 925 |
| 2 | §person#2§ | §phone#2§ | 870 |
Rekeningnummer verhuurder: §iban#1§`},
			"sv": {`# Hyresgäster Storgatan 4
| Lgh | Namn | Telefon |
| 1 | §person#1§ | §phone#1§ |
| 2 | §person#2§ | §phone#2§ |
Fastighetsskötare: §person#3§, §phone#3§.`},
		}},
		bt{ID: "dsar_response", Dept: "legal", Tier: "restricted", N: 12, Fmts: fm("docx pdf eml txt"), Fr: F{
			"en-GB": {`# Response to your data access request
Dear §person#1§,
Here is the personal data we hold about you: name §person#1§, date of birth §dob#1§, email §email#1§, mobile §phone#1§, delivery address §addr#1§, customer account name §user#1§.
We hold payment details ending in §maskpan§ only. Your data is stored for six years. Contact our data protection officer at §rolemail§.`},
			"de": {`# Auskunft nach Art. 15 DSGVO
Sehr geehrte(r) §person#1§,
wir haben folgende Daten über Sie gespeichert: Geburtsdatum §dob#1§, E-Mail §email#1§, Telefon §phone#1§, Lieferadresse §addr#1§.
Kartendaten speichern wir nicht (§maskpan§ nur als Endziffern). Datenschutzbeauftragter: §rolemail§`},
			"fr": {`# Réponse à votre demande d'accès
Madame, Monsieur §person#1§,
Nous détenons : date de naissance §dob#1§, courriel §email#1§, téléphone §phone#1§, adresse §addr#1§.
Pour toute question, écrivez à §rolemail§.`},
		}},
		bt{ID: "privacy_notice_public", Dept: "legal", Tier: "public", N: 12, Fmts: fm("html md txt pdf"), Note: "published notice: role mailbox and company address only", Fr: F{
			"en-IN": {`# Privacy notice
§org§ collects the data you give us when you order, create an account or write to us. We keep order data for ten years because tax law requires it.
You may ask for access, correction or deletion at any time: write to §rolemail§ or to our postal address, §officestreet§. Our switchboard is §rolephone§.`},
			"fr": {`# Politique de confidentialité
§org§ collecte les données que vous saisissez lors d'une commande. Vous pouvez exercer vos droits en écrivant à §rolemail§ ou à §officestreet§.`},
			"pt": {`# Política de privacidade
A §org§ trata os dados fornecidos em pedidos e cadastros. Para exercer seus direitos, escreva para §rolemail§ ou para §officestreet§. Telefone: §rolephone§.`},
			"ja": {`# プライバシーポリシー
§org§ は、ご注文時にご入力いただいた情報を取り扱います。開示等のご請求は §rolemail§ または §officestreet§ までお願いします。代表電話 §rolephone§`},
		}},
		bt{ID: "settlement_strategy", Dept: "legal", Tier: "restricted", N: 9, Fmts: fm("docx pdf txt"), Fr: F{
			"en": {`# Settlement strategy for the claim
@header ⟦business.confidential_marking|Privileged - prepared for the purpose of litigation⟧
To §person#1§, general counsel.
⟦legal.privileged|We advise authorising a settlement of up to 22,000, which in our assessment is the realistic value of the claim, and not disclosing the weakness of the delivery records to the other side.⟧
Please keep this note within the legal team.`},
			"it": {`# Strategia transattiva
@header ⟦business.confidential_marking|Riservato - parere legale⟧
Gentile §person#1§,
⟦legal.privileged|Le consigliamo di autorizzare una transazione fino a 18.000 euro, che riteniamo il valore realistico della pretesa, senza rivelare le lacune nei documenti di consegna.⟧`},
		}},
	)
}
