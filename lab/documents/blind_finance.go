package documents

// Do not read this file if you work on detectors. It holds prose of the blind
// split of the document corpus: money and tax documents.

func init() {
	blind(
		bt{ID: "bank_statement_text", Dept: "finance", Tier: "confidential", N: 15, Fmts: fm("txt pdf html docx"), Fr: F{
			"en-GB": {`STATEMENT OF ACCOUNT
Account holder: §person#1§
§addr#1§
IBAN §iban#1§   BIC §bic#1§
Date        Description                         Amount
§date§   FASTER PAYMENT IN §org§   §txn#1§
§date§   DIRECT DEBIT COUNCIL TAX       §txn#2§
§date§   CARD PAYMENT BAKERY             §txn#3§
Overdraft arranged: no. Queries: telephone banking §rolephone§.`},
			"de": {`Kontoauszug
Kontoinhaber: §person#1§, §addr#1§
IBAN: §iban#1§
§date§  Gutschrift §org§  §txn#1§
§date§  Miete Lindenweg  §txn#2§
§date§  Lastschrift Stadtwerke  §txn#3§
Buchungen vorbehaltlich Prüfung. Kundenservice: §rolephone§`},
			"fr": {`RELEVÉ DE COMPTE
Titulaire : §person#1§ - §addr#1§
IBAN §iban#1§
§date§ VIR RECU §txn#1§
§date§ PRLV ASSURANCE HABITATION §txn#2§
§date§ CB SUPERMARCHE §txn#3§
Service client : §rolephone§`},
			"nl": {`Afschrift betaalrekening
Rekeninghouder §person#1§, §addr#1§, rekening §iban#1§
§date§ overboeking binnen §txn#1§
§date§ huur woning §txn#2§
§date§ pinbetaling supermarkt §txn#3§`},
			"sv": {`Kontoutdrag
Kontoinnehavare: §person#1§, §addr#1§
IBAN §iban#1§
§date§ Insättning §txn#1§
§date§ Hyra §txn#2§
§date§ Kortköp livsmedel §txn#3§`},
		}},
		bt{ID: "tax_return_text", Dept: "finance", Tier: "restricted", N: 15, Fmts: fm("txt pdf docx"), Fr: F{
			"en-US": {`FORM 1040 (copy) - Filing status: single
Name: §person#1§    SSN: §ssn#1§
Address: §addr#1§
Line 1  Wages, salaries, tips ........ §salary#1§
Line 11 Adjusted gross income ........ §salary#2§
Routing number for refund: §routing#1§   Account: §acct#1§
Preparer: §person#2§, EIN §ein#1§`},
			"en-IN": {`FORM 16 - Part A (extract)
Employee: §person#1§   PAN: §inpan#1§
Employer: §org§
Gross salary ............ §salary#1§
Tax deducted at source ... §salary#2§
Address of employee: §addr#1§`},
			"de": {`Lohnsteuerbescheinigung (Abschrift)
Arbeitnehmer: §person#1§, Steuer-ID §detax#1§
Anschrift: §addr#1§
Bruttoarbeitslohn: §salary#1§
Arbeitgeber: §org§`},
			"sv": {`Kontrolluppgift (kopia)
Inkomsttagare: §person#1§ §pnr#1§
Bruttolön: §salary#1§
Adress: §addr#1§`},
			"pt": {`Declaração de Imposto de Renda (resumo)
Contribuinte: §person#1§  CPF: §cpf#1§
Endereço: §addr#1§
Rendimentos tributáveis: §salary#1§
Conta para restituição: §acct#1§`},
		}},
		bt{ID: "expense_claim", Dept: "finance", Tier: "confidential", N: 12, Fmts: fm("txt eml docx md"), Fr: F{
			"en-GB": {`# Expenses - Berlin trip
Claimant §person#1§ (§empid#1§)
Taxi airport 42.50, hotel 2 nights 310.00, client dinner with §person#2§ (§email#2§) 88.20.
Paid on the corporate card §pan#1§ exp §expiry#1§ - receipt numbers on the back of each page. Refund to IBAN §iban#1§ please.`},
			"ja": {`# 出張旅費精算
申請者：§person#1§（社員番号 §empid#1§）
新幹線 14,720円、ホテル 2泊 18,000円、会食（§person#2§ 様と）8,800円。
会社カード §pan#1§ で支払済み。精算金の振込先は §iban#1§ ではなく給与口座でお願いします。`},
			"zh": {`# 差旅报销单
报销人：§person#1§，工号 §empid#1§
机票 1,260 元，住宿 2 晚 900 元，与 §person#2§ 的客户晚餐 480 元。
收款账号：§acct#1§`},
			"pl": {`# Rozliczenie delegacji
Pracownik: §person#1§ (§empid#1§)
Bilet kolejowy, nocleg, obiad z klientem §person#2§. Zwrot na rachunek §iban#1§ proszę.
Karta służbowa nr §pan#1§, ważna do §expiry#1§.`},
		}},
		bt{ID: "sepa_mandate", Dept: "finance", Tier: "confidential", N: 15, Fmts: fm("pdf docx txt html"), Fr: F{
			"de": {`SEPA-Lastschriftmandat
Zahlungsempfänger: §org§, Gläubiger-ID DE98ZZZ09999999999
Mandatsreferenz §ref§
Ich ermächtige den Zahlungsempfänger, Zahlungen von meinem Konto einzuziehen.
Kontoinhaber: §person#1§, §addr#1§
IBAN: §iban#1§
BIC: §bic#1§
Datum, Unterschrift: §date§`},
			"fr": {`Mandat de prélèvement SEPA
Créancier : §org§ - référence unique §ref§
Débiteur : §person#1§, §addr#1§
IBAN : §iban#1§  BIC : §bic#1§
Fait le §date§`},
			"it": {`Mandato per addebito diretto SEPA
Creditore: §org§
Intestatario: §person#1§, §addr#1§, C.F. §cf#1§
IBAN §iban#1§
Data §date§`},
			"nl": {`Machtiging SEPA incasso
Incassant: §org§, kenmerk §ref§
Naam rekeninghouder: §person#1§
Adres: §addr#1§
IBAN: §iban#1§
Datum: §date§`},
			"es": {`Orden de domiciliación de adeudo directo SEPA
Acreedor: §org§
Deudor: §person#1§, DNI §dni#1§, domicilio §addr#1§
IBAN: §iban#1§
Fecha: §date§`},
		}},
		bt{ID: "loan_application", Dept: "finance", Tier: "restricted", N: 12, Fmts: fm("txt pdf docx"), Fr: F{
			"en-US": {`PERSONAL LOAN APPLICATION
Applicant: §person#1§   DOB: §dob#1§   SSN: §ssn#1§
Home: §addr#1§   Phone: §phone#1§
Employer: §org§   Annual income: §salary#1§
Existing account at another bank: routing §routing#1§ / account §acct#1§
Amount requested: 15,000. Purpose: car.`},
			"es": {`Solicitud de préstamo personal
Solicitante: §person#1§, DNI §dni#1§, nacido el §dob#1§
Domicilio: §addr#1§, tel. §phone#1§
Ingresos anuales: §salary#1§
Cuenta para el abono: §iban#1§`},
			"pt": {`Proposta de crédito pessoal
Nome: §person#1§  CPF: §cpf#1§  Nascimento: §dob#1§
Endereço: §addr#1§
Renda mensal: §salary#1§
Conta: §acct#1§`},
			"it": {`Richiesta di finanziamento
Richiedente: §person#1§ (C.F. §cf#1§), nato il §dob#1§
Residenza: §addr#1§
Reddito netto annuo: §salary#1§
IBAN per l'accredito: §iban#1§`},
		}},
		bt{ID: "customs_declaration", Dept: "logistics", Tier: "confidential", N: 15, Fmts: fm("txt pdf docx"), Fr: F{
			"en-IN": {`CUSTOMS DECLARATION CN23
Sender: §person#1§, §addr#1§, tel §phone#1§
Recipient: §person#2§, §addr#2§
Contents: used books (12), value 85.00. Gift: no. Commercial: no.
Harmonised code 4901 99 00. Weight 7.4 kg.
Tracking: §s10§`},
			"de": {`Zollinhaltserklärung
Absender: §person#1§, §addr#1§
Empfänger: §person#2§, §addr#2§, Tel. §phone#2§
Inhalt: gebrauchte Kleidung, Wert 120,00 EUR, Warenart: Geschenk
Sendungsnummer §s10§`},
			"nl": {`Douaneverklaring
Afzender: §person#1§, §addr#1§
Ontvanger: §person#2§, §addr#2§
Inhoud: 3 boeken en een jas, waarde 90 euro. Sendingnummer §s10§`},
			"pl": {`Deklaracja celna
Nadawca: §person#1§, §addr#1§
Odbiorca: §person#2§, §addr#2§, tel. §phone#2§
Zawartość: części rowerowe, wartość 300 zł. Numer przesyłki §s10§`},
			"fr": {`Déclaration en douane
Expéditeur : §person#1§, §addr#1§
Destinataire : §person#2§, §addr#2§
Nature : vêtements d'occasion, valeur 60 euros. Numéro de suivi §s10§`},
		}},
		bt{ID: "insurance_claim_photos", Dept: "finance", Tier: "restricted", N: 15, Fmts: fm("docx pdf txt eml"), Fr: F{
			"en-US": {`# Motor claim - photos attached
Policyholder: §person#1§, policy §ref§, phone §phone#1§
Photo 1: front bumper dented, nearside headlight broken, driver's door scratched.
Photo 2: the other car, registration partly hidden, driver §person#2§ gave address §addr#2§.
⟦health.condition|§person#1§ reported whiplash and was advised physiotherapy for six weeks.⟧
Estimated repair 2,300. Please pay to §iban#1§.`},
			"de": {`# Schadenmeldung Wasserschaden
Versicherungsnehmer: §person#1§, Police §ref§, Tel. §phone#1§
Foto 1 zeigt die durchnässte Decke im Flur, Foto 2 den Schaden am Parkett im Wohnzimmer.
Anschrift des Schadens: §addr#1§. Erstattung auf IBAN §iban#1§.`},
			"es": {`# Parte de siniestro
Asegurado: §person#1§ (DNI §dni#1§), póliza §ref§
Foto 1: abolladura en la puerta trasera. Foto 2: daños en el parachoques.
⟦health.condition|El conductor contrario, §person#2§, fue atendido en urgencias por una fractura de clavícula.⟧
Cuenta para la indemnización: §iban#1§`},
			"it": {`# Denuncia di sinistro
Assicurato: §person#1§, polizza §ref§, tel. §phone#1§
Foto 1: danno al paraurti posteriore. Foto 2: segnale stradale abbattuto.
Risarcimento richiesto su IBAN §iban#1§.`},
			"ja": {`# 事故報告書（写真付き）
契約者：§person#1§、証券番号 §ref§、電話 §phone#1§
写真1：車体左側のへこみ。写真2：相手方の車両の前部破損。
⟦health.condition|相手方の §person#2§ 氏は首の痛みを訴え、通院が必要とのこと。⟧
保険金の振込先 §iban#1§`},
		}},
		bt{ID: "invoice_public", Dept: "finance", Tier: "internal", N: 15, Fmts: fm("html pdf docx txt"), Note: "business invoice with no private person", Fr: F{
			"en-GB": {`# Invoice §ref§
From: §org§, §officestreet§
To: Brisk Components Ltd, accounts payable
Your order §order§ shipped. Parcel tracking §ordercard§ (tracking number).
Item 1 - brackets, 200 units - §money#1§
Item 2 - freight - §money#2§
Payment within 30 days. Questions: §rolemail§ or §rolephone§.`},
			"de": {`# Rechnung §ref§
Rechnungssteller: §org§, §officestreet§
Kunde: Hartwig Maschinenbau GmbH
Bestellnummer §order§, Paketnummer (Sendungsverfolgung) §ordercard§
Position 1: Dichtungen, 500 Stück
Rückfragen: §rolemail§, Zentrale §rolephone§`},
			"pl": {`# Faktura §ref§
Sprzedawca: §org§, §officestreet§
Nabywca: Mazurkiewicz Transport sp. z o.o.
Zamówienie §order§, numer paczki (śledzenie) §ordercard§
Pytania: §rolemail§`},
			"es": {`# Factura §ref§
Emisor: §org§, §officestreet§
Cliente: Talleres Aldea S.A.
Pedido §order§. Número de seguimiento del paquete §ordercard§.
Contacto: §rolemail§, centralita §rolephone§`},
			"fr": {`# Facture §ref§
Émetteur : §org§, §officestreet§
Client : Établissements Verrier SA
Commande §order§, numéro de colis (suivi) §ordercard§
Contact : §rolemail§ - standard §rolephone§`},
		}},
		bt{ID: "price_list", Dept: "sales", Tier: "public", N: 12, Fmts: fm("html md txt pdf"), Note: "public price list: product codes and barcodes only", Fr: F{
			"en-IN": {`# Price list spring
| Article | Code | EAN | Price |
| Garden bench | §sku#1§ | §ean#1§ | §money#1§ |
| Parasol 3 m | §sku#2§ | §ean#2§ | §money#2§ |
Prices exclude VAT. Show room: §officestreet§. Orders: §rolemail§`},
			"fr": {`# Tarifs printemps
| Article | Référence | EAN | Prix |
| Banc de jardin | §sku#1§ | §ean#1§ | §money#1§ |
| Parasol | §sku#2§ | §ean#2§ | §money#2§ |
Magasin : §officestreet§. Commandes : §rolemail§`},
			"it": {`# Listino prezzi
| Articolo | Codice | EAN | Prezzo |
| Panca da giardino | §sku§ | §ean§ | §money§ |
Showroom: §officestreet§ - ordini a §rolemail§`},
			"pt": {`# Tabela de preços
| Produto | Código | EAN | Preço |
| Banco de jardim | §sku§ | §ean§ | §money§ |
Loja: §officestreet§ - pedidos: §rolemail§`},
			"zh": {`# 价格表
| 品名 | 货号 | 条码 | 价格 |
| 花园长椅 | §sku§ | §ean§ | §money§ |
展厅：§officestreet§，订货邮箱 §rolemail§`},
		}},
		bt{ID: "budget_forecast_memo", Dept: "finance", Tier: "restricted", N: 12, Fmts: fm("docx pdf txt eml"), Fr: F{
			"en-US": {`# Q4 outlook - draft for the executive team
@header ⟦business.confidential_marking|CONFIDENTIAL - executive team only⟧
⟦business.financial_forecast|We now expect full-year revenue of 48.2 million, 6 percent below plan, and an operating loss in the fourth quarter.⟧
Nothing here has been shared with the auditors or the bank. Please do not forward. Prepared by §person#1§.`},
			"fr": {`# Prévisions du dernier trimestre
@header ⟦business.confidential_marking|CONFIDENTIEL - DIRECTION UNIQUEMENT⟧
⟦business.financial_forecast|Nous prévoyons un chiffre d'affaires annuel de 31 millions d'euros, soit 4 % sous le budget, avec un résultat d'exploitation négatif au quatrième trimestre.⟧
Non communiqué aux commissaires aux comptes. Rédigé par §person#1§.`},
			"sv": {`# Prognos för fjärde kvartalet
@header ⟦business.confidential_marking|Konfidentiellt - endast ledningsgruppen⟧
⟦business.financial_forecast|Vi räknar nu med en omsättning på 210 miljoner kronor för helåret, vilket är 7 procent under budget.⟧
Ej offentliggjort. Författare: §person#1§.`},
			"de": {`# Hochrechnung Geschäftsjahr
@header ⟦business.confidential_marking|VERTRAULICH - nur Geschäftsführung⟧
⟦business.financial_forecast|Wir erwarten einen Jahresumsatz von 27 Millionen Euro und ein negatives Betriebsergebnis im vierten Quartal.⟧
Noch nicht veröffentlicht. Erstellt von §person#1§.`},
		}},
		bt{ID: "wallet_note", Dept: "finance", Tier: "confidential", N: 9, Fmts: fm("txt md docx"), Fr: F{
			"en-GB": {`# crypto stuff
my cold wallet: §wallet#1§
exchange deposit address: §wallet#2§
(do NOT mix up, sent to the wrong one once)
seed is in the safe, the PIN of the safe is my daughter's birthday §dob#1§`},
			"ja": {`# 暗号資産メモ
ウォレット：§wallet#1§
取引所の入金先：§wallet#2§
紙のバックアップは金庫の中。`},
			"ar": {`# ملاحظات المحفظة
عنوان المحفظة الباردة: §wallet#1§
عنوان الإيداع في المنصة: §wallet#2§
المفتاح الاحتياطي في الخزنة.`},
		}},
		bt{ID: "store_receipt", Dept: "finance", Tier: "public", N: 9, Fmts: fm("txt html pdf"), Note: "receipt with a masked card number and no person", Fr: F{
			"en-IN": {`§org§
§officestreet§
Receipt §ref§
1 x tool belt   §money#1§
2 x work gloves  §money#2§
Paid by card §maskpan§
Thank you for shopping with us. Returns within 30 days with this slip. Customer service §rolephone§`},
			"de": {`§org§ - Filiale §officestreet§
Beleg §ref§
1 x Werkzeuggürtel  §money§
Bezahlt mit Karte §maskpan§
Umtausch innerhalb von 14 Tagen. Kundendienst §rolephone§`},
			"es": {`§org§ - §officestreet§
Ticket §ref§
1 x guantes de trabajo  §money§
Pago con tarjeta §maskpan§
Gracias por su compra. Atención al cliente §rolephone§`},
		}},
	)
}
