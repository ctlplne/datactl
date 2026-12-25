// Test split: people, money and legal prose. Do not read; see test_packs.go.

package documents

func init() {
	const split = "test"
	doc := []string{"docx", "pdf", "odt", "txt", "rtf", "html", "eml"}
	reg(proseSpec(split, "offer_letter", "hr", "job-offer", "restricted", 12, doc, map[string][]string{
		"en-US": {`# Your new role at §org§

Hello §person§,

Welcome aboard! Here is what we discussed: you start on §date§ as Operations Analyst at §salary§ a year, with a first-year bonus pool of §bonus§. Payroll needs your Social Security number (§ssn§) before the first cycle, and your badge number will be §empid§.

Reply to this note or ring §person#2§ on §phone#2§ if anything is unclear.`,
			`@footer Offer valid for 10 days
# Offer - Staff Engineer

Candidate: §person§ (§email§)
Compensation: base §salary§; equity grant as per the attached schedule; relocation allowance §bonus§.
Please countersign and send back. Delivery address for the laptop: §addr§.`},
		"en-GB": {`# Contract of employment: offer

Dear §person§,

I'm delighted to say the panel would like you to join us as Finance Business Partner, starting §date§ on a salary of §salary§. We will need your NI number (§nino§) and bank details (§acct§) for the payroll team.

Looking forward to working with you,
§person#2§`},
		"en-IN": {`# Appointment Letter

Dear §person§,

With reference to your interview, you are appointed as Software Engineer on a CTC of §salary§ per annum. Please submit self-attested copies of your Aadhaar (§aadhaar§) and PAN (§inpan§) at joining on §date§.

For §org§
§person#2§, HR Manager`},
		"de": {`# Ihr Vertragsangebot

Liebe/r §person§,

nach den guten Gesprächen möchten wir Sie als Projektleitung gewinnen. Vorgesehen sind ein Jahresgehalt von §salary§ sowie ein variabler Anteil von bis zu §bonus§. Für die Anmeldung brauchen wir Ihre Steuer-ID §detax§ und die IBAN §iban§.

Herzlich
§person#2§`},
		"fr": {`# Promesse d'embauche

Chère/Cher §person§,

nous serions ravis de vous accueillir à compter du §date§ comme gestionnaire de paie, pour un salaire brut annuel de §salary§. Merci de nous communiquer votre numéro de sécurité sociale (§nir§) et un RIB (§iban§).

Cordialement, §person#2§`},
		"es": {`# Propuesta de incorporación

Hola, §person§:

tras la entrevista, te proponemos el puesto de analista con un salario bruto anual de §salary§. Necesitamos tu NIE o DNI (§dni§) y tu IBAN (§iban§) para la nómina. Empiezas el §date§.

Un abrazo, §person#2§`},
		"ja": {`# 内定通知書

§person§ 様

選考の結果、貴殿を総合職として採用することに決定いたしました。年収は§salary§、入社日は§date§です。給与振込のため、マイナンバー（§mynum§）をご提出ください。

人事担当 §person#2§`},
		"hi": {`# ऑफ़र लेटर

आदरणीय §person§,

हम आपको §date§ से अकाउंट्स एग्ज़ीक्यूटिव के रूप में नियुक्त करते हैं। वार्षिक वेतन §salary§ होगा। कृपया अपना आधार (§aadhaar§) और संपर्क नंबर §phone§ भेजें।

§person#2§`},
	}))
	reg(proseSpec(split, "performance_review", "hr", "appraisal", "restricted", 11, doc, map[string][]string{
		"en-US": {`# Review period ending §date§

Reviewee: §person§ (§empid§), reviewer §person#2§

Summary: ⟦employment.performance|§person§ received a rating of 2 out of 5 and was placed on a performance improvement plan after missing the sales target for two quarters⟧. Pay is unchanged at §salary§.`,
			`## 360 feedback

Peers describe §person§ as helpful but disorganised. Manager's note: ⟦employment.performance|final written warning for falsifying a timesheet, dated §date§⟧. Retain in HR file only.`},
		"de": {`# Beurteilung

Beschäftigte/r: §person§, Nr. §empid§

Ergebnis: ⟦employment.performance|ungenügend; Kündigung wegen wiederholter Pflichtverletzung nach Abmahnung vom §date§ vorbereitet⟧. Bisheriges Entgelt: §salary§.`},
		"nl": {`# Functioneringsgesprek

Medewerker §person§ (§empid§).

Conclusie: ⟦employment.performance|voldoet niet aan de verwachtingen; waarschuwing vastgelegd en ontslag besproken⟧. Salaris tot nu toe §salary§.`},
		"pt": {`# Ficha de avaliação

Funcionária: §person§ (§empid§)

Parecer: ⟦employment.performance|desempenho insatisfatório, com demissão por justa causa em análise⟧. Salário §salary§.`},
		"zh": {`# 绩效面谈记录

员工：§person§　工号：§empid§

结论：⟦employment.performance|绩效评级为C，已发出书面警告并进入改进期⟧。现薪酬 §salary§。`},
	}))
	reg(proseSpec(split, "sick_note", "hr", "medical-certificate", "restricted", 11, doc, map[string][]string{
		"en-GB": {`# Statement of fitness for work

I have examined §person§ (born §dob§, NHS number §nhs§). The patient has ⟦health.condition|a severe depressive episode and has started sertraline⟧ (code §icd§) and should not work for four weeks.

Surgery stamp: §person#2§`},
		"de": {`# Krankschreibung

Name: §person§, geboren §dob§, wohnhaft §addr§

Wegen ⟦health.condition|einer Operation am Kniegelenk und anschließender Reha⟧ (§icd§) besteht Arbeitsunfähigkeit bis zum §date§.

Dr. §person#2§, Praxis`},
		"fr": {`# Arrêt maladie

Le médecin soussigné, §person#2§, déclare que §person§ (né le §dob§) présente ⟦health.condition|une lombosciatique aiguë traitée par anti-inflammatoires⟧ et doit s'arrêter quinze jours.`},
		"it": {`# Certificato medico

Si dichiara che §person§, codice fiscale §cf§, è affetto/a da ⟦health.condition|bronchite acuta con febbre, in terapia antibiotica⟧ e necessita di riposo.`},
		"pl": {`# Zwolnienie lekarskie

Pacjent §person§ (PESEL §pesel§) jest niezdolny do pracy z powodu ⟦health.condition|choroby wrzodowej żołądka leczonej inhibitorami pompy protonowej⟧ (§icd§).`},
		"ar": {`# إجازة مرضية

المريض §person§، المولود في §dob§، يعاني من ⟦health.condition|التهاب في الأمعاء وجفاف يستدعي الراحة⟧ (رمز §icd§).`},
	}))
	reg(proseSpec(split, "employment_contract", "hr", "work-agreement", "confidential", 11, doc, map[string][]string{
		"en-US": {`# Offer and Employment Terms

⟦legal.contract|This letter agreement sets out the terms on which §org§ will employ §person§ commencing §date§⟧.

Pay: §salary§ per annum, deposited to account §acct§. Employee's tax ID: §ssn§. Employment is at will. The employee agrees to the confidentiality and invention assignment terms attached.`},
		"de": {`# Anstellungsvertrag

⟦legal.contract|Dieser Vertrag regelt das Arbeitsverhältnis zwischen der §org§ und Frau/Herrn §person§, §addr§⟧.

Das Jahresentgelt beträgt §salary§. Die Steuer-ID lautet §detax§. Die Kündigungsfrist beträgt vier Wochen zum Monatsende.`},
		"fr": {`# Contrat de travail

⟦legal.contract|Le présent contrat est conclu entre §org§ et §person§, domicilié(e) à §addr§⟧.

La rémunération annuelle brute est de §salary§. Numéro de sécurité sociale : §nir§. Préavis de deux mois.`},
		"pl": {`# Umowa o pracę na czas nieokreślony

⟦legal.contract|Strony: §org§ oraz §person§ zamieszkały/a §addr§⟧.

Wynagrodzenie roczne: §salary§. PESEL: §pesel§. Okres wypowiedzenia wynosi miesiąc.`},
		"ja": {`# 労働条件通知書兼雇用契約書

⟦legal.contract|§org§と§person§は、以下の条件により雇用契約を結ぶ⟧。

給与：年額§salary§　住所：§addr§　個人番号：§mynum§`},
	}))
	reg(proseSpec(split, "invoice", "finance", "bill", "confidential", 12, []string{"pdf", "docx", "txt", "html", "odt"}, map[string][]string{
		"en-GB": {`# Tax invoice §ref§

Supplier: §org§
Customer: §person§, §addr§

| Description | Amount |
| Design workshop | §money§ |
| Printing | §money§ |

Settle by bank transfer: §iban§ / §bic§. Quote purchase order §order§.`},
		"en-US": {`Invoice §ref§ - issued §date§

Sold to: §person§
Ship to: §addr§
Contact: §email§

Subtotal §money§. Remit via wire to routing §routing§, acct §acct§. Confirmation no. §ordercard§.`},
		"de": {`# Rechnung §ref§ vom §date§

An: §person§, §addr§

| Leistung | Preis |
| Workshop Gestaltung | §money§ |

Zahlbar auf IBAN §iban§ (§bic§). Ihre Bestellnummer: §order§.`},
		"fr": {`# Facture §ref§

Facturé à : §person§, §addr§

| Prestation | Prix |
| Atelier de conception | §money§ |

Paiement par virement sur §iban§ (§bic§), commande §order§.`},
		"es": {`# Factura nº §ref§

Cliente: §person§ - DNI §dni§ - §addr§

| Servicio | Importe |
| Taller de diseño | §money§ |

Transferencia a §iban§. Referencia de pedido §order§.`},
		"it": {`# Fattura §ref§

Intestata a §person§ (§cf§), §addr§

| Voce | Importo |
| Laboratorio di progettazione | §money§ |

Pagamento su IBAN §iban§; ordine §order§.`},
		"nl": {`# Factuur §ref§

Klant: §person§, §addr§

| Dienst | Bedrag |
| Ontwerpworkshop | §money§ |

Maak het bedrag over naar §iban§ onder vermelding van order §order§.`},
		"sv": {`# Faktura §ref§

Mottagare: §person§, §addr§

| Tjänst | Summa |
| Designworkshop | §money§ |

Betala till §iban§, ange order §order§.`},
	}))
	reg(proseSpec(split, "forecast_memo", "finance", "outlook-note", "restricted", 10, doc, map[string][]string{
		"en-US": {`@header Insiders only
# Preliminary close

⟦business.financial_forecast|Preliminary figures show third-quarter revenue of $203.7 million, ahead of the $190 million consensus, with net income of $21.4 million; the release is scheduled for next Thursday⟧. Anyone with the draft must not trade or discuss it outside the group. Contact §person§ on §phone§.`,
			`# Re: draft earnings

⟦business.financial_forecast|We expect full-year sales near $1.2 billion and a restated operating margin of 14.3 percent, both above what the street has been told⟧. Hold until the audit committee meets on §date§.`},
		"de": {`# Eilmeldung intern

⟦business.financial_forecast|Das vorläufige Konzernergebnis nach Steuern liegt bei 58 Mio. Euro, der Umsatz bei 905 Mio. Euro; die Veröffentlichung ist erst für den Quartalsbericht vorgesehen⟧. Ansprechpartner: §person§.`},
		"fr": {`# Note : chiffres préliminaires

⟦business.financial_forecast|Le chiffre d'affaires annuel ressortirait à 1,4 milliard d'euros avec une marge d'exploitation de 12 %, au-dessus de la fourchette communiquée⟧. Ne pas diffuser avant la publication.`},
		"ja": {`# 決算速報（取扱注意）

⟦business.financial_forecast|当期の営業利益は前期比35％増の210億円、純利益は150億円となる見通しで、公表前の数値である⟧。担当：§person§`},
	}))
	reg(proseSpec(split, "service_agreement", "legal", "supply-contract", "confidential", 12, doc, map[string][]string{
		"en-US": {`# Consulting Services Agreement

⟦legal.contract|This Consulting Services Agreement ("Agreement"), effective §date§, is between §org§ ("Client") and §person§ ("Consultant")⟧.

Scope: strategic advisory as described in Exhibit A. Fees: §money§ per month, net 30. Either party may terminate on 14 days' notice. Consultant's address: §addr§. Governing law: New York.`},
		"en-GB": {`# Agreement for the supply of goods

⟦legal.contract|AN AGREEMENT made the §date§ between §org§ (Seller) and §org#2§ (Buyer)⟧

1. Goods and delivery
2. Price - £ §money§ per consignment
3. Title and risk
4. Notices to §person§, §addr§`},
		"de": {`# Werkvertrag

⟦legal.contract|Der Auftraggeber, §org§, beauftragt den Auftragnehmer §person§, §addr§, mit der Erstellung eines Gutachtens⟧.

Vergütung: §money§ pauschal. Abnahme binnen 14 Tagen nach Lieferung.`},
		"fr": {`# Contrat de sous-traitance

⟦legal.contract|Entre §org§ (le donneur d'ordre) et §person§ (le sous-traitant), il a été convenu la réalisation de travaux de maintenance⟧.

Prix : §money§ HT. Paiement à 30 jours.`},
		"es": {`# Contrato de suministro

⟦legal.contract|De una parte §org§ y de otra §person§, mayores de edad, acuerdan el suministro periódico de mercancías⟧.

Precio: §money§ por entrega.`},
		"it": {`# Contratto di fornitura

⟦legal.contract|La società §org§ e il fornitore §person§ stipulano il presente contratto per la fornitura di materiale d'ufficio⟧.

Prezzo: §money§ per consegna.`},
		"pt": {`# Contrato de fornecimento

⟦legal.contract|A §org§ e o fornecedor §person§ celebram o presente contrato de fornecimento de materiais⟧.

Valor: §money§ por remessa.`},
	}))
	reg(proseSpec(split, "nda", "legal", "confidentiality-deed", "confidential", 11, doc, map[string][]string{
		"en-US": {`# CONFIDENTIALITY AGREEMENT

⟦legal.contract|This Confidentiality Agreement is entered into by §org§ ("Discloser") and §org#2§ ("Recipient") on §date§ to govern the exchange of proprietary information⟧.

The Recipient will not copy, share or reverse engineer anything disclosed, and will return materials on request. By: §person§. By: §person#2§.`},
		"de": {`# Vertraulichkeitsvereinbarung

⟦legal.contract|Die Parteien §org§ und §org#2§ verpflichten sich zur Geheimhaltung aller Unterlagen und Kenntnisse, die ihnen im Zuge der Zusammenarbeit zugänglich werden⟧.

Vertreter: §person§ und §person#2§.`},
		"fr": {`# Convention de non-divulgation

⟦legal.contract|§org§ et §org#2§ s'engagent mutuellement à ne pas divulguer les informations confidentielles échangées pendant les négociations⟧.

Signé par §person§ et §person#2§.`},
		"ja": {`# 守秘義務契約

⟦legal.contract|§org§と§org#2§は、取引の検討に関して相互に開示する情報を秘密として保持することに合意する⟧。

代表者：§person§、§person#2§`},
		"zh": {`# 保密承诺书

⟦legal.contract|§org§与§org#2§就合作项目中所知悉的商业秘密，约定双方均负有保密义务⟧。

代表签字：§person§，§person#2§`},
		"ar": {`# تعهد بالسرية

⟦legal.contract|يلتزم الطرفان §org§ و §org#2§ بالحفاظ على سرية جميع المعلومات المتبادلة خلال فترة التفاوض⟧.

الممثلان: §person§ ، §person#2§`},
	}))
	reg(proseSpec(split, "court_letter", "legal", "summons", "restricted", 10, doc, map[string][]string{
		"de": {`@header Landgericht §city§ · Az. §ref§
# Terminbestimmung

An §person§, §addr§

In dem Rechtsstreit mit §org§ ist Termin zur mündlichen Verhandlung auf den §date§ bestimmt. Die Klägerseite hat Ihre Rufnummer §phone§ angegeben.

Geschäftsstelle, §person#2§`},
		"fr": {`# Avis d'audience

Tribunal judiciaire — RG §ref§

Destinataire : §person§, §addr§

L'affaire vous opposant à §org§ sera appelée le §date§. Pièce d'identité exigée (n° §nir§).`},
		"es": {`# Notificación del Juzgado

Autos §ref§. Se notifica a §person§ (DNI §dni§), con domicilio en §addr§, la vista señalada para el §date§ en el procedimiento seguido por §org§.`},
		"nl": {`# Dagvaarding

Zaak §ref§. Gedaagde: §person§, BSN §bsn§, wonende te §addr§. U dient op §date§ te verschijnen voor de kantonrechter in het geschil met §org§.`},
		"pl": {`# Zawiadomienie o terminie

Sygn. §ref§. Do: §person§, PESEL §pesel§, §addr§. Termin rozprawy w sprawie z powództwa §org§ wyznaczono na dzień §date§.`},
		"en-GB": {`# Directions order

Case number §ref§

§person§
§addr§

The claim by §org§ is listed for a case management hearing on §date§. Please telephone the court office on §phone§ if you cannot attend.`},
	}))
	reg(proseSpec(split, "settlement_draft", "legal", "settlement-terms", "restricted", 9, doc, map[string][]string{
		"en-US": {`# DRAFT - settlement memo (attorney eyes only)

⟦legal.privileged|Advice to client: the discrimination claim by §person§ has real merit; the emails from §date§ would be damaging at trial, so we recommend authority up to $450,000 and a non-disparagement clause⟧.

Wire details for the trust account: routing §routing§, account §acct§.`},
		"en-GB": {`# Draft terms of settlement

⟦legal.privileged|Counsel's view: liability is likely to be found, and we advise offering the former employee §person§ a sum in the region of £120,000 inclusive of costs⟧.

Pay to §iban§.`},
		"de": {`# Vergleichsvorschlag (Entwurf)

⟦legal.privileged|Rechtliche Würdigung: Die Klage von §person§ hat gute Erfolgsaussichten; wir raten zu einem Vergleich bis 75.000 Euro mit Verschwiegenheitsklausel⟧.

Auszahlung auf §iban§.`},
	}))
	reg(proseSpec(split, "privacy_notice", "legal", "data-protection-statement", "public", 10, []string{"html", "pdf", "md", "docx", "txt"}, map[string][]string{
		"en-GB": {`# How we use your information

When you buy from us we use your name, address and payment details only to deliver your order and keep our accounts. Records are held for seven years. To exercise your rights, email §rolemail§ or write to our data protection officer.`},
		"de": {`# Hinweise zum Datenschutz

Wir nutzen Ihren Namen und Ihre Anschrift ausschließlich zur Auftragsabwicklung. Eine Weitergabe an Dritte erfolgt nur, soweit das Gesetz es verlangt. Ihre Rechte können Sie über §rolemail§ geltend machen.`},
		"fr": {`# Protection des données

Vos informations servent uniquement à traiter votre commande et à tenir notre comptabilité. Elles sont conservées cinq ans. Pour toute demande : §rolemail§.`},
		"es": {`# Tratamiento de datos personales

Usamos sus datos para entregar el pedido y cumplir la normativa fiscal. Para acceder a ellos o suprimirlos escriba a §rolemail§.`},
		"it": {`# Come trattiamo i tuoi dati

Utilizziamo i dati solo per consegnare gli ordini. Puoi chiedere accesso e cancellazione scrivendo a §rolemail§.`},
		"pt": {`# Proteção de dados

Os seus dados servem apenas para entregar a encomenda e cumprir obrigações fiscais. Contacte §rolemail§ para exercer os seus direitos.`},
		"nl": {`# Hoe wij met uw gegevens omgaan

Wij gebruiken uw gegevens alleen voor de levering van uw bestelling. Inzage of verwijdering kunt u aanvragen via §rolemail§.`},
		"pl": {`# Informacja o danych osobowych

Dane wykorzystujemy wyłącznie do realizacji zamówienia. W sprawie swoich praw napisz na §rolemail§.`},
		"sv": {`# Så hanterar vi dina uppgifter

Vi använder dina uppgifter bara för att leverera din order. Kontakta §rolemail§ om du vill begära utdrag eller radering.`},
	}))
	reg(proseSpec(split, "legal_advice_email", "legal", "counsel-note", "restricted", 10, []string{"eml", "mbox", "docx", "txt"}, map[string][]string{
		"en-US": {`# Re: litigation hold

⟦legal.privileged|Privileged attorney-client advice: you should preserve all documents about the Hartwell deal, and in my judgment the board's decision on §date§ exposes the directors to a derivative claim⟧.

Please do not forward.`},
		"en-GB": {`# Advice on the dismissal

⟦legal.privileged|Privileged and confidential. In my opinion the dismissal of §person§ is likely to be an unfair dismissal; I would not rely on the documents prepared after the event⟧.`},
		"de": {`# Beratung: Gewährleistungsstreit

⟦legal.privileged|Mandantenkorrespondenz, vertraulich. Meiner Einschätzung nach sind die Mängelansprüche verjährt, wir sollten die Rüge nicht zurückziehen⟧.`},
		"fr": {`# Consultation confidentielle

⟦legal.privileged|Avis couvert par le secret professionnel : le licenciement de §person§ me paraît dépourvu de cause réelle et sérieuse, un règlement amiable est préférable⟧.`},
	}))
	reg(proseSpec(split, "lease_agreement", "legal", "tenancy", "confidential", 9, doc, map[string][]string{
		"en-GB": {`# Tenancy agreement

⟦legal.contract|This tenancy is granted by §person§ (the Landlord) to §person#2§ (the Tenant) of the dwelling known as §addr#2§ for a fixed term of twelve months⟧.

Rent £ §money§ monthly to §iban§.`},
		"de": {`# Wohnraummietvertrag

⟦legal.contract|Vermieter §person§ überlässt Mieterin/Mieter §person#2§ die Wohnung §addr§ zur Nutzung als Wohnraum⟧.

Miete: §money§ pro Monat auf §iban§.`},
		"nl": {`# Huurcontract

⟦legal.contract|De verhuurder §person§ en de huurder §person#2§ sluiten een overeenkomst voor het appartement aan §addr§⟧.

Huur: §money§ per maand naar §iban§.`},
		"pl": {`# Umowa najmu mieszkania

⟦legal.contract|§person§ (wynajmujący) i §person#2§ (najemca) zawierają umowę najmu lokalu mieszkalnego przy §addr§⟧.

Czynsz §money§ miesięcznie na §iban§.`},
	}))
	reg(proseSpec(split, "audit_memo", "finance", "review-findings", "confidential", 9, doc, map[string][]string{
		"en-GB": {`@header ⟦business.confidential_marking|Confidential - internal audit⟧

Re: cash handling at the depot

We found that the safe key was held by §person§ alone, and that deposits were banked to §iban§ rather than the company account. Management should reconcile the takings for the period ending §date§.`},
		"en-US": {`@header ⟦business.confidential_marking|Internal Audit - restricted⟧

Observation: vendor master changes were made by §person§, who also approved the related payment of §money§ to account §acct§. Recommend segregation of duties. Distribution: audit committee only.`},
		"de": {`# Prüfungsbericht (vertraulich)

Feststellung: Die Kassenführung lag allein bei §person§; Einzahlungen gingen auf das Konto §iban§. Empfohlen wird eine Trennung von Kasse und Buchhaltung.`},
		"nl": {`# Intern controlerapport

Bevinding: §person§ beheerde zowel de leveranciersgegevens als de betalingen (rekening §iban§). Dit rapport is vertrouwelijk.`},
	}))
	reg(proseSpec(split, "board_deck", "corp", "directors-slides", "restricted", 9, []string{"pptx"}, map[string][]string{
		"en-US": {`# Directors' briefing

## Numbers

⟦business.financial_forecast|Management's unreleased estimate for the year: revenue $77.9 million, operating loss narrowing to $3.2 million⟧.

## Corporate development

⟦business.merger_acquisition|The special committee has received a non-binding proposal to merge with a larger rival at a 28 percent premium⟧.

Presenter: §person§`},
		"de": {`# Informationen für den Vorstand

## Zahlen

⟦business.financial_forecast|Interne Schätzung: Jahresumsatz 128 Mio. Euro, EBIT 9,5 Mio. Euro, bisher nicht kommuniziert⟧.

Kontakt: §person§ (§email§)`},
		"fr": {`# Note au conseil

## Chiffres

⟦business.financial_forecast|Estimation interne non publiée : résultat net de 17 millions d'euros pour l'exercice⟧.

Contact : §person§`},
	}))
	reg(proseSpec(split, "board_minutes", "corp", "governance-record", "restricted", 11, append([]string{"pptx"}, doc...), map[string][]string{
		"en-GB": {`@header ⟦business.confidential_marking|Confidential to directors⟧
# Board meeting record - §date§

Attendees: §person§, §person#2§, §person#3§ (Secretary).

Item 3: ⟦business.merger_acquisition|the directors resolved to submit a conditional offer for Ashgrove Textiles at 410 pence per share and to keep the approach secret until announced⟧.
Item 4: date of next meeting.`},
		"de": {`# Niederschrift Aufsichtsrat

Teilnehmer: §person§, §person#2§.

TOP 5: ⟦business.merger_acquisition|Der Aufsichtsrat billigt die Verschmelzung mit dem Wettbewerber im Verhältnis 3:2; die Bekanntgabe bleibt vorbehalten⟧.

Vertraulich.`},
		"fr": {`# Procès-verbal du conseil

Étaient présents : §person§ et §person#2§.

Résolution 2 : ⟦business.merger_acquisition|le conseil approuve le projet de fusion-absorption de la filiale belge et le calendrier d'annonce⟧.`},
		"sv": {`# Protokoll från styrelsemötet

Närvarande: §person§ och §person#2§.

Punkt 4: ⟦business.merger_acquisition|styrelsen godkände avyttringen av dotterbolaget för cirka 300 miljoner kronor, ej offentliggjord⟧.`},
		"ja": {`# 取締役会議事要旨（機密）

出席：§person§、§person#2§

第3号議案：⟦business.merger_acquisition|子会社の売却に関する最終契約書の締結を承認した（未公表）⟧。`},
	}))
	reg(proseSpec(split, "ma_term_sheet", "corp", "deal-outline", "restricted", 9, append([]string{"pptx"}, doc...), map[string][]string{
		"en-US": {`# Project Lantern - indicative terms

⟦business.merger_acquisition|§org§ proposes to acquire all outstanding equity of §org#2§ for $95 million, with a $10 million earn-out, expected to sign in the fourth quarter⟧.

Banker contact: §person§, §email§.`},
		"en-GB": {`# Strictly private: offer terms

⟦business.merger_acquisition|The Offeror intends to make a recommended cash offer for the Company at 275p per share, valuing it at approximately £310 million⟧.

Adviser: §person§.`},
		"de": {`# Absichtserklärung

⟦business.merger_acquisition|Die §org§ plant den Erwerb sämtlicher Geschäftsanteile der §org#2§ zu einem Preis von 36 Millionen Euro⟧.

Streng vertraulich — §person§.`},
		"fr": {`# Offre indicative

⟦business.merger_acquisition|§org§ propose le rachat de 100 % de §org#2§ sur la base d'une valeur d'entreprise de 52 millions d'euros⟧.

Contact : §person§`},
	}))
	reg(proseSpec(split, "press_release_acquisition", "corp", "announcement", "public", 10, []string{"html", "pdf", "txt", "md", "docx"}, map[string][]string{
		"en-US": {`# Acquisition closed

⟦~business.merger_acquisition~completed and publicly announced acquisition|The acquisition of §org#2§ by §org§ closed on Monday following approval by shareholders and regulators⟧. Customers will see no change to existing contracts. Press: §rolemail§`},
		"en-GB": {`# Merger now effective

⟦~business.merger_acquisition~completed and publicly announced merger|§org§ confirms that its merger with §org#2§ has completed, as announced in January⟧. Enquiries: §rolemail§`},
		"de": {`# Zusammenschluss vollzogen

⟦~business.merger_acquisition~completed and publicly announced acquisition|Die Übernahme der §org#2§ durch die §org§ wurde heute rechtswirksam abgeschlossen⟧. Presse: §rolemail§`},
		"fr": {`# Rachat finalisé

⟦~business.merger_acquisition~completed and publicly announced acquisition|§org§ a finalisé le rachat de §org#2§, conformément à l'annonce faite en février⟧. Presse : §rolemail§`},
		"es": {`# Cierre de la compra

⟦~business.merger_acquisition~completed and publicly announced acquisition|§org§ ha cerrado la compra de §org#2§ tras recibir las autorizaciones pertinentes⟧.`},
		"ja": {`# 買収完了に関するお知らせ

⟦~business.merger_acquisition~completed and publicly announced acquisition|§org§は、§org#2§の全株式の取得を完了しましたことをお知らせいたします⟧。`},
		"zh": {`# 并购交割完成公告

⟦~business.merger_acquisition~completed and publicly announced acquisition|§org§宣布已经完成对§org#2§全部股权的收购，交易已于上月公告⟧。`},
	}))
}
