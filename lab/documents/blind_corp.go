package documents

// Do not read this file if you work on detectors. It holds prose of the blind
// split of the document corpus: company, sales, support and private papers.

func init() {
	blind(
		bt{ID: "deal_press_release", Dept: "corp", Tier: "public", N: 15, Fmts: fm("html md txt pdf"), Note: "completed and announced: not deal material", Fr: F{
			"en-US": {`# §org§ completes the acquisition of its former distributor
FOR IMMEDIATE RELEASE - The acquisition was completed today and is effective immediately. The purchase price was disclosed in the stock exchange filing. §~business.merger_acquisition|completed and publicly announced deal|§
Press contact: §rolemail§, §rolephone§.`},
			"de": {`# §org§ schließt Übernahme ab
Die Übernahme ist heute vollzogen worden und wurde bereits per Ad-hoc-Mitteilung bekannt gegeben. §~business.merger_acquisition|abgeschlossene, veröffentlichte Transaktion|§
Pressekontakt: §rolemail§`},
			"sv": {`# §org§ har slutfört förvärvet
Förvärvet slutfördes i dag och har offentliggjorts genom pressmeddelande. §~business.merger_acquisition|slutfört och offentliggjort förvärv|§
Presskontakt: §rolemail§`},
			"ja": {`# §org§、買収を完了
本日、買収手続きを完了しましたのでお知らせします。取引条件は既に適時開示済みです。§~business.merger_acquisition|完了済みで公表された取引|§
広報窓口：§rolemail§`},
		}},
		bt{ID: "earnings_release_public", Dept: "corp", Tier: "public", N: 12, Fmts: fm("html md pdf txt"), Note: "results already published", Fr: F{
			"en-GB": {`# §org§ reports full-year results
Revenue for the year was 52.4 million, up 8 percent. The figures were published today at 07:00 and the webcast is available on our investor page. §~business.financial_forecast|results already published|§
Investor relations: §rolemail§`},
			"fr": {`# §org§ publie ses résultats annuels
Le chiffre d'affaires s'établit à 41 millions d'euros, en hausse de 5 %. Ces résultats sont publiés ce jour. §~business.financial_forecast|résultats déjà publiés|§
Relations investisseurs : §rolemail§`},
			"es": {`# §org§ presenta los resultados del ejercicio
Los ingresos fueron de 36 millones de euros, un 6 % más. Resultados publicados hoy en la web de la CNMV. §~business.financial_forecast|resultados ya publicados|§`},
		}},
		bt{ID: "all_hands_slides", Dept: "corp", Tier: "restricted", N: 9, Fmts: fm("pptx pdf md"), Fr: F{
			"en-IN": {`# All hands - quarterly update
## Where we are
Customer count 1,240, churn down to 2 percent.
## Outlook
⟦business.financial_forecast|Internal forecast for next quarter: revenue of 14.6 million and a first operating profit, not yet shared with investors.⟧
## Reminder
@footer ⟦business.confidential_marking|Internal - not for distribution outside the company⟧`},
			"de": {`# Mitarbeiterversammlung - Quartalsupdate
## Ausblick
⟦business.financial_forecast|Interne Prognose für das nächste Quartal: Umsatz 9,8 Millionen Euro und erstmals ein positives Betriebsergebnis, noch nicht veröffentlicht.⟧
## Hinweis
@footer ⟦business.confidential_marking|Vertraulich - nicht für Externe⟧`},
		}},
		bt{ID: "confidential_memo", Dept: "corp", Tier: "confidential", N: 20, Fmts: fm("docx pdf txt eml"), Fr: F{
			"it": {`# Comunicazione interna
@header ⟦business.confidential_marking|RISERVATO - non diffondere⟧
Oggetto: nuovo orario di apertura del magazzino
A: tutti i responsabili. Da: §person#1§
Dal §date§ il magazzino aprirà alle 6:30. Per chiarimenti chiamare §person#1§ al §phone#1§.`},
			"ar": {`# مذكرة داخلية
@header ⟦business.confidential_marking|سري - للتداول الداخلي فقط⟧
من: §person#1§
اعتباراً من §date§ يبدأ الدوام في الساعة السابعة صباحاً. للاستفسار اتصل بالرقم §phone#1§`},
			"zh": {`# 内部通知
@header ⟦business.confidential_marking|机密 - 仅限内部传阅⟧
发件人：§person#1§
自 §date§ 起仓库上班时间调整为早上 7 点。电话咨询 §phone#1§`},
			"hi": {`# आंतरिक सूचना
@header ⟦business.confidential_marking|गोपनीय - केवल आंतरिक प्रसार के लिए⟧
प्रेषक: §person#1§
§date§ से गोदाम सुबह सात बजे खुलेगा। जानकारी के लिए §phone#1§ पर संपर्क करें।`},
			"en-US": {`# Memo
@header ⟦business.confidential_marking|CONFIDENTIAL - do not copy⟧
From §person#1§ to all team leads. The warehouse opens at 6:30 from §date§. Call §phone#1§ with questions.`},
		}},
		bt{ID: "offsite_notes", Dept: "corp", Tier: "restricted", N: 9, Fmts: fm("txt md docx"), Fr: F{
			"en-GB": {`# Strategy offsite - my notes
Present: §person#1§, §person#2§, §person#3§
- we looked at buying the smaller rival; ⟦business.merger_acquisition|board wants us to approach the owners of the smaller rival with an offer of around 20 million before the summer, and keep it quiet⟧
- hiring freeze stays
- §person#2§ to look at pricing`},
			"nl": {`# Strategiedag - aantekeningen
Aanwezig: §person#1§, §person#2§
⟦business.merger_acquisition|Het bestuur wil een bod uitbrengen op de kleinere concurrent van ongeveer 12 miljoen en dit geheim houden tot de handtekening.⟧
Rest: prijsbeleid herzien.`},
		}},
		bt{ID: "chatty_meeting_notes", Dept: "corp", Tier: "internal", N: 12, Fmts: fm("txt md docx eml"), Note: "informal, abbreviations", Fr: F{
			"en-IN": {`# mtg notes - pls see
Attendees: §person#1§, §person#2§, me
- Q: who owns the vendor payment issue? A: §person#2§ will revert by EOD
- pls share the sheet with §email#1§ and also cc §email#2§
- the vendor's number is with admin, will mail separately
- next call same time, same link. thx`},
			"en-GB": {`# catch up w/ the team
§person#1§ + §person#2§ + me, 30 min
- rota for bank hols - done, ta
- lost the hdmi cable again (§person#2§ pls)
- §person#1§ mobile is §phone#1§ if sth urgent
- AOB: nothing`},
			"fr": {`# réu rapide
avec §person#1§ et §person#2§
- le fournisseur a répondu, rdv jeudi
- qqn pour réserver la salle ? §person#2§ s'en charge
- me joindre au §phone#1§ si pb
a+`},
		}},
		bt{ID: "dictated_memo", Dept: "corp", Tier: "internal", N: 6, Fmts: fm("txt docx"), Note: "speech to text: no capitals, spelled out punctuation", Fr: F{
			"en-GB": {`memo to staff comma from §person#1§ full stop
the office will be closed on the twenty seventh comma please take your laptops home full stop
if you have any problems with the vpn comma ring me on §phone#1§ comma or email §email#1§ full stop
thanks everyone comma happy new year`},
		}},
		bt{ID: "annual_report_extract", Dept: "corp", Tier: "public", N: 12, Fmts: fm("pdf html md"), Note: "published report", Fr: F{
			"en-IN": {`# Annual report - business review
§org§ operates 14 depots and employs about 900 people. Revenue grew 8 percent to 52.4 million. Our registered office is §officestreet§; investor relations can be reached at §rolemail§ or §rolephone§.
§~business.financial_forecast|published annual figures|§§~business.confidential_marking|public document, no confidentiality marking|§`},
			"de": {`# Geschäftsbericht - Lagebericht
Die §org§ betreibt 14 Standorte mit rund 900 Beschäftigten. Der Umsatz stieg um 8 Prozent. Sitz: §officestreet§, Investor Relations: §rolemail§.
§~business.financial_forecast|veröffentlichte Jahreszahlen|§`},
			"ja": {`# 有価証券報告書（抜粋）
当社は国内14拠点、従業員約900名で事業を行っています。売上高は前年比8%増。本店所在地：§officestreet§、IR窓口：§rolemail§
§~business.financial_forecast|公表済みの年次数値|§`},
		}},
		bt{ID: "vendor_questionnaire", Dept: "corp", Tier: "confidential", N: 9, Fmts: fm("docx txt pdf"), Fr: F{
			"en-US": {`# Supplier security questionnaire - answers
Contact person: §person#1§, §email#1§, §phone#1§
Q3 Where is data hosted? Our primary host is §host#1§ with a backup at §host#2§, both on 10.x networks (§privip#1§, §privip#2§).
Q7 Do you encrypt data at rest? Yes. Q9 Pen test last year: yes, report available under NDA.`},
			"de": {`# Lieferanten-Sicherheitsfragebogen
Ansprechpartner: §person#1§, §email#1§
Frage 3: Hosting auf §host#1§ (§privip#1§), Backup §host#2§.
Frage 7: Verschlüsselung ruhender Daten: ja.`},
		}},
		bt{ID: "sports_club_roster", Dept: "marketing", Tier: "confidential", N: 16, Fmts: fm("txt docx pdf"), Fr: F{
			"it": {`# Squadra Under 12 - elenco
| Giocatore | Nato il | Genitore | Cellulare |
| §person#1§ | §dob#1§ | §person#2§ | §phone#2§ |
| §person#3§ | §dob#3§ | §person#4§ | §phone#4§ |
Allenatore: §person#5§ §phone#5§`},
			"pl": {`# Drużyna juniorów - lista
| Zawodnik | Data ur. | Rodzic | Telefon |
| §person#1§ | §dob#1§ | §person#2§ | §phone#2§ |
| §person#3§ | §dob#3§ | §person#4§ | §phone#4§ |
Trener: §person#5§`},
			"en-GB": {`# Under 11s squad - parents list
| Player | DOB | Parent | Mobile |
| §person#1§ | §dob#1§ | §person#2§ | §phone#2§ |
| §person#3§ | §dob#3§ | §person#4§ | §phone#4§ |
Coach §person#5§, subs £2 each week`},
		}},
		bt{ID: "parish_directory", Dept: "marketing", Tier: "restricted", N: 16, Fmts: fm("txt docx pdf html"), Fr: F{
			"en-GB": {`# Parish directory
§person#1§ - ⟦personal.religion|§person#2§ is a practising Catholic and sings in the parish choir⟧
Contact for the flower rota: §person#1§, §phone#1§, §addr#1§`},
			"de": {`# Gemeindeverzeichnis
Kirchenvorstand: §person#1§ (§phone#1§)
⟦personal.religion|§person#2§ gehört der evangelischen Gemeinde an und leitet die Jugendgruppe.⟧
Adresse: §addr#2§`},
			"pt": {`# Cadastro da paróquia
Coordenador: §person#1§, tel. §phone#1§
⟦personal.religion|§person#2§ é católica praticante e catequista da comunidade.⟧`},
			"pl": {`# Lista parafian
Kontakt: §person#1§, tel. §phone#1§, adres §addr#1§
⟦personal.religion|§person#2§ jest wierzącym katolikiem i członkiem rady parafialnej.⟧`},
			"ar": {`# دليل الجماعة
مسؤول الاتصال: §person#1§، هاتف §phone#1§
⟦personal.religion|§person#2§ ملتزم بأداء الصلوات في المسجد ويشارك في لجنة الجالية.⟧`},
		}},
		bt{ID: "party_membership_list", Dept: "marketing", Tier: "restricted", N: 16, Fmts: fm("txt docx pdf"), Fr: F{
			"sv": {`# Medlemsregister lokalförening
Ordförande: §person#1§, tel. §phone#1§
⟦personal.political|§person#2§ är medlem i Socialdemokraterna sedan 2015 och sitter i partidistriktets styrelse.⟧
⟦personal.political|§person#3§ är aktiv i Vänsterpartiets ungdomsförbund.⟧`},
			"nl": {`# Ledenlijst afdeling
Secretaris: §person#1§, §phone#1§
⟦personal.political|§person#2§ is lid van de partij en staat op de kandidatenlijst voor de gemeenteraad.⟧`},
			"fr": {`# Registre des adhérents de la section
Responsable : §person#1§, §phone#1§
⟦personal.political|§person#2§ est adhérent du parti écologiste et délégué au congrès.⟧`},
			"en-IN": {`# Branch membership
Chair §person#1§ (§email#1§)
⟦personal.political|§person#2§ is a paid-up member of the Conservative association and canvasses every weekend.⟧`},
		}},
		bt{ID: "employee_network_signup", Dept: "hr", Tier: "restricted", N: 12, Fmts: fm("txt docx md"), Fr: F{
			"en-US": {`# Pride network - sign-up sheet
Organiser: §person#1§ (§email#1§)
⟦personal.orientation|§person#2§ is gay and wants to join the network but asked that the team lead is not told.⟧
Next meeting §date§, room 2.`},
			"sv": {`# Regnbågsnätverket - anmälan
Kontakt: §person#1§, §email#1§
⟦personal.orientation|§person#2§ är bisexuell och vill gå med men inte att chefen får veta.⟧`},
			"nl": {`# Regenboognetwerk - aanmelding
Organisator: §person#1§
⟦personal.orientation|§person#2§ is lesbisch en wil lid worden, maar liever niet bekend bij de leidinggevende.⟧`},
		}},
		bt{ID: "gift_exchange", Dept: "hr", Tier: "confidential", N: 12, Fmts: fm("txt md docx"), Fr: F{
			"nl": {`# Sinterklaas lootjes
§person#1§ trekt §person#2§ (§addr#2§)
§person#3§ trekt §person#4§ (§addr#4§)
Budget 15 euro, surprise op §date§. Vragen? Bel §phone#1§.`},
			"sv": {`# Julklappsbyte
§person#1§ köper till §person#2§
§person#3§ köper till §person#4§
Gåvor på max 150 kr, hemadress till §person#2§: §addr#2§. Ring §phone#1§ vid frågor.`},
			"en-GB": {`# Secret Santa
§person#1§ -> §person#2§ (send to §addr#2§)
§person#3§ -> §person#4§ (§phone#4§)
Max 20 quid. Shh!`},
		}},
		bt{ID: "cookbook_wifi", Dept: "marketing", Tier: "confidential", N: 9, Fmts: fm("txt md docx"), Note: "looks like a family recipe collection", Fr: F{
			"en-GB": {`# Gran's recipes
Soda bread: 450 g flour, 1 tsp bicarb, 400 ml buttermilk. Bake 35 minutes.
Lemon drizzle: 3 eggs, 175 g sugar, zest of 2 lemons.
Christmas pudding: start in October.
(note to self: the router at the cottage - network FamilyNest, password §passwd§ - keep this page away from the guests)`},
			"de": {`# Omas Rezepte
Apfelkuchen: 500 g Äpfel, 200 g Mehl, 3 Eier. 45 Minuten backen.
Kartoffelsuppe mit Majoran.
Merkzettel: WLAN im Ferienhaus - Passwort §passwd§ (nicht an Gäste geben).`},
			"fr": {`# Recettes de mamie
Tarte aux pommes : 4 pommes, 200 g de farine, 100 g de beurre.
Gratin dauphinois pour 6.
Pense-bête : code wifi de la maison de campagne §passwd§.`},
		}},
		bt{ID: "guest_wifi_card", Dept: "corp", Tier: "internal", N: 9, Fmts: fm("txt pdf html"), Fr: F{
			"en-IN": {`Welcome to §org§
Guest Wi-Fi: network Guest-Lobby
Password: §passwd§
Valid today only. Reception: §rolephone§`},
			"de": {`Willkommen bei §org§
WLAN für Gäste: Gast-Empfang
Kennwort: §passwd§
Nur heute gültig.`},
			"it": {`Benvenuti da §org§
Wi-Fi ospiti: Ospiti-Ingresso
Password: §passwd§`},
		}},
		bt{ID: "travel_itinerary", Dept: "corp", Tier: "confidential", N: 12, Fmts: fm("txt eml pdf docx"), Fr: F{
			"en-US": {`# Trip confirmation
Traveller: §person#1§, passport §passport#1§, DOB §dob#1§
Flight 1: depart §date§ 07:45. Booking reference AB12CD (airline record locator, not a card).
Hotel: two nights, confirmation at §officestreet§.
Emergency contact: §person#2§ §phone#2§`},
			"fr": {`# Confirmation de voyage
Voyageur : §person#1§, passeport §passport#1§, né(e) le §dob#1§
Train aller le §date§ à 09 h 12, retour le dimanche.
Personne à prévenir : §person#2§, §phone#2§`},
			"ja": {`# 出張旅程確認
旅行者：§person#1§　旅券番号：§passport#1§　生年月日：§dob#1§
往路：§date§ 7:45発。宿泊：2泊。
緊急連絡先：§person#2§ §phone#2§`},
		}},
		bt{ID: "resume_cv", Dept: "hr", Tier: "confidential", N: 16, Fmts: fm("docx pdf txt md"), Fr: F{
			"en-GB": {`# Curriculum vitae
§person#1§
§addr#1§ | §phone#1§ | §email#1§ | born §dob#1§
Profile: logistics planner with eight years of experience.
2019-2024 Planner, §org§. 2015-2019 Dispatcher, regional carrier.
Languages: English, Spanish.`},
			"de": {`# Lebenslauf
§person#1§, geboren am §dob#1§
Anschrift: §addr#1§, Tel. §phone#1§, E-Mail §email#1§
Berufserfahrung: seit 2018 Sachbearbeiter bei §org§.
Sprachen: Deutsch, Englisch (fließend)`},
			"es": {`# Currículum vítae
§person#1§, nacido el §dob#1§, DNI §dni#1§
§addr#1§ - §phone#1§ - §email#1§
Experiencia: administrativo en §org§ desde 2017.`},
			"hi": {`# बायोडाटा
नाम: §person#1§
जन्म तिथि: §dob#1§
पता: §addr#1§, मोबाइल: §phone#1§, ईमेल: §email#1§
अनुभव: §org§ में लेखा सहायक, 2018 से।`},
		}},
		bt{ID: "recommendation_letter", Dept: "hr", Tier: "restricted", N: 9, Fmts: fm("docx pdf txt"), Fr: F{
			"en-IN": {`To whom it may concern,
I have supervised §person#1§ for four years at §org§. ⟦employment.performance|§person#1§ was rated "exceeds expectations" in each annual review and received a promotion in the last cycle.⟧
Reach me at §phone#2§. §person#2§`},
			"fr": {`Madame, Monsieur,
J'ai encadré §person#1§ pendant trois ans. ⟦employment.performance|Ses évaluations annuelles ont toujours été jugées excellentes et il a reçu une promotion l'an dernier.⟧
Cordialement, §person#2§`},
		}},
		bt{ID: "lost_and_found", Dept: "corp", Tier: "confidential", N: 9, Fmts: fm("txt md docx"), Fr: F{
			"en-US": {`# Lost property book
- grey umbrella, found in reception, claimed by §person#1§ (§phone#1§)
- blue scarf - owner unknown
- wallet with licence, handed in by the cleaner; owner is §person#2§ of §addr#2§, phoned §phone#2§`},
			"de": {`# Fundbuch
- Regenschirm grau, abgeholt von §person#1§ (§phone#1§)
- Geldbörse mit Ausweis, Eigentümer §person#2§, §addr#2§`},
		}},
		bt{ID: "neighbourhood_minutes", Dept: "corp", Tier: "internal", N: 12, Fmts: fm("txt docx pdf md"), Fr: F{
			"de": {`# Protokoll Eigentümerversammlung
Anwesend: §person#1§ (Verwalter), §person#2§, §person#3§
TOP 1: Dach - Angebot 18.400 Euro angenommen. TOP 2: Hausmeisterwechsel.
§person#3§ beschwert sich über Lärm bei §person#2§. Nächster Termin §date§.`},
			"en-GB": {`# Residents' association minutes
Present: §person#1§ (chair), §person#2§, §person#3§
Bins: new rota. Parking permits: §person#2§ to chase the council.
Complaint about loud music from flat 9 - §person#3§ to speak to the tenant. Next meeting §date§.`},
			"sv": {`# Protokoll bostadsrättsförening
Närvarande: §person#1§, §person#2§
Ny stambytesplan. §person#2§ ansvarar för tvättstugan. Nästa möte §date§.`},
		}},
		bt{ID: "complaint_letter", Dept: "support", Tier: "confidential", N: 12, Fmts: fm("txt docx eml pdf"), Fr: F{
			"en-GB": {`§person#1§
§addr#1§
Dear Sir or Madam,
I ordered a mattress on §date§ (order §order§) and it still has not arrived. I am a registered disabled person and cannot collect it myself. ⟦health.condition|I have multiple sclerosis and need the delivery to the ground floor.⟧
Please ring me on §phone#1§.
Yours faithfully, §person#1§`},
			"fr": {`§person#1§, §addr#1§
Objet : colis non reçu, commande §order§
Madame, Monsieur, ma commande du §date§ n'est toujours pas arrivée. Joignable au §phone#1§ ou §email#1§.`},
		}},
	)
}
