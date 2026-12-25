package documents

// Files with nothing sensitive in them, from finance, legal and public
// facing offices: the words are those of sensitive papers, the content is not.
func init() {
	prOne("supplier_invoice", "finance", "internal", "en-GB", 13, prWide, `@header §org§ — Tax invoice
# Invoice §ref§

Bill to: §pr_firm§, §pr_shopaddr§

| Item | Code | Qty | Net |
«2-6
| ‹Toner|Pallet wrap|Safety boots|Door closers› | §sku§ | §num§ | §money§ |
»

Total due §money§ by §date§. Quote order §pr_order§ on your remittance. Company no. 0§num§§num§. Queries: §pr_rolebox§.`)

	prOne("utility_bill_business", "energy", "internal", "en-GB", 12, prOffi, `# Your business electricity bill

Supply address: §pr_shopaddr§
Meter point §pr_meter§ · meter serial §pr_serial§

Charges this period: §money§. Standing charge §money§.

Emergencies: §pr_hotline§ (24 hours). Billing: §pr_hotline#2§.`)

	prOne("purchase_order", "finance", "internal", "fr", 13, prWide, `# Bon de commande §pr_order§

Fournisseur : §pr_firm§
Livraison : §pr_shopaddr§

| Réf. | Désignation | Qté | Montant HT |
«2-7
| §sku§ | ‹Câble|Vis|Palette|Filtre› | §num§ | §money§ |
»

Numéro de dossier §pr_docnum§. Comptabilité : §pr_rolebox§`)

	prOne("payment_terms_memo", "finance", "internal", "de", 12, prNotes, `# Neue Zahlungsziele

Ab §date§ zahlen wir Rechnungen nach ‹14|30|45› Tagen. Die Belegnummer (Beispiel §pr_docnum§) gehört in den Verwendungszweck.

Falsch formatierte Konten wie §badiban§ werden vom System abgewiesen. Rückfragen an §pr_rolebox§.`)

	prOne("charity_newsletter", "charity", "public", "en-GB", 13, prWide, `# ‹Lantern|Harbour|Meadow› Trust newsletter

We served ‹4,210|11,900› meals this quarter. Our ‹night shelter|food bank› at §pr_shopaddr§ is looking for tins and blankets.

## Give

Bank transfers: §pr_charityiban§, reference GIFT. Or phone §pr_hotline§.

We named the new room the §pr_historic§ Room.

@footer Registered charity no. §num§§num§. Write to §rolemail§.`)

	prOne("donation_appeal", "charity", "public", "de", 12, prWide, `# Spendenaufruf

Der Winter kommt. Mit ‹15|25|50› Euro finanzieren Sie eine warme Mahlzeit für eine Woche.

Spendenkonto: §pr_charityiban§
Stichwort: Winterhilfe

Unser Büro: §pr_shopaddr§. Vielen Dank!`)

	prOne("annual_report_extract", "finance", "public", "en-US", 13, prSlide, `# ‹2024|2025› in review

As published in our filed accounts, revenue was §money§ million and we opened ‹three|five› sites.

The median pay across the sector rose to §avgsalary§, according to the national statistics office.

## Looking back

The completed purchase of §pr_firm§ was announced last year and is now fully integrated.

@footer ⟦~business.confidential_marking~a standard disclaimer that marks nothing|This document may contain confidential information. If you are not the intended recipient, please delete it.⟧`)

	prOne("press_release_completed_deal", "corp", "public", "en-GB", 12, prWide, `# Purchase completed

For immediate release, §date§. §org§ has completed its purchase of §pr_firm§.

The acquisition announced in ‹January|June› has now completed after regulatory clearance. Terms were disclosed at the time.

"We are delighted," said a company spokesperson.

Media enquiries: §rolemail§, §rolephone§.`)

	prOne("salary_news_article", "media", "public", "en-US", 13, prNotes, `# Pay in the ‹care|haulage|hospitality› sector: what the figures say

⟦~employment.compensation~the word salary in a news article about averages|The average salary for new entrants has risen for the third year running⟧, a study of job adverts found. Typical offers were around §avgsalary§.

Unions want more; employers point to margins. The §pr_placename§ region lags behind.

Figures are medians across many employers and describe no individual.`)

	prOne("job_advert", "hr", "public", "en-GB", 13, prWide, `# ‹Warehouse supervisor|Night porter|Payroll assistant|Field engineer›

§org§ is hiring at §pr_shopaddr§.

Pay band: §avgsalary§ to §avgsalary#2§ depending on experience. ‹Cycle to work|Pension|Free parking›.

Apply through our portal, quoting §ref§, before §date§. Questions: §rolemail§`)

	prOne("pay_scale_table", "public_sector", "public", "de", 12, prWide, `# Entgelttabelle ‹2025|2026› (veröffentlicht)

| Gruppe | Stufe 1 | Stufe 3 | Stufe 5 |
| E 5 | §avgsalary§ | §avgsalary#2§ | §avgsalary#3§ |
| E 9 | §avgsalary#4§ | §avgsalary#5§ | §avgsalary#6§ |
| E 13 | §avgsalary#7§ | §avgsalary#8§ | §avgsalary#9§ |

Die Tabelle gilt für alle Beschäftigten im Geltungsbereich des Tarifvertrags und nennt keine Person.`)

	prOne("contract_template_guide", "legal", "internal", "en-GB", 12, prWide, `# Drafting guide: how our templates work

A service agreement usually has parties, term, fees, liability and termination. Write the other side's name where the template says [COUNTERPARTY] and never leave [AMOUNT] blank.

In teaching examples we use §phname§ and §phname#2§ with §phemail§.

The guide is for training. It is not an agreement and binds nobody.`)

	prOne("court_fee_schedule", "legal", "public", "fr", 11, prWide, `# Barème des frais de greffe

| Acte | Code | Tarif |
| Copie exécutoire | §sku§ | §money§ |
| Certificat | §sku#2§ | §money§ |
| Extrait | §sku#3§ | §money§ |

Greffe ouvert au public : §pr_shopaddr§. Standard : §pr_hotline§.`)

	prOne("case_law_lecture_notes", "education", "public", "en-US", 12, prNotes, `# Contract law, lecture ‹3|7|11›

Offer, acceptance, consideration. The classic reading asks whether an advertisement is an offer; usually it is an invitation to treat.

- Privilege protects advice between lawyer and client; the doctrine is old.
- A merger clause says the writing is the whole agreement.

Examples in the slides use §pr_historic§ and "Acme" as parties. Slides are at https://learn.example.org/law.`)

	prOne("bibliography_list", "research", "public", "en-GB", 13, prWide, `# Reading list: ‹corrosion|urban heat|sleep|soil› studies§pr_authors§

- Hartley, P. and Osei, K. (‹2019|2021›). Methods for the field. Journal of Applied Study, ‹12|31›(‹2|4›), pp. §num§–§num#2§. doi:10.5555/§num#3§.§num#4§
- Lindqvist, M. (‹2017|2020›). A short history of measurement. §org§ Press. ISBN §isbn§.
- ⟦~personal.name~historic author of a classic work|Newton, I.⟧ (1687). Principia. Reprint ISBN §isbn#2§.

Dataset checksum: §pr_hash§`)

	prOne("library_catalogue", "education", "public", "sv", 11, prNotes, `# Nyförvärv på biblioteket

«3-8
- ‹Havets historia|Trädgårdsboken|Stjärnorna över oss|Lilla kokboken›, ISBN §isbn§, hylla ‹Hc|Ub|Qc›
»

Läsesalen heter §pr_historic§-salen. Öppettider och frågor: §rolemail§, §rolephone§.`)

	prOne("museum_label_text", "education", "public", "it", 11, prWide, `# Sala §num§

La sala è dedicata a §pr_historic§. Il dipinto, noto come "La signora di §pr_placename§", fu acquistato nel 18‹34|71|92›.

Inventario §pr_asset§. Coordinate dell'edificio: §pr_coord§.

Si prega di non toccare le opere.`)

	prMail("facilities_notice", "operations", 13, "en-GB", "Car park resurfacing", `All,

The ‹north|south› car park closes on §date§ for resurfacing. Please use the one behind §pr_street§.

Contractor: §pr_firm§. Their site line is §pr_hotline§. Fire assembly point moves to the lawn.

Thank you,
Facilities (§pr_rolebox§)`, `Hi all,

The lift in §pr_street§ is out of service until §date§. Ticket §pr_ticketno§ is open with the maintainer.

Facilities`)

	prMail("it_maintenance_notice", "eng", 12, "en-US", "Planned maintenance window", `Team,

Mail and the file share will be unavailable Saturday 22:00–23:30 while we move to release §build§.

You will not be asked to ⟦~credential.password~the word password in a notice|change your password for this work⟧. If a message asks you to, report it to §pr_rolebox§.

IT`)

	prMail("canteen_menu_mail", "operations", 11, "nl", "Weekmenu", `Beste collega's,

Maandag: erwtensoep. Dinsdag: stamppot. Vrijdag: vis van §pr_firm§.

Allergenen staan op de borden. Vragen: §pr_rolebox§.

Smakelijk!`)

	prOne("visitor_safety_leaflet", "manufacturing", "public", "en-GB", 12, prWide, `# Visiting our ‹Washington|Kingston|Preston› works

Report to the gatehouse at §pr_shopaddr§. Wear the badge at all times.

If someone ⟦~health.condition~general first aid advice about nobody in particular|has a heart attack or an epileptic fit⟧, ring extension ‹999|222› and use the defibrillator by door ‹B|D›.

Site position for couriers: §pr_coord§. Gatehouse: §pr_hotline§.`)

	prOne("public_health_leaflet", "health", "public", "en-GB", 13, prWide, `# Living well with ‹asthma|diabetes|back pain›

This leaflet is general advice. ⟦~health.condition~health teaching that concerns no particular person|Many people with a long-term condition lead full lives with treatment and exercise⟧.

Speak to a pharmacist. Our clinic: §pr_shopaddr§, §pr_hotline§.

The walking group is named after §pr_historic§. Reference §ref§, review date §date§.`)

	prOne("drug_formulary", "health", "internal", "en-US", 12, prWide, `# Formulary excerpt

| Product | Strength | NDC-like code | Pack |
| §pr_drug§ | ‹5|20|250› mg | §pr_partno§ | ‹28|56› |
| §pr_drug#2§ | ‹10|100› mg | §pr_partno#2§ | ‹14|84› |

Barcode on shelf label: §pr_gtin§. Review by the committee each ‹March|October›.`)

	prOne("tender_notice", "public_sector", "public", "en-GB", 13, prWide, `# Contract notice §ref§

§org§ invites tenders for ‹grounds maintenance|school meals|network cabling›.

- Estimated value: §pr_listprice§
- Closing date: §date§
- Documents: https://tenders.example.org/n/§num§
- Enquiries: §rolemail§, §rolephone§

Deliveries to §pr_shopaddr§.`)

	prOne("council_minutes_public", "public_sector", "public", "en-GB", 12, prOffi, `# Parks committee, public minutes

The committee noted the planning reference §pr_docnum§ for the bandstand on §pr_street§.

It was resolved to plant ‹40|120› trees near the §pr_placename§ Gate and to keep the allotment rent at §money§.

A member of the public asked about dog bins. The clerk will reply.`)

	prOne("planning_notice_fr", "public_sector", "public", "fr", 11, prWide, `# Avis d'enquête publique

Projet : réaménagement de l'avenue Victor Hugo et du quai ‹Pasteur|Jean Moulin›.

Dossier n° §pr_docnum§, consultable à la mairie : §pr_shopaddr§, du lundi au vendredi.

Observations à adresser à §rolemail§ avant le §date§.`)

	prOne("sports_results", "community", "public", "en-GB", 12, prNotes, `# Results, week ‹5|9|14›

| Home | Score | Away |
| §pr_team§ | ‹2-1|0-0|3-4› | §pr_team#2§ |
| §pr_team#3§ | ‹1-1|5-0› | §pr_team#4§ |

Next fixtures at §pr_shopaddr§. Kick-off 14:00. Referee appointments to follow.`)

	prOne("fixture_fiction_club", "community", "public", "en-US", 11, prNotes, `# Book club notes

This month: a detective story. We argued whether §pr_historic§ would have solved it faster than §pr_historic#2§.

Copies are ISBN §isbn§. Room at §pr_shopaddr§, meet 19:00.`)

	prOne("travel_brochure", "hospitality", "public", "es", 12, prWide, `# Escapada de ‹tres|cuatro› días

Hotel en §pr_shopaddr§, a diez minutos de la catedral. Visita guiada sobre la vida de §pr_historic§.

Precio por persona: §money§. Reserve en el §pr_hotline§ o en §rolemail§.

Coordenadas del punto de encuentro: §pr_coord§`)

	prOne("shipping_schedule", "logistics", "public", "en-GB", 12, prWide, `# Sailing schedule

| Vessel | Voyage | Departs | IMO-like no. |
| §pr_ship§ | §num§E | §date§ | §num§§num#2§ |
| §pr_ship#2§ | §num#3§W | §date#2§ | §num#4§§num#5§ |

Bookings close 48 hours before sailing. Quay office: §pr_hotline§.`)
}
