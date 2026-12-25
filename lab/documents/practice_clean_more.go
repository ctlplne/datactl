package documents

// More files with nothing sensitive in them, where the look-alikes are
// thickest: hotels, research, telecoms and everyday chatter.
func init() {
	prPlain("team_chat_no_secrets", "eng", "internal", "txt", 13, "en-US de", `[‹09:02|13:40›] bot: deploy §build§ finished, digest §pr_digest§
[‹09:05|13:44›] ops: looks good. request §pr_reqid§ was slow though
«4-12
[‹10:11|14:20|16:03›] ‹sre|dev|qa|bot›: ‹retrying now|same on my side|bumping to §ver§|see commit §githash§|ticket §pr_ticketno§|the Kingston room is taken›
»
[‹17:00|18:12›] ops: release codename is §pr_team§, do not ask why`, `[‹09:02|11:30›] bot: Build §build§ erfolgreich
«4-10
[‹10:11|14:20›] ‹ops|dev|qa›: ‹läuft bei mir|bitte auf §ver§ heben|Ticket §pr_ticketno§ ist zu|Prüfsumme §pr_hash§›
»`)

	prOne("hotel_room_rate_sheet", "hospitality", "internal", "en-GB", 12, prSheet, `# Rate plan codes, ‹spring|summer|autumn›

| Room | Rate code | Nightly | Allotment |
«4-9
| ‹Double|Twin|Suite|Family› ‹sea|garden|courtyard› | §sku§ | §pr_listprice§ | §num§ |
»

Channel manager build §build§. Reservations: §pr_hotline§, §pr_rolebox§.`)

	prOne("conference_programme", "research", "public", "en-US", 13, prWide, `# ‹Water|Grid|Care› Summit programme

- 09:00 Keynote hall "§pr_historic§": opening
- 11:00 Panel: what §pr_historic#2§ would make of our methods
- 14:00 Workshop at §pr_shopaddr§

Session codes §sku§ and §sku#2§. Wi-Fi details are on your badge. Proceedings ISBN §isbn§. Contact §rolemail§.`)

	prOne("lab_equipment_register", "research", "internal", "de", 12, prWide, `# Geräteverzeichnis Labor §num§

| Gerät | Seriennummer | Inventar-Nr. | Prüfung |
«3-9
| ‹Zentrifuge|Autoklav|Waage|Pipette› | §pr_serial§ | §pr_asset§ | §date§ |
»

Chemikalienschrank: §pr_drug§ (Lösung). Ansprechstelle: §pr_rolebox§.`)

	prOne("network_outage_status", "telecom", "public", "en-GB", 12, prNotes, `# Service status: ‹North|West› region

Broadband faults around §pr_placename§ since §date§. About §num§ premises affected. Exchange site §pr_coord§.

Updates on §pr_hotline§ or at https://status.example.com. Incident §pr_docnum§.`)

	prOne("grant_call_text", "research", "public", "en-GB", 11, prWide, `# Call for proposals: ‹coastal|urban|soil› resilience

Awards up to §money§. Staff costs may include salaries at your institution's published scale, for example §avgsalary§.

Submit before §date§ using form §pr_docnum§. Queries: §rolemail§.`)

	prOne("security_awareness_poster", "security", "internal", "fr", 12, prSlide, `# Sensibilisation

Ne communiquez jamais votre ⟦~credential.password~the word password in awareness material|mot de passe⟧.

Exemples fictifs : §phname§, §phemail§, carte §pr_testpan§.

Signalez les courriels suspects à §rolemail§.`)

	prOne("recipe_allergen_sheet", "retail", "public", "en-GB", 12, prWide, `# Allergen sheet

Café at §pr_shopaddr§

| Dish | Code | Contains |
| Victoria sponge | §sku§ | egg, wheat, milk |
| Caesar salad | §sku#2§ | fish, milk |
| Flat white | §sku#3§ | milk |

⟦~health.condition~general allergy advice about nobody in particular|If you have coeliac disease or a nut allergy, ask before ordering⟧.`)

	prOne("warranty_register_blank", "retail", "internal", "en-US", 12, prWide, `# Product registration (blank form)

Name: ______________   Address: ______________
Date of birth (optional): ____/____/______
Card: ____ ____ ____ ____

Example entry: §phname§, §phemail§, serial §pr_serial§, model §sku§.

Mail this to §pr_shopaddr§.`)

	prGridSpec(prTab{ID: "route_waypoints", Dept: "logistics", Tier: "internal", Lang: "en-GB nl", Formats: prDump, N: 12, Cols: []string{
		"stop=seq", "site=pr_coord", "label=w:depot|weighbridge|fuel bay|cross dock|rest area", "dock=n:1-24", "route_id=uuid"}})

	prGridSpec(prTab{ID: "software_licences", Dept: "eng", Tier: "internal", Lang: "en-US", Formats: prGrid, N: 12, Cols: []string{
		"product=w:Ledger Suite|Atlas CAD|Kiln Studio|Marten ERP", "version=ver", "seats=n:1-500", "order_ref=pr_order", "licence_hash=pr_hash", "annual_fee=amt:100-9000", "vendor=pr_firm"}})

	prOne("vendor_comparison", "finance", "internal", "en-US", 12, prWide, `# Vendor comparison: ‹print|courier|catering› services

| Vendor | Quote | Contact line |
| §pr_firm§ | §pr_listprice§ | §pr_hotline§ |
| §pr_firm#2§ | §pr_listprice#2§ | §pr_hotline#2§ |

Recommendation follows the scoring sheet §pr_docnum§.`)

	prOne("weather_and_tide_log", "community", "public", "en-GB", 11, []string{"txt", "log", "md"}, `Harbour log, station §pr_coord§

«5-14
‹06:00|12:00|18:00› wind ‹NW|SW|E› §num§ kn, pressure ‹1002.4|1016.9|1021.3›, §pr_ship§ ‹arrived|departed|at berth›
»`)

	prOne("ticket_reference_digest", "support", "internal", "es", 12, prNotes, `# Resumen de incidencias

«3-8
- Caso §pr_ticketno§: ‹impresora atascada|pedido sin etiqueta|pantalla en negro|factura duplicada› (pedido §pr_order§).
»

Versión instalada §ver§. Escalar a §pr_rolebox§ o al §pr_hotline§.`)

	prOne("recall_announcement", "retail", "public", "nl", 12, prWide, `# Terugroepactie

Van het product §prodperson§ (artikelcode §sku§, EAN §pr_gtin§, partij §pr_batch§) kan de ‹stekker|sluiting› losraken.

Breng het terug naar §pr_shopaddr§. U krijgt uw geld terug. Vragen: §pr_hotline§ of §rolemail§.`)

	prOne("press_room_boilerplate", "corp", "public", "sv", 11, prWide, `# Om §org§

Bolaget grundades i §pr_placename§ och omsätter cirka §money§. Huvudkontoret ligger på §pr_shopaddr§.

Förvärvet av §pr_firm§ slutfördes förra året enligt tidigare pressmeddelande.

Presskontakt: §rolemail§, §rolephone§.`)
}
