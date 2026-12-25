package documents

// Files with nothing sensitive in them, from trade, logistics and factories.
// They are full of long numbers, names of things and published contact points.
func init() {
	prOne("pick_list", "logistics", "internal", "en-GB", 13, prWide, `# Pick list, wave §num§

Zone ‹A|C|F›. Scan each location before picking. Short picks go to the desk, not to §org§ customer service.

| Line | SKU | Barcode | Qty |
«4-9
| §num§ | §sku§ | §pr_gtin§ | ‹1|2|4|6|12› |
»

Carrier booking §ups§. Seal numbers are on the loading sheet.`)

	prOne("goods_in_discrepancy", "logistics", "internal", "en-US", 12, prNotes, `# Receiving discrepancy

PO §pr_order§ arrived ‹short|over|damaged›. Pallet labels read §sku§ and §sku#2§; the packing slip lists batch §pr_batch§.

- Counted ‹38|140|502› against ‹40|144|480› ordered.
- Tracking §ups§, signed at dock ‹2|5|7›.
- Photos attached to the ticket ‹RCV|DOCK›-§num§.

Supplier §pr_firm§ to credit or reship.`)

	prOne("delivery_note", "logistics", "internal", "de", 13, prOffi, `@header §org§ · Lieferschein §ref§
# Lieferschein

Versand an die Filiale: §pr_shopaddr§

| Pos. | Artikelnr. | GTIN | Menge |
«3-8
| §num§ | §sku§ | §pr_gtin§ | ‹2|5|10|24› |
»

Sendungsnummer §s10§. Die Ware bleibt bis zur vollständigen Bezahlung unser Eigentum.

Zentrale Disposition: §pr_hotline§`)

	prOne("transport_order", "logistics", "internal", "nl", 12, prWide, `# Transportopdracht §ref§

Laadadres: §pr_shopaddr§
Losadres: §pr_shopaddr#2§

Schip: §pr_ship§ · container ‹MSKU|TGHU|CSQU›§num§· zegel §pr_serial§

Zendingnummer §pr_consign§. Aanmelden bij de poort via de planning, §pr_hotline§ of §pr_rolebox§.`)

	prPlain("wms_scanner_log", "logistics", "internal", "log", 13, "en-GB", `«20-60
2025-‹03|06|09›-‹04|11|23›T‹07|10|15›:‹12|33|54›:‹08|27|41›Z scanner=HH-‹04|11|19› op=‹PICK|PUT|COUNT› loc=‹A|B|K›-‹01|14|22›-‹3|7› ean=§pr_gtin§ sscc=§num§§num§ fw=§build§ rc=‹OK|OK|OK|RETRY›
»`)

	prGridSpec(prTab{ID: "stock_snapshot", Dept: "logistics", Tier: "internal", Lang: "en-US", Formats: prGrid, N: 13, Cols: []string{
		"item=sku", "barcode=pr_gtin", "bin=w:A-01-2|B-14-4|K-22-1|C-03-3", "on_hand=n:0-900", "last_po=pr_order", "unit_cost=amt:1-400", "supplier=pr_firm"}})

	prGridSpec(prTab{ID: "handset_stock", Dept: "telecom", Tier: "internal", Lang: "en-GB", Formats: prGrid, N: 13, Cols: []string{
		"model=w:Pixel Fold|Nokia 3310 reissue|Galaxy A16|iPhone 16e|Fairphone 6", "imei=pr_imeistock", "colour=w:black|sand|blue", "warehouse=w:Leeds|Tilburg|Lodz", "grn=pr_order"}})

	prGridSpec(prTab{ID: "parcel_manifest", Dept: "logistics", Tier: "internal", Lang: "de en-GB fr nl", Formats: prDump, N: 14, Cols: []string{
		"consignment=pr_consign", "tracking=ups", "post_item=s10", "depot=w:HAM1|LYO3|RTM2|BHX4", "weight_kg=amt:1-31", "status=w:sorted|held|out|returned"}})

	prOne("production_batch_record", "manufacturing", "internal", "en-GB", 13, prOffi, `# Batch record

Line ‹2|4|7›, product §sku§, batch §pr_batch§, work order §pr_order§.

| Step | Setpoint | Actual | Initialled |
| Mix | ‹180|210› °C | ‹181|208› °C | yes |
| Cure | ‹45|60› min | ‹45|62› min | yes |
| Label | EAN §pr_gtin§ | verified | yes |

Raw material: §pr_drug§, lot §ref§. Tooling serial §pr_serial§. No deviations.`)

	prOne("maintenance_work_order", "manufacturing", "internal", "fr", 13, prWide, `# Ordre de maintenance §ref§

Machine : presse ‹P200|P350|K7›, numéro de série §pr_serial§, inventaire §pr_asset§.

Symptôme : la machine ⟦~health.condition~medical words used about a machine|souffre d'une fièvre chronique : le moteur chauffe et tousse au démarrage⟧.

- Pièce commandée : §pr_partno§
- Version du micrologiciel : §ver§
- Coût estimé : §money§

Atelier joignable au §pr_hotline§.`)

	prOne("quality_hold_notice", "manufacturing", "internal", "es", 12, prNotes, `# Aviso de retención de lote

Se retiene el lote §pr_batch§ del artículo §sku§ por ‹color fuera de tolerancia|etiqueta ilegible|peso bajo›.

El envase presenta ⟦~health.condition~medical words used about goods|una auténtica epidemia de arañazos⟧ y no debe expedirse.

Pedidos afectados: §pr_order§, §pr_order#2§. Contacto de calidad: §pr_rolebox§`)

	prOne("spare_parts_catalogue", "manufacturing", "public", "it", 12, prWide, `# Catalogo ricambi ‹2025|2026›

| Codice | Descrizione | EAN | Prezzo |
«4-10
| §pr_partno§ | ‹Guarnizione|Cuscinetto|Cinghia|Ugello› | §ean§ | §money§ |
»

I ricambi si ordinano presso il magazzino di §pr_shopaddr§ oppure al numero §pr_hotline§.`)

	prPlain("plc_export", "manufacturing", "internal", "xml", 12, "de en-GB", `<?xml version="1.0" encoding="UTF-8"?>
<Station id="‹ST10|ST22|ST41›" firmware="§build§" serial="§pr_serial§">
«5-14
  <Tag name="‹Temp|Druck|Speed|Count›_‹01|02|07›" address="DB‹10|12|40›.‹0|2|4›" uid="§uuid§" />
»
  <Manual href="https://docs.example.com/station" checksum="§pr_hash§" />
</Station>`)

	prOne("price_list", "retail", "public", "de", 13, prWide, `# Preisliste gültig ab §date§

| Artikel | Art.-Nr. | Preis |
«4-9
| §prodperson§ | §sku§ | §pr_listprice§ |
»

Alle Preise inklusive Mehrwertsteuer. Unsere Filiale: §pr_shopaddr§, Telefon §pr_hotline§, E-Mail §rolemail§.`)

	prOne("shop_leaflet", "retail", "public", "en-GB", 12, prWide, `# ‹Spring|Harvest|Winter› offers at §org§

- The §prodperson§, was §money§, now §money§.
- The §prodperson#2§ in ‹oak|walnut|white›, order code §sku§.

Find us at §pr_shopaddr§, next to the old §pr_placename§ Road car park. Call §pr_hotline§.

Offers end §date§. Not in conjunction with any other discount.`)

	prOne("returns_policy", "retail", "public", "en-US", 12, prWide, `# Returns and refunds

Bring the item and your receipt to any store within ‹14|30|60› days. Online orders (numbers look like §pr_order§) are refunded to the card used, shown on your receipt as §pr_masked§.

We never ask for your ⟦~credential.password~the word password in general advice|password by phone or e-mail⟧.

Write to §pr_rolebox§ or call §pr_hotline§.`)

	prOne("till_reconciliation", "retail", "internal", "en-GB", 13, prSheet, `# Till reconciliation, store ‹014|022|107›

| Till | Z-read | Cash | Card | Variance |
«3-6
| ‹1|2|3|4› | §num§ | §money§ | §money§ | ‹0.00|-0.20|1.50› |
»

Acquirer batch §pr_order§. Terminal serial §pr_serial§, software §ver§.`)

	prGridSpec(prTab{ID: "product_feed", Dept: "retail", Tier: "public", Lang: "en-US de sv pt", Formats: prGrid, N: 15, Bare: true, Cols: []string{
		"title=prodperson", "sku=sku", "gtin=pr_gtin", "price=amt:5-900", "stock=n:0-60", "image_hash=githash", "guid=uuid"}})

	prOne("store_locator", "retail", "public", "pl", 11, prNotes, `# Nasze sklepy

«3-7
- Sklep ‹Centrum|Rynek|Dworzec›: §pr_shopaddr§, tel. §pr_hotline§
»

Godziny otwarcia: pon.–sob. 9–20. Pytania prosimy kierować na adres §rolemail§.`)
}
