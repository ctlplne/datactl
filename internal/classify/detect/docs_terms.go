package detect

// docExtraDefs holds per-language confidentiality markings. The vocabulary of
// the document genres (contracts, deals, forecasts and so on) lives in
// genre_terms.go.
var docExtraDefs = []termDef{
	{"conf.marking", "سري للغاية|سري|سرية|للاستخدام الداخلي فقط|خاص وسري|ممنوع التوزيع|confidentiel - usage interne uniquement|usage interne uniquement|confidencial - solo uso interno|solo uso interno|vertrouwelijk - alleen intern gebruik|alleen intern gebruik|vertraulich - nur für den internen gebrauch|nur für den internen gebrauch|riservato - solo uso interno|confidencial - apenas uso interno|apenas uso interno|konfidentiellt - endast intern användning|endast intern användning|poufne - tylko do użytku wewnętrznego|tylko do użytku wewnętrznego|社外秘|社内限り|社内専用|机密 - 仅限内部使用|仅限内部使用|内部资料|गोपनीय - केवल आंतरिक उपयोग|केवल आंतरिक उपयोग|नियंत्रित"},
	{"conf.level", "internal|internal use|restricted|confidential|secret|sensitive|company confidential|intern|vertraulich|geheim|streng vertraulich|interne|restreint|confidentiel|interno|interna|restringido|confidencial|riservato|riservata|restrito|vertrouwelijk|begränsad|konfidentiell|wewnętrzne|poufne|ograniczone|社外秘|社内限定|内部|机密|आंतरिक|गोपनीय|داخلي|سري"},
}

// negNumericExtra extends the "neg.numeric" set: words that name an order,
// parcel, serial, asset, case or reference number in each language, so that a
// number next to them is not mistaken for a personal identifier.
var negNumericExtra = termDef{"neg.numeric", "reference|référence|referencia|riferimento|referência|referentie|referens|odniesienie|参照|参考|参考号|संदर्भ|" +
	"serial|seriennummer|numéro de série|número de serie|numero di serie|número de série|serienummer|numer seryjny|シリアル|序列号|सीरियल|" +
	"parcel|package|shipment|paketnummer|sendungsnummer|numéro de colis|numéro de suivi|número de paquete|número de seguimiento|numero pacco|numero di tracciamento|número da encomenda|número de rastreio|pakketnummer|trackingnummer|numer przesyłki|荷物|追跡番号|包裹|快递单号|पार्सल|ट्रैकिंग|" +
	"asset|asset number|inventarnummer|anlagennummer|numéro d'inventaire|número de activo|numero di inventario|número do ativo|inventarisnummer|numer inwentarzowy|資産番号|资产编号|संपत्ति|matricola bene|" +
	"case number|ticket|fallnummer|numéro de dossier client|número de caso|numero di caso|número do caso|zaaknummer|numer sprawy|ケース番号|案件编号|केस नंबर|" +
	"order|bestellnummer|numéro de commande|número de pedido|numero d'ordine|numero ordine|número do pedido|bestelnummer|ordernummer|numer zamówienia|注文番号|注文|订单号|订单|ऑर्डर नंबर|आदेश|pedido|ordine|commande|bestellung|" +
	"article|item number|part number|artikelnummer|numéro d'article|número de artículo|numero articolo|número do artigo|numer artykułu|品番|货号|आइटम|numéro de pièce|número da peça|referencia de artículo|référence article|" +
	"invoice number|rechnungsnummer|numéro de facture|número de factura|numero di fattura|número da fatura|factuurnummer|numer faktury|請求書番号|发票号|चालान|" +
	"build|version|compilación|compilazione|compilação|ビルド|构建|बिल्ड|versie|versión|versão|" +
	"license plate|kennzeichen|plaque d'immatriculation|matrícula|targa|placa|kenteken|rejestracja|ナンバープレート|车牌|नंबर प्लेट|" +
	"zip code|postal code|postleitzahl|code postal|código postal|codice postale|código-postal|postcode|kod pocztowy|郵便番号|邮政编码|पिन कोड"}

// negGeoTerms mark coordinates of a facility (warehouse, depot, office) rather
// than of a person or device.
var negGeoTerm = termDef{"neg.geo", "warehouse|depot|distribution centre|distribution center|office|branch|store|factory|plant|headquarters|data centre|data center|site coordinates|" +
	"lager|lagerhaus|büro|filiale|werk|zentrale|standort des lagers|entrepôt|dépôt|bureau|succursale|usine|siège|almacén|depósito|oficina|sucursal|fábrica|sede|magazzino|deposito|ufficio|filiale|stabilimento|armazém|depósito|escritório|filial|fábrica|magazijn|depot|kantoor|filiaal|fabriek|lager|kontor|filial|fabrik|magazyn|biuro|oddział|fabryka|" +
	"倉庫|営業所|支店|工場|オフィス|仓库|办公室|分公司|工厂|总部|गोदाम|कार्यालय|शाखा|कारखाना"}

// negPremisesTerm marks the address and the telephone of a business place:
// where to find an office, its switchboard, its opening hours. Such details are
// published on purpose and belong to the company, not to a person.
var negPremisesTerm = termDef{"neg.premises", "visiting address|visitor address|visitors address|office address|head office|headquarters|registered office|our office|main office|switchboard|opening hours|how to find us|find us|directions to|getting here|where to find us|" +
	"besuchsadresse|besucheradresse|hauptsitz|firmensitz|zentrale|anfahrt|so finden sie uns|öffnungszeiten|empfang|geschäftsstelle|" +
	"adresse de visite|siège social|standard téléphonique|standard|accueil|horaires d'ouverture|comment nous trouver|nous trouver|" +
	"dirección de visita|sede central|oficina principal|centralita|recepción|horario de apertura|cómo llegar|como llegar|dónde estamos|" +
	"indirizzo di visita|sede centrale|sede legale|centralino|orari di apertura|come raggiungerci|dove siamo|" +
	"endereço de visita|central telefónica|central telefônica|recepção|horário de funcionamento|onde estamos|" +
	"bezoekadres|hoofdkantoor|centrale|receptie|openingstijden|routebeschrijving|waar vindt u ons|" +
	"besöksadress|huvudkontor|växel|telefonväxel|öppettider|hitta hit|hitta till oss|" +
	"adres odwiedzin|siedziba|centrala|recepcja|godziny otwarcia|dojazd|jak do nas trafić|" +
	"訪問先|来訪|本社所在地|本社|代表電話|受付|営業時間|アクセス|" +
	"来访地址|公司地址|办公地址|总机|前台|营业时间|交通指南|如何到达|" +
	"कार्यालय का पता|मुख्यालय|स्वागत कक्ष|खुलने का समय|हमसे मिलें|" +
	"عنوان الزيارة|المقر الرئيسي|مكتب الاستقبال|ساعات العمل|كيفية الوصول"}

// healthLabelTerm lists the headings under which a clinical document states why
// the person was seen: the diagnosis, the reason for referral, the assessment.
// They also head business reports, so they count only in a document that is
// clinical by its other words.
var healthLabelTerm = termDef{"health.label", "reason for admission|reason for referral|reason for visit|presenting complaint|chief complaint|assessment|impression|" +
	"motivo|motivo de consulta|motivo da consulta|motivo de internação|motivo del ricovero|motif|motif de consultation|conclusion|valutazione|" +
	"beurteilung|aufnahmegrund|überweisungsgrund|befund|reden van verwijzing|beoordeling|bedömning|orsak|remissorsak|powód skierowania|wniosek|rozpoznanie|" +
	"主訴|所見|诊断结论|主诉|शिकायत|سبب الزيارة"}
