package detect

// Per-language additions to the document-level term groups in document.go
// (English, German, French, Spanish, Italian, Portuguese, Dutch, Swedish,
// Polish, Japanese, Chinese and Hindi). A group counts distinct terms, so the
// lists hold the separate parts of the typical phrase (the title of the
// agreement, the parties' roles, the schedule, the payment term) rather than
// one long string.
var docExtraDefs = []termDef{
	{"doc.contract.strong", "services agreement|service agreement|made between|entered into between|the supplier|the customer|the client|schedule 1|pays each invoice|within thirty days|delivers the services|" +
		"dienstleistungsvertrag|werkvertrag|wird zwischen|geschlossen|der auftragnehmer|der auftraggeber|anlage 1|jede rechnung|innerhalb von dreißig tagen|erbringt die leistungen|" +
		"contrat de prestation de services|contrat de services|est conclu entre|le prestataire|le client|annexe 1|chaque facture|sous trente jours|fournit les services|" +
		"contrato de servicios|contrato de prestación de servicios|se celebra entre|el proveedor|el cliente|anexo 1|cada factura|en treinta días|presta los servicios|" +
		"contratto di servizi|contratto di prestazione di servizi|è stipulato tra|il fornitore|il cliente|allegato 1|ogni fattura|entro trenta giorni|fornisce i servizi|" +
		"contrato de prestação de serviços|contrato de serviços|é celebrado entre|o fornecedor|o cliente|anexo 1|cada fatura|em trinta dias|presta os serviços|" +
		"dienstverleningsovereenkomst|overeenkomst voor diensten|wordt gesloten tussen|de leverancier|de opdrachtgever|de klant|bijlage 1|elke factuur|binnen dertig dagen|levert de diensten|" +
		"tjänsteavtal|ingås mellan|leverantören|kunden|bilaga 1|varje faktura|inom trettio dagar|" +
		"umowa o świadczenie usług|zawarta pomiędzy|dostawca|klient|załącznik 1|każdą fakturę|w ciągu trzydziestu dni|" +
		"業務委託契約|サービス契約|の間で締結|受託者|委託者|別紙1|各請求書|30日以内|" +
		"服务合同|本合同由|订立|供应商|客户|附表1|每张发票|三十日内|" +
		"सेवा अनुबंध|के बीच किया गया|आपूर्तिकर्ता|ग्राहक|अनुसूची 1|प्रत्येक चालान|तीस दिनों"},
	{"doc.priv.strong", "privileged and confidential|attorney-client communication|counsel advises|recommends settlement|before discovery|" +
		"privilegiert und vertraulich|privilegiert|vertraulich|anwalt-mandant|mandantenkommunikation|rechtsberater|der anwalt rät|anwalt rät|vergleich|" +
		"privilégié et confidentiel|privilégié|confidentiel|communication avocat-client|avocat-client|l'avocat conseille|conseil juridique|transaction avant|" +
		"privilegiado y confidencial|privilegiado|confidencial|comunicación abogado-cliente|abogado-cliente|el abogado aconseja|asesoría legal|acuerdo extrajudicial|" +
		"privilegiato e riservato|privilegiato|riservato|comunicazione avvocato-cliente|avvocato-cliente|l'avvocato consiglia|consulenza legale|transazione|" +
		"privilegiado e confidencial|privilegiado|confidencial|comunicação advogado-cliente|advogado-cliente|o advogado aconselha|aconselhamento jurídico|acordo antes|" +
		"bevoorrecht en vertrouwelijk|bevoorrecht|vertrouwelijk|advocaat-cliënt|advocaat adviseert|juridisch advies|schikking|" +
		"privilegierad|advokat-klient|juridisk rådgivning|" +
		"uprzywilejowane|poufne|adwokat-klient|radca prawny|ugoda|" +
		"秘匿特権|機密|弁護士と依頼者|弁護士は|和解|証拠開示|" +
		"保密特权|机密|律师与客户|律师建议|和解|证据开示|" +
		"गोपनीय|विशेषाधिकार|वकील-मुवक्किल|वकील का मत|समझौता|सुनवाई से पहले"},
	{"doc.fin.strong", "unreleased|unpublished|ahead of the earnings release|above guidance|is forecast at|forecast at|earnings release|" +
		"unveröffentlicht|vor der ergebnisveröffentlichung|ergebnisveröffentlichung|prognostiziert|über der prognose|" +
		"non publié|avant la publication des résultats|publication des résultats|est estimé à|au-dessus des prévisions|" +
		"no publicado|antes de la publicación de resultados|publicación de resultados|está estimado en|está estimada en|por encima de la previsión|por encima de las previsiones|" +
		"non pubblicato|prima della pubblicazione dei risultati|pubblicazione dei risultati|è stimato|è stimata|sopra le previsioni|" +
		"não publicado|antes da divulgação dos resultados|antes da divulgação de resultados|divulgação de resultados|divulgação dos resultados|estimado em|estimada em|acima da projeção|acima das previsões|" +
		"niet gepubliceerd|vóór de publicatie van de resultaten|publicatie van de resultaten|wordt geraamd|boven de prognose|" +
		"opublicerat|före resultatrapporten|prognos|" +
		"nieopublikowane|przed publikacją wyników|publikacją wyników|prognozowane|powyżej prognozy|" +
		"未公表|決算発表前|予想|ガイダンスを|上回る|" +
		"未公开|未公布|财报发布前|尚未发布财报|预计|高于指引|比指引高|" +
		"अप्रकाशित|परिणाम जारी होने से पहले|अनुमानित|मार्गदर्शन से"},
	{"doc.fin.weak", "revenue|fourth quarter|million|quarter|umsatz|quartal|millionen|chiffre d'affaires|trimestre|millions|ingresos|trimestre|millones|fatturato|trimestre|milioni|receita|trimestre|milhões|omzet|kwartaal|miljoen|omsättning|kvartal|miljoner|przychody|kwartał|milionów|売上|四半期|百万|营收|收入|季度|百万|राजस्व|तिमाही|करोड़|प्रतिशत|percent|prozent|pour cent|por ciento|per cento|por cento|procent"},
	{"doc.ma.strong", "acquisition of|board will approve|announce it on|before the market opens|" +
		"übernahme von|aufsichtsrat genehmigt|gibt sie am|vor börsenbeginn|übernahme|" +
		"rachat de|le conseil approuvera|l'annoncera|avant l'ouverture des marchés|rachat|" +
		"adquisición de|el consejo aprobará|la anunciará|antes de la apertura del mercado|adquisición|" +
		"acquisizione di|il consiglio approverà|la annuncerà|prima dell'apertura del mercato|acquisizione|" +
		"aquisição de|o conselho aprovará|a anunciará|antes da abertura do mercado|aquisição|" +
		"overname van|de raad keurt|kondigt|voor de opening van de markt|overname|" +
		"förvärv av|styrelsen godkänner|före börsöppning|förvärv|" +
		"przejęcie|rada zatwierdzi|ogłosi|przed otwarciem rynku|" +
		"買収|取締役会|発表|市場が開く前|" +
		"收购|董事会将批准|宣布|开市前|" +
		"अधिग्रहण|बोर्ड|घोषणा|बाजार खुलने से पहले"},
	{"doc.ma.weak", "प्रोजेक्ट|project|projekt|projet|proyecto|progetto|projeto|projekt|プロジェクト|项目|परियोजना|million|millionen|millions|millones|milioni|milhões|miljoen|miljoner|milionów|百万|百万|करोड़"},
	{"doc.res.strong", "investigação inédita|ainda não foi pedida|ainda não foi pedido|未発表の研究|特許はまだ出願していません|unpublished research|patent application|has not been filed|not yet filed|" +
		"unveröffentlichte forschung|patentanmeldung|noch nicht eingereicht|noch nicht angemeldet|" +
		"recherche inédite|demande de brevet|n'a pas encore été déposée|pas encore déposé|" +
		"investigación inédita|solicitud de patente|aún no está presentada|todavía no se ha presentado|" +
		"ricerca inedita|domanda di brevetto|non è ancora stata depositata|non ancora depositato|" +
		"pesquisa inédita|pedido de patente|ainda não foi depositado|ainda não foi apresentado|" +
		"niet gepubliceerd onderzoek|octrooiaanvraag|nog niet aangevraagd|nog niet ingediend|" +
		"opublicerad forskning|patentansökan|inte lämnats in|" +
		"niepublikowane badania|zgłoszenie patentowe|jeszcze nie zgłoszono|" +
		"未発表研究|特許出願|まだ出願されていません|未出願|" +
		"未发表研究|专利申请|尚未申请|专利尚未|" +
		"अप्रकाशित शोध|पेटेंट आवेदन|अभी दायर नहीं|पेटेंट अभी"},
	{"doc.res.weak", "alloy|titanium|niobium|fatigue life|legierung|titan|niob|ermüdungslebensdauer|alliage|titane|niobium|durée de vie en fatigue|aleación|titanio|niobio|vida a fatiga|lega|titanio|niobio|vita a fatica|liga|titânio|nióbio|vida à fadiga|legering|titanium|niobium|vermoeiingslevensduur|legering|titan|niob|utmattningslivslängd|stop|tytan|niob|trwałość zmęczeniowa|合金|チタン|ニオブ|疲労寿命|合金|钛|铌|疲劳寿命|मिश्र धातु|टाइटेनियम|नाइओबियम|थकान जीवन|percent|prozent|procent|pour cent|por ciento|por cento|per cento|プロセント|パーセント|百分之|%|प्रतिशत"},
	{"conf.marking", "confidentiel - usage interne uniquement|usage interne uniquement|confidencial - solo uso interno|solo uso interno|vertrouwelijk - alleen intern gebruik|alleen intern gebruik|vertraulich - nur für den internen gebrauch|nur für den internen gebrauch|riservato - solo uso interno|confidencial - apenas uso interno|apenas uso interno|konfidentiellt - endast intern användning|endast intern användning|poufne - tylko do użytku wewnętrznego|tylko do użytku wewnętrznego|社外秘|社内限り|社内専用|机密 - 仅限内部使用|仅限内部使用|内部资料|गोपनीय - केवल आंतरिक उपयोग|केवल आंतरिक उपयोग|नियंत्रित"},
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
