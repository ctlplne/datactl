package detect

// Vocabulary for statements that attribute a sensitive characteristic to a
// person. A term alone is not enough (a conference may welcome "every
// nationality"); attrs.go requires a person in the same sentence.
//
// Terms are the ordinary words in English, German, French, Spanish, Italian,
// Portuguese, Dutch, Swedish, Polish, Japanese, Chinese and Hindi.
var attrTermDefs = []termDef{
	{"attr.transaction", "debit of|charge of|disputed charge|charge on|charged|declined for|refund|transaction|erstattung|erstatung|gutschrift|abbuchung|remboursement|débit de|cargo de|devolución|reembolso|addebito di|rimborso|estorno|cobrança|terugbetaling|afschrijving|återbetalning|transakcj|kwotę|obciążenie|引き落とし|扣款|退款|wire transfer|transfer of|bank transfer|wire of|payment of|direct debit|account holder|account ending|ending in|reference|" +
		"überweisung|zahlung von|lastschrift|kontoinhaber|konto endet|konto mit endung|endend auf|kenmerk|referenz|" +
		"virement|prélèvement|paiement de|titulaire du compte|compte se terminant|compte finissant|référence|" +
		"transferencia|pago de|domiciliación|titular de la cuenta|cuenta terminada|cuenta que termina|referencia|" +
		"bonifico|addebito|pagamento di|intestatario|conto che termina|conto con finale|riferimento|" +
		"transferência|pagamento de|débito direto|titular da conta|conta terminada|conta que termina|referência|" +
		"overboeking|betaling van|automatische incasso|rekeninghouder|rekening eindigend|referentie|" +
		"överföring|betalning|kontoinnehavare|przelew|płatność|właściciel rachunku|rachunek kończący|" +
		"送金|振込|支払い|名義|口座|末尾|参照番号|转账|汇款|付款|账户持有人|账户|尾号|参考号|हस्तांतरण|भुगतान|खाताधारक|खाते|संदर्भ"},
	{"attr.religion", "devout|practising catholic|practicing catholic|catholic|protestant|muslim|islam|ramadan|jewish|judaism|sabbath|shabbat|hindu|buddhist|sikh|atheist|orthodox christian|church member|" +
		"gläubige|katholisch|katholik|evangelisch|muslim|muslimin|islamisch|ramadan|jüdisch|jude|jüdin|hinduistisch|buddhistisch|sikh|atheist|konfession|" +
		"pratiquant|catholique|protestant|musulman|musulmane|ramadan|juif|juive|hindou|bouddhiste|sikh|athée|fervent|croyant|" +
		"practicante|católico|católica|protestante|musulmán|musulmana|ramadán|judío|judía|hindú|budista|sij|ateo|devoto|devota|" +
		"praticante|cattolico|cattolica|protestante|musulmano|musulmana|ramadan|ebreo|ebrea|indù|buddista|sikh|ateo|devoto|" +
		"praticante|católico|católica|protestante|muçulmano|muçulmana|ramadã|judeu|judia|hindu|budista|sikh|ateu|devoto|devota|" +
		"praktiserend|katholiek|katholieke|protestant|moslim|moslima|ramadan|joods|joodse|hindoe|boeddhist|sikh|atheïst|gelovig|" +
		"troende|katolik|protestant|muslim|ramadan|judisk|hindu|buddhist|ateist|" +
		"wierzący|katolik|katoliczka|protestant|muzułmanin|muzułmanka|ramadan|żyd|żydówka|hinduista|buddysta|ateista|" +
		"カトリック|プロテスタント|イスラム|ムスリム|ラマダン|ユダヤ|ヒンドゥー|仏教|シク|無神論|信者|信仰|敬虔|" +
		"天主教|基督教|新教|穆斯林|伊斯兰|斋月|犹太|印度教|佛教|锡克|无神论|信徒|虔诚|信仰|" +
		"कैथोलिक|ईसाई|प्रोटेस्टेंट|मुसलमान|मुस्लिम|इस्लाम|रमज़ान|रमजान|यहूदी|हिंदू|बौद्ध|सिख|नास्तिक|धार्मिक|श्रद्धालु|आस्थावान"},
	{"attr.nationality", "nationality|citizen of|citizenship|ethnic origin|ethnicity|ethnic background|descent|" +
		"staatsangehörigkeit|staatsbürger|staatsbürgerschaft|ethnische herkunft|herkunft|abstammung|" +
		"nationalité|citoyen|citoyenne|origine ethnique|ethnie|d'origine|" +
		"nacionalidad|ciudadano|ciudadana|origen étnico|etnia|ascendencia|" +
		"nazionalità|cittadino|cittadina|origine etnica|etnia|discendenza|" +
		"nacionalidade|cidadão|cidadã|origem étnica|etnia|ascendência|" +
		"nationaliteit|burger van|etnische afkomst|etniciteit|afkomst|" +
		"medborgarskap|nationalitet|etniskt ursprung|etnicitet|" +
		"narodowości|obywatel|obywatelka|pochodzenia etnicznego|pochodzenie etniczne|etnicznego|" +
		"国籍|民族|出自|系の|人です|市民|" +
		"国籍|民族|族裔|籍贯|血统|公民|" +
		"राष्ट्रीयता|नागरिक|जातीय|नस्ल|मूल के"},
	{"attr.political", "socialist|conservatives|liberal democrat|labour party|green party|card-carrying|political affiliation|active member|actief lid|aktives mitglied|aktiver anhänger|membre actif|miembro activo|membro attivo|membro ativo|aktiv medlem|aktywny członek|local council|city council|municipal election|gemeenteraad|gemeinderat|stadtrat|kommunalwahl|conseil municipal|élections municipales|ayuntamiento|elecciones municipales|consiglio comunale|elezioni comunali|câmara municipal|eleições municipais|kommunfullmäktige|rada miasta|rada gminy|市議会|市议会|市議選|नगर परिषद|pvda|vvd|cda|d66|groenlinks|spd|cdu|csu|fdp|afd|psoe|labour|tory|torie|republikaner|demokrat|member of the labour party|member of the conservative party|party member|party membership|stood for|candidate for|campaign|volunteers for|voted for|political party|labour party|conservative party|democratic party|republican party|green party|liberal democrats|socialist party|" +
		"parteimitglied|mitglied der|partei|kandidiert|kandidierte|wahlkampf|wählt|gewählt|spd|cdu|csu|fdp|afd|grünen|linke|" +
		"membre du parti|parti socialiste|parti|candidat|campagne|élections|vote pour|militant|" +
		"miembro del partido|partido|candidato|candidata|campaña|elecciones|vota por|militante|" +
		"membro del partito|partito|candidato|candidata|campagna|elezioni|vota per|militante|" +
		"membro do partido|partido|candidato|candidata|campanha|eleições|vota em|militante|" +
		"lid van de partij|partij|kandidaat|campagne|verkiezingen|stemt op|" +
		"medlem i partiet|parti|kandidat|kampanj|val|" +
		"członek partii|partia|kandydował|kandydatka|kampania|wybory|" +
		"党員|政党|民進党|自民党|立候補|選挙|キャンペーン|支持|" +
		"党员|政党|民进党|国民党|共产党|竞选|候选人|选举|支持|" +
		"पार्टी|सदस्य|चुनाव|उम्मीदवार|प्रचार|समर्थन|दल"},
	{"attr.orientation", "gay|lesbian|bisexual|homosexual|transgender|trans woman|trans man|queer|his husband|her wife|his boyfriend|her girlfriend|same-sex partner|sexual orientation|coming out|came out|" +
		"schwul|lesbisch|bisexuell|homosexuell|transgender|ehemann|ehefrau|lebensgefährte|sexuelle orientierung|geoutet|" +
		"gay|homosexuel|lesbienne|bisexuel|bisexuelle|transgenre|son mari|sa femme|compagnon|orientation sexuelle|" +
		"gay|homosexual|lesbiana|bisexual|transgénero|su marido|su esposa|su pareja|orientación sexual|" +
		"gay|omosessuale|lesbica|bisessuale|transgender|suo marito|sua moglie|orientamento sessuale|" +
		"gay|homossexual|lésbica|bissexual|transgénero|seu marido|sua esposa|orientação sexual|" +
		"homoseksueel|lesbisch|biseksueel|transgender|zijn man|haar vrouw|seksuele geaardheid|" +
		"homosexuell|lesbisk|bisexuell|sexuell läggning|" +
		"gej|lesbijka|biseksualny|transpłciowy|jego mąż|jej żona|orientacja seksualna|" +
		"ゲイ|レズビアン|バイセクシュアル|同性愛|同性|夫を|妻を|性的指向|" +
		"同性恋|男同性恋|女同性恋|双性恋|跨性别|她的妻子|他的丈夫|性取向|" +
		"समलैंगिक|लेस्बियन|उभयलिंगी|ट्रांसजेंडर|पति|पत्नी|यौन अभिविन्यास"},
	{"attr.health", "diagnosed with|diagnosis|chemotherapy|radiotherapy|dialysis|cancer|tumor|tumour|diabetes|insulin|metformin|hypertension|depression|anxiety disorder|bipolar|schizophrenia|epilepsy|asthma|hiv|aids|hepatitis|multiple sclerosis|dementia|sick leave|medication|therapy|surgery|pregnant|" +
		"diagnostiziert|diagnose|chemotherapie|strahlentherapie|dialyse|krebs|tumor|diabetes|insulin|metformin|bluthochdruck|depression|angststörung|bipolar|schizophrenie|epilepsie|asthma|hiv|hepatitis|multiple sklerose|demenz|krankschreibung|krankgeschrieben|medikament|therapie|operation|schwanger|" +
		"diagnostiqué|diagnostic|chimiothérapie|radiothérapie|dialyse|cancer|tumeur|diabète|insuline|metformine|hypertension|dépression|trouble anxieux|bipolaire|schizophrénie|épilepsie|asthme|vih|sida|hépatite|sclérose en plaques|démence|arrêt maladie|médicament|thérapie|chirurgie|enceinte|" +
		"diagnosticado|diagnóstico|quimioterapia|radioterapia|diálisis|cáncer|tumor|diabetes|insulina|metformina|hipertensión|depresión|trastorno de ansiedad|bipolar|esquizofrenia|epilepsia|asma|vih|sida|hepatitis|esclerosis múltiple|demencia|baja médica|medicamento|terapia|cirugía|embarazada|" +
		"diagnosticato|diagnosi|chemioterapia|radioterapia|dialisi|cancro|tumore|diabete|insulina|metformina|ipertensione|depressione|disturbo d'ansia|bipolare|schizofrenia|epilessia|asma|hiv|aids|epatite|sclerosi multipla|demenza|malattia|farmaco|terapia|chirurgia|incinta|" +
		"diagnosticado|diagnóstico|quimioterapia|radioterapia|diálise|câncer|cancro|tumor|diabetes|insulina|metformina|hipertensão|depressão|transtorno de ansiedade|bipolar|esquizofrenia|epilepsia|asma|hiv|aids|hepatite|esclerose múltipla|demência|atestado médico|medicamento|terapia|cirurgia|grávida|" +
		"gediagnosticeerd|diagnose|chemotherapie|bestraling|dialyse|kanker|tumor|diabetes|insuline|metformine|hoge bloeddruk|depressie|angststoornis|bipolair|schizofrenie|epilepsie|astma|hiv|hepatitis|multiple sclerose|dementie|ziekteverlof|medicijn|therapie|operatie|zwanger|" +
		"diagnostiserad|cancer|diabetes|insulin|depression|epilepsi|sjukskriven|" +
		"zdiagnozowano|rozpoznanie|chemioterapia|radioterapia|dializa|rak|nowotwór|cukrzyca|insulina|metformina|nadciśnienie|depresja|zaburzenia lękowe|schizofrenia|padaczka|astma|hiv|zapalenie wątroby|stwardnienie rozsiane|demencja|zwolnienie lekarskie|lek|terapia|operacja|w ciąży|" +
		"診断|化学療法|放射線療法|透析|がん|癌|腫瘍|糖尿病|インスリン|メトホルミン|高血圧|うつ病|不安障害|双極性|統合失調症|てんかん|喘息|エイチアイブイ|肝炎|多発性硬化症|認知症|病気休暇|薬|治療|手術|妊娠|" +
		"诊断|化疗|放疗|透析|癌|肿瘤|糖尿病|胰岛素|二甲双胍|高血压|抑郁症|焦虑症|双相|精神分裂症|癫痫|哮喘|艾滋病|肝炎|多发性硬化|痴呆|病假|药物|治疗|手术|怀孕|" +
		"निदान|कीमोथेरेपी|रेडियोथेरेपी|डायलिसिस|कैंसर|ट्यूमर|मधुमेह|इंसुलिन|मेटफॉर्मिन|उच्च रक्तचाप|अवसाद|चिंता विकार|द्विध्रुवी|सिज़ोफ्रेनिया|मिर्गी|दमा|एचआईवी|हेपेटाइटिस|मल्टीपल स्क्लेरोसिस|मनोभ्रंश|बीमारी की छुट्टी|दवा|इलाज|सर्जरी|गर्भवती"},
	{"attr.performance", "meets expectations|exceeds expectations|below expectations|rating for the year|review outcome|performance review|performance improvement plan|written warning|disciplinary|needs improvement|below expectations|rating of|annual review|probation|dismissed|terminated|lateness|" +
		"leistungsbeurteilung|leistungsverbesserungsplan|abmahnung|disziplinar|verbesserungsbedarf|jahresgespräch|probezeit|gekündigt|entlassen|verspätung|" +
		"évaluation de la performance|plan d'amélioration|avertissement|disciplinaire|à améliorer|entretien annuel|période d'essai|licencié|retards|" +
		"evaluación del desempeño|plan de mejora|amonestación|disciplinario|necesita mejorar|evaluación anual|período de prueba|despedido|retrasos|" +
		"valutazione della performance|piano di miglioramento|ammonizione|disciplinare|da migliorare|revisione annuale|periodo di prova|licenziato|ritardi|" +
		"avaliação de desempenho|plano de melhoria|advertência|disciplinar|a melhorar|avaliação anual|período de experiência|demitido|atrasos|" +
		"beoordelingsgesprek|verbeterplan|waarschuwing|disciplinair|verbetering nodig|jaarlijkse evaluatie|proeftijd|ontslagen|te laat komen|" +
		"utvecklingssamtal|varning|prestationsplan|" +
		"ocena okresowa|plan poprawy|ostrzeżenie|dyscyplinarn|wymaga poprawy|okres próbny|zwolniony|spóźnienia|" +
		"人事評価|業績改善計画|書面による警告|懲戒|要改善|年次評価|試用期間|解雇|遅刻|" +
		"绩效考核|绩效改进计划|书面警告|纪律|需要改进|年度考核|试用期|解雇|迟到|" +
		"प्रदर्शन समीक्षा|सुधार योजना|लिखित चेतावनी|अनुशासनात्मक|सुधार की जरूरत|वार्षिक समीक्षा|परिवीक्षा|बर्खास्त|देरी"},
	{"attr.biometric", "template di impronta|template d'empreinte|template de huella|template de impressão digital|voiceprint|fingerprint template|fingerprint|voiceprint|face template|facial template|iris template|retina|palm template|biometric template|" +
		"fingerabdruck|stimmabdruck|gesichtstemplate|iristemplate|biometrisch|" +
		"gabarit d'empreinte|empreinte digitale|empreinte vocale|gabarit facial|gabarit d'iris|biométrique|" +
		"plantilla de huella|huella dactilar|huella de voz|plantilla facial|plantilla de iris|biométric|" +
		"modello di impronta|impronta digitale|impronta vocale|modello facciale|modello dell'iride|biometric|" +
		"modelo de impressão digital|impressão digital|impressão de voz|modelo facial|modelo de íris|biométric|" +
		"vingerafdruksjabloon|vingerafdruk|stemafdruk|gezichtssjabloon|irissjabloon|biometrisch|" +
		"fingeravtryck|röstavtryck|" +
		"szablon odcisku palca|odcisk palca|odcisk głosu|szablon twarzy|" +
		"指紋テンプレート|指紋|声紋|顔テンプレート|虹彩|生体|" +
		"指纹模板|指纹|声纹|人脸模板|虹膜|生物特征|" +
		"फिंगरप्रिंट टेम्पलेट|फ़िंगरप्रिंट टेम्पलेट|फ़िंगरप्रिंट|फिंगरप्रिंट|वॉयसप्रिंट|वॉयसप्रिंट|चेहरा टेम्पलेट|आइरिस|बायोमेट्रिक"},
}

// personTerms are pronouns and role nouns that make a sentence about a person.
var personTermDef = termDef{"attr.person", "he|she|his|her|him|employee|patient|applicant|colleague|staff member|candidate|" +
	"claimant|the insured|my mum|my mom|my dad|my mother|my father|my son|my daughter|my wife|my husband|my partner|pupil|student|tenant|customer|client|resident|" +
	"asegurado|asegurada|usuario|usuaria|cliente|alumno|alumna|assuré|assurée|élève|patiente|versicherte|versicherten|schüler|schülerin|kunde|kundin|verletzte person|" +
	"medarbetaren|deltagare|deltagaren|eleven|leerling|klant|deelnemer|verzekerde|assicurato|assicurata|alunno|utente|segurado|uczeń|uczennica|klient|" +
	"er|sie|ihm|ihr|mitarbeiter|mitarbeiterin|patient|patientin|bewerber|bewerberin|kollege|kollegin|" +
	"il|elle|lui|employé|employée|patient|patiente|candidat|candidate|collègue|" +
	"él|ella|empleado|empleada|paciente|candidato|candidata|colega|" +
	"lui|lei|dipendente|paziente|candidato|candidata|collega|" +
	"ele|ela|funcionário|funcionária|paciente|candidato|candidata|colega|" +
	"hij|zij|werknemer|medewerker|patiënt|patiënte|sollicitant|collega|" +
	"han|hon|anställd|patient|kollega|" +
	"on|ona|pracownik|pracownica|pacjent|pacjentka|kandydat|kandydatka|kolega|" +
	"彼|彼女|社員|従業員|患者|応募者|同僚|さんは|さんが|さん|氏は|" +
	"他|她|员工|患者|病人|申请人|同事|" +
	"वह|वे|कर्मचारी|मरीज़|मरीज|आवेदक|सहकर्मी"}
