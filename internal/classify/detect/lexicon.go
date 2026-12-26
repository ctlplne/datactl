package detect

import (
	"slices"
	"strings"
)

// Lexicon: field-name and context-term lists per class.
//
// Field terms are written in normalised form (lower case, words joined by
// underscores). A leading "~" marks a weak term. Terms of seven or more ASCII
// characters, and terms with non-ASCII characters, match as substrings at a
// word start so that German or Japanese compounds are found; shorter terms
// must equal whole underscore-separated words, so "sin" matches "sin_number"
// but not "business". Context terms match in running text, case-insensitively,
// at word boundaries; a leading "~" allows the term to be the tail of a longer
// word, which is how German compounds such as "Steueridentifikationsnummer"
// are found.
//
// The lists are written for this project in English, German, French, Spanish,
// Italian, Portuguese, Dutch, Swedish, Polish, and Japanese, Chinese and Hindi
// (transliterated or native script). They are short on purpose: a term is here
// only if it is common in real schemas or documents. Licence: same as the
// repository; no third-party data.
type lex struct {
	class  string
	field  string
	negf   string
	ctx    string
	strict bool
}

var lexicon = withExtras(baseLexicon)

var baseLexicon = []lex{
	{class: "personal.name", strict: false,
		field: "^beneficiary|^payee|^holder|^cardholder|^account_holder|^owner|^requester|^applicant|^signatory|^recipient|^agent|^reporter|^assignee|^who|^employee|^member|^author|^student|^patient|^holder_name|^customer|^client|^kunde|^cliente|^klant|^kundenname|^customer_name|name|full_name|fullname|first_name|firstname|last_name|lastname|surname|given_name|family_name|forename|middle_name|customer_name|patient_name|employee_name|contact_name|person_name|legal_name|vorname|nachname|familienname|rufname|nom|prenom|nom_de_famille|nom_complet|nombre|apellido|apellidos|nombre_completo|nome|cognome|sobrenome|nome_completo|apelido|naam|voornaam|achternaam|familienaam|volledige_naam|namn|fornamn|efternamn|fullstandigt_namn|imie|nazwisko|imie_i_nazwisko|氏名|名前|姓名|姓|名|shimei|namae|myoji|नाम|पूरा_नाम|nam|~contact|~owner|~recipient|~beneficiary|~holder|~cardholder|~addressee|~applicant|~signatory",
		negf:  "site|place|location|venue|item|sku|title|project|repo|package|dataset|app|env|environment|company|product|file|host|table|column|schema|service|brand|city|country|street|bucket|project|app|domain|org|organization|organisation|team|group|role|device|model|category|type|vendor|supplier|region|state|server|database|index|label|tag|school|university|bank|firma|unternehmen|entreprise|empresa|azienda|bedrijf|foretag|firma|会社|公司",
		ctx:   "dear|sincerely|regards|signed by|patient name|name of the patient|employee name|full name|customer name|name|nom|nom complet|nome|nome completo|nombre|nombre completo|naam|volledige naam|vollständiger name|namn|imię i nazwisko|bill to|ship to|sold to|attn|attention|chat with|sehr geehrte|sehr geehrter|liebe|lieber|mit freundlichen grüßen|chère|cher|madame|monsieur|cordialement|estimado|estimada|atentamente|gentile|egregio|cordiali saluti|prezado|prezada|caro|cara|geachte|beste|met vriendelijke groet|bästa|hälsningar|szanowny|szanowna|z poważaniem|尊敬的|敬启|प्रिय|आदरणीय|名前|氏名|姓名|全名|नाम|पूरा नाम|आपका नाम|お名前|签名|署名|signature|signed|unterschrift|firma|mr.|mrs.|ms.|miss|dr.|prof.|herr|frau|mme|mlle|sr.|sra.|sig.|sig.ra|dhr.|mevr."},
	{class: "personal.email", field: "email|e_mail|email_address|emailaddress|mail|mail_address|e_mail_adresse|email_id|mail_id|correo|correo_electronico|courriel|adresse_mail|adresse_email|posta_elettronica|indirizzo_email|endereco_de_email|e_mailadres|epost|e_post|adres_email|メール|メールアドレス|邮箱|电子邮件|ईमेल|~contact",
		ctx: "email|e-mail|mail us|mailto|contact us at|reach me at|write to|courriel|correo|posta elettronica|e-mailadres|epost|メール|邮件|ईमेल"},
	{class: "personal.phone", strict: true,
		field: "phone|telephone|tel|mobile|cell|cellphone|fax|phone_number|mobile_number|contact_number|msisdn|handy|telefon|telefone|telefonnummer|handynummer|mobilnummer|rufnummer|telephone_number|numero_de_telephone|portable|telefono|celular|movil|cellulare|numero_di_telefono|telemovel|telefoon|numer_telefonu|komorka|電話|電話番号|携帯|携帯電話|手机|电话|फोन|मोबाइल|फ़ोन|~contact",
		negf:  "imei|serial|order|tracking|invoice|account|zip|postal|sku|ticket|version|build|count",
		ctx:   "phone|telephone|tel|tel.|mobile|cell|fax|whatsapp|call us|call me|contact number|anrufen|rufen sie|telefon|handy|appelez|appelle|téléphone|llame|llamar|teléfono|chiama|chiamare|telefono|ligue|ligar|telefone|bel ons|bel mij|ring oss|ring mig|zadzwoń|telefonu|電話|☎|📞|电话|拨打|फोन|कॉल"},
	{class: "personal.address", field: "address|street_address|home_address|billing_address|shipping_address|mailing_address|postal_address|residence|street|address_line|address_line1|address_line_1|address1|address2|addr|adresse|anschrift|strasse|straße|wohnort|lieferadresse|rechnungsadresse|rue|adresse_postale|direccion|domicilio|calle|indirizzo|via|residenza|endereco|morada|rua|adres|straat|woonadres|gata|adress|utdelningsadress|ulica|住所|所在地|地址|पता|~city|~town|~location",
		negf: "ip|mac|email|web|url|ethernet|wallet|contract|memory|bitcoin|server|host|gateway",
		ctx:  "address|adres|lives at|living at|residing at|resides at|shipping to|ship to|bill to|mail to|send to|adresse|wohnhaft|wohnt in|anschrift|domicile|demeurant|habite|dirección|vive en|indirizzo|residente|abita|endereço|mora em|woonachtig|bosatt|boende|zamieszkały|住所|〒|地址|पता"},
	{class: "personal.dob", strict: true,
		field: "dob|date_of_birth|birth_date|birthdate|birth_day|birthday|born|d_o_b|date_naissance|date_de_naissance|naissance|geburtsdatum|geburtstag|geboren|fecha_nacimiento|fecha_de_nacimiento|nacimiento|data_nascimento|data_de_nascimento|nascimento|data_di_nascita|nascita|geboortedatum|geboorte|fodelsedatum|fodelsedag|data_urodzenia|urodzenia|生年月日|誕生日|生日|出生日期|出生|जन्म_तिथि|जन्मतिथि|janm_tithi|janmatithi|birth",
		negf:  "order|invoice|created|updated|modified|expiry|expiration|due|start|end|ship|delivery|issue|valid",
		ctx:   "date of birth|dob|d.o.b|born on|born in|birthday|birth date|geboren am|geboren|geburtsdatum|né le|née le|date de naissance|nacido el|nacida el|fecha de nacimiento|nato il|nata il|data di nascita|nascido em|nascida em|data de nascimento|geboren op|geboortedatum|född|födelsedatum|ur.|data urodzenia|生年月日|生まれ|出生|जन्म|जन्मतिथि"},
	{class: "personal.age", strict: true, field: "age|alter|age_years|edad|eta|idade|leeftijd|alder|wiek|年齢|年龄|उम्र|~years_old", negf: "average|mean|median|account|file|session|cache|token|certificate|data|image|building|queue|message|page|cookie|device|software|ticket|order|invoice|backup|build|index|log|record|key|user_session",
		ctx: "years old|year old|aged|age:|alter:|jahre alt|âgé de|歳|岁|वर्ष"},
	{class: "personal.nationality", field: "nationality|citizenship|ethnicity|ethnic_origin|race|national_origin|country_of_citizenship|staatsangehorigkeit|staatsbuergerschaft|nationalite|nacionalidad|nazionalita|nacionalidade|nationaliteit|nationalitet|narodowosc|obywatelstwo|国籍|民族|राष्ट्रीयता",
		ctx: "passport country|country of nationality|medborgarskap|staatsburgerschap|nationality|citizen of|citizenship|ethnic origin|ethnicity|staatsangehörigkeit|nationalité|nacionalidad|nazionalità|nacionalidade|nationaliteit|nationalitet|narodowość|国籍|民族|राष्ट्रीयता"},
	{class: "personal.religion", field: "religion|religious_belief|faith|denomination|konfession|religionszugehorigkeit|religion_confession|religione|religiao|geloof|religionstillhorighet|wyznanie|宗教|धर्म",
		ctx: "relig.|religion|religious|faith|konfession|religion|religione|religião|geloof|wyznanie|宗教|धर्म"},
	{class: "personal.political", field: "party|political|political_opinion|political_party|party_affiliation|party_membership|political_affiliation|politische_meinung|parteizugehorigkeit|partei|parti_politique|partido_politico|partito|partij|politisk|partia|政党|राजनीतिक_दल",
		ctx: "stood as|candidate in|votes|supports the|party member|joined the|political opinion|political party|party affiliation|member of the party|voted for|parteimitglied|politische meinung|parti politique|partido político|partito politico|politieke partij|politiskt parti|partia polityczna|政党"},
	{class: "personal.orientation", field: "sexual_orientation|sex_life|orientation|gender_identity|sexuelle_orientierung|orientation_sexuelle|orientacion_sexual|orientamento_sessuale|orientacao_sexual|seksuele_geaardheid|sexuell_laggning|orientacja_seksualna|性的指向|性取向|यौन_रुझान",
		ctx: "sexual orientation|sexual preference|sex life|gay|lesbian|bisexual|heterosexual|homosexual|sexuelle orientierung|orientation sexuelle|orientación sexual|orientamento sessuale|orientação sexual|seksuele geaardheid|sexuell läggning|orientacja seksualna|性的指向|性取向"},
	{class: "personal.biometric", field: "fingerprint|faceprint|face_template|voiceprint|iris_template|retina_scan|biometric|biometric_template|face_id|facial_template|palm_template|biometrie|empreinte|huella|impronta|impressao_digital|vingerafdruk|fingeravtryck|odcisk_palca|指紋|顔認証|指纹|人脸|उंगली_का_निशान",
		ctx: "fingerprint template|face template|voiceprint|iris scan|biometric template|biometric data|facial recognition template|biometrische daten|données biométriques|datos biométricos|dati biometrici|dados biométricos|biometrische gegevens|biometriska uppgifter|dane biometryczne|生体情報|生物特征|बायोमेट्रिक"},
	{class: "personal.geolocation", strict: true, field: "latitude|longitude|lat|lng|lon|long|geo|geolocation|gps|coordinates|coords|location|position|breitengrad|laengengrad|latitud|longitud|latitudine|longitudine|breedtegraad|lengtegraad|szerokosc|dlugosc|緯度|経度|纬度|经度|अक्षांश|देशांतर|~last_known",
		negf: "ip|server|datacenter|office|warehouse|store|branch|airport|city|country",
		ctx:  "gps|coordinates|latitude|longitude|lat/long|located at|last seen at|geo:|koordinaten|coordonnées|coordenadas|coordinate|coördinaten|koordinater|współrzędne|緯度|经纬度"},
	{class: "personal.ip_address", strict: true, field: "ip|ip_address|ipaddress|client_ip|remote_addr|remote_ip|source_ip|src_ip|dst_ip|x_forwarded_for|ip_adresse|adresse_ip|direccion_ip|indirizzo_ip|endereco_ip|ip_adres|ip_adress|adres_ip|ipアドレス|ip地址|आईपी",
		negf: "server|gateway|dns|dhcp|router|netmask|subnet|broadcast|host|version|mask|lan|wan|vpn|proxy|nameserver|ntp|smtp|bind|listen",
		ctx:  "ip address|ip-address|client ip|source ip|logged from|connecting from|ip adresse|adresse ip|dirección ip|indirizzo ip|endereço ip|ip-adres|ip-adress|adres ip|ipアドレス|ip地址"},
	{class: "personal.device_id", strict: true, field: "device_id|deviceid|imei|imsi|meid|mac|mac_address|macaddress|idfa|gaid|aaid|advertising_id|ad_id|android_id|serial_number_device|udid|hardware_id|geraete_id|geraetekennung|identifiant_appareil|id_dispositivo|id_apparaat|enhets_id|id_urzadzenia|デバイスid|设备id|डिवाइस_आईडी",
		ctx: "imei|mac address|device id|advertising id|idfa|gaid|android id|udid|hardware address|gerätekennung|identifiant d'appareil|id de dispositivo|identificativo del dispositivo|デバイスid|设备"},
	{class: "personal.username", strict: true, field: "username|user_name|userid|login|login_name|user_login|screen_name|handle|nickname|nick|account_name|benutzername|benutzer|nutzername|anmeldename|nom_utilisateur|pseudo|usuario|nombre_de_usuario|utente|nome_utente|utilizador|nome_de_usuario|gebruikersnaam|anvandarnamn|nazwa_uzytkownika|ユーザー名|ユーザーid|用户名|उपयोगकर्ता_नाम",
		negf: "db|database|service|system|admin_role|root|smtp|ftp|proxy|bind|ldap|api|git|docker|registry|bucket|schema",
		ctx:  "username|user name|login name|screen name|logged in as|user:|benutzername|nom d'utilisateur|nombre de usuario|nome utente|nome de usuário|gebruikersnaam|användarnamn|nazwa użytkownika|ユーザー名|用户名"},

	{class: "personal.gov_id.us_ssn", strict: true, field: "ssn|social_security|social_security_number|ss_number|ss_no|soc_sec|socsec|ssn_number|social_security_no|sozialversicherungsnummer_us|numero_de_seguro_social|seguro_social|numero_securite_sociale_us|tin_ssn",
		ctx: "social security number|social security no|social security|ssn|ss#|ss number|ss no|soc sec|sozialversicherungsnummer|numéro de sécurité sociale|número de seguro social|numero di previdenza sociale|número do seguro social|burgerservicenummer us|社会保障番号|社会保险号|सामाजिक_सुरक्षा_संख्या"},
	{class: "personal.gov_id.us_itin", strict: true, field: "itin|individual_taxpayer|taxpayer_id|tax_id_us|tin|taxpayer_identification",
		ctx: "itin|individual taxpayer identification|taxpayer identification number|tin:"},
	{class: "personal.gov_id.us_ein", strict: true, field: "ein|employer_identification|employer_id_number|fein|federal_tax_id|federal_ein|tax_id_business",
		ctx: "ein|employer identification number|federal tax id|fein|federal employer"},
	{class: "personal.gov_id.us_drivers_license", strict: true, field: "drivers_license|driver_license|driving_licence|driving_license|drivers_licence|dl_number|dl_no|dl_num|license_number|licence_number|license_no|dlnumber|driver_s_license|dln|fuhrerschein|fuehrerscheinnummer|permis_de_conduire|numero_permis|licencia_de_conducir|patente|carta_de_conducao|rijbewijs|korkort|prawo_jazdy|運転免許|驾驶证|ड्राइविंग_लाइसेंस",
		ctx: "driver licence|drivers licence|driving license no|dl:|driver's license|drivers license|driver license|driver's licence|driving licence|driving license|dl#|dl no|dl number|dln|license no|führerschein|permis de conduire|licencia de conducir|patente di guida|carta de condução|rijbewijs|körkort|prawo jazdy|運転免許証|驾驶证|ड्राइविंग लाइसेंस"},
	{class: "personal.gov_id.passport", strict: true, field: "passport|passport_number|passport_no|passport_num|passportnumber|travel_document|reisepass|reisepassnummer|passeport|numero_de_passeport|pasaporte|numero_de_pasaporte|passaporto|numero_passaporto|passaporte|paspoort|paspoortnummer|pass_nummer|pass|paszport|numer_paszportu|パスポート|旅券番号|护照|护照号码|पासपोर्ट|mrz|machine_readable_zone",
		negf: "boarding|pass_through|password|passthru|bypass|passed|passing|compass",
		ctx:  "passport|passport no|passport number|travel document|mrz|machine readable|reisepass|passeport|pasaporte|passaporto|passaporte|paspoort|paszport|パスポート|护照|पासपोर्ट"},
	{class: "personal.gov_id.uk_nino", strict: true, field: "nino|ni_number|ni_no|national_insurance|national_insurance_number|ni_num",
		ctx: "national insurance number|national insurance no|nino|ni number|ni no|ni no."},
	{class: "personal.gov_id.uk_nhs", strict: true, field: "nhs|nhs_number|nhs_no|nhs_num|nhsnumber",
		ctx: "nhs number|nhs no|nhs #|nhs id|national health service number"},
	{class: "personal.gov_id.ca_sin", strict: true, field: "sin|social_insurance|social_insurance_number|sin_number|sin_no|nas|numero_d_assurance_sociale|numero_assurance_sociale",
		ctx: "social insurance number|social insurance no|sin:|sin #|sin no|numéro d'assurance sociale|nas:"},
	{class: "personal.gov_id.au_tfn", strict: true, field: "tfn|tax_file_number|tax_file_no|tfn_number",
		ctx: "tax file number|tfn|tax file no"},
	{class: "personal.gov_id.au_medicare", strict: true, field: "medicare|medicare_number|medicare_no|medicare_card|medicare_card_number|medicare_num",
		ctx: "medicare number|medicare card|medicare no|medicare #"},
	{class: "personal.gov_id.in_aadhaar", strict: true, field: "aadhaar|aadhar|aadhaar_number|aadhar_number|aadhaar_no|aadhar_no|uidai|uid|आधार|आधार_संख्या",
		ctx: "aadhaar|aadhar|uidai|आधार|unique identification"},
	{class: "personal.gov_id.in_pan", strict: true, field: "pan|pan_number|pan_no|pan_card|permanent_account_number|पैन",
		ctx: "permanent account number|pan number|pan card|pan no|pan:|आयकर पैन|पैन"},
	{class: "personal.gov_id.sg_nric", strict: true, field: "nric|fin|nric_fin|nric_number|nric_no|fin_number|identity_card_number_sg",
		ctx: "nric|fin number|identity card no|singapore identity card|foreign identification number"},
	{class: "personal.gov_id.br_cpf", strict: true, field: "cpf|cpf_number|numero_cpf|cadastro_de_pessoa_fisica|cpf_cnpj",
		ctx: "cpf|cadastro de pessoa física|cadastro de pessoas físicas|c.p.f"},
	{class: "personal.gov_id.br_cnpj", strict: true, field: "cnpj|cnpj_number|numero_cnpj|cadastro_nacional_da_pessoa_juridica|cpf_cnpj",
		ctx: "cnpj|cadastro nacional da pessoa jurídica"},
	{class: "personal.gov_id.mx_curp", strict: true, field: "curp|clave_unica_de_registro_de_poblacion|curp_number",
		ctx: "curp|clave única de registro de población"},
	{class: "personal.gov_id.de_tax_id", strict: true, field: "steuer_id|steuerid|steueridentifikationsnummer|steuer_identifikationsnummer|idnr|identifikationsnummer|tax_id_de|steuernummer_persoenlich|tin_de",
		ctx: "steuer-id|steuerid|steueridentifikationsnummer|identifikationsnummer|idnr|persönliche steuernummer|~steuer-identifikationsnummer"},
	{class: "personal.gov_id.fr_nir", strict: true, field: "nir|numero_securite_sociale|numero_de_securite_sociale|n_securite_sociale|secu|numero_insee|insee|num_secu|securite_sociale",
		ctx: "numéro de sécurité sociale|n° de sécurité sociale|nir|numéro insee|sécurité sociale|n° sécu|num sécu"},
	{class: "personal.gov_id.es_dni", strict: true, field: "dni|nie|dni_nie|numero_dni|nif|documento_nacional_de_identidad|numero_de_identidad_de_extranjero|documento_identidad|cedula",
		ctx: "dni|nie|nif|documento nacional de identidad|número de identidad de extranjero|documento de identidad"},
	{class: "personal.gov_id.it_cf", strict: true, field: "codice_fiscale|cf|cod_fiscale|codicefiscale|cf_persona|fiscal_code|tax_code_it",
		ctx: "codice fiscale|cod. fisc|c.f.|cf:|fiscal code"},
	{class: "personal.gov_id.nl_bsn", strict: true, field: "bsn|burgerservicenummer|burger_service_nummer|sofinummer|sofi_nummer|bsn_nummer",
		ctx: "bsn|burgerservicenummer|sofinummer|sofi-nummer|sofi nummer"},
	{class: "personal.gov_id.pl_pesel", strict: true, field: "pesel|numer_pesel|pesel_number|nr_pesel",
		ctx: "pesel|numer pesel|nr pesel"},
	{class: "personal.gov_id.se_personnummer", strict: true, field: "personnummer|personal_identity_number_se|pnr|samordningsnummer|person_nummer|personnr",
		ctx: "personnummer|personnr|samordningsnummer|pnr"},
	{class: "personal.gov_id.ch_ahv", strict: true, field: "ahv|ahv_nummer|ahvn13|ahv_nr|avs|numero_avs|navs|sozialversicherungsnummer_ch|ahv13|avs13",
		ctx: "ahv-nummer|ahv nummer|ahv-nr|ahvn13|numéro avs|avs-nr|n° avs|numero avs|ahv"},
	{class: "personal.gov_id.za_id", strict: true, field: "south_african_id|sa_id|sa_id_number|id_number_za|rsa_id|za_id|identity_number_za|id_nommer|id_number",
		ctx: "south african id|sa id number|rsa id|id nommer|identiteitsnommer"},
	{class: "personal.gov_id.jp_my_number", strict: true, field: "my_number|mynumber|individual_number|kojin_bango|マイナンバー|個人番号|kojinbango",
		ctx: "マイナンバー|個人番号|my number|individual number|kojin bango"},
	{class: "personal.gov_id.kr_rrn", strict: true, field: "rrn|resident_registration_number|resident_registration|jumin|jumin_number|jumin_no|주민등록번호|주민번호",
		ctx: "resident registration number|rrn|jumin|주민등록번호|주민번호"},
	{class: "personal.gov_id.cn_resident_id", strict: true, field: "resident_id|resident_identity_card|id_card|id_card_number|shenfenzheng|sfz|shenfenzheng_hao|身份证|身份证号|身份证号码|居民身份证|公民身份号码",
		ctx: "身份证|身份证号|身份证号码|居民身份证|公民身份号码|resident identity card|id card number|shenfenzheng"},

	{class: "payment.pan", strict: true, field: "card_number|cardnumber|card_no|card_num|credit_card|creditcard|credit_card_number|cc_number|cc_num|ccnum|ccn|pan|primary_account_number|debit_card|debit_card_number|payment_card|card|kartennummer|kreditkartennummer|kreditkarte|numero_de_carte|numero_carte|carte_bancaire|numero_de_tarjeta|tarjeta|tarjeta_de_credito|numero_carta|carta_di_credito|numero_do_cartao|cartao_de_credito|kaartnummer|creditcardnummer|kortnummer|kreditkort|numer_karty|karta_kredytowa|クレジットカード番号|カード番号|信用卡号|银行卡号|क्रेडिट_कार्ड",
		negf: "gift|loyalty|library|membership|sim|id_card|business|key|sd|graphics|network|video|sound|punch|smart",
		ctx:  "card number|card no|credit card|debit card|visa|mastercard|master card|amex|american express|discover|cc#|ccn|pan:|primary account number|kartennummer|kreditkarte|numéro de carte|carte bancaire|número de tarjeta|tarjeta de crédito|numero di carta|carta di credito|número do cartão|cartão de crédito|kaartnummer|kortnummer|numer karty|クレジットカード|カード番号|信用卡|银行卡|क्रेडिट कार्ड"},
	{class: "payment.cvv", strict: true, field: "cvv|cvc|cvv2|cvc2|cid|csc|card_verification|card_verification_value|security_code|card_code|cvn|kartenprufnummer|pruefziffer|code_de_securite|cryptogramme|codigo_de_seguridad|codice_di_sicurezza|codigo_de_seguranca|veiligheidscode|sakerhetskod|kod_bezpieczenstwa|セキュリティコード|安全码|सीवीवी",
		ctx: "cvv|cvc|cvv2|cvc2|csc|security code|card verification|card code|prüfnummer|code de sécurité|cryptogramme|código de seguridad|codice di sicurezza|código de segurança|veiligheidscode|säkerhetskod|kod bezpieczeństwa|セキュリティコード|安全码"},
	{class: "payment.expiry", strict: true, field: "expiry|expiry_date|expiration|expiration_date|exp_date|exp|expires|card_expiry|cc_exp|valid_thru|valid_until_card|gultig_bis|ablaufdatum|date_d_expiration|date_expiration|fecha_de_caducidad|fecha_vencimiento|vencimiento|data_di_scadenza|scadenza|data_de_validade|validade|vervaldatum|utgangsdatum|data_waznosci|有効期限|有效期|समाप्ति_तिथि",
		ctx: "expiry|expires|expiration|exp date|exp.|valid thru|valid through|good thru|gültig bis|ablaufdatum|date d'expiration|fecha de caducidad|data di scadenza|data de validade|vervaldatum|utgångsdatum|data ważności|有効期限|有效期"},
	{class: "payment.track_data", strict: true, field: "track1|track2|track_1|track_2|track_data|magstripe|mag_stripe|magnetic_stripe|swipe_data|card_track|spurdaten",
		ctx: "track 1|track 2|track1|track2|magstripe|magnetic stripe|swipe data"},
	{class: "financial.iban", strict: true, field: "iban|iban_number|international_bank_account_number|bankverbindung_iban|iban_code|ibannummer",
		ctx: "iban|international bank account number|bankverbindung|ibannummer|compte iban|cuenta iban|conto iban|conta iban|iban-nummer"},
	{class: "financial.swift_bic", strict: true, field: "swift|bic|swift_code|bic_code|swift_bic|swiftcode|bic_swift|bank_identifier_code|swift_number",
		ctx: "swift|bic|swift code|bic code|bank identifier code|swift/bic|bic/swift"},
	{class: "financial.us_routing", strict: true, field: "routing_number|routing_no|routing|aba|aba_number|aba_routing|rtn|routing_transit|transit_number|bank_routing",
		ctx: "routing number|routing no|aba number|aba routing|rtn|routing transit number|aba:|routing:"},
	{class: "financial.bank_account", strict: true, field: "bank_account|bank_account_number|account_number|account_no|acct_no|acct_number|acct_num|account_num|bankkonto|kontonummer|konto_nr|kontonr|bank_konto|numero_de_compte|compte_bancaire|numero_compte|numero_de_cuenta|cuenta_bancaria|numero_conto|conto_corrente|conto_bancario|numero_da_conta|conta_bancaria|conta_corrente|rekeningnummer|bankrekening|bankkonto_nr|kontonummer_bank|numer_konta|numer_rachunku|rachunek_bancarny|口座番号|银行账号|账号|बैंक_खाता|खाता_संख्या|ifsc|sort_code|bsb",
		negf: "ip|email|user|ssh|cloud|aws|azure|gcp|billing|subscription|tenant|loyalty|login",
		ctx:  "account number|account no|acct no|acct #|bank account|sort code|bsb|ifsc|kontonummer|bankkonto|numéro de compte|número de cuenta|numero di conto|número da conta|rekeningnummer|bankrekening|numer konta|numer rachunku|口座番号|银行账号|खाता संख्या"},
	{class: "financial.crypto_wallet", strict: true, field: "wallet|wallet_address|crypto_address|btc_address|bitcoin_address|eth_address|ethereum_address|deposit_address|public_address|wallet_id|bitcoin|ethereum|walletadresse|adresse_portefeuille|direccion_billetera|indirizzo_portafoglio|walletadres",
		ctx: "bitcoin address|btc address|wallet address|ethereum address|eth address|deposit address|send to wallet|wallet:|bech32|walletadresse|adresse de portefeuille|dirección de billetera|indirizzo del portafoglio|ウォレット|钱包地址"},
	{class: "financial.transaction", field: "transaction_amount|txn_amount|debit|credit|balance|payment_amount|transaction|transactions|txn|umsatz|buchung|saldo|~amount|~betrag|~montant|~importe|~importo|~bedrag|~belopp|~kwota|~金額|~金额|~राशि",
		negf: "sample|price_list|list_price|unit_price|msrp|shipping_cost|tax_rate|rate|quantity|count|avg|min|max|limit|threshold|budget",
		ctx:  "transaction|transferred|transfer of|payment of|debited|credited|withdrawal|deposit of|purchase of|wire|direct debit|überweisung|abbuchung|virement|prélèvement|transferencia|bonifico|addebito|transferência|overschrijving|betalning|przelew|振込|转账|हस्तांतरण"},

	{class: "health.mrn", strict: true, field: "mrn|medical_record_number|medical_record_no|medical_record|patient_id|patient_number|patient_no|patientid|chart_number|health_record_number|hospital_number|patientennummer|patienten_id|fallnummer|numero_de_dossier_patient|numero_patient|numero_de_historia_clinica|historia_clinica|nhc|numero_cartella_clinica|cartella_clinica|numero_do_prontuario|prontuario|patientnummer|dossiernummer|patientnummer_nl|patientid_se|numer_pacjenta|患者id|患者番号|カルテ番号|病历号|住院号|रोगी_आईडी",
		ctx: "mrn|medical record number|medical record no|patient id|patient number|chart number|hospital number|record number|patientennummer|numéro de dossier patient|numéro patient|historia clínica|cartella clinica|prontuário|patiëntnummer|patientnummer|numer pacjenta|患者番号|カルテ番号|病历号"},
	{class: "health.member_id", strict: true, field: "member_id|memberid|member_number|member_no|subscriber_id|subscriber_number|policy_number|insurance_id|insurance_number|insurance_policy|health_plan_id|beneficiary_id|beneficiary_number|group_number|plan_id|insured_id|versichertennummer|versicherungsnummer|krankenversichertennummer|numero_adherent|numero_d_assure|numero_de_assure|numero_de_afiliado|numero_de_poliza|numero_assicurato|numero_di_polizza|numero_do_segurado|verzekeringsnummer|polisnummer|forsakringsnummer|numer_ubezpieczenia|被保険者番号|保険証番号|医保号|बीमा_संख्या",
		ctx: "member id|member number|subscriber id|policy number|insurance id|insurance number|health plan|beneficiary id|group number|insured id|versichertennummer|versicherungsnummer|numéro d'adhérent|numéro d'assuré|número de afiliado|numero di polizza|número do segurado|verzekeringsnummer|polisnummer|försäkringsnummer|numer ubezpieczenia|被保険者番号|保険証|医保"},
	{class: "health.us_medicare_id", strict: true, field: "mbi|medicare_id|medicare_beneficiary|medicare_beneficiary_identifier|medicare_number_us|hicn|hic_number|medicare_claim_number",
		ctx: "mbi|medicare beneficiary identifier|medicare beneficiary id|medicare id|hicn|health insurance claim number|medicare number"},
	{class: "health.us_npi", strict: true, field: "npi|npi_number|national_provider_identifier|provider_npi|rendering_npi|billing_npi|referring_npi",
		ctx: "npi|national provider identifier|npi number|npi#|provider npi"},
	{class: "health.us_dea", strict: true, field: "dea|dea_number|dea_no|dea_registration|dea_id|prescriber_dea",
		ctx: "dea number|dea no|dea#|dea registration|drug enforcement administration|dea:"},
	{class: "health.icd10", strict: true, field: "icd10|icd_10|icd10_code|icd_code|diagnosis_code|dx_code|diagnosis|dx|primary_diagnosis|secondary_diagnosis|diagnose|diagnostic|diagnostico|diagnosi|diagnostiek|diagnos|rozpoznanie|診断|诊断|निदान",
		ctx: "icd-10|icd10|icd 10|diagnosis|diagnosed|dx:|primary diagnosis|diagnose|diagnostic|diagnóstico|diagnosi|diagnostiek|diagnos|rozpoznanie|診断|诊断|निदान"},
	{class: "health.condition", field: "support_need|support_needs|additional_needs|medical_note|medical_notes|health_note|health_notes|health|condition|medical_condition|diagnosis_text|diagnosis_description|chief_complaint|medication|medications|prescription|treatment|allergy|allergies|disability|illness|disease|symptoms|clinical_notes|medical_history|anamnesis|anamnese|krankheit|erkrankung|medikament|medikation|therapie|maladie|traitement|medicament|enfermedad|tratamiento|medicamento|malattia|trattamento|farmaco|doenca|tratamento|ziekte|behandeling|medicijn|sjukdom|behandling|choroba|leczenie|lek|病名|病気|薬|治療|疾病|药物|治疗|बीमारी|दवा|इलाज",
		negf: "weather|market|stock|product|file|network|device|server|account|order|shipping|credit|loan|payment",
		ctx:  "diagnosed with|suffers from|suffering from|history of|treated for|prescribed|prescription for|medication|patient presents|complains of|chronic|diagnose|erkrankt|leidet an|verschrieben|atteint de|souffre de|prescrit|padece|diagnosticado|recetado|soffre di|diagnosticato|prescritto|sofre de|diagnosticado com|lijdt aan|voorgeschreven|lider av|cierpi na|przepisano|診断された|服用|患有|诊断为|से पीड़ित"},

	{class: "employment.compensation", field: "^rate|^day_rate|^daily_rate|^contract_rate|^fee|^honorar|^tarif|^tarifa|^tariffa|^tarief|^stawka|^arvode|^報酬|^费用|^दर|salary|base_salary|annual_salary|monthly_salary|gross_salary|net_salary|wage|wages|hourly_rate|pay_rate|compensation|total_compensation|bonus|annual_bonus|stock_options|equity_grant|rsu|ctc|remuneration|payroll|gehalt|bruttogehalt|nettogehalt|lohn|verguetung|salaire|remuneration_brute|traitement_salarial|sueldo|salario|remuneracion|stipendio|retribuzione|salário|remuneração|salaris|loon|lön|lonen|wynagrodzenie|pensja|給与|給料|年収|工资|薪资|वेतन|तनख्वाह",
		negf: "salary_band|salary_range|pay_grade|average|median|market|benchmark|budget",
		ctx:  "salary|annual salary|base salary|gross pay|net pay|bonus of|compensation package|stock options|equity grant|raise of|pay rate|hourly rate|gehalt|bruttogehalt|vergütung|salaire|rémunération|sueldo|salario|stipendio|retribuzione|remuneração|salaris|loon|lön|wynagrodzenie|給与|年収|工资|薪资|वेतन"},
	{class: "employment.performance", field: "performance_review|performance_rating|performance_score|review_rating|appraisal|rating_review|disciplinary|disciplinary_action|termination_reason|pip|performance_improvement_plan|warning_letter|mitarbeiterbeurteilung|leistungsbeurteilung|abmahnung|entretien_d_evaluation|evaluation_annuelle|evaluacion_de_desempeno|valutazione_delle_prestazioni|avaliacao_de_desempenho|beoordeling|prestatiebeoordeling|medarbetarsamtal|ocena_pracownicza|人事評価|考課|绩效考核|绩效评估|प्रदर्शन_समीक्षा",
		ctx: "performance review|performance rating|performance improvement plan|disciplinary action|written warning|terminated for|termination for cause|dismissed for|underperform|annual appraisal|leistungsbeurteilung|abmahnung|évaluation annuelle|licenciement pour|evaluación de desempeño|valutazione della performance|avaliação de desempenho|beoordelingsgesprek|medarbetarsamtal|ocena okresowa|人事評価|绩效考核"},
	{class: "employment.employee_id", strict: true, field: "manager_id|mgr_id|supervisor_id|manager_emp_id|manager_employee_id|manager_number|reports_to_id|line_manager_id|approver_id|team_lead_id|vorgesetzter_id|id_responsable|id_gerente|id_responsavel|id_responsabile|manager_nr|employee_id|employee_number|employee_no|emp_id|empid|emp_no|emp_number|staff_id|staff_number|personnel_number|personnel_no|worker_id|badge_number|payroll_id|mitarbeiternummer|mitarbeiter_id|personalnummer|matricule|numero_employe|numero_de_empleado|id_empleado|matricola|numero_dipendente|matricula|numero_do_funcionario|werknemersnummer|personeelsnummer|anstallningsnummer|numer_pracownika|社員番号|従業員番号|工号|员工编号|कर्मचारी_आईडी",
		ctx: "employee id|employee number|employee no|staff id|personnel number|payroll id|badge number|mitarbeiternummer|personalnummer|matricule|número de empleado|matricola|numero dipendente|matrícula|werknemersnummer|personeelsnummer|anställningsnummer|numer pracownika|社員番号|従業員番号|工号"},

	{class: "credential.password", strict: true, field: "password|passwd|pwd|pass_word|passphrase|pass_phrase|secret_password|db_password|database_password|user_password|admin_password|root_password|hashed_password|password_hash|pw|passwort|kennwort|mot_de_passe|motdepasse|mdp|contrasena|clave|password_hash_value|senha|wachtwoord|losenord|haslo|パスワード|密码|口令|पासवर्ड",
		negf: "reset_url|reset_token|expiry|expires|policy|min_length|max_length|length|required|complexity|changed_at|updated_at|last_changed|rotation|strength|hint|question|prompt|label|placeholder|confirm_label|forgot",
		ctx:  "password|passwd|pwd|passphrase|passwort|kennwort|mot de passe|contraseña|clave de acceso|senha|palavra-passe|palavra passe|wachtwoord|lösenord|hasło|hasło dostępu|パスワード|暗証番号|密码|口令|पासवर्ड|कूटशब्द|password di accesso|parola d'ordine"},
	{class: "credential.generic_secret", strict: true, field: "string_data|secret|client_secret|api_secret|app_secret|secret_key|shared_secret|signing_secret|encryption_key|private_token|access_token|auth_token|api_key|apikey|api_token|bearer_token|refresh_token|session_secret|webhook_secret|token|auth_key|access_key|secret_access_key|credentials|geheimnis|schluessel|jeton|cle_secrete|clave_secreta|segredo|chave_secreta|geheim|hemlig|sekret|シークレット|密钥|गुप्त_कुंजी",
		negf: "public_key|publishable|csrf|nonce|page_token|next_token|continuation|pagination|cursor|token_type|token_endpoint|token_url|token_expiry|expires_in|token_count|max_tokens|tokens_used|prompt_tokens|completion_tokens|total_tokens|token_limit|key_id|keyid|key_name|key_type|key_length|keyboard|primary_key|foreign_key|sort_key|partition_key|row_key|cache_key|object_key|s3_key|translation_key|i18n_key",
		ctx:  "api key|api_key|apikey|api-key|api secret|secret key|secret_key|client secret|client_secret|secret client|segreto del client|segreto di cliente|segreto cliente|segredo do cliente|segredo cliente|secreto de cliente|secreto del cliente|clientgeheimnis|client-geheimnis|geheimnis des clients|clientsecret|client-secret|access token|access_token|auth token|auth_token|access_key|secret_access_key|private_token|bearer|x-api-key|secret|segreto|segredo|secreto|geheimnis|geheimer schlüssel|token|passphrase|signing key|webhook secret|シークレット|クライアントシークレット|密钥|客户端密钥|客户端秘密|सीक्रेट|क्लाइंट सीक्रेट|गुप्त कुंजी|clave de api|clé api|clé d'api|chiave api|chave de api|chave da api|api-sleutel|api-schlüssel|apiキー|api 密钥|एपीआई कुंजी|एपीआई कुंजी|geheime sleutel|sleutel"},
	{class: "network.internal_host", field: "hostname|host_name|host|fqdn|server|server_name|machine_name|node_name|internal_host|rechnername|hotes|nom_d_hote|nombre_de_host|nome_host|hostnaam|värdnamn|nazwa_hosta|ホスト名|主机名", ctx: "hostname|host name|fqdn|ssh to|connect to|internal host|server name"},
	{class: "network.private_ip", strict: true, field: "ip|private_ip|internal_ip|local_ip|lan_ip|server_ip|host_ip|gateway|gateway_ip|subnet|cidr|dns|dns_server|dhcp|nameserver|ip_address", ctx: "private ip|internal ip|lan ip|local ip|gateway|dns server|subnet|cidr|rfc 1918|rfc1918|vlan"},
	{class: "network.device_config", field: "running_config|startup_config|device_config|router_config|switch_config|firewall_rules|acl|config|configuration|ios_config", ctx: "running-config|startup-config|interface gigabitethernet|access-list|ip route|router ospf|router bgp"},
	{class: "credential.connection_string", strict: true, field: "connection_string|connectionstring|conn_str|connstr|database_url|db_url|dsn|jdbc_url|mongodb_uri|redis_url|amqp_url|broker_url|sqlalchemy_database_uri|datasource_url|datasource|verbindungszeichenfolge|chaine_de_connexion|cadena_de_conexion|stringa_di_connessione|cadeia_de_conexao|verbindingsreeks|anslutningssträng|ciag_polaczenia",
		ctx: "connection string|connectionstring|database url|dsn=|jdbc:|server=|data source=|datasource"},
	{class: "credential.aws_access_key", field: "aws_secret_access_key|aws_access_key_id|aws_access_key|aws_secret|access_key_id|secret_access_key|aws_key|aws_secret_key", ctx: "aws_secret_access_key|secret_access_key|aws secret access key|aws secret key|aws_secret|aws_access_key_id|aws access key|amazon web services|access key|access key id|clave de acceso de aws|schlüssel-id|アクセスキー|访问密钥|एक्सेस कुंजी|clé d'accès|chiave di accesso|chave de acesso|toegangssleutel|zugangsschlüssel|clave de acceso"},
	{class: "credential.github_token", ctx: "github|gh token|personal access token|github_token"},
	{class: "credential.gitlab_token", ctx: "gitlab|gitlab_token|private-token"},
	{class: "credential.slack_token", ctx: "slack|slack_token|slack_bot_token"},
	{class: "credential.stripe_key", ctx: "stripe|stripe_key|stripe secret"},
	{class: "credential.ai_api_key", ctx: "openai|anthropic|claude|gemini|huggingface|hugging face|api key|llm"},
	{class: "credential.jwt", ctx: "jwt|bearer|id_token|access_token|authorization"},
	{class: "credential.private_key", ctx: "private key|private_key|ssh key|id_rsa"},
	{class: "credential.azure_secret", field: "azure_client_secret|azure_secret|storage_key|storage_account_key|account_key|sas_token|azure_storage_key|azure_key|client_secret_azure", ctx: "azure|client_secret|storage account|accountkey|sas token|entra"},
	{class: "legal.privileged", field: "privilege|privilege_log|privileged|attorney_client|work_product|legal_hold", ctx: "privileged and confidential|attorney-client|attorney client|work product|legal advice|privileged communication"},
}

// termDef defines a named group of terms that is not tied to one class
// lexicon entry.
type termDef struct{ set, terms string }

var termDefs = []termDef{
	{"name.closing", "thank you|thanks|grazie|gracias|obrigado|obrigada|bedankt|dank u|danke|merci|谢谢|感谢|ありがとうございます|tack|dziękuję|saludos cordiales|cumprimentos|regards|best regards|kind regards|sincerely|yours sincerely|thanks|mit freundlichen grüßen|viele grüße|freundliche grüße|cordialement|bien cordialement|salutations|atentamente|un saludo|saludos|um abraço|atenciosamente|com os melhores cumprimentos|cordiali saluti|distinti saluti|met vriendelijke groet|vriendelijke groeten|med vänlig hälsning|z poważaniem|pozdrawiam|此致敬礼|敬具|よろしくお願いします|よろしくお願いいたします|以上です|bien à vous|bien à toi|à bientôt|谢谢|धन्यवाद|सादर|भवदीय"},
	{"name.intro", "regarding|re:|concerning|about|betreft|betreffend|zu|riguardo a|riguardo|concernant|au sujet de|sobre|acerca de|con respecto a|关于|关於|について|に関して|के बारे में|महोदय|महोदया|sobre o|a respeito de|over|omtrent"},
	{"ctx.taxid", "tax id|tax number|tax identification|taxpayer|tax no|fiscal number|fiscal code|nif|tin|steuernummer|steuer id|steuer-id|steuernr|identifiant fiscal|numéro fiscal|numéro de contribuable|codice fiscale|partita iva|número fiscal|número de contribuinte|fiscaal nummer|fiscaal|belastingnummer|belastingidentificatie|skattenummer|numer podatkowy|nip|税番号|納税者番号|納税者|纳税人识别号|纳税人|税号|टैक्स आईडी|कर पहचान|कर संख्या|कर आईडी"},
	{"ctx.govid", "id number|id no|id card|identity number|identity card|identity document|identification number|national id|national identity|personal id|id document|identity no|citizen id|ssn|identifikationsnummer|personalausweis|ausweisnummer|personalausweisnummer|ausweis|identitätsnummer|numéro d'identité|numéro de pièce d'identité|numéro d'identification|pièce d'identité|carte d'identité|número de identificación|número de identidad|número de documento|documento de identidad|documento nacional|número de identificação|número do documento|numero di identificazione|numero di identità|numero del documento|documento d'identità|carta d'identità|identiteitsbewijsnummer|identiteitsbewijs|identiteitsnummer|legitimatiebewijs|identifikationsnummer|legitimationsnummer|id-nummer|numer identyfikacyjny|numer dowodu|numer dokumentu|dowód osobisty|身分証明書番号|身分証明書|身分証|id番号|id 番号|識別番号|证件号码|证件号|身份证明号码|身份证明|身份证号|身份号码|识别号码|आईडी नंबर|पहचान संख्या|पहचान पत्र|पहचान नंबर|आईडी संख्या|신분증|주민|identity|id:"},
	// Words that mark an order, version or reference number, so that a digit run
	// next to them is probably not an identifier of a person.
	{"neg.numeric", "order number|order no|order id|order #|invoice number|invoice no|tracking number|tracking no|tracking id|version|build number|build|revision|ticket number|ticket id|ticket|case number|reference number|ref no|ref.|isbn|issn|sku|barcode|upc|ean|serial number|serial no|part number|part no|po number|purchase order|shipment|parcel|consignment|bestellnummer|rechnungsnummer|sendungsnummer|numéro de commande|numéro de suivi|número de pedido|número de seguimiento|numero d'ordine|número do pedido|bestelnummer|ordernummer|numer zamówienia|注文番号|订单号|आदेश संख्या|timestamp|epoch|unix time|checksum|sha1|sha256|md5|commit|hash|uuid|guid|zip code|zipcode|postal code|postcode|plz"},
	// Words that mark sample or documentation data.
	{"test.marker", "example|examples|sample|dummy|fake|mock|test data|testdata|test value|for testing|test card|test number|lorem ipsum|placeholder|not real|fictional|fictitious|foo bar|foobar|john doe|jane doe|jane roe|acme|demo|synthetic|beispiel|muster|exemple|ejemplo|esempio|exemplo|voorbeeld|exempel|przykład|例|示例|उदाहरण"},
	{"mask.marker", "masked|redacted|obfuscated|truncated|last four|last 4|ending in|ending with|maskiert|geschwärzt|masqué|enmascarado|mascherato|mascarado|gemaskeerd|maskerad|zamaskowany|マスク|脱敏"},
	{"anon.marker", "anonymized|anonymised|anonymous|pseudonymized|pseudonymised|de-identified|deidentified|scrubbed|anonymisiert|pseudonymisiert|anonymisé|pseudonymisé|anonimizado|anonimizzato|geanonimiseerd|anonymiserad|zanonimizowany|匿名化|匿名"},
	{"tok.marker", "token|tokenized|tokenised|vault token|surrogate|tokenisiert|tokenisé|tokenizado|tokenizzato|トークン化"},
	{"card.brand", "visa|mastercard|master card|amex|american express|discover|diners|jcb|unionpay|maestro|cartes bancaires|eftpos"},
	{"clinical.context", "patient|diagnosis|diagnosed|dx|icd|clinical|treatment|symptom|discharge|admission|hospital|physician|doctor|nurse|prescri|medical|encounter|chart|therapy|patient:|patiënt|patiente|paciente|pazienti|paziente|patientin|patienten|病院|患者|诊断|रोगी|clinic|klinik|clinique|clínica|ospedale|hospital|ziekenhuis|sjukhus|szpital"},
	{"addr.pobox", "po box|p.o. box|postfach|case postale|apartado|casella postale|caixa postal|postbus|skrinr|skr."},
	{"host.inner", ".corp.|.lan.|.intra.|.intranet.|.internal.|.local.|.priv.|.private.|.dmz.|.localdomain.|.home.|.ad."},
	{"host.suffix", ".internal|.corp|.lan|.intranet|.home.arpa|.localdomain|.intra|.priv|.cluster.local|.svc.cluster.local|.local"},
	{"addr.type", "approach|street|st|avenue|ave|road|rd|boulevard|blvd|lane|ln|drive|dr|court|ct|place|pl|way|circle|terrace|parkway|pkwy|highway|hwy|square|sq|alley|trail|close|crescent|gardens|loop|row|mews|walk|pike|path|bend|cove|grove|green|heights|ridge|view|rise|esplanade|promenade|quay|wharf|expressway|turnpike|rue|chemin|allée|impasse|cours|quai|boulevard|avenue|route|place|passage|sentier|calle|avenida|paseo|plaza|carrer|camino|passeig|avinguda|plaça|ronda|travesía|carretera|glorieta|rambla|callejón|via|viale|corso|piazza|piazzale|vicolo|largo|lungomare|rua|travessa|alameda|estrada|largo|praça|ul.|ulica|al.|aleja|os.|plac|am|an der|auf dem|zum|zur|im|unter den|an den|am|straße|strasse|gasse|platz|allee|weg|ring|gade|vej|gata|gatan|veien|vägen|katu|tie|kuja"},
	{"addr.suffix", "~straße|~strasse|~str.|~gasse|~weg|~platz|~allee|~ring|~damm|~ufer|~chaussee|~steig|~pfad|~markt|~hof|~berg|~brücke|~zeile|~stieg|~promenade|~kai|~tor|~straat|~laan|~plein|~gracht|~singel|~kade|~dijk|~steeg|~pad|~dreef|~baan|~lei|~gatan|~vägen|~gränd|~stigen|~gata|~vej|~veien|~gade|~allé|~torv|~plads|~stræde|~vænge|~vegen|~gate|~katu|~tie|~kuja|~polku|~utca|~út|~tér|~ulice|~náměstí|~cesta"},
	{"phone.ext", "ext.|ext|extension|x|durchwahl|poste|interno|ramal|toestel|anknytning|wewnętrzny|内線|分机"},
	{"money.cur", "usd|eur|gbp|chf|jpy|cny|inr|cad|aud|brl|mxn|sek|pln|nok|dkk|czk|huf|rub|krw|zar|sgd|hkd|nzd|€|$|£|¥|₹|円|元|ドル|ユーロ|रुपये|zł|kr|r$"},
	{"salary.words", "salary|wage|pay|bonus|compensation|ctc|gehalt|lohn|salaire|sueldo|stipendio|salário|salaris|lön|wynagrodzenie|給与|工资|वेतन|per year|per annum|annually|p.a.|per hour|jährlich|par an|al año|annuo|por ano|per jaar|per år|rocznie|年収"},
	{"person.title", "mr|mrs|ms|miss|dr|prof|herr|frau|mme|mlle|monsieur|madame|sr|sra|srta|sig|dott|dhr|mevr|fru|pan|pani|様|さん|先生|女士|先生|श्री|श्रीमती"},
	{"dob.words", "born|dob|geboren|né|née|nacido|nato|nascido|geboren op|född|ur.|birth|geburt|naissance|nacimiento|nascita|nascimento|geboorte|födelse|urodz|生まれ|生年|出生|जन्म"},
	{"addr.words", "street|st.|avenue|ave.|road|rd.|boulevard|blvd|lane|drive|court|way|apartment|apt|suite|floor|po box|p.o. box|straße|strasse|str.|platz|weg|gasse|allee|rue|avenue|boulevard|chemin|place|calle|avenida|plaza|via|corso|piazza|viale|rua|travessa|praça|straat|laan|plein|gracht|gatan|vägen|ulica|ul.|al.|〒|丁目|番地|号|区|市|県|都|道|路|街|नगर|मार्ग|गली"},
	{"code.words", "function|return|import|package|class|def|struct|interface|const|var|let|public|private|static|void|int|string|if|else|for|while|switch|case|try|catch|throw|new|null|true|false|include|namespace|using|fn|impl|trait|enum|async|await|lambda|yield|goto|elif|println|printf|console.log|#include|#define|#!/"},
	{"export.words", "itar|ear99|eccn|export controlled|export-controlled|export administration regulations|international traffic in arms|usml|u.s. munitions list|dual-use|dual use|ccl|9e515|3a001|5a002|ear controlled|technical data|defense article|defence article|ausfuhrgenehmigung|exportkontrolle|güterliste|contrôle des exportations|biens à double usage|control de exportaciones|controllo delle esportazioni|controle de exportação|exportcontrole|exportkontroll|kontrola eksportu|輸出管理|出口管制|निर्यात नियंत्रण"},
	{"research.words", "abstract|hypothesis|methodology|experiment|findings|unpublished|preprint|manuscript|patent pending|patent application|prior art|claims|invention|prototype|formula|formulation|synthesis|compound|assay|specimen|trial results|proprietary|trade secret|lab notebook|white paper|design document|r&d|research and development|forschung|entwicklung|erfindung|recherche|investigación|ricerca|pesquisa|onderzoek|forskning|badania|研究|开发|अनुसंधान"},
	{"conf.marking", "confidential|strictly confidential|company confidential|internal use only|internal only|proprietary and confidential|do not distribute|do not forward|not for distribution|restricted|secret|top secret|for official use only|fouo|private and confidential|vertraulich|streng vertraulich|nur für den internen gebrauch|confidentiel|strictement confidentiel|usage interne|confidencial|estrictamente confidencial|riservato|strettamente riservato|confidencial|vertrouwelijk|strikt vertrouwelijk|konfidentiell|poufne|ściśle tajne|社外秘|機密|极密|机密|内部资料|गोपनीय"},
}

// prefixDefs are case-sensitive token and key-material prefixes found by the
// shared matcher.
type prefixDef struct{ set, text string }

var prefixDefs = []prefixDef{
	{"pfx.akia", "AKIA"}, {"pfx.akia", "ASIA"}, {"pfx.akia", "AGPA"}, {"pfx.akia", "AIDA"}, {"pfx.akia", "AROA"}, {"pfx.akia", "ANPA"}, {"pfx.akia", "ANVA"}, {"pfx.akia", "AIPA"},
	{"pfx.pem", "-----BEGIN "}, {"pfx.pem", "-----END "},
	{"pfx.ssh", "openssh-key-v1"}, {"pfx.putty", "PuTTY-User-Key-File-"},
	{"pfx.jwt", "eyJ"},
	{"pfx.ghp", "ghp_"}, {"pfx.ghp", "gho_"}, {"pfx.ghp", "ghu_"}, {"pfx.ghp", "ghs_"}, {"pfx.ghp", "ghr_"}, {"pfx.ghp", "github_pat_"},
	{"pfx.glpat", "glpat-"}, {"pfx.glpat", "glptt-"}, {"pfx.glpat", "glrt-"}, {"pfx.glpat", "gldt-"}, {"pfx.glpat", "glsoat-"},
	{"pfx.slack", "xoxb-"}, {"pfx.slack", "xoxp-"}, {"pfx.slack", "xoxa-"}, {"pfx.slack", "xoxr-"}, {"pfx.slack", "xoxs-"}, {"pfx.slack", "xapp-"}, {"pfx.slack", "xoxe-"}, {"pfx.slack", "https://hooks.slack.com/"},
	{"pfx.stripe", "sk_live_"}, {"pfx.stripe", "rk_live_"}, {"pfx.stripe", "sk_test_"}, {"pfx.stripe", "rk_test_"}, {"pfx.stripe", "whsec_"},
	{"pfx.ai", "sk-"}, {"pfx.ai", "sk-ant-"}, {"pfx.ai", "sk-proj-"}, {"pfx.ai", "gsk_"}, {"pfx.ai", "hf_"}, {"pfx.ai", "r8_"}, {"pfx.ai", "AIza"}, {"pfx.ai", "pplx-"}, {"pfx.ai", "xai-"}, {"pfx.ai", "nvapi-"},
	{"pfx.sendgrid", "SG."},
	{"pfx.azure", "AccountKey="}, {"pfx.azure", "SharedAccessSignature="}, {"pfx.azure", "sig="}, {"pfx.azure", "sv="},
	{"pfx.gcp", "\"private_key_id\""}, {"pfx.gcp", "\"type\": \"service_account\""}, {"pfx.gcp", "\"type\":\"service_account\""}, {"pfx.gcp", "type: service_account"},
	{"pfx.bcrypt", "$2a$"}, {"pfx.bcrypt", "$2b$"}, {"pfx.bcrypt", "$2y$"}, {"pfx.bcrypt", "$2x$"},
	{"pfx.hash", "$argon2"}, {"pfx.hash", "$6$"}, {"pfx.hash", "$5$"}, {"pfx.hash", "$1$"}, {"pfx.hash", "$pbkdf2"}, {"pfx.hash", "$scrypt$"}, {"pfx.hash", "$apr1$"}, {"pfx.hash", "{SSHA}"}, {"pfx.hash", "{SHA}"}, {"pfx.hash", "pbkdf2_sha256$"}, {"pfx.hash", "$y$"}, {"pfx.hash", "$7$"},
	{"pfx.conn", "://"},
	{"pfx.tok", "tok_"}, {"pfx.tok", "tkn_"}, {"pfx.tok", "pm_"}, {"pfx.tok", "TKN-"}, {"pfx.tok", "{{tok:"}, {"pfx.tok", "vault:"}, {"pfx.tok", "tok-"},
	{"pfx.mrz", "P<"}, {"pfx.mrz", "I<"}, {"pfx.mrz", "V<"}, {"pfx.mrz", "A<"}, {"pfx.mrz", "C<"},
}

// withExtras merges the per-language vocabulary into the base entries.
func withExtras(base []lex) []lex {
	out := make([]lex, len(base))
	copy(out, base)
	seen := map[string]bool{}
	for i, l := range out {
		if x, ok := lexiconExtras[l.class]; ok && !seen[l.class] {
			seen[l.class] = true
			out[i].field = joinTerms(l.field, x.field)
			out[i].ctx = joinTerms(l.ctx, x.ctx)
			out[i].negf = joinTerms(l.negf, x.negf)
		}
	}
	for class, x := range lexiconExtras {
		if !seen[class] && len(class) > 0 && x.field+x.ctx+x.negf != "" {
			out = append(out, lex{class: class, field: x.field, ctx: x.ctx, negf: x.negf})
		}
	}
	slices.SortStableFunc(out[len(base):], func(a, b lex) int { return strings.Compare(a.class, b.class) })
	return out
}

func joinTerms(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return a + "|" + b
}
