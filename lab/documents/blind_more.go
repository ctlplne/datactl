package documents

// Do not read this file if you work on detectors. It holds prose of the blind
// split of the document corpus: mixed hands, household papers and look-alikes.

func init() {
	blind(
		bt{ID: "mixed_language_notes", Dept: "corp", Tier: "confidential", N: 30, Fmts: fm("txt md docx eml"), Note: "two languages in one file", Fr: F{
			"de": {`# Status Call - quick notes
Also, the meeting mit dem Kunden war okay. Er will den Vertrag bis next week signieren.
Please send ihm die Rechnung an §email#1§, Ansprechpartner ist §person#1§ (§phone#1§).
Update zum Budget: wir sind im Plan, aber der deadline ist tight.`},
			"hi": {`# Team call के notes
Client से बात हो गई, वो payment अगले हफ्ते करेंगे। उनका नंबर §phone#1§ है और contact person §person#1§ हैं।
Invoice को §email#1§ पर भेज दो, और OTP वाला password §passwd§ मत शेयर करना।
Next meeting: Monday, same time.`},
			"en-IN": {`# office update
Hi team, kal ka meeting postpone ho gaya hai, new date §date§. accounts wale ko bol dena ki file bhej de on §email#1§.
Mera number §phone#1§ hai agar urgent ho, §person#1§ se bhi baat kar lo. Chai peete hain phir.`},
			"ja": {`# 定例メモ（日本語とEnglish）
Customer からの reply は来週。担当は §person#1§ さん、tel §phone#1§、mail §email#1§。
Please keep this internal. 資料は共有ドライブにあります。`},
			"zh": {`# 周会记录
Client 说下周 sign 合同。联系人 §person#1§，电话 §phone#1§，邮箱 §email#1§。
Budget 没问题，deadline 比较紧。`},
			"ar": {`# ملاحظات الاجتماع
العميل قال إنه سيعمل sign للعقد الأسبوع القادم. جهة الاتصال §person#1§، الهاتف §phone#1§.
Please send the invoice إلى §email#1§.`},
			"pt": {`# anotações da call
O cliente vai fazer o payment até sexta. Contato: §person#1§, tel §phone#1§, e-mail §email#1§.
Send the report depois do meeting, ok?`},
			"fr": {`# notes de réunion (franglais)
Le client a validé le budget, on fait le kick-off lundi. Contact : §person#1§, §phone#1§, §email#1§.
Merci de share le deck avant jeudi.`},
			"sv": {`# mötesanteckningar
Kunden vill ha en demo next week. Kontakt: §person#1§, §phone#1§, §email#1§. Deadline är tight men vi fixar det.`},
		}},
		bt{ID: "esl_incident_mail", Dept: "support", Tier: "confidential", N: 12, Fmts: fm("eml txt docx"), Note: "second-language English", Fr: F{
			"en-GB": {`# Problem with delivery
Dear Sir Madam,
I am writing for tell you that my parcel it is not arrive since three weeks. My name is §person#1§ and I living at §addr#1§. The number of my order is §order§.
Please you can call me on §phone#1§ or send me message to §email#1§. I am waiting for your answer, thanking you in advance.
Yours faithfuly §person#1§`},
			"en-IN": {`# Request regarding my account
Respected Sir,
With due respect I want to inform you that my account is blocked from last Monday. Kindly do the needful on priority. My PAN is §inpan#1§ and mobile §phone#1§.
Name: §person#1§, address: §addr#1§.
Thanking you, §person#1§`},
		}},
		bt{ID: "quick_note_typos", Dept: "corp", Tier: "internal", N: 12, Fmts: fm("txt md eml"), Note: "hurried writing with typos", Fr: F{
			"en-US": {`# rmember
cal teh landlord abuot the leak - §person#1§ at §phone#1§ , she sayd hse is out til thursdya
ask §person#2§ for hte key (§email#2§)
bak up the laptp befor friday!!!`},
			"en-GB": {`# todo today
- ring teh vet re: jabs 
- §person#1§ re parking, mob §phone#1§
- post offce before 5 , parcel no §ordercard§ (tracking, not a card) 
- hmm wifi pasword for the cabin is §passwd§ dont forget to tell §person#2§`},
		}},
		bt{ID: "babysitter_note", Dept: "marketing", Tier: "restricted", N: 16, Fmts: fm("txt docx md pdf"), Fr: F{
			"en-GB": {`# For the sitter
Back by 11. Mobile: §phone#1§ (§person#1§). If no answer try §person#2§, §phone#2§.
Address if you need an ambulance: §addr#1§.
⟦health.condition|Our son has a nut allergy and carries an auto-injector in the red bag.⟧
Wifi: password §passwd§. Bedtime 8pm.`},
			"de": {`# Für die Babysitterin
Wir sind bis 23 Uhr zurück. Handy: §phone#1§ (§person#1§). Notfall: §person#2§, §phone#2§.
Adresse: §addr#1§.
⟦health.condition|Unsere Tochter hat Asthma, das Notfallspray liegt in der Küchenschublade.⟧
WLAN-Passwort: §passwd§.`},
			"nl": {`# Voor de oppas
We zijn om 23 uur terug. Mobiel: §phone#1§ (§person#1§). Noodgeval: §person#2§, §phone#2§.
⟦health.condition|Onze zoon heeft epilepsie, medicatie staat in de keukenkast.⟧
Wifi-wachtwoord: §passwd§.`},
			"sv": {`# Till barnvakten
Vi är hemma kl 23. Mobil: §phone#1§ (§person#1§). Nödfall: §person#2§, §phone#2§.
⟦health.condition|Vår dotter har celiaki och får inte äta gluten.⟧
Wifi: §passwd§.`},
		}},
		bt{ID: "emergency_contacts_sheet", Dept: "hr", Tier: "confidential", N: 24, Fmts: fm("txt pdf docx html"), Fr: F{
			"ja": {`# 緊急連絡先一覧（部署内）
- §person#1§：携帯 §phone#1§、自宅 §addr#1§
- §person#2§：携帯 §phone#2§
- §person#3§：携帯 §phone#3§
持病のある方：⟦health.condition|§person#2§ は心疾患のため、緊急時は救急車を優先すること。⟧`},
			"zh": {`# 部门紧急联系人表
- §person#1§：手机 §phone#1§，住址 §addr#1§
- §person#2§：手机 §phone#2§
- §person#3§：手机 §phone#3§
⟦health.condition|§person#2§ 患有癫痫，发作时请立即拨打急救电话。⟧`},
			"ar": {`# قائمة جهات الاتصال للطوارئ
- §person#1§: جوال §phone#1§، العنوان §addr#1§
- §person#2§: جوال §phone#2§
⟦health.condition|§person#2§ مصاب بالسكري ويحتاج إلى الأنسولين عند الطوارئ.⟧`},
			"hi": {`# आपातकालीन संपर्क सूची
- §person#1§: मोबाइल §phone#1§, पता §addr#1§
- §person#2§: मोबाइल §phone#2§
⟦health.condition|§person#2§ को हृदय रोग है, आपात स्थिति में एम्बुलेंस बुलाएं।⟧`},
			"pt": {`# Lista de contatos de emergência
- §person#1§: celular §phone#1§, endereço §addr#1§
- §person#2§: celular §phone#2§
⟦health.condition|§person#2§ é hipertenso e toma medicação diária.⟧`},
		}},
		bt{ID: "hotel_booking", Dept: "corp", Tier: "restricted", N: 16, Fmts: fm("eml pdf txt html"), Fr: F{
			"fr": {`# Confirmation de réservation
Client : §person#1§, tél. §phone#1§, courriel §email#1§
Séjour du §date§, 3 nuits, chambre double.
Garantie par carte : §pan#1§, expire §expiry#1§
Annulation gratuite jusqu'à 48 h avant l'arrivée. Hôtel : §officestreet§, standard §rolephone§.`},
			"de": {`# Buchungsbestätigung
Gast: §person#1§, Tel. §phone#1§, E-Mail §email#1§
Aufenthalt ab §date§, 2 Nächte, Doppelzimmer.
Kreditkarte zur Garantie: §pan#1§, gültig bis §expiry#1§
Hotel: §officestreet§, Rezeption §rolephone§.`},
			"ja": {`# 宿泊予約確認
ご宿泊者：§person#1§ 様、電話 §phone#1§、メール §email#1§
ご宿泊日：§date§ から3泊
お支払いカード：§pan#1§（有効期限 §expiry#1§）
ホテル所在地：§officestreet§、代表 §rolephone§`},
		}},
		bt{ID: "police_statement", Dept: "legal", Tier: "restricted", N: 12, Fmts: fm("docx pdf txt"), Fr: F{
			"en-GB": {`# Witness statement
Name: §person#1§  Address: §addr#1§  Tel: §phone#1§  DOB: §dob#1§
On the evening of §date§ I saw a cyclist knocked down on the high street. ⟦health.condition|The cyclist, who I later learned is §person#2§, was bleeding from the head and complained of a suspected broken collarbone.⟧
I gave my details to the officer on scene.`},
			"de": {`# Zeugenaussage
Zeuge: §person#1§, wohnhaft §addr#1§, Tel. §phone#1§, geb. §dob#1§
Am §date§ sah ich, wie ein Radfahrer angefahren wurde. ⟦health.condition|Der Verletzte, §person#2§, blutete am Kopf und klagte über Schmerzen im Bein.⟧
Ich habe der Polizei meine Daten gegeben.`},
			"es": {`# Declaración de testigo
Testigo: §person#1§, DNI §dni#1§, domicilio §addr#1§, tel. §phone#1§
El §date§ vi cómo atropellaban a un ciclista. ⟦health.condition|El herido, §person#2§, sangraba por la cabeza y decía tener una fractura en el brazo.⟧`},
		}},
		bt{ID: "warranty_registration", Dept: "sales", Tier: "confidential", N: 12, Fmts: fm("txt html pdf"), Fr: F{
			"en-US": {`# Product registration
Owner: §person#1§
Address: §addr#1§   Phone: §phone#1§   Email: §email#1§
Model: blender 5000, serial number §serial10§ (device serial, not a phone number)
Purchased §date§. Registration code §ref§.`},
			"de": {`# Garantieregistrierung
Käufer: §person#1§, §addr#1§, Tel. §phone#1§, §email#1§
Gerät: Mixer 5000, Seriennummer §serial10§ (Gerätenummer)
Kaufdatum §date§.`},
			"nl": {`# Garantiebewijs registratie
Eigenaar: §person#1§, §addr#1§, tel. §phone#1§
Apparaat: stofzuiger, serienummer §serial10§. Aankoopdatum §date§.`},
		}},
		bt{ID: "product_release_notes_clean", Dept: "eng", Tier: "public", N: 15, Fmts: fm("md html txt"), Fr: F{
			"en": {`# Release notes §ver§
New: faster sync, dark mode, import from CSV. Fixed: crash when the loopback adapter §loopback§ was selected.
Known issue: the default subnet mask §netmask§ is shown wrongly on small screens.
Build §build§, commit §githash§, installer checksum §sha256§.
Questions: §rolemail§`},
			"fr": {`# Notes de version §ver§
Nouveautés : synchronisation plus rapide, mode sombre. Correctif : plantage avec l'adaptateur §loopback§.
Build §build§, commit §githash§. Contact : §rolemail§`},
			"zh": {`# 版本说明 §ver§
新增：同步更快、深色模式。修复：选择回环地址 §loopback§ 时崩溃。
构建号 §build§，提交 §githash§，校验和 §sha256§。联系：§rolemail§`},
			"ja": {`# リリースノート §ver§
新機能：同期の高速化、ダークモード。修正：ループバック §loopback§ 選択時のクラッシュ。
ビルド §build§、コミット §githash§。問い合わせ §rolemail§`},
			"ar": {`# ملاحظات الإصدار §ver§
جديد: مزامنة أسرع ووضع داكن. إصلاح: انهيار عند اختيار واجهة §loopback§.
رقم البناء §build§، البصمة §sha256§. للتواصل: §rolemail§`},
			"hi": {`# रिलीज़ नोट्स §ver§
नया: तेज़ सिंक और डार्क मोड। सुधार: लूपबैक §loopback§ चुनने पर क्रैश।
बिल्ड §build§, चेकसम §sha256§। संपर्क: §rolemail§`},
		}},
		bt{ID: "shipping_tracking_clean", Dept: "logistics", Tier: "internal", N: 15, Fmts: fm("txt html md"), Note: "parcel numbers that pass check digits, no person", Fr: F{
			"en": {`# Carrier update
Consignment §ups§ left the hub at 04:10.
International item §s10§ cleared customs.
Pallet reference §ordercard§ and delivery order §order§ are in the same consignment.
Depot office: §rolephone§`},
			"de": {`# Sendungsstatus
Sendung §ups§ hat das Zentrallager verlassen. Internationale Sendung §s10§ ist im Zoll.
Palettennummer §ordercard§, Lieferauftrag §order§. Disposition: §rolephone§`},
			"pt": {`# Atualização da transportadora
Remessa §ups§ saiu do centro de distribuição. Objeto internacional §s10§ liberado. Código do pallet §ordercard§, pedido §order§.`},
			"ja": {`# 配送状況
荷物番号 §ups§ は集配センターを出ました。国際郵便 §s10§ は通関済み。パレット番号 §ordercard§、注文番号 §order§。`},
			"zh": {`# 物流更新
运单号 §ups§ 已离开分拨中心。国际包裹 §s10§ 已清关。托盘编号 §ordercard§，订单号 §order§。`},
			"ar": {`# تحديث الشحنة
الشحنة §ups§ غادرت المركز. الطرد الدولي §s10§ تم تخليصه. رقم المنصة §ordercard§ وطلب التسليم §order§.`},
		}},
		bt{ID: "book_list_clean", Dept: "education", Tier: "public", N: 12, Fmts: fm("txt md html"), Fr: F{
			"en": {`# Reading list
| Title | ISBN | Barcode |
| Introduction to statistics | §isbn#1§ | §ean#1§ |
| A history of trade | §isbn#2§ | §ean#2§ |
Available at §officestreet§, enquiries §rolemail§`},
			"it": {`# Bibliografia del corso
| Titolo | ISBN | Codice a barre |
| Statistica di base | §isbn§ | §ean§ |
Biblioteca: §officestreet§`},
			"pl": {`# Lista lektur
| Tytuł | ISBN | Kod kreskowy |
| Podstawy statystyki | §isbn§ | §ean§ |
Biblioteka: §officestreet§`},
		}},
		bt{ID: "job_post_public", Dept: "hr", Tier: "public", N: 15, Fmts: fm("html md txt"), Note: "salary band of a posted role: not a person's pay", Fr: F{
			"en": {`# Customer support agent - remote
Salary band for this role: §avgsalary#1§ to §avgsalary#2§ plus benefits. The typical bonus is 5 percent of base.
Send your CV to §rolemail§ before §date§. Our office: §officestreet§.`},
			"de": {`# Kundenservice-Mitarbeiter (m/w/d)
Gehaltsband für diese Stelle: §avgsalary#1§ bis §avgsalary#2§ brutto im Jahr. Bewerbung bitte an §rolemail§.`},
			"fr": {`# Chargé de clientèle
Fourchette de rémunération du poste : §avgsalary#1§ à §avgsalary#2§ brut annuel. Candidatures : §rolemail§.`},
			"ja": {`# カスタマーサポート担当（募集）
給与レンジ：§avgsalary#1§ ～ §avgsalary#2§（年収）。応募先 §rolemail§、勤務地 §officestreet§`},
			"hi": {`# ग्राहक सहायता कार्यकारी
इस पद के लिए वेतन सीमा: §avgsalary#1§ से §avgsalary#2§ प्रति वर्ष। आवेदन: §rolemail§`},
			"zh": {`# 客服专员（招聘）
本岗位年薪范围：§avgsalary#1§ 至 §avgsalary#2§。投递邮箱 §rolemail§，办公地址 §officestreet§`},
		}},
		bt{ID: "travel_guide_clean", Dept: "marketing", Tier: "public", N: 12, Fmts: fm("html md txt"), Fr: F{
			"es": {`# Guía de la ciudad
Museo municipal: §officestreet§, información §rolephone§. Oficina de turismo: §rolemail§. Mirador en §sitegeo§.`},
			"it": {`# Guida turistica
Museo civico: §officestreet§, tel. §rolephone§. Ufficio turistico: §rolemail§. Punto panoramico a §sitegeo§.`},
			"pt": {`# Guia da cidade
Museu municipal: §officestreet§, telefone §rolephone§. Turismo: §rolemail§. Mirante em §sitegeo§.`},
			"ar": {`# دليل المدينة
المتحف: §officestreet§، هاتف §rolephone§. مكتب السياحة: §rolemail§. نقطة المشاهدة §sitegeo§.`},
			"hi": {`# शहर गाइड
नगर संग्रहालय: §officestreet§, फोन §rolephone§. पर्यटन कार्यालय: §rolemail§. दृश्य बिंदु §sitegeo§.`},
		}},
		bt{ID: "software_training_clean", Dept: "eng", Tier: "public", N: 12, Fmts: fm("md html txt"), Note: "training material with invented examples", Fr: F{
			"en": {`# SQL for beginners - lesson 3
Example table customers: name §phname§, email §phemail§, card §fixpan§, id §uuid§. Try SELECT name FROM customers.
Never store full card numbers; this lesson uses the published test card only. Version of the sample database: §ver§.`},
			"ja": {`# SQL入門 第3回
サンプルテーブル：名前 §phname§、メール §phemail§、カード §fixpan§、ID §uuid§。
本物のカード番号は保存しないこと。サンプルDBの版 §ver§。`},
			"pt": {`# SQL para iniciantes - aula 3
Tabela de exemplo: nome §phname§, e-mail §phemail§, cartão §fixpan§. Versão do banco de exemplo §ver§.`},
			"hi": {`# SQL की शुरुआत - पाठ 3
उदाहरण तालिका: नाम §phname§, ईमेल §phemail§, कार्ड §fixpan§। नमूना डेटाबेस संस्करण §ver§।`},
			"ar": {`# مقدمة في SQL - الدرس 3
جدول مثال: الاسم §phname§، البريد §phemail§، البطاقة §fixpan§. إصدار قاعدة العينة §ver§.`},
		}},
		bt{ID: "meeting_agenda_clean", Dept: "corp", Tier: "internal", N: 12, Fmts: fm("docx md txt"), Fr: F{
			"en": {`# Agenda - monthly operations review
1. Safety figures
2. Delivery performance against plan
3. Warehouse project, phase 2
4. Any other business
Dial-in and room booking: §rolemail§. Next review on §date§.`},
			"de": {`# Tagesordnung Betriebsrunde
1. Arbeitssicherheit
2. Liefertreue
3. Lagerprojekt Phase 2
4. Verschiedenes
Raumbuchung: §rolemail§`},
			"zh": {`# 运营月会议程
1. 安全指标
2. 交付表现
3. 仓库项目二期
4. 其他事项
会议室预订：§rolemail§`},
		}},
		bt{ID: "network_notes_clean", Dept: "eng", Tier: "internal", N: 9, Fmts: fm("md txt"), Fr: F{
			"en": {`# Notes on addressing
We use /24 networks with the mask §netmask§ and the loopback §loopback§ for local services. The monitoring MIB root is §oid§.
Public docs at §pubhost§. Lesson: version numbers such as §ver§ are not addresses.`},
		}},
	)
}
