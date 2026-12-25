package documents

// Papers from offices further away: India, the Gulf and East Asia.
func init() {
	prDoc("in_kyc_letter", "banking", "restricted", 8, prOffi, map[string][]string{
		"en-IN": {`# Know your customer update

Name of holder: §person§
Date of birth: §dob§
Aadhaar: §aadhaar§ · PAN: §inpan§
Communication address: §addr§
Mobile: §phone§ · Email: §email§

Kindly credit refunds to account §acct§.`, `Respected Sir/Madam,

I, §person§, resident of §addr§, submit my PAN §inpan§ and passport §passport§ for the address change. My contact number is §phone§.

Yours faithfully,
§person§`},
		"hi": {`# ग्राहक पहचान अद्यतन

खाताधारक: §person§
जन्म तिथि: §dob§
आधार: §aadhaar§
पता: §addr§
मोबाइल: §phone§

कृपया खाता संख्या §acct§ में राशि जमा करें।`},
	})
	prDoc("in_salary_letter", "hr", "restricted", 8, prOffi, map[string][]string{
		"en-IN": {`# Revision of compensation

Dear §person§,

With effect from §date§ your annual package stands revised to §salary§. ⟦employment.performance|Your rating for the year was outstanding⟧.

Employee code §empid§ · PAN §inpan§`},
		"hi": {`# वेतन संशोधन पत्र

प्रिय §person§,

§date§ से आपका वार्षिक वेतन §salary§ होगा। कर्मचारी कोड §empid§।`},
	})
	prDoc("in_vendor_circular", "corp", "internal", 10, prNotes, map[string][]string{
		"en-IN": {`# Circular to all vendors

Kindly note that invoices must quote the order number, for example §pr_order§, and the e-way reference §num§§num#2§.

Deliveries are received at §pr_shopaddr§ on working days. For queries write to §rolemail§.

Management reserves the right to revise these terms.`},
		"hi": {`# सभी विक्रेताओं के लिए सूचना

कृपया हर बिल पर ऑर्डर संख्या §pr_order§ जैसी संख्या लिखें। माल §pr_shopaddr§ पर लिया जाएगा।

प्रश्न के लिए §rolemail§ पर लिखें।`},
	})
	prDoc("ar_employee_file", "hr", "restricted", 9, prNotes, map[string][]string{
		"ar": {`# ملف موظف

الاسم: §person§
تاريخ الميلاد: §dob§
رقم جواز السفر: §passport§
العنوان: §addr§
الهاتف: §phone§
البريد الإلكتروني: §email§
الراتب السنوي: §salary§
رقم الآيبان: §iban§`, `# طلب إجازة مرضية

مقدم الطلب: §person§، الرقم الوظيفي §empid§.

⟦health.condition|أجرى الموظف عملية في القلب ويحتاج إلى راحة لمدة شهر⟧.

للتواصل: §phone§`},
	})
	prDoc("ar_public_notice", "public_sector", "public", 12, prNotes, map[string][]string{
		"ar": {`# إعلان للعملاء

يسرنا الإعلان عن افتتاح فرعنا الجديد في §pr_shopaddr§.

رقم الطلب يبدأ بمثل §pr_order§. للاستفسار: §pr_hotline§ أو §rolemail§.

الأسعار تبدأ من §money§.`},
	})
	prDoc("ja_customer_record", "support", "confidential", 8, prNotes, map[string][]string{
		"ja": {`# お客様対応記録

氏名：§person§
生年月日：§dob§
住所：§addr§
電話番号：§phone§
メール：§email§
マイナンバー：§mynum§

次回の連絡は§date§の予定です。`},
	})
	prDoc("ja_product_notice", "retail", "public", 12, prNotes, map[string][]string{
		"ja": {`# 製品に関するお知らせ

型番 §sku§（JANコード §pr_gtin§）の一部で不具合が確認されました。製造番号 §pr_serial§ の範囲が対象です。

お問い合わせ：§pr_hotline§　§rolemail§`},
	})
	prDoc("zh_employee_registration", "hr", "restricted", 8, prNotes, map[string][]string{
		"zh": {`# 员工登记表

姓名：§person§
出生日期：§dob§
身份证号：§cnid§
住址：§addr§
联系电话：§phone§
电子邮箱：§email§
年薪：§salary§
工号：§empid§`},
	})
	prDoc("zh_price_notice", "retail", "public", 12, prNotes, map[string][]string{
		"zh": {`# 价格调整通知

自§date§起，商品 §sku§（条码 §pr_gtin§）调整为 §money§。订单号示例 §pr_order§。

客服热线：§pr_hotline§，邮箱：§rolemail§。`},
	})
}
