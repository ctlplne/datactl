package documents

// Do not read this file if you work on detectors. It holds the column
// definitions, report lines and notes of the table types of the blind split of
// the document corpus.

import (
	"strings"

	"github.com/ctlplne/datactl/lab/dataset/synth"
)

// ltab is a table type whose columns, report lines and cell texts differ by
// language. Cols uses the column description language of tab.
type ltab struct {
	ID, Dept, Tier string
	N              int
	Formats        []string
	Rows           [2]int
	Pre, Post      map[string][]string
	Cols           map[string][]string
	Sheets         int
	NoHeader       bool
}

func (t ltab) spec() *Spec {
	var langs []string
	for _, tag := range Tags {
		if len(t.Cols[tag]) > 0 || (strings.HasPrefix(tag, "en-") && len(t.Cols["en"]) > 0) {
			langs = append(langs, tag)
		}
	}
	per := map[string]*Spec{}
	for _, tag := range langs {
		cols := t.Cols[tag]
		if len(cols) == 0 {
			cols = t.Cols["en"]
		}
		pre, post := t.Pre[tag], t.Post[tag]
		if len(pre) == 0 && !strings.HasPrefix(tag, "en-") {
			pre = nil
		}
		if len(pre) == 0 && strings.HasPrefix(tag, "en-") {
			pre = t.Pre["en"]
		}
		if len(post) == 0 && strings.HasPrefix(tag, "en-") {
			post = t.Post["en"]
		}
		per[tag] = tabSpec("blind", tab{ID: t.ID, Dept: t.Dept, Slug: strings.ReplaceAll(t.ID, "_", "-"), Tier: t.Tier, N: t.N, Langs: langs, Formats: t.Formats,
			Cols: cols, Rows: t.Rows, Pre: pre, Post: post, Sheets: t.Sheets})
	}
	n := t.N
	if n == 0 {
		n = 3 * len(langs)
	}
	n = max(len(langs), n*3/4)
	s := &Spec{ID: t.ID, Dept: t.Dept, Slug: strings.ReplaceAll(t.ID, "_", "-"), Split: "blind", N: n, Langs: langs, Formats: t.Formats, Prose: true, Tier: tierOf(t.Tier)}
	s.Gen = func(g *G) []byte {
		if t.NoHeader {
			return g.noHeader(t)
		}
		return per[g.Lang].Gen(g)
	}
	return s
}

// noHeader writes the rows with no header line at all, as exports of old
// systems do. The table is built by the same row writer as every other table.
func (g *G) noHeader(t ltab) []byte {
	cols := t.Cols[g.Lang]
	if len(cols) == 0 {
		cols = t.Cols["en"]
	}
	defs := parseCols(cols)
	g.typos = false
	g.Note("no header line: columns are known only from their position")
	n := g.R.Range(t.Rows[0], t.Rows[1])
	tb := &Table{Name: t.ID}
	for r := 0; r < n; r++ {
		clear(g.slots)
		g.idents = map[string]synth.Name{}
		row := make([]string, len(defs))
		for i, c := range defs {
			g.region = "column:" + c.head
			if g.Fmt == "csv" || g.Fmt == "tsv" {
				g.region = "body"
			}
			row[i] = g.cell(c, r)
		}
		tb.Rows = append(tb.Rows, row)
	}
	switch g.Fmt {
	case "csv", "tsv":
		eol := "\n"
		if g.R.Chance(1, 5) {
			eol = "\r\n" // old systems end records with carriage return and line feed
		}
		return g.Text(renderDelimited(tb, g.delim(), false, false, eol))
	}
	return g.RenderTable(tb)
}

func bltab(ts ...ltab) {
	for _, t := range ts {
		reg(t.spec())
	}
}

func init() {
	bltab(
		ltab{ID: "sheet_five_headers", Dept: "finance", Tier: "restricted", N: 24, Formats: fm("xlsx ods"), Rows: [2]int{8, 22}, Sheets: 2,
			Pre: map[string][]string{
				"en": {"§org§ - Group payroll cost allocation", "Prepared by Finance, version 3 (draft)", "Currency: local, amounts annual gross", "Cost centres as per tab 2", "Do not change the grey columns"},
				"de": {"§org§ - Personalkostenverteilung", "Erstellt vom Controlling, Stand §date§", "Beträge brutto jährlich", "Kostenstellen siehe Blatt 2", "Graue Spalten nicht ändern"},
				"ja": {"§org§ 人件費配賦表", "経理部作成（第3版）", "金額は年額・総支給", "コストセンターはシート2参照", "灰色の列は変更しないでください"},
				"es": {"§org§ - Reparto de costes de personal", "Elaborado por Administración, versión 2", "Importes brutos anuales", "Centros de coste en la hoja 2", "No modificar las columnas grises"},
				"zh": {"§org§ 人工成本分摊表", "财务部编制，第3版", "金额为年度税前", "成本中心见第二页", "灰色列请勿修改"},
				"ar": {"§org§ - توزيع تكاليف الرواتب", "إعداد الإدارة المالية، النسخة الثالثة", "المبالغ سنوية إجمالية", "مراكز التكلفة في الورقة الثانية", "لا تعدّل الأعمدة الرمادية"},
			},
			Cols: map[string][]string{
				"en-GB": {"Name=person", "Staff no=empid", "Cost centre=w:4100|4200|5100", "Annual gross=salary", "IBAN=iban?30"},
				"de":    {"Name=person", "Personalnr.=empid", "Kostenstelle=w:4100|4200|5100", "Jahresbrutto=salary", "IBAN=iban?30"},
				"ja":    {"氏名=person", "社員番号=empid", "部門=w:4100|4200|5100", "年額=salary", "口座=acct?30"},
				"es":    {"Nombre=person", "Nº empleado=empid", "Centro=w:4100|4200|5100", "Bruto anual=salary", "IBAN=iban?30"},
				"zh":    {"姓名=person", "工号=empid", "成本中心=w:4100|4200|5100", "年薪=salary", "银行账号=acct?30"},
				"ar":    {"الاسم=person", "الرقم الوظيفي=empid", "مركز التكلفة=w:4100|4200|5100", "الراتب السنوي=salary"},
			}},
		ltab{ID: "db_dump_bad_columns", Dept: "eng", Tier: "confidential", N: 24, Formats: fm("sql csv json"), Rows: [2]int{8, 20},
			Cols: map[string][]string{
				"en-US": {"c01=person", "c02=email", "c03=phone?20", "c04=addr", "c05=dob", "c06=w:A|B|C", "c07=ssn"},
				"fr":    {"a=person", "b=email", "c=phone?20", "d=addr", "e=dob", "f=w:A|B|C", "g=nir"},
				"es":    {"x1=person", "x2=email", "x3=phone?20", "x4=addr", "x5=dob", "x6=w:A|B|C", "x7=dni"},
				"pt":    {"f1=person", "f2=email", "f3=phone?20", "f4=addr", "f5=dob", "f6=w:A|B|C", "f7=cpf"},
				"pl":    {"k1=person", "k2=email", "k3=phone?20", "k4=addr", "k5=dob", "k6=w:A|B|C", "k7=pesel"},
				"it":    {"v1=person", "v2=email", "v3=phone?20", "v4=addr", "v5=dob", "v6=w:A|B|C", "v7=cf"},
			}},
		ltab{ID: "survey_free_text", Dept: "marketing", Tier: "restricted", N: 28, Formats: fm("csv xlsx json"), Rows: [2]int{8, 16},
			Cols: map[string][]string{
				"en-GB": {"Respondent=person", "Email=email?40", "Comment=t:⟦health.condition|Since my diagnosis of multiple sclerosis I can only work part time.⟧^Parking is a nightmare, please do something.^⟦health.condition|I live with type 1 diabetes and need to eat at fixed times.⟧^Staff were lovely."},
				"de":    {"Teilnehmer=person", "E-Mail=email?40", "Kommentar=t:⟦health.condition|Seit meiner Krebsbehandlung brauche ich flexible Arbeitszeiten.⟧^Die Kantine ist zu teuer.^⟦health.condition|Ich habe eine Depression und nehme Antidepressiva.⟧^Alles bestens."},
				"nl":    {"Respondent=person", "E-mail=email?40", "Opmerking=t:⟦health.condition|Door mijn reuma kan ik niet lang staan.⟧^De parkeerplaats is te klein.^Geen opmerkingen."},
				"sv":    {"Svarande=person", "E-post=email?40", "Kommentar=t:⟦health.condition|På grund av min epilepsi kan jag inte köra bil till jobbet.⟧^Lunchen är för dyr.^Allt bra."},
				"es":    {"Encuestado=person", "Correo=email?40", "Comentario=t:⟦health.condition|Por mi enfermedad de Crohn necesito acceso rápido a un baño.⟧^El aparcamiento es pequeño.^Sin comentarios."},
				"pt":    {"Respondente=person", "E-mail=email?40", "Comentário=t:⟦health.condition|Por causa da minha asma não posso trabalhar perto da cozinha.⟧^O estacionamento é pequeno.^Tudo ótimo."},
				"ar":    {"المشارك=person", "البريد=email?40", "تعليق=t:⟦health.condition|بسبب مرض السكري أحتاج إلى فترات راحة منتظمة.⟧^موقف السيارات صغير.^لا ملاحظات."},
				"hi":    {"उत्तरदाता=person", "ईमेल=email?40", "टिप्पणी=t:⟦health.condition|मुझे उच्च रक्तचाप है इसलिए रात की पाली में काम नहीं कर सकता।⟧^कैंटीन महंगी है।^सब ठीक है।"},
				"zh":    {"受访者=person", "邮箱=email?40", "意见=t:⟦health.condition|我患有哮喘，不适合在粉尘车间工作。⟧^食堂太贵。^没有意见。"},
			}},
		ltab{ID: "gps_trail_export", Dept: "logistics", Tier: "confidential", N: 24, Formats: fm("csv ndjson json"), Rows: [2]int{12, 30},
			Cols: map[string][]string{
				"en-GB": {"device=imei", "time=d", "position=geo", "driver=user?30"},
				"sv":    {"enhet=imei", "tid=d", "position=geo", "förare=user?30"},
				"de":    {"Gerät=imei", "Zeit=d", "Position=geo", "Fahrer=user?30"},
				"pt":    {"aparelho=imei", "hora=d", "posição=geo", "motorista=user?30"},
				"ja":    {"端末=imei", "日時=d", "位置=geo", "運転者=user?30"},
				"zh":    {"设备=imei", "时间=d", "位置=geo", "司机=user?30"},
				"ar":    {"الجهاز=imei", "الوقت=d", "الموقع=geo", "السائق=user?30"},
			}},
		ltab{ID: "mailing_list_export", Dept: "marketing", Tier: "confidential", N: 21, Formats: fm("csv json tsv xlsx"), Rows: [2]int{15, 40},
			Cols: map[string][]string{
				"en-US": {"email=email", "name=person?25", "subscribed=d", "source=w:web|event|import"},
				"es":    {"correo=email", "nombre=person?25", "alta=d", "origen=w:web|feria|importado"},
				"pt":    {"email=email", "nome=person?25", "inscrito=d", "origem=w:site|evento|importado"},
				"it":    {"email=email", "nome=person?25", "iscritto=d", "fonte=w:sito|evento|importato"},
				"hi":    {"ईमेल=email", "नाम=person?25", "तारीख=d", "स्रोत=w:वेब|इवेंट|आयात"},
				"ar":    {"البريد=email", "الاسم=person?25", "التاريخ=d", "المصدر=w:موقع|فعالية|استيراد"},
				"zh":    {"邮箱=email", "姓名=person?25", "订阅日期=d", "来源=w:网站|活动|导入"},
			}},
		ltab{ID: "inventory_clean", Dept: "logistics", Tier: "internal", N: 28, Formats: fm("csv xlsx json html"), Rows: [2]int{12, 30},
			Cols: map[string][]string{
				"en-GB": {"Part=sku", "EAN=ean", "Lot=lotno", "Name=prodperson", "Price=amt:3-400", "Release=ver"},
				"de":    {"Artikel=sku", "EAN=ean", "Charge=lotno", "Bezeichnung=prodperson", "Preis=amt:3-400", "Firmware=ver"},
				"ja":    {"品番=sku", "JAN=ean", "ロット=lotno", "品名=prodperson", "価格=amt:3-400"},
				"zh":    {"货号=sku", "条码=ean", "批号=lotno", "品名=prodperson", "价格=amt:3-400"},
				"ar":    {"رمز الصنف=sku", "الباركود=ean", "رقم الدفعة=lotno", "الاسم=prodperson", "السعر=amt:3-400"},
				"pt":    {"Código=sku", "EAN=ean", "Lote=lotno", "Nome=prodperson", "Preço=amt:3-400"},
				"hi":    {"कोड=sku", "बारकोड=ean", "बैच=lotno", "नाम=prodperson", "मूल्य=amt:3-400"},
			}},
		ltab{ID: "sensor_readings_clean", Dept: "eng", Tier: "internal", N: 15, Formats: fm("csv ndjson tsv"), Rows: [2]int{30, 80},
			Cols: map[string][]string{
				"en-GB": {"time=d", "device=uuid", "value=amt:1-90", "firmware=ver", "release=build"},
				"fr":    {"heure=d", "capteur=uuid", "valeur=amt:1-90", "firmware=ver"},
				"pl":    {"czas=d", "czujnik=uuid", "wartość=amt:1-90", "wersja=ver"},
				"sv":    {"tid=d", "givare=uuid", "värde=amt:1-90", "version=ver"},
				"ja":    {"時刻=d", "センサー=uuid", "値=amt:1-90", "版=ver"},
			}},
		ltab{ID: "statistics_table_clean", Dept: "marketing", Tier: "public", N: 21, Formats: fm("xlsx csv html ods"), Rows: [2]int{6, 14},
			Cols: map[string][]string{
				"en-GB": {"Region=w:North|South|East|West|Central", "Respondents=n:40-900", "Average income=avgsalary", "Satisfied (pct)=pct"},
				"it":    {"Regione=w:Nord|Sud|Est|Ovest|Centro", "Rispondenti=n:40-900", "Reddito medio=avgsalary", "Soddisfatti (%)=pct"},
				"pl":    {"Region=w:północ|południe|wschód|zachód|centrum", "Respondenci=n:40-900", "Średni dochód=avgsalary", "Zadowoleni (%)=pct"},
				"hi":    {"क्षेत्र=w:उत्तर|दक्षिण|पूर्व|पश्चिम|मध्य", "उत्तरदाता=n:40-900", "औसत आय=avgsalary", "संतुष्ट (%)=pct"},
				"zh":    {"地区=w:华北|华东|华南|西南|华中", "受访人数=n:40-900", "平均收入=avgsalary", "满意度(%)=pct"},
				"ar":    {"المنطقة=w:الشمال|الجنوب|الشرق|الغرب|الوسط", "عدد المشاركين=n:40-900", "متوسط الدخل=avgsalary", "نسبة الرضا=pct"},
				"sv":    {"Region=w:norr|söder|öster|väster|mitt", "Svarande=n:40-900", "Medelinkomst=avgsalary", "Nöjda (%)=pct"},
			}},
		ltab{ID: "legacy_account_list_clean", Dept: "finance", Tier: "internal", N: 18, Formats: fm("csv xlsx tsv"), Rows: [2]int{10, 25},
			Cols: map[string][]string{
				"de": {"Kundennr.=custno", "Altkonto (alt)=badiban", "Auftrag=order", "Paket=ordercard"},
				"fr": {"N° client=custno", "Ancien compte=badiban", "Commande=order", "Colis=ordercard"},
				"nl": {"Klantnr=custno", "Oud rekeningnr=badiban", "Order=order", "Pakket=ordercard"},
				"es": {"Nº cliente=custno", "Cuenta antigua=badiban", "Pedido=order", "Envío=ordercard"},
				"pt": {"Cliente nº=custno", "Conta antiga=badiban", "Pedido=order", "Encomenda=ordercard"},
				"it": {"N. cliente=custno", "Vecchio conto=badiban", "Ordine=order", "Spedizione=ordercard"},
			}},
		ltab{ID: "ward_register", Dept: "health", Tier: "restricted", N: 24, Formats: fm("csv xlsx tsv ods"), Rows: [2]int{8, 18},
			Cols: map[string][]string{
				"en-GB": {"Patient=person", "NHS no=nhs", "Bed=w:A3|B1|C2|D4", "Note=t:⟦health.condition|Admitted with a chest infection, on intravenous antibiotics.⟧^⟦health.condition|Post-operative day 2 after hip replacement.⟧^Awaiting transport."},
				"es":    {"Paciente=person", "Cama=w:A3|B1|C2|D4", "Nota=t:⟦health.condition|Ingresado por neumonía, en tratamiento con antibióticos.⟧^⟦health.condition|Tras operación de cadera, segundo día.⟧^Pendiente de alta."},
				"pt":    {"Paciente=person", "Leito=w:A3|B1|C2|D4", "Observação=t:⟦health.condition|Internado por pneumonia, usando antibióticos.⟧^⟦health.condition|Pós-operatório de hérnia, estável.⟧^Aguardando alta."},
				"it":    {"Paziente=person", "Letto=w:A3|B1|C2|D4", "Nota=t:⟦health.condition|Ricoverato per scompenso cardiaco, in terapia diuretica.⟧^⟦health.condition|Frattura del femore, in attesa di intervento.⟧^Dimissione domani."},
				"hi":    {"मरीज़=person", "बिस्तर=w:A3|B1|C2|D4", "टिप्पणी=t:⟦health.condition|निमोनिया के कारण भर्ती, एंटीबायोटिक चल रही है।⟧^⟦health.condition|मधुमेह के कारण इंसुलिन की निगरानी।⟧^छुट्टी कल।"},
				"ar":    {"المريض=person", "السرير=w:A3|B1|C2|D4", "ملاحظة=t:⟦health.condition|دخل المستشفى بسبب التهاب رئوي ويتلقى مضادات حيوية.⟧^⟦health.condition|يعاني من الفشل الكلوي ويحتاج إلى غسيل الكلى.⟧^الخروج غداً."},
				"zh":    {"患者=person", "床位=w:A3|B1|C2|D4", "备注=t:⟦health.condition|因肺炎入院，正在使用抗生素治疗。⟧^⟦health.condition|糖尿病患者，需要监测血糖。⟧^明日出院。"},
				"ja":    {"患者=person", "病床=w:A3|B1|C2|D4", "備考=t:⟦health.condition|肺炎で入院、抗菌薬を投与中。⟧^⟦health.condition|糖尿病のためインスリン管理が必要。⟧^明日退院予定。"},
			}},
		ltab{ID: "phone_contact_export", Dept: "sales", Tier: "confidential", N: 28, Formats: fm("csv tsv xlsx"), Rows: [2]int{15, 40},
			Cols: map[string][]string{
				"en-IN": {"Name=person", "Mobile=phone", "Email=email?40", "Note=t:^^Met at the fair on §date§^Wife's number is §phone#2§"},
				"ja":    {"氏名=person", "携帯=phone", "メール=email?40", "メモ=t:^^展示会で名刺交換^奥様の番号 §phone#2§"},
				"zh":    {"姓名=person", "手机=phone", "邮箱=email?40", "备注=t:^^展会上认识^爱人电话 §phone#2§"},
				"ar":    {"الاسم=person", "الجوال=phone", "البريد=email?40", "ملاحظة=t:^^التقينا في المعرض^رقم الزوجة §phone#2§"},
				"hi":    {"नाम=person", "मोबाइल=phone", "ईमेल=email?40", "टिप्पणी=t:^^मेले में मुलाकात हुई^पत्नी का नंबर §phone#2§"},
				"pt":    {"Nome=person", "Celular=phone", "E-mail=email?40", "Obs=t:^^Conheci na feira^Telefone da esposa §phone#2§"},
				"de":    {"Name=person", "Handy=phone", "Mail=email?40", "Notiz=t:^^Messe Hannover^Festnetz privat §phone#2§"},
			}},
		ltab{ID: "membership_dues", Dept: "finance", Tier: "confidential", N: 24, Formats: fm("csv xlsx ods tsv"), Rows: [2]int{10, 28},
			Cols: map[string][]string{
				"it": {"Socio=person", "IBAN=iban", "Quota=amt:20-120", "Scadenza=d"},
				"pl": {"Członek=person", "IBAN=iban", "Składka=amt:20-120", "Termin=d"},
				"sv": {"Medlem=person", "IBAN=iban", "Avgift=amt:20-120", "Förfaller=d"},
				"nl": {"Lid=person", "IBAN=iban", "Contributie=amt:20-120", "Vervaldatum=d"},
				"pt": {"Sócio=person", "Conta=acct", "Mensalidade=amt:20-120", "Vencimento=d"},
				"es": {"Socio=person", "IBAN=iban", "Cuota=amt:20-120", "Vencimiento=d"},
			}},
		ltab{ID: "fuel_card_log", Dept: "logistics", Tier: "restricted", N: 18, Formats: fm("csv xlsx tsv"), Rows: [2]int{10, 25},
			Cols: map[string][]string{
				"en-US": {"Driver=person", "Card=pan", "Exp=expiry", "Litres=amt:20-90", "Station=w:Shell|BP|Esso|Total"},
				"de":    {"Fahrer=person", "Karte=pan", "Gültig bis=expiry", "Liter=amt:20-90"},
				"pl":    {"Kierowca=person", "Karta=pan", "Ważna do=expiry", "Litry=amt:20-90"},
			}},
		ltab{ID: "grades_export", Dept: "education", Tier: "confidential", N: 24, Formats: fm("csv xlsx ods"), Rows: [2]int{12, 30},
			Cols: map[string][]string{
				"de": {"Name=person", "Matrikel=studno", "Note=amt:1-5", "Kurs=w:Analysis|Statistik|Informatik"},
				"pl": {"Student=person", "Indeks=studno", "Ocena=amt:2-5", "Kurs=w:Analiza|Statystyka|Informatyka"},
				"ja": {"学生=person", "学籍番号=studno", "成績=amt:1-5", "科目=w:解析|統計|情報"},
				"zh": {"学生=person", "学号=studno", "成绩=amt:60-100", "课程=w:数学|统计|计算机"},
				"ar": {"الطالب=person", "الرقم الجامعي=studno", "الدرجة=amt:60-100", "المقرر=w:تحليل|إحصاء|حاسوب"},
				"hi": {"छात्र=person", "रोल नं=studno", "अंक=amt:40-100", "विषय=w:गणित|सांख्यिकी|कंप्यूटर"},
			}},
		ltab{ID: "transaction_export", Dept: "finance", Tier: "confidential", N: 21, Formats: fm("csv xlsx json"), Rows: [2]int{12, 30},
			Cols: map[string][]string{
				"en-GB": {"Account holder=person", "IBAN=iban", "Date=d", "Amount=txn", "Reference=ref"},
				"fr":    {"Titulaire=person", "IBAN=iban", "Date=d", "Montant=txn", "Référence=ref"},
				"de":    {"Kontoinhaber=person", "IBAN=iban", "Datum=d", "Betrag=txn", "Referenz=ref"},
				"es":    {"Titular=person", "IBAN=iban", "Fecha=d", "Importe=txn", "Referencia=ref"},
				"nl":    {"Rekeninghouder=person", "IBAN=iban", "Datum=d", "Bedrag=txn", "Kenmerk=ref"},
				"ar":    {"صاحب الحساب=person", "الآيبان=iban", "التاريخ=d", "المبلغ=txn"},
				"ja":    {"口座名義=person", "口座=acct", "日付=d", "金額=txn"},
			}},
		ltab{ID: "salary_sheet", Dept: "hr", Tier: "restricted", N: 24, Formats: fm("xlsx csv ods"), Rows: [2]int{10, 25},
			Cols: map[string][]string{
				"en-GB": {"Name=person", "Grade=w:G4|G5|G6|G7", "Salary=salary", "Bonus=bonus?40"},
				"zh":    {"姓名=person", "职级=w:P4|P5|P6|P7", "月薪=salary", "奖金=bonus?40"},
				"hi":    {"नाम=person", "ग्रेड=w:G4|G5|G6|G7", "वेतन=salary", "बोनस=bonus?40"},
				"ar":    {"الاسم=person", "الدرجة=w:G4|G5|G6|G7", "الراتب=salary", "المكافأة=bonus?40"},
				"pt":    {"Nome=person", "Cargo=w:Analista|Coordenador|Gerente", "Salário=salary", "Bônus=bonus?40"},
				"ja":    {"氏名=person", "等級=w:G4|G5|G6|G7", "年収=salary", "賞与=bonus?40"},
			}},
		ltab{ID: "timesheet_no_header", Dept: "hr", Tier: "confidential", N: 24, Formats: fm("csv tsv"), Rows: [2]int{15, 40}, NoHeader: true,
			Cols: map[string][]string{
				"de": {"Name=person", "Woche=d", "Std=n:20-48", "Leitung=person#2"},
				"pl": {"Name=person", "Tydzień=d", "Godz=n:20-48", "Kierownik=person#2"},
				"pt": {"Name=person", "Semana=d", "Horas=n:20-48", "Gestor=person#2"},
				"ar": {"Name=person", "Week=d", "Hours=n:20-48", "Manager=person#2"},
				"zh": {"Name=person", "Week=d", "Hours=n:20-48", "Manager=person#2"},
				"en": {"Name=person", "Week=d", "Hours=n:20-48", "Manager=person#2"},
			}},
		ltab{ID: "orders_no_header", Dept: "sales", Tier: "confidential", N: 24, Formats: fm("csv tsv"), Rows: [2]int{12, 30}, NoHeader: true,
			Cols: map[string][]string{
				"en-US": {"id=ref", "customer=person", "email=email", "card=pan", "exp=expiry", "total=amt:10-900"},
				"fr":    {"id=ref", "client=person", "email=email", "iban=iban", "total=amt:10-900"},
				"es":    {"id=ref", "cliente=person", "email=email", "iban=iban", "total=amt:10-900"},
				"ja":    {"id=ref", "customer=person", "tel=phone", "addr=addr", "total=amt:10-900"},
				"hi":    {"id=ref", "customer=person", "mobile=phone", "email=email", "total=amt:10-900"},
			}},
	)
}
