package documents

// Do not read this file if you work on detectors. It holds prose and column
// definitions of the blind split of the document corpus: assignments, cards,
// devices and case notes.

func init() {
	bltab(
		ltab{ID: "expat_register", Dept: "hr", Tier: "restricted", N: 21, Formats: fm("csv xlsx json"), Rows: [2]int{6, 16},
			Cols: map[string][]string{
				"en-US": {"Employee=person", "Home country ID A=sin?40", "ID B=tfn?40", "ID C=aumed?50", "ID D=nric?50", "ID E=itin?50", "Remark=t:^^visa renewal due §date§^spouse joins in spring"},
				"en-GB": {"Employee=person", "ID A=curp?40", "ID B=zaid?40", "ID C=rrn?50", "ID D=ahv?50", "ID E=mbi?60", "Remark=t:^^visa renewal due §date§^"},
				"es":    {"Empleado=person", "Documento A=curp?40", "Documento B=zaid?50", "Documento C=sin?50", "Observación=t:^^renovar visado^"},
				"pt":    {"Funcionário=person", "Documento A=nric?40", "Documento B=ahv?50", "Documento C=rrn?50", "Obs=t:^^renovar visto em §date§^"},
			}},
		ltab{ID: "access_control_export", Dept: "eng", Tier: "restricted", N: 24, Formats: fm("csv json xlsx"), Rows: [2]int{8, 22},
			Cols: map[string][]string{
				"en-GB": {"Name=person", "Badge=empid", "Template=bio", "Last seen=d"},
				"de":    {"Name=person", "Ausweis=empid", "Vorlage=bio", "Zuletzt=d"},
				"ja":    {"氏名=person", "社員証=empid", "指紋=bio", "最終=d"},
				"zh":    {"姓名=person", "工牌=empid", "指纹=bio", "最后=d"},
				"ar":    {"الاسم=person", "البطاقة=empid", "البصمة=bio", "آخر دخول=d"},
				"hi":    {"नाम=person", "बैज=empid", "फिंगरप्रिंट=bio", "अंतिम=d"},
			}},
		ltab{ID: "prospect_list_bundles", Dept: "marketing", Tier: "restricted", N: 21, Formats: fm("csv xlsx tsv"), Rows: [2]int{10, 28},
			Cols: map[string][]string{
				"en-US": {"Prospect=bundle", "Segment=w:A|B|C", "Last contact=d"},
				"de":    {"Interessent=bundle", "Segment=w:A|B|C", "Letzter Kontakt=d"},
				"fr":    {"Prospect=bundle", "Segment=w:A|B|C", "Dernier contact=d"},
				"nl":    {"Prospect=bundle", "Segment=w:A|B|C", "Laatste contact=d"},
				"sv":    {"Prospekt=bundle", "Segment=w:A|B|C", "Senaste kontakt=d"},
				"pl":    {"Kontakt=bundle", "Segment=w:A|B|C", "Ostatni kontakt=d"},
			}},
		ltab{ID: "mobile_device_lease", Dept: "eng", Tier: "internal", N: 24, Formats: fm("csv xlsx tsv"), Rows: [2]int{8, 24},
			Cols: map[string][]string{
				"en-GB": {"User=person", "IMEI=imei", "Wi-Fi MAC=mac", "SIM number=phone"},
				"es":    {"Usuario=person", "IMEI=imei", "MAC wifi=mac", "Línea=phone"},
				"it":    {"Utente=person", "IMEI=imei", "MAC wifi=mac", "Numero=phone"},
				"pl":    {"Użytkownik=person", "IMEI=imei", "MAC wifi=mac", "Numer=phone"},
				"sv":    {"Användare=person", "IMEI=imei", "MAC wifi=mac", "Nummer=phone"},
				"nl":    {"Gebruiker=person", "IMEI=imei", "MAC wifi=mac", "Nummer=phone"},
				"hi":    {"उपयोगकर्ता=person", "IMEI=imei", "MAC=mac", "नंबर=phone"},
			}},
	)
	blind(
		bt{ID: "card_details_by_mail", Dept: "sales", Tier: "restricted", N: 18, Fmts: fm("eml txt docx"), Fr: F{
			"en-US": {`# Re: pay the invoice by card
Hi, the portal keeps timing out so here are my card details for the invoice: §person#1§, card §pan#1§, expiry §expiry#1§, security code §cvv#1§. Billing address §addr#1§.
Please confirm when taken.`},
			"en-GB": {`# card payment over the phone - notes
Customer §person#1§ gave card §pan#1§, exp §expiry#1§, CVV §cvv#1§, tel §phone#1§. Charged by the agent, receipt posted.`},
			"de": {`# Kartenzahlung per Mail
Guten Tag, hier meine Kreditkarte: Inhaber §person#1§, Nummer §pan#1§, gültig bis §expiry#1§, Prüfziffer §cvv#1§. Rechnungsadresse: §addr#1§.`},
			"fr": {`# Paiement par carte
Bonjour, voici ma carte : titulaire §person#1§, numéro §pan#1§, expiration §expiry#1§, cryptogramme §cvv#1§.`},
			"es": {`# Pago con tarjeta por correo
Hola, mi tarjeta: titular §person#1§, número §pan#1§, caduca §expiry#1§, CVV §cvv#1§. Dirección: §addr#1§.`},
			"ja": {`# カードでのお支払い
カード名義 §person#1§、番号 §pan#1§、有効期限 §expiry#1§、セキュリティコード §cvv#1§。ご請求先 §addr#1§。`},
		}},
		bt{ID: "terminal_debug_dump", Dept: "eng", Tier: "restricted", N: 6, Fmts: fm("log"), Raw: true, Fr: F{
			"en": {`DEBUG pos-sim 3.1 §build§
DEBUG read card swipe raw: §track2#1§
DEBUG sending authorisation request, terminal id T-01, merchant §org§
DEBUG response 00 approved
DEBUG read card swipe raw: §track2#2§
DEBUG response 05 declined`},
		}},
		bt{ID: "azure_pipeline_vars", Dept: "eng", Tier: "restricted", N: 9, Fmts: fm("yaml"), Raw: true, Fr: F{
			"en": {`variables:
  environment: staging
  AZURE_CLIENT_ID: 7c1c2c3a-0000-4000-8000-000000000001
  AZURE_CLIENT_SECRET: "§azsecret§"
  STORAGE_KEY: "§azkey§"
  # placeholder used in the template: §secretph§
steps:
  - script: ./deploy.sh`},
		}},
		bt{ID: "medicare_card_description", Dept: "identity", Tier: "restricted", N: 9, Fmts: fm("txt md docx"), Note: "description of a photo of a card", Fr: F{
			"en-US": {`# Photo 17 - insurance card, front
[Image description: photo of a Medicare card on a desk, partly covered by a pen.]
Name on card: §person#1§
Medicare number: §mbi#1§
Date of birth on the form beside it: §dob#1§
Secondary plan member ID: §memberid#1§`},
		}},
		bt{ID: "caseworker_note", Dept: "health", Tier: "restricted", N: 20, Fmts: fm("docx txt pdf"), Fr: F{
			"en-GB": {`# Caseworker note
Client: §person#1§, phone §phone#1§
⟦personal.nationality|§person#1§ is an Eritrean national who arrived in the UK last year and has applied for asylum.⟧
⟦health.condition|§person#1§ reports nightmares and has been referred for trauma counselling.⟧
Next appointment §date§.`},
			"de": {`# Beratungsnotiz
Klient: §person#1§, Tel. §phone#1§
⟦personal.nationality|§person#1§ ist syrischer Staatsangehöriger und hat Asyl beantragt.⟧
Nächster Termin §date§.`},
			"sv": {`# Handläggaranteckning
Klient: §person#1§, tel. §phone#1§
⟦personal.nationality|§person#1§ är afghansk medborgare och har ansökt om uppehållstillstånd.⟧`},
			"nl": {`# Notitie hulpverlener
Cliënt: §person#1§, tel. §phone#1§
⟦personal.nationality|§person#1§ heeft de Somalische nationaliteit en wacht op een verblijfsvergunning.⟧`},
			"ar": {`# ملاحظة الأخصائي الاجتماعي
المستفيد: §person#1§، هاتف §phone#1§
⟦personal.nationality|§person#1§ مواطن سوداني تقدم بطلب لجوء.⟧`},
		}},
	)
}
