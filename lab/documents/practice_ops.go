package documents

// Telecom, energy, travel, retail and support records.
func init() {
	prPlain("subscriber_record", "telecom", "restricted", "ini", 9, "en-GB", `; subscriber export
[subscriber]
name = §person§
dob = §dob§
address = §addr§
email = §email§
msisdn = §phone§
imei = §imei§
last_ip = §ip§
iban = §iban§`)
	prGridSpec(prTab{ID: "call_detail_records", Dept: "telecom", Tier: "confidential", Lang: "en-US nl", Formats: prDump, N: 10, Rows: [2]int{10, 30}, Bare: true, Cols: []string{
		"caller=phone", "called=phone#2", "seconds=n:1-3600", "imei=imei", "cell_position=pr_geo"}})
	prDoc("number_porting_request", "telecom", "confidential", 8, prOffi, map[string][]string{
		"en-GB": {`# Porting request §pr_docnum§

I, §person§, of §addr§, born §dob§, authorise the transfer of my number §phone§ to §org§.

Account number with the old provider: §acct§. Contact email §email§.`},
	})
	prDoc("energy_vulnerability_register", "energy", "restricted", 9, prNotes, map[string][]string{
		"en-GB": {`# Priority services register, new entry

Customer §person§, §addr§, telephone §phone§.

⟦health.condition|Relies on a home oxygen concentrator and must be warned of any supply interruption⟧.

Meter point §pr_meter§ · account §acct§`},
		"fr": {`# Registre des clients fragiles

Client §person§, §addr§, §phone§.

⟦health.condition|Sous dialyse à domicile, coupure à éviter absolument⟧.`},
	})
	prDoc("travel_itinerary", "hospitality", "restricted", 10, prWide, map[string][]string{
		"en-US": {`# Your itinerary

Flight ‹XQ|LM|ZT›§num§ on §date§, booking code ‹K7PQ2M|R4TT9A|MZ81QD›.

Passenger §person§ · passport §passport§ · born §dob§
Seat ‹12A|31F›. Hotel at §pr_shopaddr§, §pr_hotline§.

Card on file §pan§ exp §pr_exp§.`},
		"de": {`# Reiseplan

Reisender: §person§, Reisepass §passport§, geb. §dob§
Kontakt: §email§, §phone§

Hotel: §pr_shopaddr§`},
	})
	prDoc("hotel_registration_card", "hospitality", "restricted", 9, prOffi, map[string][]string{
		"en-GB": {`# Guest registration

| Guest | §person§ |
| Home address | §addr§ |
| Nationality | ⟦personal.nationality|Japanese⟧ |
| Passport | §passport§ |
| Date of birth | §dob§ |
| Email | §email§ |
| Payment card | §pan§ |
| Expiry | §expiry§ |

Room §num§, ‹two|three› nights.`},
		"it": {`# Scheda ospite

Cognome e nome: §person§
Residenza: §addr§
Cittadinanza: ⟦personal.nationality|svizzera⟧
Passaporto: §passport§
Telefono: §phone§`},
	})
	prGridSpec(prTab{ID: "loyalty_members_dump", Dept: "retail", Tier: "confidential", Lang: "en-US es pt sv", Formats: prGrid, N: 12, Bare: true, Cols: []string{
		"email=email", "name=person", "phone=phone", "birthday=dob", "address=addr", "points=n:0-20000", "last_ip=ip"}})
	prGridSpec(prTab{ID: "payment_tokens_export", Dept: "retail", Tier: "restricted", Lang: "en-GB de", Formats: prDump, N: 8, Bare: true, Cols: []string{
		"holder=person", "card_number=pan", "expiry=expiry", "order_id=pr_order", "amount=amt:1-900"}})
	prDoc("order_confirmation", "retail", "confidential", 9, prMails, map[string][]string{
		"en-GB": {`Hello §person§,

Order §pr_order§ is confirmed: ‹2|3› items, total §money§, paid with card §pr_masked§.

Delivering to: §addr§
We will text §phone§ on the day. Tracking §ups§.

§org§`},
		"nl": {`Beste §person§,

Je bestelling §pr_order§ is onderweg naar §addr§. We sturen een sms naar §phone§.

Zending §s10§.`},
	})
	prPlain("support_ticket_json", "support", "restricted", "json", 10, "en-US de", `{"ticket":"§pr_ticketno§","opened":"2025-0‹3|7›-1‹2|8›","requester":{"name":"§person§","email":"§email§","phone":"§phone§"},
 "subject":"cannot sign in","messages":[
  {"from":"§email§","text":"My username is §user§ and the password I tried is §passwd§, it says wrong."},
  {"from":"agent","text":"Please never send passwords. Sent a reset link. Seen your IP §ip§."}],
 "build":"§build§","request":"§pr_reqid§"}`, `{"ticket":"§pr_ticketno§","kunde":{"name":"§person§","mail":"§email§"},
 "nachrichten":[{"text":"Die Abbuchung ging vom Konto §iban§ ab, bitte prüfen. Rückruf unter §phone§."}],"version":"§ver§"}`)
	prDoc("delivery_driver_file", "logistics", "restricted", 9, prOffi, map[string][]string{
		"en-US": {`# Driver file

§person§ · employee §empid§ · DOB §dob§
CDL: §pr_dlic§ · SSN §ssn§
§addr§ · §phone§

⟦health.condition|Medical card notes insulin treated diabetes, annual review required⟧.`},
		"pl": {`# Teczka kierowcy

§person§, PESEL §pesel§
Adres: §addr§, tel. §phone§
Nr pracownika §pr_empno§

⟦health.condition|Orzeczenie lekarskie: musi prowadzić w okularach z powodu wady wzroku⟧.`},
	})
	prDoc("customs_declaration_person", "logistics", "confidential", 8, prOffi, map[string][]string{
		"en-GB": {`# Customs declaration, personal effects

Importer: §person§, §addr§
Passport: §passport§ · Phone: §phone§
Consignment §pr_consign§, declared value §money§.`},
	})
	prDoc("workplace_accident_report", "manufacturing", "restricted", 10, prOffi, map[string][]string{
		"en-GB": {`# Accident report §pr_docnum§

Injured person: §person§, age §pr_age§, staff number §empid§
Home: §addr§

On §date§ at the ‹press|packing› line. ⟦health.condition|A deep cut to the right hand needed eight stitches at hospital⟧.

Witness §person#2§. Reported by §person#3§.`},
		"de": {`# Unfallanzeige

Verletzte Person: §person§, geboren §dob§, Personalnummer §pr_empno§

⟦health.condition|Prellung der linken Schulter und Gehirnerschütterung nach Sturz von der Leiter⟧.

Ersthelfer: §person#2§`},
		"es": {`# Parte de accidente

Trabajador §person§, DNI §dni§.

⟦health.condition|Sufrió una quemadura de segundo grado en el antebrazo⟧.

Testigo: §person#2§`},
	})
	prPlain("visitor_log_export", "security", "confidential", "log", 9, "en-GB", `«6-18
2025-0‹4|9›-1‹1|7› ‹08|12|16›:‹05|44› visitor="§person§" host="§person#2§" badge=V‹101|233› company="§pr_firm§" mobile="§phone§"
»
2025-09-17 18:00 door B locked, printer §pr_serial§ offline`)
	prPlain("vpn_session_log", "security", "internal", "log", 10, "en-US", `«10-30
‹Mar|Jun|Sep› 1‹1|4› ‹03|09|22›:‹14|37›:‹02|48› §host§ vpnd[‹811|2044›]: user=§user§ src=§ip§ assigned=§privip§ state=‹up|down|reauth›
»`)
	prPlain("mobile_app_analytics", "eng", "confidential", "ndjson", 9, "en-US", `«6-20
{"event":"‹open|checkout|search›","ad_id":"§pr_adid§","lat_lon":"§pr_geo§","ip":"§ip§","app":"§ver§","session":"§uuid§"}
»`)
	prOne("group_chat_export", "community", "confidential", "en-GB", 10, []string{"txt", "html", "md"}, `[‹19:02›] §person§: can someone give me a lift sat?
[‹19:04›] §person#2§: I can, where are you now
[‹19:05›] §person§: at home, §addr§
[‹19:09›] §person#2§: ok. my number is §phone#2§ if I'm late
[‹19:15›] §person#3§: btw ⟦health.condition|my mum has just started chemo so I will miss a few weeks⟧
[‹19:16›] §person§: so sorry. send the fee to §iban§ when you can`)
	prBundle("handover_archive", "corp", "restricted", "en-GB", 9,
		[2]string{"notes/handover.txt", `Handover from §person§ to §person#2§.
The supplier portal login is §user§ and the password is §passwd§ (change it).
Office phone §pr_hotline§.`},
		[2]string{"data/contacts.csv", "name,email,mobile\n§person#3§,§email#3§,§phone#3§\n§person#4§,§email#4§,§phone#4§\n§person#5§,§email#5§,§phone#5§"},
		[2]string{"config/app.env", "DB_HOST=§host§\nDATABASE_URL=§connstr§\nAPI_TOKEN=§secret§\nBUILD=§build§"})
	prBundle("export_archive_clean", "eng", "internal", "en-US", 10,
		[2]string{"README.txt", "Export of catalogue build §build§. Checksums in sums.txt."},
		[2]string{"data/items.csv", "sku,gtin,order_hint\n§sku#1§,§pr_gtin#1§,§pr_order#1§\n§sku#2§,§pr_gtin#2§,§pr_order#2§\n§sku#3§,§pr_gtin#3§,§pr_order#3§"},
		[2]string{"sums.txt", "§pr_hash§  data/items.csv\n§pr_hash#2§  README.txt"})
}
