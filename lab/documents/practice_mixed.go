package documents

// Threads, minutes and scans: the places where data travels in passing.
func init() {
	prDoc("email_thread_supplier", "corp", "confidential", 10, prMails, map[string][]string{
		"en-GB": {`Hi §person§,

Finance say the account on your last invoice bounced. Can you confirm the new one?

Thanks
§person#2§ · §phone#2§

> From: §person§ <§email§>
> Sorry, yes: please use §iban§ (BIC §bic§) from now on.
> Order §pr_order§ is unaffected.`},
		"de": {`Hallo §person§,

bitte bestätige die neue Bankverbindung.

Viele Grüße
§person#2§

> Von: §person§ <§email§>
> Unsere neue IBAN lautet §iban§. Bei Fragen: §phone§.`},
	})
	prDoc("email_thread_bilingual", "support", "confidential", 9, prMails, map[string][]string{
		"fr": {`Bonjour §person§,

Merci de nous confirmer votre adresse de livraison.

§person#2§

> Hello, the new address is §addr§ and my mobile is §phone§.
> Regards, §person§`},
		"en-US": {`Hi §person§, forwarding the customer's note below, can you sort the address?

§person#2§

> Buenos días, ahora vivo en §addr§. Mi teléfono es §phone§ y mi correo §email§.`},
	})
	prDoc("meeting_minutes_ops", "corp", "internal", 9, prNotes, map[string][]string{
		"en-GB": {`# Operations meeting, §date§

Present: §person§, §person#2§, §person#3§

- Dock ‹3|5› resurfacing agreed; §pr_firm§ to quote.
- §person#2§ to chase PO §pr_order§.
- Forklift §pr_serial§ out of service.
- New starter §person#4§ joins Monday, badge request sent to §email#4§.`},
		"de": {`# Protokoll Betriebsbesprechung, §date§

Anwesend: §person§, §person#2§

- Lieferant §pr_firm§ verschiebt die Anlieferung.
- §person§ klärt Auftrag §pr_order§.`},
		"nl": {`# Notulen, §date§

Aanwezig: §person§, §person#2§, §person#3§

- Onderhoud aan lijn 2 gepland.
- §person#3§ belt de leverancier op §pr_hotline§.`},
	})
	prPlain("chat_export_json", "eng", "restricted", "json", 9, "en-US", `{"channel":"‹deploys|support-escalations|payroll›","messages":[
 {"ts":"§num§.§num#2§","user":"§user§","text":"can someone resend the login for the reporting box?"},
 {"ts":"§num#3§.§num#4§","user":"§user#2§","text":"ssh §user#2§@§host§, pass §passwd§"},
 {"ts":"§num#5§.§num#6§","user":"§user§","text":"thanks. customer §person§ is on §phone§ waiting"},
 {"ts":"§num#7§.§num#8§","user":"§user#2§","text":"their card ending §pr_masked§ was declined twice"}]}`)
	prScan("scanned_bank_mandate", "banking", "confidential", "de", 9, `SEPA-Lastschriftmandat

Gläubiger: §org§
Mandatsreferenz: §pr_docnum§

Kontoinhaber: §person§
Straße und Ort: §addr§
IBAN: §iban§
BIC: §bic§

Ich ermächtige den Zahlungsempfänger, Zahlungen von meinem Konto einzuziehen.

Ort, Datum, Unterschrift`)
	prScan("scanned_pay_query", "hr", "restricted", "fr", 9, `Demande de correction de paie

Nom : §person§
Matricule : §empid§
N° de sécurité sociale : §nir§

Mon salaire brut annuel devrait être de §salary§ et non le montant indiqué sur le bulletin.

Merci de régulariser sur le compte §iban§.

Signature`)
	prScan("scanned_admission_sheet", "health", "restricted", "es", 8, `HOJA DE INGRESO

Paciente: §person§
DNI: §dni§
Fecha de nacimiento: §dob§
Domicilio: §addr§
Teléfono: §phone§
Historia clínica: §mrn§

Motivo: ⟦health.condition|dolor torácico y antecedentes de arritmia⟧`)
	prScan("scanned_delivery_slip_clean", "logistics", "internal", "en-US", 9, `PROOF OF DELIVERY

Carrier reference: §pr_consign§
Tracking: §ups§
Order: §pr_order§
Dock: §num§
Pallets: ‹2|4|6›
Receiving site: §pr_shopaddr§
Condition on arrival: good

Stamp and signature`)
	prScan("scanned_invoice_clean", "finance", "internal", "de", 9, `RECHNUNG Nr. §ref§

§pr_firm§
§pr_shopaddr§

Pos. 1 Art. §sku§ Betrag §money§
Pos. 2 Art. §sku#2§ Betrag §money§
Gesamtbetrag §money§

Zahlbar innerhalb von 14 Tagen. Service: §pr_hotline§`)
	prPlain("sql_customer_dump", "eng", "restricted", "sql", 9, "en-GB", `-- ‹nightly|adhoc› copy made for debugging
CREATE TABLE customers (id int, full_name text, email text, dob date, ni_number text, card text);
«4-14
INSERT INTO customers VALUES (§num§, '§person§', '§email§', '§dob§', '§nino§', '§pan§');
»`)
	prPlain("sql_catalogue_dump", "eng", "internal", "sql", 9, "en-GB", `-- catalogue seed
CREATE TABLE products (id int, title text, sku text, gtin text, checksum text, ref uuid);
«6-18
INSERT INTO products VALUES (§num§, '§prodperson§', '§sku§', '§pr_gtin§', '§githash§', '§uuid§');
»`)
}
