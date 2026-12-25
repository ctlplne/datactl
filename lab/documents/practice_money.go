package documents

// Banks, insurers and the people who owe them money.
func init() {
	prDoc("account_opening_form", "banking", "restricted", 10, prOffi, map[string][]string{
		"en-GB": {`# Current account application

| Title and name | §person§ |
| Date of birth | §dob§ |
| National Insurance | §nino§ |
| Home address | §addr§ |
| Email | §email§ |
| Mobile | §phone§ |
| Nationality | ⟦personal.nationality|Irish⟧ |
| Gross yearly pay | §salary§ |

Opened as account §acct§, IBAN §iban§, at branch §pr_shopaddr§.`},
		"de": {`# Kontoeröffnung

| Name | §person§ |
| Geburtsdatum | §dob§ |
| Steuer-ID | §detax§ |
| Anschrift | §addr§ |
| E-Mail | §email§ |
| Telefon | §phone§ |
| Staatsangehörigkeit | ⟦personal.nationality|österreichisch⟧ |

Neue IBAN: §iban§, BIC §bic§.`},
		"it": {`# Apertura conto

Cliente §person§, nato il §dob§, codice fiscale §cf§, residente in §addr§.

IBAN assegnato §iban§. Recapiti: §email§, §phone§.`},
	})
	prDoc("loan_decision_memo", "banking", "restricted", 9, prWide, map[string][]string{
		"en-US": {`@header §!business.confidential_marking:CONFIDENTIAL — CREDIT COMMITTEE§
# Loan decision

Applicant §person§, SSN §ssn§, born §dob§, of §addr§.

Stated income §salary§. Existing account §acct§ (routing §routing§).

Decision: ‹approved|declined|refer›. Phone §phone§, mail §email§.`},
		"nl": {`# Kredietbesluit

Aanvrager §person§, BSN §bsn§, geboren §dob§, wonend §addr§.

Brutojaarinkomen §salary§. Rekening §iban§.

Besluit: ‹toegekend|afgewezen›.`},
	})
	prGridSpec(prTab{ID: "bank_statement_rows", Dept: "banking", Tier: "confidential", Lang: "en-GB de es fr", Formats: prDump, N: 10, Rows: [2]int{10, 30}, Cols: []string{
		"booked=d", "iban=iban", "counterparty=person", "amount=txn", "reference=pr_order", "channel=w:card|transfer|direct debit|cash machine"}})
	prPlain("aml_alert_json", "banking", "restricted", "json", 9, "en-GB", `{"alertId":"§uuid§","rule":"‹STRUCTURING|HIGH_RISK_CORRIDOR|DORMANT_WAKEUP›","subject":{"name":"§person§","dob":"§dob§","passport":"§passport§","address":"§addr§"},
 "accounts":["§iban§"],
 "transactions":[
«2-6
  {"account":"§iban§","amount":"§txn§","beneficiary":"§person§","beneficiaryAccount":"§iban#2§"},
»
  {}],
 "analyst":"§email#9§"}`)
	prDoc("card_dispute_letter", "banking", "restricted", 9, prOffi, map[string][]string{
		"en-GB": {`§person§
§addr§
§date§

Dear disputes team,

I do not recognise a payment of §txn§ on my card §pan§, expiry §pr_exp§. I still have the card with me. My account is §acct§ and the best number for me is §phone§.

Yours faithfully
§person§`},
		"fr": {`§person§
§addr§

Madame, Monsieur,

Je conteste un débit de §txn§ sur ma carte §pan§ (expiration §expiry§). Mon IBAN est §iban§ et je suis joignable au §phone§.

Veuillez agréer mes salutations.`},
		"pl": {`§person§
§addr§
PESEL §pesel§

Szanowni Państwo,

reklamuję transakcję na kwotę §txn§ kartą §pan§. Rachunek: §iban§, telefon §phone§, e-mail §email§.

Z poważaniem`},
	})
	prPlain("payment_gateway_log", "eng", "restricted", "log", 10, "en-US", `«6-18
2025-06-1‹2|3|4› ‹10|14›:‹11|52›:‹07|40› INFO  txn=§uuid§ order=§pr_order§ amount=§money§ card=§pr_masked§ result=‹OK|DECLINED›
»
2025-06-14 15:00:01 DEBUG raw request body {"pan":"§pan§","exp":"§pr_exp§","cvc":"§cvv§","holder":"§person§","email":"§email§","ip":"§ip§"}
«2-6
2025-06-14 15:0‹1|2|3›:‹09|31› INFO  txn=§uuid§ settled batch=§pr_batch§
»`)
	prDoc("insurance_claim_motor", "insurance", "restricted", 10, prOffi, map[string][]string{
		"en-GB": {`# Motor claim

Policy §pr_docnum§ · Claimant §person§ of §addr§, DOB §dob§, licence held since 20‹04|11|17›.

On §date§ at §pr_placename§ Road the claimant's car was struck from behind. ⟦health.condition|The claimant reports whiplash and has been prescribed painkillers⟧.

Third party: §person#2§, telephone §phone#2§.

Please settle to §iban§.`},
		"es": {`# Parte de siniestro

Asegurado: §person§, DNI §dni§, domicilio §addr§, teléfono §phone§.

El vehículo sufrió un golpe en el aparcamiento de §pr_shopaddr§. ⟦health.condition|El asegurado sufrió un esguince cervical y está de baja⟧.

Cuenta para el pago: §iban§.`},
	})
	prDoc("policy_schedule", "insurance", "confidential", 9, prOffi, map[string][]string{
		"en-US": {`# Policy schedule §ref§

Named insured: §person§ and §person#2§
Mailing address: §addr§
Dates of birth: §dob§ / §dob#2§
Driver licence: §pr_dlic§

Premium §money§. Billed to account §acct§, routing §routing§.`},
		"sv": {`# Försäkringsbrev

Försäkringstagare §person§, personnummer §pnr§, adress §addr§.

Premie §money§ per år, dras från §iban§. Kontakt §email§.`},
	})
	prDoc("payslip", "finance", "restricted", 10, prOffi, map[string][]string{
		"en-GB": {`# Payslip — ‹April|May|June› 2025

§org§

§person§ · Employee §empid§ · NI §nino§

| Pay element | Amount |
| Basic (annual §salary§) | §money§ |
| Bonus | §bonus§ |
| Tax | §money§ |

Paid to account §acct§.`},
		"pt": {`# Recibo de vencimento

Colaborador: §person§ · CPF §cpf§ · matrícula §empid§

| Rubrica | Valor |
| Salário base anual | §salary§ |
| Prémio | §bonus§ |

Creditado na conta §acct§.`},
		"de": {`# Entgeltabrechnung

§person§ · Personalnummer §pr_empno§ · Steuer-ID §detax§ · AHV-/SV-Nr. §ahv§

| Bezug | Betrag |
| Jahresgehalt | §salary§ |
| Sonderzahlung | §bonus§ |

Auszahlung auf §iban§.`},
	})
	prOne("crypto_withdrawal_request", "banking", "confidential", "en-US", 9, prNotes, `# Withdrawal review

Customer §person§ (§email§) asks to withdraw to §wallet§ from IP §ip§.

Previous payout address: §wallet#2§. Two-factor passed on §pr_adid§. ‹Release|Hold› pending review.`)
}
