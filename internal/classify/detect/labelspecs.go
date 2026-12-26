package detect

var labelSpecs = []labelSpec{
	{class: "personal.gov_id.us_drivers_license", id: "personal.gov_id.us_drivers_license/label", title: "US driver's licence number", explain: "A licence-shaped code next to a driver's licence label or column.",
		prior: -2.2, value: `[A-Z]{0,2}[0-9]{5,9}[A-Z0-9]{0,4}|[A-Z][0-9]{7,14}|[A-Z][0-9]{3}[ .-][0-9]{4}[ .-][0-9]{4}(?:[ .-][0-9]{2})?|[0-9]{3}[ .-][0-9]{3}[ .-][0-9]{3}|[0-9]{2}[ .-][0-9]{3}[ .-][0-9]{4}|[A-Z]-?[0-9]{3}-?[0-9]{3}-?[0-9]{3}`, maxLen: 20, needDigit: true, locales: []string{"en-US"}},
	{class: "personal.gov_id.passport", id: "personal.gov_id.passport/label", title: "Passport number", explain: "A passport-shaped code next to a passport label or column.",
		prior: -2.2, value: `[A-Z]{0,2}[0-9]{6,9}|[A-Z][0-9]{7,8}[A-Z0-9]?|[A-Z0-9]{9}`, maxLen: 10, needDigit: true},
	{class: "financial.bank_account", id: "financial.bank_account/label", title: "Bank account number", explain: "A digit string next to an account number label or column.",
		prior: -2.4, value: `[0-9]{6,17}|[0-9]{2,4}[ -][0-9]{4,8}[ -][0-9]{2,8}|[0-9]{2}-[0-9]{2}-[0-9]{2}[ -]?[0-9]{8}`, maxLen: 22, needDigit: true},
	{class: "financial.swift_bic", id: "financial.swift_bic/label", title: "SWIFT/BIC code", explain: "An eight or eleven character bank identifier with a valid country, next to a label.",
		prior: -2.0, value: `[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?`, maxLen: 11, validate: validBICCountry, structure: "country code is a registered ISO 3166 code", bare: -2.6},
	{class: "health.mrn", id: "health.mrn/label", title: "Medical record number", explain: "A record-number-shaped code next to a medical record label or column.",
		prior: -2.2, value: `[A-Z]{0,3}[ -]?[0-9]{5,10}|[0-9]{3,4}-[0-9]{3,6}`, maxLen: 14, needDigit: true},
	{class: "health.member_id", id: "health.member_id/label", title: "Health plan member ID", explain: "A member-ID-shaped code next to an insurance label or column.",
		prior: -2.2, value: `[A-Z]{1,4}[0-9]{6,12}[A-Z0-9]{0,3}|[0-9]{8,14}`, maxLen: 18, needDigit: true},
	{class: "employment.employee_id", id: "employment.employee_id/label", title: "Employee identifier", explain: "An employee-number-shaped code next to an employee label or column.",
		prior: -2.2, value: `[A-Z]{0,4}[-]?[0-9]{3,10}`, maxLen: 14, needDigit: true},
	{class: "personal.username", id: "personal.username/label", title: "Account name", explain: "A handle-shaped value in a username field or next to a login label.",
		prior: -2.0, value: `@?[A-Za-z0-9_][A-Za-z0-9_.-]{2,31}`, maxLen: 33},
	{class: "personal.device_id", id: "personal.device_id/label", title: "Device identifier", explain: "A UUID or hexadecimal identifier in a device or advertising identifier field.",
		prior: -2.0, value: `[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}|[0-9A-F]{16}|[0-9A-F]{32}`, maxLen: 36, needDigit: true},
	{class: "payment.cvv", id: "payment.cvv/label", title: "Card verification value", explain: "Three or four digits next to a CVV label or column.",
		prior: -1.8, value: `[0-9]{3,4}`, maxLen: 4, needDigit: true},
	{class: "payment.expiry", id: "payment.expiry/label", title: "Card expiry date", explain: "A month and year next to an expiry label or column.",
		prior: -1.8, value: `(?:0?[1-9]|1[0-2])\s?[/. -]\s?(?:20[0-9]{2}|[0-9]{2})|20[0-9]{2}-(?:0[1-9]|1[0-2])|(?:0[1-9]|1[0-2])[0-9]{2}`, maxLen: 9, needDigit: true},
}

var isoCountries = func() map[string]bool {
	m := map[string]bool{}
	const all = "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW"
	for i := 0; i+2 <= len(all); i += 3 {
		m[all[i:i+2]] = true
	}
	return m
}()

func validBICCountry(v string) bool { return len(v) >= 8 && isoCountries[v[4:6]] }
