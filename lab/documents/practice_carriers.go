package documents

import (
	"fmt"
	"strings"
)

// A carrier is an everyday working document into which the ways of its classes
// are dropped, several to a file, the way notes accumulate in real life. The
// classes and ways rotate with the file number, so that every way of every
// class is written somewhere.
type prCarrier struct {
	id, dept, tier, lang string
	n, per               int
	formats              []string
	// also lists the other languages whose ways may appear: real notes are
	// often written in more than one.
	also    string
	intro   string
	outro   string
	classes []string
	plan    [][]string
}

var (
	// prCarrierList holds the carriers in the order of registration.
	prCarrierList []prCarrier
	// prUses counts, for each class, how often each way has been planned.
	prUses = map[string][]int{}
)

// prPlan chooses the ways of every entry of a carrier: of those written in a
// language the carrier uses, always the one planned least so far.
func prPlan(c prCarrier) [][]string {
	plan := make([][]string, c.n)
	allowed := " " + strings.SplitN(c.lang, "-", 2)[0] + " " + c.also + " "
	for at := 0; at < c.n*c.per; at++ {
		class := c.classes[at%len(c.classes)]
		if prUses[class] == nil {
			prUses[class] = make([]int, len(prWays[class]))
		}
		uses, best, body := prUses[class], -1, ""
		for k, w := range prWays[class] {
			tag, text, tagged := strings.Cut(w, "\t")
			if !tagged {
				tag, text = "en", w
			}
			if strings.Contains(allowed, " "+tag+" ") && (best < 0 || uses[k] < uses[best]) {
				best, body = k, text
			}
		}
		if best < 0 {
			panic("documents: no way for " + class + " in " + c.id)
		}
		uses[best]++
		plan[at/c.per] = append(plan[at/c.per], body)
	}
	return plan
}

func prCarry(c prCarrier) {
	if c.n == 0 {
		c.n = 10
	}
	if c.per == 0 {
		c.per = 5
	}
	if c.formats == nil {
		c.formats = prNotes
	}
	c.plan = prPlan(c)
	prCarrierList = append(prCarrierList, c)
	s := &Spec{ID: "pr_" + c.id, Dept: c.dept, Slug: strings.ReplaceAll(c.id, "_", "-"), Split: prSplit, N: c.n, Langs: []string{c.lang}, Formats: c.formats, Prose: true, Tier: tierOf(c.tier)}
	s.Gen = func(g *G) []byte {
		parts := []string{c.intro}
		for j, way := range c.plan[g.I] {
			parts = append(parts, prSuffix(way, fmt.Sprintf("w%d", j)))
		}
		parts = append(parts, c.outro)
		return g.Render(g.Doc(prChoose(g, strings.Join(parts, "\n\n"))))
	}
	reg(s)
}

const prMixed = "en de fr es it nl pl sv pt hi zh cy"

func init() {
	// The ways are written down first: the carriers plan from them.
	prPeopleWays()
	prIDWays()
	prMoneyWays()
	prSecretWays()

	people := []string{"personal.name", "personal.email", "personal.phone", "personal.address", "personal.dob", "personal.age"}
	special := []string{"personal.nationality", "personal.religion", "personal.political", "personal.orientation"}
	devices := []string{"personal.biometric", "personal.geolocation", "personal.ip_address", "personal.device_id", "personal.username", "personal.identity_bundle"}
	usIDs := []string{"personal.gov_id.us_ssn", "personal.gov_id.us_itin", "personal.gov_id.us_ein", "personal.gov_id.us_drivers_license", "personal.gov_id.passport"}
	ukIDs := []string{"personal.gov_id.uk_nino", "personal.gov_id.uk_nhs", "personal.gov_id.ca_sin", "personal.gov_id.au_tfn", "personal.gov_id.au_medicare", "personal.gov_id.sg_nric", "personal.gov_id.in_aadhaar", "personal.gov_id.in_pan"}
	euIDs := []string{"personal.gov_id.passport", "personal.gov_id.de_tax_id", "personal.gov_id.fr_nir", "personal.gov_id.es_dni", "personal.gov_id.it_cf", "personal.gov_id.nl_bsn", "personal.gov_id.pl_pesel", "personal.gov_id.se_personnummer", "personal.gov_id.ch_ahv", "personal.gov_id.br_cpf"}
	cards := []string{"payment.pan", "payment.cvv", "payment.expiry", "payment.track_data"}
	bank := []string{"financial.iban", "financial.swift_bic", "financial.us_routing", "financial.bank_account", "financial.crypto_wallet", "financial.transaction"}
	health := []string{"health.mrn", "health.member_id", "health.us_medicare_id", "health.us_npi", "health.us_dea", "health.icd10", "health.condition"}
	work := []string{"employment.compensation", "employment.performance", "employment.employee_id"}
	cloud := []string{"credential.aws_access_key", "credential.gcp_service_account", "credential.azure_secret", "credential.connection_string", "credential.private_key"}
	devsec := []string{"credential.github_token", "credential.gitlab_token", "credential.slack_token", "credential.stripe_key", "credential.ai_api_key"}
	logins := []string{"credential.password", "credential.generic_secret", "credential.jwt"}
	corp := []string{"legal.privileged", "legal.contract", "business.financial_forecast", "business.merger_acquisition"}
	marks := []string{"business.confidential_marking", "ip.research", "ip.export_controlled"}
	net := []string{"network.private_ip", "network.internal_host"}

	prCarry(prCarrier{id: "shift_handover_notes", dept: "support", tier: "internal", lang: "en-GB", also: "de fr nl sv", per: 6, classes: people,
		intro: "# Handover, ‹early|late|night› shift\n\nPicked these up from the desk book. ‹Please tick them off as you go.|Anything not done rolls over.|Two are urgent, the rest can wait.›",
		outro: "Kettle is descaled. ‹Lock the cabinet when you leave.|The spare keys are back on the hook.›"})
	prCarry(prCarrier{id: "call_centre_wrapups", dept: "support", tier: "internal", lang: "en-US", also: "es fr", per: 6, classes: people,
		intro: "# Wrap-up notes exported from the phone system\n\nQueue: ‹billing|delivery|accounts|general›. Notes are typed between calls, so expect shorthand.",
		outro: "End of export. ‹Supervisor review pending.|No callbacks overdue.›"})
	prCarry(prCarrier{id: "tenant_repairs_log", dept: "operations", tier: "internal", lang: "en-GB", also: "pl cy", classes: people,
		intro: "# Repairs and tenancy log\n\nEntries from the housing office for week ‹12|23|37|44›. The damp survey is ‹booked|still waiting›.",
		outro: "Boiler parts on order. Scaffolding comes down ‹Tuesday|Friday›."})
	prCarry(prCarrier{id: "club_secretary_notes", dept: "community", tier: "internal", lang: "en-GB", also: "fr it nl", classes: people,
		intro: "# Rowing club secretary, odds and ends\n\nCollected from texts, forms and the back of an envelope before the ‹spring|autumn› regatta.",
		outro: "Subs are due on the first. Somebody please take the trophy to be engraved."})
	prCarry(prCarrier{id: "diversity_followups", dept: "hr", tier: "restricted", lang: "en-GB", also: "de fr es nl it sv pl", per: 4, classes: special,
		intro: "# Follow-ups from self-declaration forms\n\nThese arrived outside the anonymous survey, with names or in free text, and need a person to handle them.",
		outro: "Store this note with the case file and delete the draft."})
	prCarry(prCarrier{id: "pastoral_concerns_log", dept: "education", tier: "restricted", lang: "en-US", also: "es fr de it", per: 4, classes: special,
		intro: "# Pastoral care log\n\nConfidential entries are marked by hand; these are the ones raised with the ‹head of year|chaplain|counsellor› this term.",
		outro: "Review at the next safeguarding meeting."})
	prCarry(prCarrier{id: "access_control_tickets", dept: "security", tier: "confidential", lang: "en-GB", also: "de fr nl es", per: 6, classes: devices,
		intro: "# Physical and logical access desk\n\nTickets closed ‹today|this week›. Badge printer is ‹fine again|still streaking›.",
		outro: "Remaining queue: ‹3|5|8› tickets, none past target."})
	prCarry(prCarrier{id: "fraud_review_notes", dept: "finance", tier: "confidential", lang: "en-US", also: "es fr sv", per: 6, classes: devices,
		intro: "# Fraud review, analyst notes\n\nRule ‹velocity|geo mismatch|new device› fired. Working notes follow; do not paste them into the customer reply.",
		outro: "Escalate anything still open to the second line."})
	prCarry(prCarrier{id: "us_onboarding_inbox", dept: "hr", tier: "restricted", lang: "en-US", also: "es", classes: usIDs,
		intro: "# Onboarding inbox, items to key in\n\nNew starters keep sending these by mail although the portal exists. Key them in and purge the messages.",
		outro: "Portal reminder goes out again on Monday."})
	prCarry(prCarrier{id: "tax_season_questions", dept: "finance", tier: "restricted", lang: "en-US", also: "es", classes: usIDs,
		intro: "# Tax season: open questions from clients\n\nAnswer before the ‹extension|filing› deadline.",
		outro: "Do not reply with identifiers in the body."})
	prCarry(prCarrier{id: "commonwealth_payroll_queries", dept: "hr", tier: "restricted", lang: "en-GB", also: "fr pl hi zh cy", per: 6, n: 16, classes: ukIDs,
		intro: "# Global payroll queries\n\nStarters in the London, Toronto, Sydney, Singapore and Pune offices. Each line needs checking against a document.",
		outro: "Month end closes on the ‹22nd|24th›."})
	prCarry(prCarrier{id: "clinic_reception_messages", dept: "health", tier: "restricted", lang: "en-GB", also: "fr pl hi zh cy", classes: ukIDs,
		intro: "# Reception message pad\n\nMessages taken while the booking system was down.",
		outro: "System back at ‹11:40|14:05›. Please re-enter."})
	prCarry(prCarrier{id: "eu_shared_services_queue", dept: "hr", tier: "restricted", lang: "de", also: "de fr es it nl pl sv pt en", per: 6, classes: euIDs,
		intro: "# Offene Vorgänge im Shared-Service-Center\n\nDie Meldungen kommen aus allen Ländergesellschaften, deshalb in mehreren Sprachen.",
		outro: "Bitte bis Freitag abarbeiten."})
	prCarry(prCarrier{id: "relocation_checklist_notes", dept: "hr", tier: "restricted", lang: "en-GB", also: "de fr es it nl pl sv pt", per: 6, classes: euIDs,
		intro: "# Relocation desk, running notes\n\nPeople moving between our European sites this ‹quarter|summer›.",
		outro: "Removal firm confirmed; keys to be collected on site."})
	prCarry(prCarrier{id: "border_agent_worknotes", dept: "legal", tier: "restricted", lang: "fr", also: "fr es it nl en de", classes: euIDs,
		intro: "# Suivi des dossiers de détachement\n\nPièces reçues et à vérifier avant dépôt.",
		outro: "Relancer les absents lundi."})
	prCarry(prCarrier{id: "till_supervisor_log", dept: "retail", tier: "restricted", lang: "en-GB", also: "de fr es it nl", classes: cards,
		intro: "# Till supervisor log\n\nThings that went wrong at the ‹front|garden centre|pharmacy› tills. Some staff still write card details down; stop it.",
		outro: "Retraining booked. Float counted and correct."})
	prCarry(prCarrier{id: "hotel_front_desk_notes", dept: "hospitality", tier: "restricted", lang: "en-US", also: "es fr de it", classes: cards,
		intro: "# Front desk pass-on book\n\nLate arrivals and billing oddities, ‹weekend|midweek› edition.",
		outro: "Breakfast count: ‹41|58|77›. Night audit done."})
	prCarry(prCarrier{id: "payments_dev_scratchpad", dept: "eng", tier: "restricted", lang: "en-US", also: "de nl", classes: cards,
		formats: []string{"txt", "md"},
		intro:   "# scratchpad, checkout bug\n\nreproduced twice on staging, these are from the real incident though, careful",
		outro:   "todo: mask in logger, rotate the dump"})
	prCarry(prCarrier{id: "treasury_mailroom", dept: "finance", tier: "confidential", lang: "en-GB", also: "de fr es it nl", per: 6, classes: bank,
		intro: "# Treasury mailroom, today's instructions\n\nNothing is released without a second pair of eyes.",
		outro: "Cut-off is ‹15:00|16:30›."})
	prCarry(prCarrier{id: "expense_dispute_thread", dept: "finance", tier: "confidential", lang: "en-US", also: "es fr", per: 6, classes: bank,
		intro: "# Disputes and reimbursements, working list\n\nFinance copied in. Receipts are in the shared drive.",
		outro: "I will chase the bank tomorrow."})
	prCarry(prCarrier{id: "ward_round_scribbles", dept: "health", tier: "restricted", lang: "en-GB", also: "de fr es nl sv pl it", classes: health,
		intro: "# Ward round, typed up afterwards\n\nBeds ‹1 to 12|13 to 24›. Handwriting was bad, check against the chart.",
		outro: "Next round at eight."})
	prCarry(prCarrier{id: "claims_adjuster_notes", dept: "insurance", tier: "restricted", lang: "en-US", also: "es de fr", per: 6, classes: health,
		intro: "# Health claims, adjuster notes\n\nQueue ‹A|B|C›. Pend anything without a provider signature.",
		outro: "Appeals window noted on each file."})
	prCarry(prCarrier{id: "manager_one_to_one_notes", dept: "hr", tier: "restricted", lang: "en-GB", also: "de fr es it nl sv", per: 4, classes: work,
		intro: "# One-to-one notes, private\n\nFrom the ‹Monday|fortnightly› catch-ups. Bring the pay points to calibration.",
		outro: "Follow up in two weeks."})
	prCarry(prCarrier{id: "works_council_prep", dept: "hr", tier: "restricted", lang: "de", also: "de en fr nl", per: 4, classes: work,
		intro: "# Vorbereitung Betriebsratstermin\n\nPunkte, die einzelne Beschäftigte betreffen.",
		outro: "Unterlagen nach dem Termin einsammeln."})
	prCarry(prCarrier{id: "cloud_migration_chatlog", dept: "eng", tier: "restricted", lang: "en-US", also: "de fr", per: 4, classes: cloud,
		formats: []string{"txt", "md", "html"},
		intro:   "# #cloud-migration, pasted out of the channel\n\nwhoever set up the old account left everything inline :(",
		outro:   "ok, all of the above goes to the vault today and gets rotated"})
	prCarry(prCarrier{id: "runbook_leftovers", dept: "eng", tier: "restricted", lang: "en-GB", also: "de fr", per: 4, classes: cloud,
		formats: []string{"md", "txt"},
		intro:   "# Runbook: restore from backup (draft)\n\n## Before you start\n\nStop the writers. The values below were copied from the old wiki page.",
		outro:   "Verify row counts, then re-enable the writers."})
	prCarry(prCarrier{id: "integration_handoff", dept: "eng", tier: "restricted", lang: "en-US", also: "de fr", classes: devsec,
		formats: []string{"txt", "md", "html"},
		intro:   "# Handoff: third party integrations\n\nI am off the project from ‹Monday|next sprint›. Everything you need, unfortunately in one place.",
		outro:   "Please move these into the secret manager and revoke mine."})
	prCarry(prCarrier{id: "security_incident_timeline", dept: "security", tier: "restricted", lang: "en-GB", also: "de fr", classes: devsec,
		formats: []string{"txt", "md", "docx"},
		intro:   "# Incident timeline\n\nSeverity ‹2|3›. Exposed material found while searching the channel history.",
		outro:   "All items revoked at ‹09:12|13:47|18:03›."})
	prCarry(prCarrier{id: "helpdesk_password_tickets", dept: "support", tier: "restricted", lang: "en-US", also: "de fr es nl", classes: logins,
		formats: []string{"txt", "md", "html"},
		intro:   "# Helpdesk tickets mentioning sign-in trouble\n\nReminder: never ask a user for their password. Some send it anyway.",
		outro:   "Closing the batch."})
	prCarry(prCarrier{id: "api_debug_notes", dept: "eng", tier: "restricted", lang: "en-GB", also: "de fr", classes: logins,
		formats: []string{"txt", "md"},
		intro:   "# Debugging the partner API\n\nThe 401s only happen from the worker. Notes as I go.",
		outro:   "Fixed by reading the clock skew setting. Clean this file up."})
	prCarry(prCarrier{id: "board_secretary_bundle", dept: "corp", tier: "restricted", lang: "en-GB", also: "de fr es nl it", per: 4, classes: corp,
		formats: []string{"txt", "docx", "html", "md"},
		intro:   "# Board secretary: extracts for the ‹March|June|October› meeting\n\nPulled from several papers. Order to be decided by the chair.",
		outro:   "Collect all copies after the meeting."})
	prCarry(prCarrier{id: "counsel_inbox_digest", dept: "legal", tier: "restricted", lang: "en-US", also: "de fr es nl it", per: 4, classes: corp,
		formats: []string{"txt", "docx", "html", "md"},
		intro:   "# Weekly digest for the general counsel\n\nItems that came in and what they say.",
		outro:   "Calendar holds sent for each."})
	prCarry(prCarrier{id: "rnd_steering_minutes", dept: "research", tier: "restricted", lang: "en-GB", also: "de fr es nl sv it", per: 4, classes: marks,
		formats: []string{"txt", "docx", "html", "md"},
		intro:   "# R&D steering group, minutes\n\nAttendance as per the invite. Actions are tracked separately.",
		outro:   "Next meeting in ‹four|six› weeks."})
	prCarry(prCarrier{id: "engineering_release_review", dept: "eng", tier: "confidential", lang: "de", also: "de en fr nl es it sv", per: 4, classes: marks,
		formats: []string{"txt", "docx", "md"},
		intro:   "# Freigabeprüfung technischer Unterlagen\n\nVor dem Versand an Lieferanten zu prüfen.",
		outro:   "Ergebnis im Ticket vermerken."})
	prCarry(prCarrier{id: "noc_shift_notes", dept: "telecom", tier: "internal", lang: "en-US", also: "de fr nl", per: 6, classes: net,
		formats: []string{"txt", "md"},
		intro:   "# NOC shift notes\n\nCarrier maintenance ‹tonight|Sunday›. Alarms that needed a human:",
		outro:   "Nothing paging at handover."})
	prCarry(prCarrier{id: "plant_it_walkdown", dept: "manufacturing", tier: "internal", lang: "en-GB", also: "de fr nl", per: 6, classes: net,
		intro: "# Plant IT walk-down\n\nCabinets checked on the ‹paint|press|assembly› line.",
		outro: "Two labels replaced, one fan noisy."})
	// Group-wide queues take notes from every country as they arrive.
	prCarry(prCarrier{id: "benelux_contact_queue", dept: "support", tier: "confidential", lang: "nl", also: prMixed, per: 6, classes: append(people, devices...),
		intro: "# Gezamenlijke wachtrij\n\nBerichten van alle vestigingen, onvertaald doorgestuurd.",
		outro: "Graag voor vrijdag afhandelen."})
	prCarry(prCarrier{id: "group_payments_queue", dept: "finance", tier: "confidential", lang: "nl", also: prMixed, per: 6, classes: bank,
		intro: "# Betaalopdrachten van de dochterondernemingen\n\nControleer elke regel tegen het origineel.",
		outro: "Niets vrijgeven zonder tweede paraaf."})
	prCarry(prCarrier{id: "travel_health_desk", dept: "insurance", tier: "restricted", lang: "nl", also: prMixed, per: 6, classes: health,
		intro: "# Alarmcentrale reisverzekering\n\nMeldingen van artsen en verzekerden uit het buitenland.",
		outro: "Dossiers overdragen aan de dagdienst."})
	prCarry(prCarrier{id: "international_volunteer_notes", dept: "charity", tier: "restricted", lang: "nl", also: prMixed, classes: special,
		intro: "# Vrijwilligers uit het buitenland\n\nBijzonderheden die zij zelf hebben gemeld.",
		outro: "Alleen voor de coördinator."})
}
