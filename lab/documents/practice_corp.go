package documents

// Legal, board and research papers.
func init() {
	prDoc("engagement_letter", "legal", "confidential", 9, prOffi, map[string][]string{
		"en-GB": {`Dear §person§,

⟦legal.contract|This letter sets out the terms on which §org§ will act for you, including our hourly rates and your right to end the retainer at any time⟧.

⟦legal.contract|Our fees are billed monthly and are payable within fourteen days of the invoice⟧.

Please sign and return to §email#2§.

Partner: §person#2§`},
		"de": {`Sehr geehrte Damen und Herren,

⟦legal.contract|hiermit bestätigen wir das Mandat; abgerechnet wird nach Stundensätzen gemäß der beigefügten Vergütungsvereinbarung⟧.

Ansprechpartner: §person#2§, §phone#2§`},
	})
	prDoc("mutual_nda", "legal", "confidential", 10, prOffi, map[string][]string{
		"en-US": {`# Mutual non-disclosure agreement

⟦legal.contract|This Mutual Non-Disclosure Agreement is entered into by §org§ and §pr_firm§ as of the Effective Date⟧.

⟦legal.contract|Each party shall protect the other's information with at least the care it uses for its own and shall use it only to evaluate a possible relationship⟧.

⟦legal.contract|This Agreement is governed by the laws of the State of Delaware and survives for three years⟧.

By: §person§ / By: §person#2§`},
		"es": {`# Acuerdo de confidencialidad

⟦legal.contract|Las partes acuerdan mantener en secreto la información que se intercambien y no usarla para otro fin que el pactado⟧.

⟦legal.contract|El presente acuerdo tendrá una vigencia de cinco años desde su firma⟧.

Firmado: §person§ y §person#2§`},
		"fr": {`# Accord de confidentialité

⟦legal.contract|Les Parties s'engagent réciproquement à ne divulguer aucune information reçue sans l'accord écrit préalable de l'autre Partie⟧.

⟦legal.contract|Le présent accord est régi par le droit français et prend effet à sa signature⟧.`},
	})
	prDoc("counsel_advice_memo", "legal", "restricted", 9, prWide, map[string][]string{
		"en-GB": {`@header ⟦legal.privileged|Privileged and confidential: legal advice from external counsel⟧
# Advice on the ‹supplier|lease|redundancy› dispute

To: §person§ · From: §person#2§

⟦legal.privileged|In my opinion the company is exposed on the notice point and should not concede it in correspondence⟧.

⟦legal.privileged|I recommend a without prejudice offer before disclosure; please keep this advice within the legal team⟧.`},
		"de": {`@header ⟦legal.privileged|Anwaltlich vertraulich – Rechtsgutachten für die Geschäftsführung⟧
# Stellungnahme

An: §person§ · Von: Rechtsanwältin §person#2§

⟦legal.privileged|Nach unserer Einschätzung ist die Kündigung angreifbar; wir raten zu einem Vergleich vor dem Gütetermin⟧.`},
	})
	prDoc("board_paper_acquisition", "corp", "restricted", 10, prSlide, map[string][]string{
		"en-GB": {`# Project ‹Larkspur|Ferry|Obsidian›: paper for the board

§!business.confidential_marking:STRICTLY CONFIDENTIAL§

## Proposal

⟦business.merger_acquisition|Management asks authority to make a non-binding offer for all the shares of the target, a regional competitor⟧.

⟦business.merger_acquisition|Signing is planned before any announcement; the target's staff have not been told⟧.

## Numbers

⟦business.financial_forecast|Combined revenue is projected at 310 million in the first full year, which we have not guided to⟧.

Prepared by §person§.`},
		"fr": {`# Projet ‹Héron|Cèdre› — note au conseil

§!business.confidential_marking:DOCUMENT CONFIDENTIEL§

⟦business.merger_acquisition|La direction propose d'acquérir la totalité du capital de la cible avant toute communication au marché⟧.

⟦business.financial_forecast|Le chiffre d'affaires combiné prévisionnel, non publié, atteindrait 190 millions⟧.

Rédigé par §person§.`},
	})
	prDoc("quarterly_flash_report", "finance", "restricted", 10, prSlide, map[string][]string{
		"en-US": {`# Flash report, quarter ‹1|2|3|4› (pre-release)

⟦business.financial_forecast|Revenue closed at 84.6 million against a consensus of 91 million; the release is in two weeks⟧.

⟦business.financial_forecast|We will lower full year guidance by roughly ten percent⟧.

Circulate to the executive team only. Owner: §person§, §email§.`},
		"de": {`# Monatsbericht (noch nicht veröffentlicht)

⟦business.financial_forecast|Das EBIT liegt 4,2 Millionen unter Plan und die Jahresprognose muss gesenkt werden⟧.

Verantwortlich: §person§`},
		"nl": {`# Kwartaalflits, niet gepubliceerd

⟦business.financial_forecast|De omzet blijft 7 procent achter bij de afgegeven verwachting; een winstwaarschuwing is waarschijnlijk⟧.

Opsteller: §person§`},
	})
	prDoc("research_protocol", "research", "confidential", 10, prWide, map[string][]string{
		"en-US": {`# Study protocol, draft (unpublished)

⟦ip.research|We will test whether the peptide coating delays biofilm formation on catheter tubing by at least 48 hours⟧.

⟦ip.research|Preliminary plates show a threefold reduction at the lowest concentration⟧.

Principal investigator: §person§ (§email§).`},
		"de": {`# Versuchsplan (unveröffentlicht)

⟦ip.research|Untersucht wird, ob die gesinterte Zwischenschicht die Lebensdauer der Zelle um ein Drittel verlängert⟧.

⟦ip.research|Erste Messungen an zwölf Proben bestätigen den Effekt⟧.

Leitung: §person§`},
		"zh": {`# 实验记录（未发表）

⟦ip.research|新型催化剂在较低温度下转化率提高了百分之二十三⟧。

记录人：§person§`},
		"ja": {`# 研究メモ（未公開）

⟦ip.research|新しい配合では電池の寿命が約三割延びることを確認した⟧。

担当：§person§`},
	})
	prDoc("design_review_export_controlled", "manufacturing", "restricted", 9, prWide, map[string][]string{
		"en-US": {`@header ⟦ip.export_controlled|ITAR controlled technical data, do not transfer to foreign persons⟧
# Design review ‹PDR|CDR›

Drawing §pr_partno§. Chair §person§.

⟦ip.export_controlled|The thermal models of the seeker housing are defence articles under USML Category XII⟧.

Actions recorded in ticket §pr_ticketno§.`},
		"de": {`@header ⟦ip.export_controlled|Exportkontrolle: Ausfuhrliste Teil I, Weitergabe nur mit Genehmigung⟧
# Konstruktionsbesprechung

Zeichnung §pr_partno§, Leitung §person§.`},
	})
	prDoc("participant_consent", "research", "restricted", 9, prOffi, map[string][]string{
		"en-GB": {`# Participant record

Participant §person§, date of birth §dob§, sex ‹F|M›, ⟦personal.nationality|ethnic background Bangladeshi British⟧.

⟦health.condition|Enrolled because of a diagnosis of rheumatoid arthritis made five years ago⟧.

Contact §phone§ / §email§. NHS §nhs§.`},
		"sv": {`# Deltagarkort

Deltagare §person§, personnummer §pnr§.

⟦health.condition|Har haft migrän sedan tonåren och tar förebyggande medicin⟧.

Telefon §phone§.`},
	})
	prGridSpec(prTab{ID: "survey_responses", Dept: "research", Tier: "restricted", Lang: "en-US de fr", Formats: prDump, N: 9, Cols: []string{
		"respondent=email", "age=pr_age", "religion=t:⟦personal.religion|Christian⟧^⟦personal.religion|Hindu⟧^^⟦personal.religion|Muslim⟧^^",
		"party=t:⟦personal.political|votes Green⟧^⟦personal.political|supports the Conservatives⟧^^^", "score=n:1-10"}})
}
