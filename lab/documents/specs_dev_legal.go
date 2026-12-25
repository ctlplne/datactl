package documents

// Legal, board and deal documents of the dev split.
func init() {
	const split = "dev"
	doc := []string{"docx", "pdf", "odt", "txt", "rtf", "html"}
	reg(proseSpec(split, "service_agreement", "legal", "service-agreement", "confidential", 12, doc, map[string][]string{
		"en-US": {`# Master Services Agreement

⟦legal.contract|This Master Services Agreement is entered into as of §date§ by and between §org§, a Delaware corporation ("Provider"), and §org#2§ ("Customer")⟧.

1. Services. Provider will perform the services described in each Statement of Work.
2. Fees. Customer shall pay the fees set out in the applicable Statement of Work within forty-five (45) days of invoice.
3. Term. This Agreement continues for twenty-four months and renews unless either party gives notice.
4. Notices. Notices to Provider go to §person§, §addr§; to Customer to §person#2§, §email#2§.[^1]

[^1]: Counsel to Provider: §person#3§, §phone#3§.`},
		"en-GB": {`# Services Agreement

⟦legal.contract|THIS AGREEMENT is dated §date§ and made BETWEEN (1) §org§ whose registered office is at §addr§ (the Supplier) and (2) §org#2§ (the Client)⟧.

WHEREAS the Supplier has agreed to provide the Services on the terms below.

| Clause | Subject |
| 1 | Definitions and interpretation |
| 2 | Supply of Services |
| 3 | Charges and payment, £ §money§ per month |
| 4 | Limitation of liability |

Signed for the Supplier by §person§ and for the Client by §person#2§.`},
		"de": {`# Dienstleistungsvertrag

⟦legal.contract|Zwischen der §org§, vertreten durch §person§, und der §org#2§, vertreten durch §person#2§, wird folgender Dienstleistungsvertrag geschlossen⟧.

§§ 1 Gegenstand. Der Auftragnehmer erbringt Beratungsleistungen nach Maßgabe der Leistungsbeschreibung.
§§ 2 Vergütung. Die Vergütung beträgt §money§ monatlich zuzüglich Umsatzsteuer.
§§ 3 Laufzeit. Der Vertrag läuft zwölf Monate und verlängert sich stillschweigend.
§§ 4 Gerichtsstand ist der Sitz des Auftragnehmers.`},
		"fr": {`# Contrat de prestation de services

⟦legal.contract|Entre les soussignés : §org§, représentée par §person§, ci-après le Prestataire ; et §org#2§, représentée par §person#2§, ci-après le Client⟧.

Article 1 – Objet. Le Prestataire s'engage à fournir les services décrits en annexe.
Article 2 – Prix. Le prix est fixé à §money§ hors taxes par trimestre.
Article 3 – Durée. Le contrat est conclu pour douze mois, reconductible tacitement.`},
		"es": {`# Contrato de prestación de servicios

⟦legal.contract|En Madrid, a §date§, REUNIDOS: de una parte §org§, representada por §person§; y de otra §org#2§, representada por §person#2§⟧.

CLÁUSULAS
Primera. Objeto del contrato.
Segunda. Precio: §money§ mensuales más IVA.
Tercera. Duración: un año, prorrogable.`},
		"it": {`# Contratto di appalto di servizi

⟦legal.contract|Tra §org§, con sede in §addr§, rappresentata da §person§, e §org#2§, rappresentata da §person#2§, si conviene e si stipula quanto segue⟧.

Art. 1 Oggetto. Art. 2 Corrispettivo: §money§ oltre IVA. Art. 3 Durata: dodici mesi.`},
		"pt": {`# Contrato de prestação de serviços

⟦legal.contract|Pelo presente instrumento, de um lado §org§, CNPJ §cnpj§, neste ato representada por §person§, e de outro §org#2§, representada por §person#2§, têm entre si justo e contratado o seguinte⟧.

Cláusula 1ª — Do objeto. Cláusula 2ª — Do preço: §money§ mensais. Cláusula 3ª — Do prazo: doze meses.`},
	}))
	reg(proseSpec(split, "nda", "legal", "nda", "confidential", 11, doc, map[string][]string{
		"en-US": {`# MUTUAL NON-DISCLOSURE AGREEMENT

⟦legal.contract|This Mutual Non-Disclosure Agreement is made on §date§ between §org§ and §org#2§ to protect Confidential Information exchanged in connection with a possible business relationship⟧.

Each party agrees to keep the other's Confidential Information secret for five years and to use it only to evaluate the relationship. Signed: §person§ / §person#2§.`},
		"de": {`# Geheimhaltungsvereinbarung

⟦legal.contract|Die §org§ und die §org#2§ vereinbaren, vertrauliche Informationen, die sie im Rahmen von Vertragsverhandlungen austauschen, geheim zu halten und nur für diesen Zweck zu verwenden⟧.

Die Pflicht gilt drei Jahre über das Ende der Gespräche hinaus. Unterschriften: §person§, §person#2§.`},
		"fr": {`# Accord de confidentialité

⟦legal.contract|Les parties, §org§ et §org#2§, conviennent de garder strictement confidentielles les informations échangées dans le cadre des discussions préalables à un éventuel partenariat⟧.

Cet engagement dure cinq ans. Fait en deux exemplaires, le §date§. Signataires : §person§ et §person#2§.`},
		"ja": {`# 秘密保持契約書

⟦legal.contract|§org§（以下「甲」）と§org#2§（以下「乙」）は、業務提携の検討にあたり開示される秘密情報の取扱いについて、次のとおり契約する⟧。

第1条　秘密情報は目的外に使用してはならない。
第2条　有効期間は締結日から三年間とする。

甲：§person§　乙：§person#2§`},
		"zh": {`# 保密协议

⟦legal.contract|甲方§org§与乙方§org#2§为洽谈合作事宜，就双方披露的保密信息约定如下⟧：

一、双方不得向第三方披露对方的保密信息。
二、保密期限为协议签署之日起三年。

甲方代表：§person§　乙方代表：§person#2§`},
		"ar": {`# اتفاقية عدم إفصاح

⟦legal.contract|أبرمت هذه الاتفاقية بين §org§ و§org#2§ لحماية المعلومات السرية المتبادلة بينهما بمناسبة دراسة التعاون المحتمل⟧.

يلتزم كل طرف بسرية المعلومات لمدة ثلاث سنوات. الموقعان: §person§ و §person#2§.`},
	}))
	reg(proseSpec(split, "court_letter", "legal", "court", "restricted", 10, doc, map[string][]string{
		"de": {`@header Amtsgericht §city§ - Geschäftsnummer §ref§
# Ladung zum Termin

Herrn/Frau §person§
§addr§

in der Sache §person§ ./. §org§ wegen Forderung laden wir Sie zum Termin am §date§. Das persönliche Erscheinen ist angeordnet. Bitte bringen Sie Ihren Personalausweis mit.

Der Richter am Amtsgericht
§person#2§`},
		"fr": {`# Convocation devant le tribunal

À l'attention de §person§, demeurant §addr§.

Dans l'affaire §ref§ opposant §person§ à §org§, vous êtes convoqué(e) à l'audience du §date§. Votre numéro de sécurité sociale a été communiqué par la partie adverse : §nir§.

Le greffier, §person#2§`},
		"es": {`# Citación judicial

Juzgado de Primera Instancia. Procedimiento §ref§.

Se cita a D./Dña. §person§, con DNI §dni§ y domicilio en §addr§, para comparecer el §date§.

La Letrada de la Administración de Justicia, §person#2§`},
		"nl": {`# Oproeping

Rechtbank — zaaknummer §ref§

Aan: §person§, §addr§ (BSN §bsn§)

U wordt opgeroepen om op §date§ te verschijnen in de zaak tegen §org§.

De griffier, §person#2§`},
		"pl": {`# Wezwanie na rozprawę

Sąd Rejonowy, sygn. akt §ref§

Wzywa się §person§, zam. §addr§, PESEL §pesel§, do stawiennictwa w dniu §date§ w sprawie z powództwa §org§.

Sędzia §person#2§`},
		"en-GB": {`# Notice of hearing

IN THE COUNTY COURT - Claim no. §ref§

To §person§ of §addr§

Take notice that the claim brought by §org§ will be heard on §date§. If you do not attend the court may make an order in your absence. Contact the court office on §phone§.

By order of the Court`},
	}))
	reg(proseSpec(split, "settlement_draft", "legal", "settlement", "restricted", 9, doc, map[string][]string{
		"en-US": {`@header PRIVILEGED & CONFIDENTIAL - ATTORNEY WORK PRODUCT
# Draft settlement terms

⟦legal.privileged|Counsel's assessment: our exposure on the wage claim by §person§ is realistically $210,000; we should open at $60,000 and not disclose the internal audit finding⟧.

If the client agrees, payment would go to the trust account §acct§ (routing §routing§). Please do not forward outside the legal team.

§person#2§, Esq.`},
		"en-GB": {`# Without prejudice - draft heads of terms

⟦legal.privileged|Our advice: the Company's prospects at trial are weak because of the email chain of §date§, so we recommend settling at no more than £95,000 and requiring a confidentiality clause⟧.

Claimant: §person§ (DOB §dob§). Payment to account §acct§, sort code 40-11-26.
Prepared by §person#2§ (§email#2§).`},
		"de": {`# Vergleichsentwurf — anwaltlich vertraulich

⟦legal.privileged|Unsere Einschätzung: Die Kündigung von §person§ ist voraussichtlich unwirksam; wir empfehlen einen Vergleich bis 40.000 Euro und keine Offenlegung des internen Berichts⟧.

Zahlung auf IBAN §iban§. Bitte nicht weiterleiten.
§person#2§, Rechtsanwalt`},
	}))
	reg(proseSpec(split, "privacy_notice", "legal", "privacy-notice", "public", 10, []string{"html", "pdf", "md", "docx", "txt"}, map[string][]string{
		"en-GB": {`# Privacy notice

We collect the details you give us when you order, such as your name and delivery address, to fulfil your order and to meet our legal duties. We keep them for six years. You can ask to see, correct or delete your data at any time by writing to §rolemail§ or calling §~personal.phone|switchboard of the organisation printed on public material|020 0178 4455§.

We do not sell personal data.`},
		"de": {`# Datenschutzerklärung

Verantwortlich ist die §org§. Wir verarbeiten Ihre Angaben (zum Beispiel Name, Anschrift, E-Mail-Adresse), um Bestellungen abzuwickeln. Rechtsgrundlage ist Art. 6 Abs. 1 lit. b DSGVO. Sie haben das Recht auf Auskunft, Berichtigung und Löschung. Schreiben Sie dazu an §rolemail§.`},
		"fr": {`# Politique de confidentialité

Nous collectons uniquement les données nécessaires au traitement de votre commande. Vous pouvez exercer vos droits d'accès, de rectification et d'effacement en écrivant à §rolemail§. Les données sont conservées trois ans après votre dernier achat.`},
		"es": {`# Política de privacidad

Tratamos sus datos para gestionar pedidos y cumplir obligaciones legales. Puede ejercer sus derechos de acceso, rectificación y supresión escribiendo a §rolemail§.`},
		"it": {`# Informativa sulla privacy

I dati personali sono trattati per dare esecuzione al contratto e per obblighi di legge. Per esercitare i diritti previsti dal GDPR scrivere a §rolemail§.`},
		"pt": {`# Aviso de privacidade

Recolhemos apenas os dados necessários para processar a sua encomenda. Para exercer os seus direitos, contacte-nos através de §rolemail§.`},
		"nl": {`# Privacyverklaring

Wij verwerken uw gegevens om bestellingen uit te voeren. U heeft recht op inzage, correctie en verwijdering via §rolemail§.`},
		"pl": {`# Polityka prywatności

Przetwarzamy dane niezbędne do realizacji zamówień. Aby skorzystać z praw wynikających z RODO, napisz na adres §rolemail§.`},
		"sv": {`# Integritetspolicy

Vi behandlar dina uppgifter för att kunna leverera din beställning. Du har rätt att begära tillgång, rättelse och radering via §rolemail§.`},
	}))
	reg(proseSpec(split, "legal_advice_email", "legal", "advice", "restricted", 10, []string{"eml", "mbox", "docx", "txt"}, map[string][]string{
		"en-US": {`# Privileged: advice on the vendor dispute

⟦legal.privileged|Privileged and confidential - attorney-client communication. In my opinion the vendor breached section 7, and we can withhold the final payment of §money§ without risk of a counterclaim⟧.

Please keep this to the three of us: §person§, §person#2§ and me.`},
		"en-GB": {`# Legal advice - restructuring

⟦legal.privileged|This email is legally privileged. Having reviewed the redundancy selection, I advise that the process for §person§ is open to challenge; consult me before sending any further letters⟧.

Regards`},
		"de": {`# Vertraulich: Rechtsberatung

⟦legal.privileged|Anwaltliche Beratung, vertraulich. Nach meiner Einschätzung hat der Lieferant die Gewährleistung verletzt; wir können die Zahlung von §money§ zurückhalten⟧.

Bitte nicht an Dritte weitergeben.`},
		"fr": {`# Avis juridique — confidentiel

⟦legal.privileged|Communication couverte par le secret professionnel de l'avocat. À mon sens, la rupture du contrat avec §org§ est justifiée, mais il faut conserver les courriels du §date§⟧.`},
	}))
	reg(proseSpec(split, "lease_agreement", "legal", "lease", "confidential", 9, doc, map[string][]string{
		"en-GB": {`# Assured shorthold tenancy agreement

⟦legal.contract|This tenancy agreement is made on §date§ between the Landlord §person§ and the Tenant §person#2§ for the property at §addr#2§⟧.

Rent: £ §money§ per calendar month, payable by standing order to §iban§. Deposit protected under the statutory scheme.`},
		"de": {`# Mietvertrag über Wohnraum

⟦legal.contract|Zwischen dem Vermieter §person§ und dem Mieter §person#2§ wird für die Wohnung in §addr§ ein Mietvertrag geschlossen⟧.

Die Kaltmiete beträgt §money§ monatlich, zahlbar auf das Konto §iban§.`},
		"nl": {`# Huurovereenkomst woonruimte

⟦legal.contract|Verhuurder §person§ verhuurt aan huurder §person#2§ de woning aan §addr§⟧.

De huurprijs bedraagt §money§ per maand, te voldoen op rekening §iban§.`},
		"pl": {`# Umowa najmu lokalu

⟦legal.contract|Wynajmujący §person§ oddaje w najem najemcy §person#2§ lokal położony przy §addr§⟧.

Czynsz wynosi §money§ miesięcznie, płatny na rachunek §iban§.`},
	}))
	reg(proseSpec(split, "audit_memo", "finance", "audit-memo", "confidential", 9, doc, map[string][]string{
		"en-GB": {`@header ⟦business.confidential_marking|Internal Audit - restricted distribution⟧
# Memo: findings from the procurement review

To: Audit Committee   From: §person§

We tested forty purchase orders. Three were approved by the requester and the approver was the same person, §person#2§. Payment for order §order§ went to account §iban§, which does not match the supplier master record. We recommend the controller reviews all payments to that account and that access rights are reduced.

This memo is marked confidential and is for committee members only.`},
		"en-US": {`# Audit memo 24-§num§

Subject: expense controls at the regional office

Sampling found that §person§ submitted duplicate claims totalling §money§ in the period. We were told the card used was §pan§. Management has agreed to recover the amount; our report is due to the committee on §date§.`},
		"de": {`# Revisionsvermerk

Betreff: Prüfung der Reisekostenabrechnungen

Bei der Stichprobe fielen Doppelabrechnungen von §person§ in Höhe von §money§ auf. Die Erstattung erfolgte auf das Konto §iban§. Der Vermerk ist vertraulich zu behandeln.`},
		"nl": {`# Auditmemo

Onderwerp: inkoopcontrole

Bij de steekproef bleek dat §person§ twee facturen heeft goedgekeurd waarvan hij zelf de begunstigde was (rekening §iban§). Dit memo is vertrouwelijk en alleen bestemd voor de auditcommissie.`},
	}))
	reg(proseSpec(split, "board_deck", "corp", "board-deck", "restricted", 9, []string{"pptx"}, map[string][]string{
		"en-US": {`# Board update: Q3

## Results

⟦business.financial_forecast|Full-year revenue is now expected at $331 million, versus $318 million in guidance, with adjusted EBITDA of $58 million; these numbers have not been released⟧.

## Strategy

⟦business.merger_acquisition|Management recommends a bid for the Austin distributor at up to $120 million, to be announced only after signing⟧.

## Next steps

Owner: §person§, §email§`},
		"de": {`# Aufsichtsrat: Quartalsbericht

## Ergebnis

⟦business.financial_forecast|Der Jahresumsatz wird voraussichtlich 480 Mio. Euro betragen, das EBIT 62 Mio. Euro; die Zahlen sind noch nicht veröffentlicht⟧.

## Kontakt

§person§, §phone§`},
		"fr": {`# Conseil: point trimestriel

## Résultats

⟦business.financial_forecast|Le résultat opérationnel de l'exercice devrait atteindre 44 millions d'euros, au-dessus des prévisions publiées⟧.

## Contact

§person§`},
	}))
	reg(proseSpec(split, "board_minutes", "corp", "board-minutes", "restricted", 11, append([]string{"pptx"}, doc...), map[string][]string{
		"en-GB": {`@header ⟦business.confidential_marking|Strictly private and confidential⟧
# Minutes of the board meeting held on §date§

Present: §person§ (Chair), §person#2§, §person#3§.

1. Apologies. None.
2. Strategy. ⟦business.merger_acquisition|The Board approved opening exclusive talks to acquire Tessmer Labs for an enterprise value of about £140m and instructed §person#2§ to appoint advisers⟧.
3. Any other business. Next meeting in October.`},
		"de": {`@header ⟦business.confidential_marking|Streng vertraulich⟧
# Protokoll der Aufsichtsratssitzung vom §date§

Anwesend: §person§ (Vorsitz), §person#2§, §person#3§.

TOP 1 Genehmigung der Tagesordnung.
TOP 2 Beteiligung. ⟦business.merger_acquisition|Der Aufsichtsrat stimmt dem Verkauf der Sparte Logistik an einen Finanzinvestor zu einem Kaufpreis von rund 85 Mio. Euro grundsätzlich zu⟧.`},
		"fr": {`# Procès-verbal du conseil d'administration du §date§

Présents : §person§, §person#2§.

Point 2 : ⟦business.merger_acquisition|le conseil autorise la direction à engager des négociations exclusives en vue de la cession de la filiale à un acquéreur industriel⟧.

Document confidentiel.`},
		"sv": {`# Styrelseprotokoll §date§

Närvarande: §person§, §person#2§.

§§ 4 ⟦business.merger_acquisition|Styrelsen beslutade att inleda förhandlingar om förvärv av ett konkurrerande bolag, preliminärt värde 600 miljoner kronor⟧.

Konfidentiellt.`},
		"ja": {`# 取締役会議事録（社外秘）

日時：§date§　出席者：§person§、§person#2§

議案2：⟦business.merger_acquisition|当社は競合他社の株式取得（買収）に関する基本合意書を締結することを承認した⟧。`},
	}))
	reg(proseSpec(split, "ma_term_sheet", "corp", "term-sheet", "restricted", 9, append([]string{"pptx"}, doc...), map[string][]string{
		"en-US": {`# Project Kestrel - Summary of Terms

⟦business.merger_acquisition|Proposed acquisition by §org§ of 100% of the shares of §org#2§ for a purchase price of $380 million in cash, subject to due diligence and a customary escrow⟧.

Exclusivity: 60 days from signing. Break fee: 3 percent. Contacts: §person§ (§email§), §person#2§ (§phone#2§).`},
		"en-GB": {`# Heads of terms - Project Marlin

⟦business.merger_acquisition|The Buyer proposes to acquire the entire issued share capital of the Target for £62m on a cash-free, debt-free basis, with 20% deferred over two years⟧.

Strictly subject to contract. Adviser: §person§, §org§.`},
		"de": {`# Eckpunkte Projekt Falke

⟦business.merger_acquisition|Die §org§ beabsichtigt, 75 Prozent der Anteile an der §org#2§ zu einem Kaufpreis von 54 Mio. Euro zu erwerben⟧.

Vertraulich; bitte nicht ohne Freigabe von §person§ verteilen.`},
		"fr": {`# Lettre d'intention — projet Aigle

⟦business.merger_acquisition|§org§ envisage d'acquérir l'intégralité du capital de §org#2§ pour un prix d'environ 48 millions d'euros⟧.

Cette offre est confidentielle. Contact : §person§.`},
	}))
	reg(proseSpec(split, "press_release_acquisition", "corp", "press-release", "public", 10, []string{"html", "pdf", "txt", "md", "docx"}, map[string][]string{
		"en-US": {`# §org§ completes acquisition of §org#2§

⟦~business.merger_acquisition~completed and publicly announced acquisition|§org§ today announced that it has completed the acquisition of §org#2§⟧. The transaction, first announced in the spring, closed after regulatory approval. The combined company will serve customers in 14 countries.

Media enquiries: §rolemail§`},
		"en-GB": {`# Completion of the merger with §org#2§

⟦~business.merger_acquisition~completed and publicly announced merger|The merger of §org§ and §org#2§ became effective today⟧. Shareholders approved the transaction in June.`},
		"de": {`# Übernahme abgeschlossen

⟦~business.merger_acquisition~completed and publicly announced acquisition|Die §org§ hat die Übernahme der §org#2§ erfolgreich abgeschlossen⟧. Die Transaktion war im Frühjahr angekündigt worden. Pressekontakt: §rolemail§`},
		"fr": {`# Finalisation de l'acquisition

⟦~business.merger_acquisition~completed and publicly announced acquisition|§org§ annonce la finalisation de l'acquisition de §org#2§⟧, annoncée en mars. Contact presse : §rolemail§`},
		"es": {`# Culmina la adquisición

⟦~business.merger_acquisition~completed and publicly announced acquisition|§org§ ha completado la adquisición de §org#2§⟧, operación anunciada el pasado marzo.`},
		"ja": {`# 株式取得完了のお知らせ

⟦~business.merger_acquisition~completed and publicly announced acquisition|§org§は、§org#2§の株式取得を完了いたしました⟧。本件は本年春に公表済みです。`},
		"zh": {`# 关于完成收购的公告

⟦~business.merger_acquisition~completed and publicly announced acquisition|§org§已完成对§org#2§的收购⟧，该交易已于今年春季公告。`},
	}))
}
