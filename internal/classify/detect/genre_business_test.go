package detect

import "testing"

func TestGenreDeal(t *testing.T) {
	pos := []genreCase{
		{"en", "To: Board of Directors\nFrom: CFO\nRe: Project Falcon\n\nWe ask the board to approve the acquisition of Northwind Ltd at a purchase price of 240 million, subject to due diligence. Closing is expected in the third quarter. Strictly confidential until announced."},
		{"en", "Project Heron - term sheet. The buyer offers 11x EBITDA for 100% of the shares, with an earn-out and 60 days of exclusivity. Due diligence in the data room begins on Monday. Please do not forward."},
		{"en", "Our banker says the bidder will raise its offer. The letter of intent is non-binding, synergies are estimated at 30 million and regulatory approval is the main risk. Keep this internal until the board meets on Thursday."},
		{"en", "Draft agenda for the board meeting: 1. Approve the merger with Tern Systems. 2. Fairness opinion. 3. Financing commitment and bridge loan. 4. Announcement plan. All material is strictly confidential and not yet public."},
		{"en", "Email from the CEO: we plan to launch a tender offer for Linden Foods next week. Please keep the code name Project Cedar to yourselves; the share purchase agreement will be signed before the announcement."},
		{"en", "Memo: carve-out of the cables division. The data room opens on the 3rd, management presentations follow, and the indicative offers are due before the board approval. Buyers include two strategic bidders. Confidential."},
		{"de", "Streng vertraulich\n\nProjekt Adler: Der Vorstand soll die Übernahme der Bergmann GmbH zum Kaufpreis von 85 Millionen Euro freigeben. Die Due Diligence im Datenraum beginnt am Montag; das Closing ist für das dritte Quartal geplant. Nicht weiterleiten."},
		{"de", "Absichtserklärung zur Fusion: Die kartellrechtliche Freigabe und die Zustimmung des Aufsichtsrats stehen aus. Der Kaufpreis entspricht dem 9-fachen EBITDA. Bitte bis zur Bekanntgabe vertraulich behandeln."},
		{"fr", "Strictement confidentiel. Projet Orion : le conseil examinera lundi l'acquisition de la société Vigne SA au prix d'achat de 60 millions. La due diligence est en cours dans la data room et l'annonce est prévue avant l'ouverture des marchés. Ne pas diffuser."},
		{"es", "Confidencial. Proyecto Delta: el consejo aprobará la adquisición de Soto Ltda. El precio de compra se fijará tras la due diligence en la sala de datos; las sinergias son claves. No reenviar hasta el anuncio."},
		{"pt", "Estritamente confidencial. Projeto Alfa: a aquisição da Vale Ltda será aprovada pelo conselho. O preço de compra depende da due diligence na sala de dados e da aprovação antitruste. Não divulgar até o anúncio."},
		{"it", "Riservato. Progetto Luna: il consiglio approverà l'acquisizione della Rossi Spa; il prezzo di acquisto dipende dalla due diligence nella data room. Il closing è previsto il mese prossimo. Non divulgare."},
		{"nl", "Strikt vertrouwelijk. Project Zon: de raad van commissarissen keurt maandag de overname van Bakker BV goed. De koopprijs hangt af van de due diligence in de datakamer. Niet doorsturen tot de aankondiging."},
		{"pl", "Poufne. Projekt Orzeł: zarząd zatwierdzi przejęcie spółki Nowak. Cena nabycia zależy od due diligence w data room, a zamknięcie transakcji jest planowane w przyszłym kwartale. Nie rozpowszechniać."},
		{"sv", "Strikt konfidentiellt. Projekt Ek: styrelsen godkänner förvärvet av Lindqvist AB. Köpeskillingen beror på due diligence i datarummet och offentliggörandet sker före börsöppning. Dela inte."},
		{"ja", "極秘\n\nプロジェクト・サクラ：取締役会はA社の買収を承認する予定です。買収価格はデューデリジェンスの結果次第で、クロージングは来四半期の予定です。発表前のため転送しないでください。"},
		{"zh", "绝密\n\n项目Phoenix：董事会将批准对某公司的收购。收购价格取决于尽职调查和数据室的结果，交割预计在下季度。公布前请勿转发。"},
		{"hi", "अत्यंत गोपनीय। प्रोजेक्ट Garuda: बोर्ड कंपनी के अधिग्रहण को मंजूरी देगा। खरीद मूल्य उचित परिश्रम और डेटा रूम पर निर्भर है, और घोषणा से पहले इसे साझा न करें।"},
	}
	neg := []genreCase{
		{"en", "FOR IMMEDIATE RELEASE\n\nAlder Works today announced that it has completed the acquisition of Birch Analytics. The purchase price was 240 million. The company is pleased to announce that synergies are on track. Media contact: press@example.org. Forward-looking statements apply."},
		{"en", "Chapter 9: Mergers and acquisitions. In this chapter students learn what a takeover is. For example, a tender offer, due diligence and a purchase price are explained step by step."},
		{"en", "Five lessons from a successful merger. Posted by Alex. Read more on our blog: how to run due diligence, how to value a target and how to integrate teams. Subscribe to learn more."},
		{"en", "We are hiring an M&A analyst. Responsibilities include due diligence, valuation and supporting the acquisition team. Apply now. Equal opportunity employer."},
		{"en", "Wikipedia: A takeover is the purchase of one company by another. Types include friendly and hostile takeovers. See also: merger, acquisition, leveraged buyout. References."},
		{"en", "Company news: Linden Foods has acquired a bakery and welcomes its employees. The acquisition was completed successfully following the completion of closing; the brand will continue to operate."},
		{"en", "Project Plan\n\nProject kickoff on Monday. The team will review the schedule, the budget and the timeline. Next week we will update the status report."},
		{"en", "Template: ACQUISITION MEMO\nTo: [NAME]\nFrom: [NAME]\nRe: Project [CODE NAME]\nThe board is asked to approve the acquisition of [TARGET] at a purchase price of [AMOUNT]."},
		{"en", "Meeting notes: we discussed the new office lease, the price of coffee and the acquisition of two printers. Everyone is invited to the barbecue next week."},
		{"en", "Quarterly newsletter: our new store opens soon and the bakery will launch a spring menu. Share this with a friend."},
		{"de", "Pressemitteilung: Die Bergmann GmbH gab heute bekannt, dass sie die Übernahme der Falke AG erfolgreich abgeschlossen hat. Pressekontakt: presse@example.org. Zukunftsgerichtete Aussagen."},
		{"de", "In diesem Kapitel erfahren Studierende, was eine Fusion ist. Zum Beispiel werden Kaufpreis und Due Diligence Schritt für Schritt erklärt."},
		{"fr", "Communiqué de presse : la société Vigne SA a annoncé aujourd'hui avoir finalisé l'acquisition de Orme SAS. Contact presse : presse@example.org. Déclarations prospectives."},
		{"es", "Comunicado de prensa: la empresa anunció hoy que ha completado la adquisición de Soto Ltda. Contacto de prensa: prensa@example.org. Declaraciones prospectivas."},
		{"pt", "Neste artigo, explicamos passo a passo o que é uma fusão e como funciona a due diligence. Leia mais no nosso blog e assine a newsletter."},
		{"it", "Stiamo cercando un analista di fusioni e acquisizioni. Le tue mansioni includono due diligence e valutazione. Candidati ora."},
		{"ja", "この記事では買収とは何かを例えば初心者向けに解説します。デューデリジェンスや買収価格についても学びます。続きを読む。"},
		{"zh", "在本文中我们介绍什么是并购，例如收购价格和尽职调查的含义。阅读更多。"},
		{"nl", "Persbericht: het bedrijf maakte vandaag bekend dat het de overname heeft afgerond. Perscontact: pers@example.org."},
	}
	runGenre(t, "business.merger_acquisition", pos, neg)
}

func TestGenreForecast(t *testing.T) {
	pos := []genreCase{
		{"en", "Preliminary results, unaudited. Internal forecast for Q3: revenue guidance of $41.2 million, EBITDA of $9.8 million and net income of $4.1 million, ahead of the earnings release. Do not distribute before the announcement."},
		{"en", "Q4 flash report (draft, not yet published)\nRevenue: 128.4m\nGross margin: 41.2%\nEBITDA: 22.1m\nNet income: 9.7m\nFull-year outlook is above guidance. Embargo until the earnings call."},
		{"en", "Board pack - FY2027 budget and rolling forecast. Revenue plan 310m, operating income 48m, headcount 1,240. Variance to plan is 3%. Internal use only; do not forward."},
		{"en", "Management accounts for March: revenue 12.3m vs budget 11.8m; EBITDA 2.1m; cash flow 1.4m. We expect Q2 revenue to exceed guidance. Confidential - not for distribution."},
		{"en", "Reforecast, draft: ARR 41.2m, churn 3.1%, bookings 9.3m, net income 1.9m. The quarter's results are under embargo until the board has reviewed them."},
		{"en", "Subject: Q1 numbers\n\nTeam, our preliminary revenue came in at 54.2m, EBITDA at 8.6m, which is ahead of the forecast. Nothing goes public until the earnings release on the 14th. Keep this internal."},
		{"de", "Vorläufige Ergebnisse, ungeprüft. Interne Prognose für das dritte Quartal: Umsatz 41,2 Mio. Euro, EBITDA 9,8 Mio. Euro, Jahresüberschuss 4,1 Mio. Euro, vor der Ergebnisveröffentlichung. Nicht weitergeben."},
		{"de", "Vorstandsunterlage: Hochrechnung 2027, Umsatz 310 Mio., Betriebsergebnis 48 Mio., Plan-Ist-Vergleich 3 Prozent über Budget. Intern, Sperrfrist bis zur Bilanzpressekonferenz."},
		{"fr", "Résultats préliminaires non audités. Prévision interne du troisième trimestre : chiffre d'affaires 41,2 M€, EBITDA 9,8 M€, résultat net 4,1 M€, avant la publication des résultats. Ne pas diffuser."},
		{"es", "Resultados preliminares no auditados. Previsión interna del tercer trimestre: ingresos 41,2 M€, EBITDA 9,8 M€, beneficio neto 4,1 M€, antes de la publicación de resultados. No distribuir."},
		{"pt", "Resultados preliminares não auditados. Projeção interna do terceiro trimestre: receita 41,2 M, EBITDA 9,8 M, lucro líquido 4,1 M, antes da divulgação dos resultados. Não divulgar."},
		{"it", "Risultati preliminari non certificati. Previsione interna del terzo trimestre: ricavi 41,2 M, EBITDA 9,8 M, utile netto 4,1 M, prima della pubblicazione dei risultati. Non distribuire."},
		{"nl", "Voorlopige resultaten, ongecontroleerd. Interne prognose voor het derde kwartaal: omzet 41,2 mln, EBITDA 9,8 mln, nettowinst 4,1 mln, voor de publicatie van de cijfers. Niet verspreiden."},
		{"pl", "Wstępne wyniki, niezbadane. Wewnętrzna prognoza na trzeci kwartał: przychody 41,2 mln, EBITDA 9,8 mln, zysk netto 4,1 mln, przed publikacją wyników. Nie rozpowszechniać."},
		{"sv", "Preliminära resultat, ogranskade. Intern prognos för tredje kvartalet: omsättning 41,2 mkr, EBITDA 9,8 mkr, nettoresultat 4,1 mkr, före resultatrapporten. Sprid inte."},
		{"ja", "決算発表前・未公表\n\n第3四半期の業績予想：売上高412億円、営業利益98億円、純利益41億円。通期予想は上方修正の見込み。転送禁止。"},
		{"zh", "未公开 初步业绩\n\n第三季度内部预测：营收41.2亿元，EBITDA 9.8亿元，净利润4.1亿元，高于业绩指引。财报发布前请勿外传。"},
		{"hi", "अप्रकाशित प्रारंभिक परिणाम। तीसरी तिमाही का अनुमान: राजस्व 412 करोड़, ईबीआईटीडीए 98 करोड़, शुद्ध लाभ 41 करोड़। परिणाम जारी होने से पहले साझा न करें।"},
	}
	neg := []genreCase{
		{"en", "ANNUAL REPORT 2025. Consolidated financial statements, audited. Revenue for the year ended December was 128.4m; net income 9.7m. Report of the independent auditors. Annual general meeting notice."},
		{"en", "FOR IMMEDIATE RELEASE. Acme today announced results for the fourth quarter: revenue of $41.2 million and net income of $4.1 million. Forward-looking statements are subject to risks. Investor relations contact: ir@example.org."},
		{"en", "Investor presentation: published results, shareholders' letter and 10-K filing. Revenue grew 12% year on year as reported. Read more on our site."},
		{"en", "How to build a budget. In this guide we explain forecasting step by step. For example, revenue minus costs gives profit. Subscribe to our newsletter."},
		{"en", "Blog: the weather forecast says rain on Monday and sun later in the week for the whole region."},
		{"en", "Household budget for May: rent 900, food 350, transport 80. Savings goal 200. Revenue from the garage sale: 45."},
		// Figures of a finished period that nothing marks as an estimate or as
		// held back.
		{"en", "Halden Outfitters Q3 2025 sales summary\nFigures are totals by region and category. No customer or employee level data.\n\nNorth region: 3120 orders, revenue 4.2 million, return rate 3.4 percent.\nSouth region: 5120 orders, revenue 7.1 million, return rate 2.8 percent.\nEast region: 1980 orders, revenue 2.6 million, return rate 5.1 percent.\nWest region: 8410 orders, revenue 8.9 million, return rate 1.2 percent."},
		{"en", "Store dashboard\nQ1 sales: 1.2 million\nQ2 sales: 1.4 million\nQ3 sales: 1.1 million\nQ4 sales: 1.9 million\nHeadcount: 48"},
		{"de", "Umsatz nach Region, drittes Quartal\nNord: Umsatz 4,2 Mio. Euro\nSüd: Umsatz 7,1 Mio. Euro\nOst: Umsatz 2,6 Mio. Euro\nWest: Umsatz 8,9 Mio. Euro, Vorjahr 8,1 Mio. Euro"},
		{"fr", "Synthèse des ventes, troisième trimestre\nNord : chiffre d'affaires 4,2 M€\nSud : chiffre d'affaires 7,1 M€\nEst : chiffre d'affaires 2,6 M€\nOuest : chiffre d'affaires 8,9 M€, marge brute 41 %"},
		{"en", "Wikipedia: EBITDA stands for earnings before interest, taxes, depreciation and amortization. Net income is defined as revenue minus expenses. See also: references."},
		{"en", "We are hiring a financial analyst. Responsibilities include forecasting and budget reviews. Apply now. Equal opportunity employer."},
		{"en", "Textbook chapter: students compute operating margin and revenue growth. For example, if revenue is 100 and cost is 80 then margin is 20 percent."},
		{"en", "Template: Q[N] FORECAST. Revenue: [AMOUNT]. EBITDA: [AMOUNT]. Net income: [AMOUNT]. Prepared by [NAME] on [DATE]."},
		{"de", "Geschäftsbericht 2025. Konzernabschluss, geprüft. Umsatz im Geschäftsjahr 128,4 Mio. Euro. Bestätigungsvermerk des Abschlussprüfers. Einladung zur Hauptversammlung."},
		{"fr", "Communiqué de presse : le groupe a annoncé aujourd'hui ses résultats : chiffre d'affaires de 41,2 M€. Déclarations prospectives. Contact presse : presse@example.org."},
		{"es", "Informe anual 2025. Cuentas anuales auditadas. Ingresos del ejercicio terminado en diciembre: 128,4 M€. Informe de los auditores. Junta general."},
		{"it", "In questa guida spieghiamo passo dopo passo come fare un budget. Ad esempio, ricavi meno costi dà l'utile. Leggi di più."},
		{"ja", "有価証券報告書。監査済みの連結財務諸表。売上高は1284億円。株主総会の招集通知。"},
		{"zh", "年报 2025。已审计的合并财务报表。营收41.2亿元。审计报告。股东大会通知。"},
		{"nl", "Jaarverslag 2025. Geconsolideerde jaarrekening, gecontroleerd. Omzet 128,4 mln. Accountantsverklaring. Algemene vergadering."},
		{"pl", "Raport roczny 2025. Skonsolidowane sprawozdanie finansowe, zbadane. Przychody 128,4 mln. Opinia biegłego rewidenta. Walne zgromadzenie."},
	}
	runGenre(t, "business.financial_forecast", pos, neg)
}
