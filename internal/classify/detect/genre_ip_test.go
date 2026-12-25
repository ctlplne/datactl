package detect

import "testing"

func TestGenreResearch(t *testing.T) {
	pos := []genreCase{
		{"en", "Abstract: unpublished results of the synthesis experiment. The hypothesis and methodology are described, with patent pending claims on the formula. The lab notebook entries are a trade secret of the laboratory."},
		{"en", "Invention disclosure form. We have synthesised a novel compound with improved yield and purity; a provisional patent application has not been filed yet. Prior art search attached. Do not circulate."},
		{"en", "Draft manuscript - do not cite. Methods: samples were measured at three temperatures. Results: the effect is significant (p < 0.01, n=48). Unpublished data; submitted to a journal next month."},
		{"en", "R&D note (confidential): the new alloy shows a tensile strength gain in fatigue tests. The formulation is proprietary know-how and the patent application is still pending. Experiments continue in the lab."},
		{"en", "Lab notebook, entry 114. Assay of compound 7 gave a yield of 62% at 40C; the hypothesis that the catalyst is selective holds. Unpublished. Inventors: M. Okafor, T. Lind."},
		{"en", "Pre-publication results\n\nAbstract\nMethods\nResults\nDiscussion\n\nThe unpublished model reaches a higher accuracy on the benchmark; training details are a trade secret. Embargoed until acceptance."},
		{"de", "Unveröffentlichte Forschungsergebnisse: Die Synthese der neuen Verbindung gelang mit hoher Ausbeute. Die Patentanmeldung ist noch nicht eingereicht; das Laborbuch und die Formel sind Betriebsgeheimnis. Nicht zitieren."},
		{"de", "Erfindungsmeldung. Hypothese und Methodik des Versuchs sind beschrieben; die Legierung zeigt höhere Ermüdungsfestigkeit. Zum Patent angemeldet ist noch nichts, Stand der Technik wird geprüft. Vertraulich."},
		{"fr", "Résultats inédits : la synthèse du nouveau composé a un rendement élevé. La demande de brevet n'est pas encore déposée ; le cahier de laboratoire et la formule relèvent du secret d'affaires. Ne pas citer."},
		{"es", "Resultados inéditos: la síntesis del nuevo compuesto tiene un rendimiento alto. La solicitud de patente aún no está presentada; el cuaderno de laboratorio y la fórmula son secreto comercial. No citar."},
		{"pt", "Resultados inéditos: a síntese do novo composto tem rendimento alto. O pedido de patente ainda não foi depositado; o caderno de laboratório e a fórmula são segredo industrial. Não citar."},
		{"it", "Risultati inediti: la sintesi del nuovo composto ha una resa elevata. La domanda di brevetto non è ancora depositata; il quaderno di laboratorio e la formula sono segreto commerciale. Non citare."},
		{"nl", "Niet gepubliceerde resultaten: de synthese van de nieuwe verbinding heeft een hoge opbrengst. De octrooiaanvraag is nog niet ingediend; het labjournaal en de formule zijn bedrijfsgeheim. Niet citeren."},
		{"pl", "Niepublikowane wyniki: synteza nowego związku ma wysoką wydajność. Zgłoszenie patentowe nie zostało jeszcze złożone; dziennik laboratoryjny i wzór to tajemnica przedsiębiorstwa. Nie cytować."},
		{"sv", "Opublicerade resultat: syntesen av den nya föreningen har högt utbyte. Patentansökan är inte inlämnad; laboratorieanteckningsboken och formeln är affärshemlighet. Citera inte."},
		{"ja", "未発表の研究成果：新規化合物の合成に成功し、収率が高いことを確認した。特許出願は未出願で、実験ノートと配合は営業秘密である。引用禁止。"},
		{"zh", "未发表研究：新化合物的合成产率较高。专利申请尚未提交，实验记录本和配方属于商业秘密。请勿引用。"},
		{"hi", "अप्रकाशित शोध परिणाम: नए यौगिक के संश्लेषण में उच्च उपज मिली। पेटेंट आवेदन अभी दायर नहीं हुआ; प्रयोगशाला नोटबुक और सूत्र व्यापार रहस्य हैं। उद्धृत न करें।"},
	}
	neg := []genreCase{
		{"en", "Nature Chemistry, published online 12 March. DOI: 10.1000/xyz123. Abstract: we report the synthesis of a compound. Methods and results are described. Received: 1 Jan; Accepted: 2 Feb. Open access under a Creative Commons licence. References. Acknowledgements."},
		{"en", "In this tutorial we explain the scientific method step by step: hypothesis, experiment and results. For example, a plant grows faster with more light. Students can try it at home."},
		{"en", "Blog: five myths about patents. A patent application protects an invention; trade secrets are different. Read more. Posted by Lee. Subscribe to our newsletter."},
		{"en", "We are hiring a lab technician. Responsibilities include running assays and keeping the lab notebook. Apply now. Equal opportunity employer."},
		{"en", "Wikipedia: A preprint is a version of a scientific manuscript posted on a public server prior to peer review. See also: arXiv, open access, references."},
		{"en", "Lecture notes: the experiment, the hypothesis and the methodology. Results are discussed in class. The textbook has figures and tables."},
		{"en", "Press release: The university today announced the opening of a new laboratory. Media contact: press@example.org. Researchers will study new alloys."},
		{"en", "The recipe's formula: 200 g flour, 100 g sugar. Prototype of the cake was tested in the kitchen with five samples and the results were tasty."},
		{"en", "Meeting notes: the experiment room is booked on Tuesday. Please bring samples and the lab notebook labels to the supply closet."},
		{"en", "Published in the Journal of Applied Physics. Citation: Okafor et al. DOI: 10.1000/abc. The results are significant (p < 0.05). Funding: national science fund. Conflict of interest: none."},
		{"de", "Veröffentlicht in der Zeitschrift für Chemie. DOI: 10.1000/xyz. Zusammenfassung, Methoden, Ergebnisse. Open Access unter Creative Commons. Literaturverzeichnis. Danksagung."},
		{"fr", "Dans ce tutoriel, nous expliquons la méthode scientifique étape par étape : hypothèse, expérience et résultats. Par exemple, une plante pousse mieux avec plus de lumière."},
		{"es", "Publicado en la revista de química. DOI: 10.1000/xyz. Resumen, métodos, resultados. Acceso abierto bajo Creative Commons. Referencias. Agradecimientos."},
		{"ja", "この記事では科学的方法を例えば植物の実験で解説します。仮説、実験、結果の順に学びます。続きを読む。"},
		{"zh", "在本文中我们介绍科学方法，例如假设、实验和结果。适合学生阅读更多内容。"},
		{"it", "Pubblicato su rivista di chimica. DOI: 10.1000/xyz. Riassunto, metodi, risultati. Accesso aperto con Creative Commons. Riferimenti bibliografici. Ringraziamenti."},
		{"nl", "Gepubliceerd in het tijdschrift voor scheikunde. DOI: 10.1000/xyz. Samenvatting, methoden, resultaten. Open access onder Creative Commons. Referenties. Dankwoord."},
		{"pl", "Opublikowano w czasopiśmie chemicznym. DOI: 10.1000/xyz. Streszczenie, metody, wyniki. Otwarty dostęp na licencji Creative Commons. Bibliografia. Podziękowania."},
	}
	runGenre(t, "ip.research", pos, neg)
}

func TestGenreExport(t *testing.T) {
	pos := []genreCase{
		{"en", "This document contains technical data controlled under ITAR (USML Category XI). Export license required; ECCN 3A001 items and EAR99 parts are listed in the annex. Do not release to any foreign person."},
		{"en", "Export classification: ECCN 9E515. License required for all destinations except Canada. Technical data, do not share with foreign nationals."},
		{"en", "WARNING - This drawing is export controlled under the Export Administration Regulations. Transfer to a foreign person, even in the United States, is a deemed export and requires a license."},
		{"en", "Distribution statement: authorized for U.S. persons only. The attached data are defense articles on the U.S. Munitions List; violations may result in penalties."},
		{"en", "Bill of materials note: part 4471-B is classified 5A002 under the Commerce Control List. Re-export requires prior authorization. Dual-use item."},
		{"en", "Notice to recipients: the specifications are ITAR controlled technical data. Only to U.S. persons; an export licence is required before any transfer abroad."},
		{"en", "Product data sheet: ECCN 3A001.a.2, license exception TSR may apply. End-user certificate required; do not export to embargoed destinations."},
		{"de", "Dual-Use-Güter: Dieses Dokument enthält Technologie der Ausfuhrliste, AL-Nummer 3A001. Ausfuhrgenehmigung erforderlich; nicht an ausländische Staatsangehörige weitergeben. BAFA-Genehmigung vor Wiederausfuhr einholen."},
		{"fr", "Biens à double usage : cette fiche contient des données techniques soumises au contrôle des exportations, code ECCN 5A002. Licence d'exportation requise ; ne pas divulguer à des ressortissants étrangers."},
		{"es", "Bienes de doble uso: este documento contiene datos técnicos sujetos al control de exportaciones, ECCN 3A001. Se requiere licencia de exportación; no divulgar a nacionales extranjeros."},
		{"pt", "Bens de uso duplo: este documento contém dados técnicos sujeitos ao controle de exportação, ECCN 3A001. Licença de exportação necessária; não divulgar a estrangeiros."},
		{"it", "Beni a duplice uso: questo documento contiene dati tecnici soggetti al controllo delle esportazioni, ECCN 3A001. Licenza di esportazione richiesta; non divulgare a cittadini stranieri."},
		{"nl", "Producten voor tweeërlei gebruik: dit document bevat technische gegevens onder exportcontrole, ECCN 3A001. Exportvergunning vereist; niet delen met buitenlandse onderdanen."},
		{"pl", "Towary podwójnego zastosowania: ten dokument zawiera dane techniczne objęte kontrolą eksportu, ECCN 3A001. Wymagana licencja eksportowa; nie ujawniać cudzoziemcom."},
		{"sv", "Produkter med dubbla användningsområden: detta dokument innehåller tekniska data under exportkontroll, ECCN 3A001. Exportlicens krävs; dela inte med utländska medborgare."},
		{"ja", "外為法に基づく輸出管理：本資料は安全保障貿易管理の対象技術を含みます。該非判定書ではECCN 3A001に該当。輸出許可が必要で、外国人への提供禁止。"},
		{"zh", "出口管制：本文件包含受出口管制的技术数据，ECCN 3A001，两用物项。需要出口许可证，不得向外国人披露。"},
		{"hi", "निर्यात नियंत्रण: इस दस्तावेज़ में दोहरे उपयोग की तकनीकी डेटा है, ECCN 3A001। निर्यात लाइसेंस आवश्यक; विदेशी नागरिक को प्रकट न करें।"},
	}
	neg := []genreCase{
		{"en", "Compliance training: this guide gives an overview of export control. Exporters should know ITAR and the EAR. See the Federal Register and part 730 of the regulations. Frequently asked questions follow."},
		{"en", "Blog: how to classify your product under the Commerce Control List. In this article we explain ECCN numbers step by step. Read more and subscribe."},
		{"en", "Wikipedia: The International Traffic in Arms Regulations control the export of defense articles. See also: Export Administration Regulations, Wassenaar. References."},
		{"en", "News: the government today announced new export controls on chips. Media contact: press@example.org. Analysts discuss dual-use technology in this article."},
		{"en", "We are hiring a trade compliance analyst. Responsibilities include export licence applications and ECCN classification. Apply now. Equal opportunity employer."},
		{"en", "Shipping note: parcel 5A002 ships on Monday to the warehouse. Please sign for delivery. Foreign cheese is on the same pallet."},
		{"en", "Part number 3A001 is the bolt used in the chair. Technical data sheet: length 40 mm, weight 12 g, material steel."},
		{"en", "Case study: a university export compliance office. Our policy is to review every license request. Webinar on Friday."},
		{"en", "Newsletter: customs updates, tariff changes and an introduction to rules of origin. Share this with your team."},
		{"de", "Compliance-Schulung: dieser Leitfaden gibt einen Überblick über die Exportkontrolle. Ausführer sollten das Außenwirtschaftsgesetz kennen. Häufig gestellte Fragen folgen."},
		{"fr", "Dans cet article, nous expliquons le contrôle des exportations étape par étape. Par exemple, un exportateur doit connaître le règlement. Lire la suite."},
		{"es", "En esta guía explicamos el control de exportaciones paso a paso. Por ejemplo, los exportadores deben conocer el reglamento. Leer más."},
		{"ja", "この記事では輸出管理の基本を例えば初心者向けに解説します。外為法の概要を学びます。続きを読む。"},
		{"zh", "在本文中我们介绍出口管制的基础知识，例如两用物项。阅读更多。"},
		{"it", "In questa guida spieghiamo il controllo delle esportazioni passo dopo passo. Ad esempio, gli esportatori devono conoscere il regolamento. Leggi di più."},
		{"nl", "In dit artikel leggen we exportcontrole stap voor stap uit. Bijvoorbeeld: exporteurs moeten de verordening kennen. Lees meer."},
		{"pl", "W tym artykule wyjaśniamy kontrolę eksportu krok po kroku. Na przykład eksporterzy powinni znać rozporządzenie. Czytaj więcej."},
		{"sv", "I den här artikeln förklarar vi exportkontroll steg för steg. Till exempel bör exportörer känna till förordningen. Läs mer."},
	}
	runGenre(t, "ip.export_controlled", pos, neg)
}
