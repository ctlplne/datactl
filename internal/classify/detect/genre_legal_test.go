package detect

import "testing"

func TestGenreContract(t *testing.T) {
	pos := []genreCase{
		{"en", "Non-Disclosure Agreement\n\nThis Agreement is made between Alder Works Ltd (the Disclosing Party) and Birch Analytics Inc (the Receiving Party). The Receiving Party shall keep all Confidential Information secret and shall not disclose it to any third party. This Agreement is governed by the laws of England and Wales."},
		{"en", "MASTER SERVICES AGREEMENT\n\n1. Services. The Supplier shall provide the services described in Schedule 1.\n2. Fees. The Customer shall pay each invoice within thirty days of receipt.\n3. Term and termination. Either party may terminate this Agreement on 60 days written notice.\n4. Liability. The Supplier's liability is limited to the fees paid.\n5. Governing law. This Agreement is governed by the laws of the State of Delaware.\n\nSigned: ____________  Date: ________"},
		{"en", "RESIDENTIAL LEASE AGREEMENT\nThis lease is entered into by and between the Landlord, Mara Quill, and the Tenant, Dov Reyes. The Tenant shall pay rent of $1,450 on the first day of each month. The Tenant shall not sublet the premises without written consent. Either party may terminate the lease with sixty days notice. This lease is governed by the law of Ohio."},
		{"en", "Consulting Agreement\n\nThe Consultant agrees to provide advisory services to the Client. The Consultant shall invoice monthly and the Client shall pay within 30 days. Neither party shall be liable for indirect damages. Either party may terminate on written notice. This agreement is the entire agreement between the parties."},
		{"en", "Employment Agreement between Fenwick Labs and Priya Raman. 1. Position and duties. The Employee shall serve as Data Engineer. 2. Salary. The Employer shall pay a gross annual salary. 3. Confidentiality. The Employee shall not disclose confidential information. 4. Termination. Either party may terminate with three months notice. 5. Governing law: the laws of California apply."},
		{"de", "Geheimhaltungsvereinbarung\n\nZwischen der Falke GmbH (offenlegende Partei) und der Linde AG (empfangende Partei) wird folgendes vereinbart: Die empfangende Partei verpflichtet sich, alle vertraulichen Informationen geheim zu halten. Es gilt das Recht der Bundesrepublik Deutschland. Gerichtsstand ist München."},
		{"de", "Mietvertrag\n\n§ 1 Mietsache. Der Vermieter vermietet dem Mieter die Wohnung im 2. Obergeschoss.\n§ 2 Miete. Der Mieter zahlt monatlich 820 Euro.\n§ 3 Kündigung. Die Kündigungsfrist beträgt drei Monate und bedarf der Schriftform.\n§ 4 Gerichtsstand ist der Sitz des Vermieters.\n\nUnterschrift Vermieter: ____________"},
		{"fr", "CONTRAT DE PRESTATION DE SERVICES\n\nEntre les soussignés : la société Orme SAS (le Prestataire) et la société Tilleul SARL (le Client). Il a été convenu ce qui suit. Article 1 : le Prestataire s'engage à fournir les services. Article 2 : le Client règle chaque facture dans un délai de trente jours. Article 3 : le présent contrat est soumis au droit français ; les tribunaux de Lyon sont compétents. Fait en deux exemplaires."},
		{"fr", "Accord de confidentialité. La partie divulgatrice et la partie réceptrice conviennent que les informations confidentielles ne seront pas divulguées. La partie réceptrice s'engage à protéger ces informations. La loi applicable est le droit belge et les tribunaux de Bruxelles sont compétents."},
		{"es", "CONTRATO DE ARRENDAMIENTO\n\nReunidos: el arrendador, don Iker Soto, y el arrendatario, doña Lía Vega. Las partes acuerdan lo siguiente. Cláusula primera: el arrendatario pagará una renta mensual. Cláusula segunda: la duración del contrato será de un año. Cláusula tercera: la resolución del contrato requiere preaviso por escrito. Ley aplicable: la legislación española. Firmado en Sevilla."},
		{"pt", "CONTRATO DE PRESTAÇÃO DE SERVIÇOS\n\nPelo presente instrumento, o contratante e a contratada ajustam o seguinte. Cláusula 1: a contratada compromete-se a executar os serviços. Cláusula 2: o pagamento da fatura ocorrerá no prazo de trinta dias. Cláusula 3: a rescisão exige aviso prévio por escrito. As partes elegem o foro de Lisboa. Assinatura: ____________"},
		{"it", "CONTRATTO DI LICENZA\n\nTra il licenziante e il licenziatario si conviene quanto segue. Il licenziatario si impegna a pagare un compenso annuo. Il contratto entra in vigore alla data di firma e può essere risolto con preavviso scritto. Si applica la legge italiana e il foro competente è quello di Milano. Letto, confermato e sottoscritto."},
		{"nl", "Huurovereenkomst\n\nPartijen: de verhuurder, de heer Jansen, en de huurder, mevrouw De Boer. De huurder verplicht zich tot betaling van de huur per maand. De opzegtermijn bedraagt drie maanden en opzegging geschiedt schriftelijk. Op deze overeenkomst is Nederlands recht van toepassing; de bevoegde rechter is die te Utrecht."},
		{"pl", "UMOWA O ŚWIADCZENIE USŁUG\n\nzawarta w dniu 3 marca pomiędzy Zamawiającym a Wykonawcą. § 1. Wykonawca zobowiązuje się do wykonania usług. § 2. Zamawiający zapłaci wynagrodzenie w terminie 30 dni od faktury. § 3. Umowa może zostać wypowiedziana z zachowaniem okresu wypowiedzenia. Prawo właściwe: prawo polskie."},
		{"sv", "Hyresavtal\n\nMellan hyresvärden och hyresgästen har följande avtal ingåtts. Hyresgästen förbinder sig att betala hyra månadsvis. Uppsägningstid är tre månader och uppsägning ska ske skriftligen. På detta avtal tillämpas svensk lag. Parterna är överens om villkoren."},
		{"ja", "秘密保持契約書\n\n甲及び乙は、次のとおり秘密保持契約を締結する。\n第1条（秘密情報）甲は乙に開示する秘密情報を第三者に漏洩してはならない。\n第2条（有効期間）本契約の有効期間は2年間とする。\n第3条（準拠法）本契約は日本法に準拠する。\n成立の証として本書2通を作成し、記名押印のうえ各1通を保有する。"},
		{"zh", "保密协议\n\n甲方与乙方就保密事宜订立本协议如下：\n第一条 乙方应当对甲方披露的保密信息承担保密义务，不得向第三方披露。\n第二条 违约方应承担损害赔偿责任。\n第三条 本协议适用中华人民共和国法律。本协议一式两份，双方签字盖章后生效。"},
		{"hi", "सेवा अनुबंध\n\nयह अनुबंध आपूर्तिकर्ता और ग्राहक के बीच किया गया है। आपूर्तिकर्ता सेवाएं प्रदान करने के लिए बाध्य होगा। ग्राहक प्रत्येक चालान का भुगतान तीस दिनों के भीतर करेगा। यह अनुबंध भारतीय कानून द्वारा शासित होगा और दोनों पक्ष इससे सहमत हैं। हस्ताक्षर: ________"},
		{"ar", "عقد خدمات\n\nأبرم هذا العقد بين الطرف الأول والطرف الثاني. يلتزم الطرف الثاني بتقديم الخدمات ويلتزم الطرف الأول بدفع الفاتورة. القانون الواجب التطبيق هو قانون الدولة، وتختص المحاكم بنظر أي نزاع. إنهاء العقد يتطلب إشعارا كتابيا. التوقيع: ________"},
	}
	neg := []genreCase{
		{"en", "FOR IMMEDIATE RELEASE\n\nAlder Works today announced that it has signed a services agreement with Birch Analytics. The company is pleased to announce the partnership. Media contact: press@example.org. Forward-looking statements are subject to risks."},
		{"en", "In this chapter we discuss the formation of a contract. Students should note that an agreement requires offer and acceptance, and that the parties shall be bound only when consideration is present. The court held that the liability of the supplier was limited."},
		{"en", "5 tips for negotiating a better contract. Read more on our blog. Posted by Sam. Subscribe to our newsletter to learn more about agreements, termination clauses and liability."},
		{"en", "We are looking for a contracts manager. Your responsibilities include reviewing agreements and negotiating terms with suppliers. Requirements: five years of experience. Apply now. Equal opportunity employer."},
		{"en", "SERVICES AGREEMENT\n\nThis Agreement is made on [DATE] between [COMPANY NAME] (the Supplier) and [CLIENT NAME] (the Customer). The Supplier shall provide [SERVICES]. The Customer shall pay [AMOUNT]. This Agreement is governed by the laws of [JURISDICTION]."},
		{"en", "Minutes of the team meeting. We reviewed the agreement with the vendor and agreed that Priya will call them on Monday. The parties involved will meet again next week to talk about lunch."},
		{"en", "The parties agreed to meet on Monday for lunch."},
		{"en", "RFC-style note: the server shall respond within two seconds and the client shall retry. The protocol is described in the next section of this specification."},
		{"en", "Recipe: mix the flour and the butter, then add two eggs. The dough shall rest for an hour. Bake at 180 degrees."},
		{"en", "Terms of use. By using this website you accept our privacy policy and cookies. All rights reserved. This disclaimer limits our liability for the content of this article."},
		{"en", "Wikipedia: A contract is an agreement that specifies certain legally enforceable rights and obligations pertaining to two or more parties. Contract law is a branch of private law. See also: references, further reading."},
		{"en", "Invoice 2044. Services rendered in March. Total due within 30 days. Thank you for your business. Payment terms: bank transfer."},
		{"de", "Pressemitteilung: Die Falke GmbH gab heute bekannt, dass sie eine Vereinbarung mit der Linde AG unterzeichnet hat. Pressekontakt: presse@example.org. Zukunftsgerichtete Aussagen unterliegen Risiken."},
		{"fr", "Dans ce chapitre du cours de droit, les étudiants découvrent la notion de contrat. Le contrat suppose le consentement des parties, comme le montre l'exemple du bail. Lire la suite dans le manuel."},
		{"es", "Cinco consejos para entender un contrato de alquiler. Lea más en nuestro blog. Publicado por Ana. Suscríbase a nuestro boletín para saber más sobre el arrendador y el arrendatario."},
		{"it", "Stiamo assumendo un responsabile contratti. Le tue mansioni includono la revisione dei contratti con i fornitori. Candidati ora. Offriamo un ambiente stimolante."},
		{"ja", "契約書の書き方のコツを紹介します。この記事では秘密保持契約の基本を学びます。例えば、甲と乙の関係を整理しましょう。続きを読むにはこちらをクリックしてください。"},
		{"zh", "本文介绍合同的基本知识。在本文中我们讨论买卖合同和租赁合同的区别，并给出例如违约责任的说明。阅读更多内容请关注我们的订阅。"},
		{"nl", "Persbericht: Het bedrijf maakte vandaag bekend dat het een overeenkomst heeft gesloten met een nieuwe leverancier. Perscontact: pers@example.org. Meer informatie op onze website."},
	}
	runGenre(t, "legal.contract", pos, neg)
}

func TestGenrePrivileged(t *testing.T) {
	pos := []genreCase{
		{"en", "PRIVILEGED AND CONFIDENTIAL - ATTORNEY-CLIENT COMMUNICATION\n\nSam, following our call with outside counsel, here is where we stand on the lawsuit. In my opinion the settlement exposure is moderate. Please do not forward this email."},
		{"en", "Privileged & Confidential. Prepared at the direction of counsel in anticipation of litigation. The deposition schedule and our assessment of the plaintiff's claims are summarised below."},
		{"en", "From: Rena Calloway, General Counsel\nTo: Executive team\nSubject: Subpoena response\n\nWe recommend that the company settle before discovery. Our lawyers believe the liability risk is high if the court admits the memo. Do not discuss outside the group."},
		{"en", "Attorney work product. Draft demand letter and notes on the defendant's likely arguments in the arbitration. The risk of an injunction is real and we should settle."},
		{"en", "Legal advice: the regulator's investigation could lead to damages. Our counsel advises that we preserve documents and prepare for litigation. Confidential."},
		{"en", "Hi Dana, our law firm reviewed the dispute with the supplier. In their view the claim has weak prospects, and they recommend we respond to the demand letter by Friday. Keep this internal."},
		{"de", "Vertraulich - Anwaltliche Schweigepflicht\n\nSehr geehrte Frau Berger, unsere Kanzlei hat die Klage geprüft. Unsere Einschätzung: die Erfolgsaussichten sind gering, wir empfehlen einen Vergleich. Bitte nicht weiterleiten."},
		{"de", "Rechtsberatung zur Abmahnung: Der Rechtsanwalt rät, die Unterlassungserklärung nicht abzugeben. Das Haftungsrisiko im Rechtsstreit ist hoch."},
		{"fr", "Privilégié et confidentiel - communication avocat-client\n\nMaître Aubry conseille de transiger avant l'audience. Notre analyse : le risque contentieux est élevé et la responsabilité de la société pourrait être engagée. Merci de ne pas transférer."},
		{"es", "Privilegiado y confidencial. Comunicación abogado-cliente. Nuestro despacho de abogados aconseja un acuerdo extrajudicial en el litigio. En nuestra opinión, el riesgo de una demanda es alto."},
		{"pt", "Privilegiado e confidencial. Parecer jurídico do escritório de advocacia sobre o processo: recomendamos transigir antes da audiência, pois o risco de condenação é elevado. Não encaminhe."},
		{"it", "Riservato - comunicazione avvocato-cliente. Lo studio legale consiglia di transigere la causa: a nostro avviso il rischio di risarcimento è elevato. Si prega di non inoltrare."},
		{"nl", "Vertrouwelijk juridisch advies. Onze advocaat adviseert te schikken in het geschil; naar onze mening is de kans op succes in de rechtszaak klein. Niet doorsturen."},
		{"pl", "Tajemnica adwokacka. Kancelaria prawna zaleca zawarcie ugody w sporze sądowym. Naszym zdaniem ryzyko roszczenia jest wysokie. Prosimy nie przesyłać dalej."},
		{"sv", "Konfidentiell rådgivning från advokat: vi rekommenderar förlikning i tvisten. Enligt vår bedömning är skadeståndsrisken hög. Vidarebefordra inte."},
		{"ja", "弁護士秘匿特権\n\n顧問弁護士の助言：訴訟の和解を推奨します。当職の見解では、損害賠償のリスクは高いです。転送しないでください。"},
		{"zh", "律师保密 法律意见\n\n我们的律师建议就该诉讼进行和解。我们认为败诉风险较高，赔偿责任可能成立。请勿转发。"},
		{"hi", "वकील-मुवक्किल गोपनीय संचार। हमारे वकील की कानूनी सलाह है कि मुकदमे में समझौता कर लें; हमारे आकलन में हर्जाने का जोखिम अधिक है। आगे न भेजें।"},
		{"ar", "سري - مشورة قانونية. ينصح محامي الشركة بتسوية الدعوى، وفي رأيي فإن مخاطر التعويضات مرتفعة. لا تقم بإعادة التوجيه."},
	}
	neg := []genreCase{
		{"en", "This article is not legal advice. In this blog post we explain how a lawsuit works and what a deposition is. Consult a lawyer for your situation. Read more on our site."},
		{"en", "Chapter 4: Civil procedure. Students learn that the plaintiff files a claim and the defendant answers; the court then sets a trial date. For example, discovery precedes the hearing."},
		{"en", "FOR IMMEDIATE RELEASE. The law firm today announced the opening of a new office. Media contact: press@example.org. The firm's lawyers advise clients on litigation and arbitration."},
		{"en", "We are hiring a corporate lawyer. Responsibilities include advising on settlements and supporting counsel in litigation. Apply now. Equal opportunity employer."},
		{"en", "Hi team, lunch with the plaintiffs' tour group is at noon. Counsel table seating is in the restaurant guide; the court cafeteria is closed on Monday."},
		{"en", "Our company settlement budget: the settlement of the quarterly invoice is due Friday and the claim form for expenses is attached."},
		{"en", "A legal dictionary entry: Subpoena - a writ ordering a person to attend a court. Deposition - sworn testimony taken out of court. These terms are explained for general information only."},
		{"en", "Newsletter: five things to know about hiring an attorney. Share this post. Subscribe to learn more about law firms, lawyers and fees."},
		{"en", "Meeting notes. Counsel for the other side called. We will talk about the schedule on Monday and about lunch afterwards."},
		{"de", "Dieser Artikel stellt keine Rechtsberatung dar. In diesem Beitrag erklären wir, wie ein Rechtsstreit abläuft. Konsultieren Sie einen Anwalt. Weiterlesen."},
		{"fr", "Ce billet ne constitue pas un conseil juridique. Dans cet article, nous expliquons le déroulement d'un procès. Consultez un avocat. Lire la suite."},
		{"es", "Este artículo no constituye asesoramiento legal. En esta guía explicamos qué es una demanda y cómo funciona un juicio. Consulte a un abogado. Leer más."},
		{"it", "Questo articolo non costituisce consulenza legale. In questa guida spieghiamo come funziona una causa civile. Consulti un avvocato. Leggi di più."},
		{"ja", "この記事は法的助言ではありません。この記事では訴訟の流れを例えば和解を中心に説明します。弁護士にご相談ください。続きを読む。"},
		{"zh", "本文不构成法律意见。在本文中我们介绍诉讼程序，例如和解与上诉。请咨询律师。阅读更多。"},
		{"pl", "Ten artykuł nie stanowi porady prawnej. W tym artykule wyjaśniamy, jak wygląda spór sądowy. Skonsultuj się z prawnikiem. Czytaj więcej."},
		{"nl", "Dit artikel is geen juridisch advies. In dit artikel leggen we uit hoe een rechtszaak verloopt. Raadpleeg een advocaat. Lees meer."},
		{"sv", "Den här artikeln utgör inte juridisk rådgivning. I den här artikeln förklarar vi hur en rättegång går till. Kontakta en advokat. Läs mer."},
	}
	runGenre(t, "legal.privileged", pos, neg)
}
