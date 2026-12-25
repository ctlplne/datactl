package detect

import "strings"

// Vocabulary of the document genres, one entry per kind of evidence and one
// field per supported language: English, German, French, Spanish, Portuguese,
// Italian, Dutch, Polish, Swedish, Japanese, Chinese, Hindi and Arabic.
//
// A kind is one independent way a document shows what it is: the title or
// heading that names it, the roles of the people in it, the operative words of
// the genre, secrecy or process wording. The entries are the words people in
// the trade actually use (a lawyer's "governing law", a banker's "data room",
// an HR manager's "performance improvement plan"), not phrases of any sample.
// Patterns are lower case; the scan folds ASCII and Latin-1 capitals. Terms
// that are ordinary words on their own are kept out: a kind needs several
// distinct terms or a heading position before it counts.
type langTerms struct {
	en, de, fr, es, pt, it, nl, pl, sv, ja, zh, hi, ar string
}

func (l langTerms) join() string {
	var parts []string
	for _, f := range []struct {
		s    string
		stem int // single words at least this long may be the stem of a longer word; 0 for none
	}{{l.en, 0}, {l.de, 6}, {l.fr, 8}, {l.es, 8}, {l.pt, 8}, {l.it, 8}, {l.nl, 7}, {l.pl, 6}, {l.sv, 6}, {l.ja, 0}, {l.zh, 0}, {l.hi, 0}, {l.ar, 0}} {
		if f.s == "" {
			continue
		}
		if f.stem == 0 {
			parts = append(parts, f.s)
			continue
		}
		for _, t := range strings.Split(f.s, "|") {
			// Plurals, definite forms and cases are listed by their stem: a
			// single word of the language is matched as a prefix. Phrases keep
			// their word boundaries.
			if len(t) >= f.stem && !strings.ContainsAny(t, " -'’.:()§&/<>=") && isLatinWord(t) {
				t += "*"
			}
			parts = append(parts, t)
		}
	}
	return strings.Join(parts, "|")
}

func isLatinWord(s string) bool {
	for _, r := range s {
		if r > 0x24F && r != '’' {
			return false
		}
	}
	return true
}

type genreTerm struct {
	set   string
	terms langTerms
}

// genreTermDefs flattens the vocabulary into term sets for the shared matcher.
func genreTermDefs() []termDef {
	out := make([]termDef, 0, len(genreVocab))
	for _, g := range genreVocab {
		out = append(out, termDef{g.set, g.terms.join()})
	}
	return out
}

var genreVocab = slicesConcat(commonVocab, contractVocab, privilegedVocab, privilegedWordVocab, dealVocab, forecastVocab, researchVocab, exportVocab, performanceVocab, healthDocVocab, moreVocab, specialVocab)

func slicesConcat(parts ...[]genreTerm) []genreTerm {
	var out []genreTerm
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// commonVocab holds the evidence shared by every genre.
var commonVocab = []genreTerm{
	// Headers of a quoted reply: what follows is correspondence, not content.
	{"g.reply", langTerms{
		en: " wrote:|wrote:| wrote on |original message|forwarded message",
		de: " schrieb |schrieb:|ursprüngliche nachricht|weitergeleitete nachricht",
		fr: " a écrit|écrit :|message d'origine|message transféré",
		es: " escribió|escribió:|mensaje original|mensaje reenviado",
		pt: " escreveu|escreveu:|mensagem original",
		it: " ha scritto|scritto:|messaggio originale",
		nl: " schreef|schreef:|oorspronkelijk bericht",
		pl: " napisał|napisała|oryginalna wiadomość",
		sv: " skrev |skrev:|ursprungligt meddelande",
		ja: "さんのメール|のメール：|元のメッセージ",
		zh: "写道|原始邮件|转发邮件",
		hi: "ने लिखा",
		ar: "كتب:|الرسالة الأصلية",
	}},
	// Labels that introduce the title line of a letter, e-mail or memo.
	{"g.label.subject", langTerms{
		en: "subject|re|regarding|memo|memorandum|title",
		de: "betreff|betrifft|thema",
		fr: "objet|concerne",
		es: "asunto|referencia",
		pt: "assunto|referência",
		it: "oggetto",
		nl: "onderwerp|betreft",
		pl: "temat|dotyczy",
		sv: "ämne|angående",
		ja: "件名|題名",
		zh: "主题|主旨|事由",
		hi: "विषय",
		ar: "الموضوع",
	}},
	// Wording that looks ahead: the document is about something that has not
	// happened or has not been made public yet.
	{"g.forward", langTerms{
		en: "will be announced|will announce|to be announced|expected to close|expected to be|is expected|are expected|scheduled for|scheduled to|planned for|next week|next month|next quarter|by the end of|ahead of|prior to the announcement|before the announcement|before we announce|upcoming|going forward|we expect|we plan to|will be signed|will sign|will approve|to be approved|pending approval|subject to approval|on monday|on tuesday|on wednesday|on thursday|on friday",
		de: "wird bekannt gegeben|wird angekündigt|voraussichtlich|geplant für|nächste woche|nächsten monat|nächstes quartal|bis ende|vor der ankündigung|vor der veröffentlichung|bevorstehend|wir erwarten|wir planen|wird unterzeichnet|bedarf der genehmigung|vorbehaltlich der zustimmung|am montag|am dienstag|am mittwoch|am donnerstag|am freitag",
		fr: "sera annoncé|sera annoncée|devrait être finalisé|prévu pour|la semaine prochaine|le mois prochain|le trimestre prochain|avant l'annonce|avant la publication|à venir|nous prévoyons|nous attendons|sera signé|sous réserve d'approbation|lundi prochain|mardi prochain|mercredi prochain|jeudi prochain|vendredi prochain",
		es: "será anunciado|será anunciada|se espera que|previsto para|la próxima semana|el próximo mes|el próximo trimestre|antes del anuncio|antes de la publicación|próximo|prevemos|esperamos|se firmará|sujeto a aprobación|el lunes|el martes|el miércoles|el jueves|el viernes",
		pt: "será anunciado|será anunciada|espera-se que|previsto para|na próxima semana|no próximo mês|no próximo trimestre|antes do anúncio|antes da divulgação|próximo|prevemos|esperamos|será assinado|sujeito à aprovação|na segunda-feira|na terça-feira|na quarta-feira|na quinta-feira|na sexta-feira",
		it: "sarà annunciato|sarà annunciata|si prevede che|previsto per|la prossima settimana|il prossimo mese|il prossimo trimestre|prima dell'annuncio|prima della pubblicazione|prossimo|prevediamo|ci aspettiamo|sarà firmato|soggetto ad approvazione|lunedì|martedì|mercoledì|giovedì|venerdì",
		nl: "wordt bekendgemaakt|zal worden aangekondigd|naar verwachting|gepland voor|volgende week|volgende maand|volgend kwartaal|voor de aankondiging|voor de publicatie|aanstaande|wij verwachten|wij plannen|wordt ondertekend|onder voorbehoud van goedkeuring|op maandag|op dinsdag|op woensdag|op donderdag|op vrijdag",
		pl: "zostanie ogłoszone|zostanie ogłoszona|oczekuje się|zaplanowane na|w przyszłym tygodniu|w przyszłym miesiącu|w przyszłym kwartale|przed ogłoszeniem|przed publikacją|nadchodzące|spodziewamy się|planujemy|zostanie podpisana|zostanie podpisane|w poniedziałek|we wtorek|w środę|w czwartek|w piątek",
		sv: "kommer att tillkännages|kommer att offentliggöras|förväntas|planerad till|nästa vecka|nästa månad|nästa kvartal|före tillkännagivandet|före offentliggörandet|kommande|vi räknar med|vi planerar|ska undertecknas|under förutsättning av godkännande|på måndag|på tisdag|på onsdag|på torsdag|på fredag",
		ja: "発表予定|公表前|来週|来月|来四半期|予定しています|見込み|承認予定|署名予定|発表前|公表まで",
		zh: "将公布|将宣布|预计|计划于|下周|下个月|下季度|公布前|发布前|即将|拟于|待批准|尚未公布|将签署",
		hi: "घोषणा की जाएगी|अपेक्षित है|अगले सप्ताह|अगले महीने|अगली तिमाही|घोषणा से पहले|प्रकाशन से पहले|आगामी|हस्ताक्षर किए जाएंगे|स्वीकृति के अधीन",
		ar: "سيتم الإعلان|من المتوقع|مقرر في|الأسبوع القادم|الشهر القادم|الربع القادم|قبل الإعلان|قبل النشر|القادم|سيتم التوقيع|رهنا بالموافقة",
	}},
	// Wording about keeping the content back.
	{"g.secrecy", langTerms{
		en: "strictly confidential|confidential|do not forward|do not share|do not distribute|do not disclose|not for distribution|keep this internal|keep this between us|need to know|need-to-know|keep this confidential|internal only|internal use only|restricted distribution|eyes only|embargo|embargoed|not yet public|non-public|not public|under wraps|insider|leak|until announced|until the announcement|private and confidential|for internal circulation|draft",
		de: "streng vertraulich|vertraulich|nicht weiterleiten|nicht weitergeben|nicht verteilen|nicht offenlegen|nicht zur weitergabe|nur für den internen gebrauch|intern|sperrfrist|noch nicht öffentlich|nicht öffentlich|insider|bis zur veröffentlichung|entwurf",
		fr: "strictement confidentiel|confidentiel|ne pas transférer|ne pas diffuser|ne pas divulguer|ne pas partager|usage interne|diffusion restreinte|embargo|pas encore public|non public|initié|jusqu'à l'annonce|jusqu'à la publication|brouillon",
		es: "estrictamente confidencial|confidencial|no reenviar|no compartir|no distribuir|no divulgar|uso interno|distribución restringida|embargo|aún no es público|no público|información privilegiada|hasta el anuncio|hasta la publicación|borrador",
		pt: "estritamente confidencial|confidencial|não encaminhar|não compartilhar|não distribuir|não divulgar|uso interno|distribuição restrita|embargo|ainda não é público|não público|informação privilegiada|até o anúncio|até a divulgação|rascunho",
		it: "strettamente riservato|riservato|confidenziale|non inoltrare|non condividere|non distribuire|non divulgare|uso interno|distribuzione limitata|embargo|non ancora pubblico|non pubblico|informazione privilegiata|fino all'annuncio|fino alla pubblicazione|bozza",
		nl: "strikt vertrouwelijk|vertrouwelijk|niet doorsturen|niet delen|niet verspreiden|niet openbaar maken|intern gebruik|beperkte verspreiding|embargo|nog niet openbaar|niet openbaar|voorwetenschap|tot de aankondiging|tot de publicatie|concept",
		pl: "ściśle poufne|poufne|nie przesyłać dalej|nie udostępniać|nie rozpowszechniać|nie ujawniać|do użytku wewnętrznego|ograniczona dystrybucja|embargo|jeszcze nie jest publiczne|niepubliczne|informacja poufna|do czasu ogłoszenia|do czasu publikacji|projekt dokumentu|wersja robocza",
		sv: "strikt konfidentiellt|konfidentiellt|sekretess|vidarebefordra inte|dela inte|sprid inte|avslöja inte|endast internt bruk|begränsad spridning|embargo|inte offentligt än|icke offentlig|insiderinformation|till det tillkännages|tills det offentliggörs|utkast",
		ja: "極秘|秘密|社外秘|取扱注意|転送禁止|転送しないで|口外禁止|他言無用|公表前|未公表|関係者限り|禁転載|部外秘|情報解禁前|ドラフト|案",
		zh: "绝密|机密|保密|严禁转发|请勿转发|请勿外传|不得外传|仅限内部|内部资料|未公开|尚未公布|禁售期|内幕|公布前|草稿|草案",
		hi: "अप्रकाशित|अत्यंत गोपनीय|गोपनीय|आगे न भेजें|साझा न करें|वितरित न करें|प्रकट न करें|केवल आंतरिक उपयोग|अभी सार्वजनिक नहीं|घोषणा तक|मसौदा",
		ar: "سري للغاية|سري|لا تقم بإعادة التوجيه|لا تشارك|لا توزع|لا تفصح|للاستخدام الداخلي فقط|غير معلن|حتى الإعلان|مسودة",
	}},
	// Marks of text meant for the public or of an unfilled form.
	{"g.public", langTerms{
		en: "for immediate release|press release|today announced|announced today|is pleased to announce|are pleased to announce|media contact|media enquiries|about the company|forward-looking statements|safe harbor|safe harbour|investor relations|all rights reserved|copyright ©|© 20|subscribe|newsletter|share this|posted by|read more|click here|learn more|in this tutorial|in this guide|in this article|in this chapter|in this lesson|we are hiring|we are looking for|apply now|equal opportunity employer|job description|about this role|years of experience|your responsibilities|what you will do|what we offer|open access|creative commons|doi:|related posts|cookies|privacy policy|terms of use",
		de: "zur sofortigen veröffentlichung|pressemitteilung|gab heute bekannt|teilte heute mit|freut sich bekannt zu geben|pressekontakt|über das unternehmen|zukunftsgerichtete aussagen|alle rechte vorbehalten|abonnieren|newsletter|teilen sie diesen|veröffentlicht von|weiterlesen|hier klicken|mehr erfahren|in diesem tutorial|in dieser anleitung|in diesem artikel|in diesem kapitel|wir suchen|bewerben sie sich|stellenanzeige|stellenbeschreibung|berufserfahrung|ihre aufgaben|wir bieten|datenschutzerklärung|nutzungsbedingungen",
		fr: "pour diffusion immédiate|communiqué de presse|a annoncé aujourd'hui|a le plaisir d'annoncer|contact presse|à propos de la société|déclarations prospectives|tous droits réservés|s'abonner|lettre d'information|partager cet|publié par|lire la suite|cliquez ici|en savoir plus|dans ce tutoriel|dans ce guide|dans cet article|dans ce chapitre|nous recrutons|nous recherchons|postulez|offre d'emploi|description du poste|années d'expérience|vos missions|nous offrons|politique de confidentialité|conditions d'utilisation",
		es: "para publicación inmediata|comunicado de prensa|anunció hoy|se complace en anunciar|contacto de prensa|acerca de la empresa|declaraciones prospectivas|todos los derechos reservados|suscríbase|boletín|compartir esto|publicado por|leer más|haga clic aquí|más información|en este tutorial|en esta guía|en este artículo|en este capítulo|estamos contratando|buscamos|postule|oferta de empleo|descripción del puesto|años de experiencia|sus funciones|ofrecemos|política de privacidad|términos de uso",
		pt: "para divulgação imediata|comunicado à imprensa|anunciou hoje|tem o prazer de anunciar|contato de imprensa|sobre a empresa|declarações prospectivas|todos os direitos reservados|assine|boletim|compartilhe|publicado por|leia mais|clique aqui|saiba mais|neste tutorial|neste guia|neste artigo|neste capítulo|estamos contratando|procuramos|candidate-se|vaga de emprego|descrição da vaga|anos de experiência|suas atribuições|oferecemos|política de privacidade|termos de uso",
		it: "per diffusione immediata|comunicato stampa|ha annunciato oggi|è lieta di annunciare|contatto stampa|informazioni sulla società|dichiarazioni previsionali|tutti i diritti riservati|iscriviti|newsletter|condividi questo|pubblicato da|leggi di più|clicca qui|scopri di più|in questo tutorial|in questa guida|in questo articolo|in questo capitolo|stiamo assumendo|cerchiamo|candidati|offerta di lavoro|descrizione del ruolo|anni di esperienza|le tue mansioni|offriamo|informativa sulla privacy|condizioni d'uso",
		nl: "voor onmiddellijke publicatie|persbericht|maakte vandaag bekend|is verheugd te kunnen aankondigen|perscontact|over het bedrijf|toekomstgerichte verklaringen|alle rechten voorbehouden|abonneer|nieuwsbrief|deel dit|geplaatst door|lees meer|klik hier|meer informatie|in deze tutorial|in deze handleiding|in dit artikel|in dit hoofdstuk|wij zoeken|solliciteer|vacature|functieomschrijving|jaar ervaring|jouw taken|wij bieden|privacybeleid|gebruiksvoorwaarden",
		pl: "do natychmiastowej publikacji|komunikat prasowy|ogłosił dziś|ma przyjemność ogłosić|kontakt dla mediów|o firmie|stwierdzenia dotyczące przyszłości|wszelkie prawa zastrzeżone|subskrybuj|newsletter|udostępnij ten|opublikowane przez|czytaj więcej|kliknij tutaj|dowiedz się więcej|w tym samouczku|w tym przewodniku|w tym artykule|w tym rozdziale|zatrudnimy|poszukujemy|aplikuj|oferta pracy|opis stanowiska|lat doświadczenia|twoje obowiązki|oferujemy|polityka prywatności|warunki korzystania",
		sv: "för omedelbar publicering|pressmeddelande|meddelade idag|är glada att meddela|presskontakt|om företaget|framåtriktade uttalanden|alla rättigheter förbehållna|prenumerera|nyhetsbrev|dela detta|publicerad av|läs mer|klicka här|läs mer om|i denna handledning|i den här guiden|i den här artikeln|i detta kapitel|vi söker|ansök nu|jobbannons|rollbeskrivning|års erfarenhet|dina arbetsuppgifter|vi erbjuder|integritetspolicy|användarvillkor",
		ja: "プレスリリース|本日発表|お知らせ|将来の見通しに関する|無断転載を禁じ|購読|ニュースレター|シェアする|投稿者|続きを読む|こちらをクリック|詳細はこちら|このチュートリアル|このガイド|この章|採用情報|募集|応募|求人|職務内容|実務経験|プライバシーポリシー|利用規約",
		zh: "新闻稿|即时发布|今天宣布|很高兴地宣布|媒体联系|关于公司|前瞻性陈述|版权所有|订阅|通讯|分享此|发布者|阅读更多|点击这里|了解更多|在本教程中|在本指南中|在本文中|在本章中|招聘|诚聘|立即申请|职位描述|工作经验|岗位职责|我们提供|隐私政策|使用条款",
		hi: "प्रेस विज्ञप्ति|आज घोषणा की|घोषणा करते हुए खुशी|मीडिया संपर्क|कंपनी के बारे में|भविष्य संबंधी कथन|सर्वाधिकार सुरक्षित|सदस्यता लें|न्यूज़लेटर|इसे साझा करें|द्वारा पोस्ट किया गया|और पढ़ें|यहां क्लिक करें|अधिक जानें|इस ट्यूटोरियल में|इस गाइड में|इस अध्याय में|भर्ती|आवेदन करें|नौकरी का विवरण|अनुभव|गोपनीयता नीति|उपयोग की शर्तें",
		ar: "بيان صحفي|للنشر الفوري|أعلنت اليوم|يسر الشركة أن تعلن|للتواصل الإعلامي|عن الشركة|بيانات مستقبلية|جميع الحقوق محفوظة|اشترك|النشرة البريدية|شارك هذا|نشر بواسطة|اقرأ المزيد|اضغط هنا|اعرف المزيد|في هذا الدرس|في هذا الدليل|في هذا الفصل|نوظف|قدم الآن|وصف الوظيفة|سنوات الخبرة|سياسة الخصوصية|شروط الاستخدام|إخلاء المسؤولية",
	}},
	// Wording that points to public or teaching texts but also occurs in many
	// private ones, so it counts for less.
	{"g.public.weak", langTerms{
		en: "for example|e.g.|how to|table of contents|textbook|course notes|lecture notes|students|published in|step by step|step-by-step|this article|retrieved from|wikipedia|blog",
		de: "zum beispiel|inhaltsverzeichnis|lehrbuch|vorlesung|studierende|veröffentlicht in|schritt für schritt|dieser artikel",
		fr: "par exemple|table des matières|manuel|cours magistral|étudiants|publié dans|étape par étape|cet article",
		es: "por ejemplo|índice|libro de texto|apuntes|estudiantes|publicado en|paso a paso|este artículo",
		pt: "por exemplo|índice|livro didático|apostila|estudantes|publicado em|passo a passo|este artigo",
		it: "ad esempio|indice|manuale|dispense|studenti|pubblicato su|passo dopo passo|questo articolo",
		nl: "bijvoorbeeld|inhoudsopgave|studieboek|collegeaantekeningen|studenten|gepubliceerd in|stap voor stap|dit artikel",
		pl: "na przykład|spis treści|podręcznik|notatki z wykładu|studenci|opublikowano w|krok po kroku|ten artykuł",
		sv: "till exempel|innehållsförteckning|läroboken|föreläsningsanteckningar|studenter|publicerad i|steg för steg|den här artikeln",
		ja: "たとえば|例えば|目次|教科書|講義|学生|ステップバイステップ|この記事",
		zh: "例如|目录|教科书|讲义|学生|逐步|本文",
		hi: "उदाहरण के लिए|विषय सूची|पाठ्यपुस्तक|छात्र|चरण दर चरण|इस लेख में",
		ar: "على سبيل المثال|جدول المحتويات|كتاب مدرسي|طلاب|خطوة بخطوة|في هذه المقالة",
	}},
}

var contractVocab = []genreTerm{
	// The heading that names the instrument.
	{"g.contract.title", langTerms{
		en: "agreement|contract|non-disclosure agreement|nda|confidentiality agreement|master services agreement|service agreement|services agreement|statement of work|lease|license agreement|licence agreement|employment agreement|employment contract|purchase agreement|sale agreement|loan agreement|shareholders agreement|shareholders' agreement|partnership agreement|settlement agreement|memorandum of understanding|engagement letter|side letter|data processing agreement|service level agreement|addendum|amendment|terms of engagement|consulting agreement|rental agreement|tenancy agreement|supply agreement|distribution agreement",
		de: "vertrag|vereinbarung|geheimhaltungsvereinbarung|vertraulichkeitsvereinbarung|geheimhaltungsverpflichtung|dienstvertrag|dienstleistungsvertrag|werkvertrag|mietvertrag|arbeitsvertrag|kaufvertrag|lizenzvertrag|rahmenvertrag|auftragsverarbeitungsvertrag|darlehensvertrag|gesellschaftervertrag|aufhebungsvertrag|nachtrag|vergleichsvereinbarung|liefervertrag|beratungsvertrag",
		fr: "contrat|convention|accord de confidentialité|accord de non-divulgation|contrat de prestation de services|contrat de services|contrat de bail|contrat de travail|contrat de licence|contrat de vente|contrat de prêt|pacte d'actionnaires|protocole d'accord|protocole transactionnel|avenant|contrat de fourniture|contrat de distribution|contrat de consultant|lettre de mission|bail",
		es: "contrato|acuerdo|acuerdo de confidencialidad|contrato de confidencialidad|contrato de prestación de servicios|contrato de servicios|contrato de arrendamiento|contrato de alquiler|contrato de trabajo|contrato de licencia|contrato de compraventa|contrato de préstamo|pacto de accionistas|acuerdo marco|memorando de entendimiento|adenda|convenio|contrato de suministro|contrato de distribución|carta de encargo",
		pt: "contrato|acordo|acordo de confidencialidade|termo de confidencialidade|contrato de prestação de serviços|contrato de locação|contrato de aluguel|contrato de trabalho|contrato de licença|contrato de compra e venda|contrato de empréstimo|acordo de acionistas|acordo-quadro|memorando de entendimento|aditivo|termo aditivo|contrato de fornecimento|contrato de distribuição|carta de contratação",
		it: "contratto|accordo|accordo di riservatezza|accordo di non divulgazione|contratto di servizi|contratto di prestazione di servizi|contratto di locazione|contratto di affitto|contratto di lavoro|contratto di licenza|contratto di compravendita|contratto di finanziamento|patto parasociale|accordo quadro|memorandum d'intesa|addendum|contratto di fornitura|contratto di distribuzione|lettera di incarico",
		nl: "overeenkomst|contract|geheimhoudingsovereenkomst|vertrouwelijkheidsovereenkomst|dienstverleningsovereenkomst|overeenkomst van opdracht|huurovereenkomst|arbeidsovereenkomst|licentieovereenkomst|koopovereenkomst|leningovereenkomst|aandeelhoudersovereenkomst|raamovereenkomst|intentieverklaring|addendum|leveringsovereenkomst|distributieovereenkomst|adviesovereenkomst|verwerkersovereenkomst|vaststellingsovereenkomst",
		pl: "umowa|porozumienie|umowa o zachowaniu poufności|umowa o poufności|umowa o świadczenie usług|umowa najmu|umowa o pracę|umowa licencyjna|umowa sprzedaży|umowa pożyczki|umowa wspólników|umowa ramowa|list intencyjny|aneks|umowa dostawy|umowa dystrybucyjna|umowa o dzieło|umowa zlecenia|umowa powierzenia przetwarzania|ugoda",
		sv: "avtal|sekretessavtal|konfidentialitetsavtal|tjänsteavtal|konsultavtal|hyresavtal|anställningsavtal|licensavtal|köpeavtal|låneavtal|aktieägaravtal|ramavtal|avsiktsförklaring|tilläggsavtal|leveransavtal|distributionsavtal|personuppgiftsbiträdesavtal|förlikningsavtal|överenskommelse",
		ja: "契約書|契約|秘密保持契約|秘密保持契約書|守秘義務契約|業務委託契約|業務委託契約書|賃貸借契約|雇用契約|労働契約|売買契約|ライセンス契約|基本契約|取引基本契約|金銭消費貸借契約|株主間契約|覚書|合意書|和解契約|誓約書|変更契約",
		zh: "合同|协议|保密协议|保密协议书|保密合同|服务合同|服务协议|租赁合同|租赁协议|劳动合同|聘用合同|买卖合同|销售合同|许可协议|授权协议|借款合同|股东协议|框架协议|补充协议|和解协议|合作协议|谅解备忘录|承诺书",
		hi: "अनुबंध|समझौता|गोपनीयता समझौता|गैर-प्रकटीकरण समझौता|सेवा अनुबंध|सेवा समझौता|किरायानामा|किराया समझौता|रोजगार अनुबंध|नियुक्ति पत्र|लाइसेंस समझौता|विक्रय समझौता|ऋण समझौता|शेयरधारक समझौता|समझौता ज्ञापन|पूरक समझौता|करार",
		ar: "عقد|اتفاقية|اتفاقية سرية|اتفاقية عدم الإفشاء|اتفاقية عدم الكشف|عقد خدمات|اتفاقية خدمات|عقد إيجار|عقد عمل|عقد ترخيص|عقد بيع|عقد قرض|اتفاقية المساهمين|مذكرة تفاهم|ملحق|اتفاقية إطارية|عقد توريد|عقد توزيع|اتفاق تسوية",
	}},
	// How the parties are named inside the text.
	{"g.contract.roles", langTerms{
		en: "the parties|the party|disclosing party|receiving party|the supplier|the customer|the client|the contractor|the consultant|the service provider|the licensor|the licensee|the lessor|the lessee|the landlord|the tenant|the employer|the employee|the buyer|the seller|the purchaser|the vendor|the borrower|the lender|the company|the processor|the controller|party a|party b|first party|second party|each party|either party|other party",
		de: "die parteien|die partei|vertragspartei|vertragsparteien|offenlegende partei|empfangende partei|der auftragnehmer|der auftraggeber|der lieferant|der kunde|der dienstleister|der lizenzgeber|der lizenznehmer|der vermieter|der mieter|der arbeitgeber|der arbeitnehmer|der käufer|der verkäufer|der darlehensgeber|der darlehensnehmer|der verantwortliche|der auftragsverarbeiter|jede partei|die andere partei",
		fr: "les parties|la partie|partie divulgatrice|partie réceptrice|le prestataire|le client|le fournisseur|le consultant|le concédant|le licencié|le bailleur|le preneur|le locataire|l'employeur|le salarié|l'acheteur|le vendeur|le prêteur|l'emprunteur|le sous-traitant|le responsable du traitement|chaque partie|l'autre partie",
		es: "las partes|la parte|parte reveladora|parte receptora|el proveedor|el cliente|el contratista|el consultor|el prestador|el licenciante|el licenciatario|el arrendador|el arrendatario|el empleador|el trabajador|el comprador|el vendedor|el prestamista|el prestatario|el encargado del tratamiento|el responsable del tratamiento|cada parte|la otra parte",
		pt: "as partes|a parte|parte reveladora|parte receptora|o fornecedor|o cliente|o contratante|o contratado|o contratada|o consultor|o prestador|o licenciante|o licenciado|o locador|o locatário|o empregador|o empregado|o comprador|o vendedor|o mutuante|o mutuário|o operador|o controlador|cada parte|a outra parte",
		it: "le parti|la parte|parte divulgante|parte ricevente|il fornitore|il cliente|il committente|il consulente|il prestatore|il licenziante|il licenziatario|il locatore|il conduttore|il datore di lavoro|il lavoratore|l'acquirente|il venditore|il mutuante|il mutuatario|il responsabile del trattamento|il titolare del trattamento|ciascuna parte|l'altra parte",
		nl: "partijen|de partij|de verstrekkende partij|de ontvangende partij|de leverancier|de opdrachtgever|de opdrachtnemer|de klant|de dienstverlener|de licentiegever|de licentienemer|de verhuurder|de huurder|de werkgever|de werknemer|de koper|de verkoper|de geldgever|de geldnemer|de verwerker|de verwerkingsverantwoordelijke|elke partij|de andere partij",
		pl: "strony|strona|strona ujawniająca|strona otrzymująca|zamawiający|wykonawca|dostawca|klient|zleceniodawca|zleceniobiorca|licencjodawca|licencjobiorca|wynajmujący|najemca|pracodawca|pracownik|kupujący|sprzedający|pożyczkodawca|pożyczkobiorca|podmiot przetwarzający|administrator|każda ze stron|druga strona",
		sv: "parterna|parten|den utlämnande parten|den mottagande parten|leverantören|uppdragsgivaren|uppdragstagaren|kunden|konsulten|licensgivaren|licenstagaren|hyresvärden|hyresgästen|arbetsgivaren|arbetstagaren|köparen|säljaren|långivaren|låntagaren|personuppgiftsbiträdet|personuppgiftsansvarige|vardera parten|den andra parten",
		ja: "甲及び乙|甲乙|甲と乙|甲は|乙は|甲が|乙が|丙は|当事者|委託者|受託者|貸主|借主|賃貸人|賃借人|使用者|労働者|売主|買主|ライセンサー|ライセンシー|開示者|受領者|開示当事者|受領当事者",
		zh: "甲方|乙方|丙方|双方|当事人|委托方|受托方|出租方|承租方|出租人|承租人|用人单位|劳动者|卖方|买方|出卖人|买受人|许可方|被许可方|披露方|接收方|借款人|贷款人",
		hi: "पक्षकार|दोनों पक्ष|प्रथम पक्ष|द्वितीय पक्ष|पक्ष|आपूर्तिकर्ता|ग्राहक|ठेकेदार|सेवा प्रदाता|लाइसेंसकर्ता|लाइसेंसधारी|किरायेदार|मकान मालिक|नियोक्ता|कर्मचारी|क्रेता|विक्रेता|प्रकटकर्ता|प्राप्तकर्ता|ऋणदाता|उधारकर्ता",
		ar: "الطرف الأول|الطرف الثاني|الطرفان|الأطراف|الطرف المفصح|الطرف المتلقي|المورد|العميل|المقاول|مقدم الخدمة|المرخص|المرخص له|المؤجر|المستأجر|صاحب العمل|الموظف|المشتري|البائع|المقرض|المقترض",
	}},
	// Words that make a statement an obligation or a clause of an instrument.
	{"g.contract.operative", langTerms{
		en: "shall|shall not|hereby|agrees to|agree to|undertakes to|is entered into|entered into|made and entered|by and between|governed by|governing law|laws of|jurisdiction of|courts of|terminate|termination|written notice|notice period|indemnify|liable|liability|breach|binding|obligations|confidential information|term of this|effective date|witnesseth|whereas|hereinafter|herein|hereunder|hereof|notwithstanding|force majeure|severab|entire agreement|assign|counterparts|waiver|amendments|in witness whereof|survive|remedies|injunctive relief|third party|disclose|non-compete|non-solicit|payment terms|invoice|within thirty|within 30|fees|renewal|exclusive|royalt",
		de: "verpflichtet sich|verpflichten sich|ist verpflichtet|hiermit|es gilt das recht|geltendes recht|anwendbares recht|gerichtsstand|kündigung|kündigen|kündigungsfrist|schriftlich|haftung|haftet|haften|vertrauliche informationen|laufzeit|inkrafttreten|vertragsstrafe|schriftform|salvatorische klausel|höhere gewalt|gesamte vereinbarung|abtreten|nebenabreden|im folgenden|nachfolgend|vereinbaren die parteien|wird vereinbart|schadensersatz|unterzeichn|verschwiegenheit|offenlegen|vergütung|rechnung|binnen|innerhalb von",
		fr: "s'engage à|s'engagent à|par les présentes|droit applicable|loi applicable|juridiction compétente|tribunaux|résiliation|résilier|préavis|par écrit|responsabilité|informations confidentielles|durée du contrat|prend effet|entre en vigueur|force majeure|intégralité de l'accord|cession|entre les soussignés|ci-après|il a été convenu|est conclu|fait en deux exemplaires|dommages et intérêts|divulguer|rémunération|facture|dans un délai de|clause",
		es: "se compromete a|se comprometen a|por el presente|ley aplicable|legislación aplicable|jurisdicción|tribunales|rescisión|resolución del contrato|preaviso|por escrito|responsabilidad|información confidencial|vigencia|duración del contrato|entrará en vigor|fuerza mayor|totalidad del acuerdo|cesión|reunidos|en lo sucesivo|han convenido|se celebra|las partes acuerdan|daños y perjuicios|divulgar|remuneración|factura|en un plazo de|cláusula",
		pt: "compromete-se a|comprometem-se a|pelo presente|lei aplicável|legislação aplicável|foro|tribunais|rescisão|aviso prévio|por escrito|responsabilidade|informações confidenciais|vigência|prazo do contrato|entra em vigor|força maior|totalidade do acordo|cessão|doravante|têm entre si justo|as partes acordam|perdas e danos|divulgar|remuneração|fatura|no prazo de|cláusula|é celebrado",
		it: "si impegna a|si impegnano a|con il presente|legge applicabile|foro competente|tribunali|risoluzione|recesso|preavviso|per iscritto|responsabilità|informazioni riservate|durata|entra in vigore|forza maggiore|integralità dell'accordo|cessione|di seguito|premesso che|le parti convengono|risarcimento|divulgare|compenso|fattura|entro|clausola|stipulato",
		nl: "verbindt zich|verplicht zich|hierbij|toepasselijk recht|bevoegde rechter|beëindiging|opzegging|opzegtermijn|schriftelijk|aansprakelijkheid|aansprakelijk|vertrouwelijke informatie|looptijd|treedt in werking|overmacht|volledige overeenkomst|overdracht|hierna|komen overeen|schadevergoeding|openbaar maken|vergoeding|factuur|binnen|artikel|gesloten",
		pl: "zobowiązuje się|zobowiązują się|niniejszym|prawo właściwe|sąd właściwy|wypowiedzenie|rozwiązanie umowy|okres wypowiedzenia|na piśmie|odpowiedzialność|informacje poufne|okres obowiązywania|wchodzi w życie|siła wyższa|całość porozumienia|cesja|zwanym dalej|strony postanawiają|odszkodowanie|ujawnić|wynagrodzenie|faktura|w terminie|zawarta w dniu|pomiędzy|§",
		sv: "förbinder sig|åtar sig|härmed|tillämplig lag|svensk lag|tvist|uppsägning|uppsägningstid|skriftligen|ansvar|konfidentiell information|giltighetstid|träder i kraft|force majeure|hela avtalet|överlåta|nedan kallad|parterna är överens|skadestånd|avslöja|ersättning|faktura|inom|ingånget|mellan",
		ja: "本契約|本契約は|締結|定める|義務を負|責任を負|準拠法|管轄裁判所|解除|有効期間|秘密情報|損害賠償|協議|次のとおり|成立の証として|記名押印|署名押印|以下「|通知|支払|請求書|第１条|第1条|第2条|第２条",
		zh: "本合同|本协议|订立|签订|约定|应当|不得|义务|承担责任|违约|解除|终止|适用法律|管辖|保密信息|有效期|不可抗力|损害赔偿|协商|如下|签字盖章|一式两份|支付|发票|第一条|第二条",
		hi: "इस अनुबंध|अनुबंध किया गया|सहमत हैं|बाध्य होगा|दायित्व|उत्तरदायी|लागू कानून|क्षेत्राधिकार|समाप्त|गोपनीय जानकारी|अवधि|प्रभावी तिथि|हस्ताक्षर|भुगतान|चालान|खंड",
		ar: "يلتزم|بموجب هذا|القانون الواجب التطبيق|الاختصاص القضائي|إنهاء|المسؤولية|المعلومات السرية|مدة العقد|القوة القاهرة|أبرم هذا|حرر هذا العقد|الدفع|الفاتورة|البند",
	}},
}

var privilegedVocab = []genreTerm{
	// Privilege wording or the marking that claims it.
	{"g.priv.marking", langTerms{
		en: "privileged and confidential|privileged & confidential|attorney-client|attorney client|attorney work product|work product|prepared at the direction of counsel|prepared in anticipation of litigation|subject to legal privilege|legally privileged|legal professional privilege|solicitor-client|without prejudice|confidential legal advice|confidential and privileged|legal advice",
		de: "anwaltliche schweigepflicht|anwaltsgeheimnis|anwaltskorrespondenz|mandatsgeheimnis|vertraulich und rechtlich geschützt|rechtsberatung|rechtlicher rat|vertrauliche rechtsberatung|ohne präjudiz",
		fr: "secret professionnel|privilégié et confidentiel|couvert par le secret professionnel|communication avocat-client|conseil juridique|avis juridique|sous réserve de tous droits|confidentiel avocat",
		es: "privilegiado y confidencial|secreto profesional|comunicación abogado-cliente|asesoría legal|asesoramiento jurídico|opinión legal|confidencial y privilegiado|sin perjuicio",
		pt: "privilegiado e confidencial|sigilo profissional|comunicação advogado-cliente|aconselhamento jurídico|parecer jurídico|confidencial e privilegiado|sem prejuízo",
		it: "privilegiato e riservato|segreto professionale|comunicazione avvocato-cliente|consulenza legale|parere legale|riservato e privilegiato|senza pregiudizio",
		nl: "bevoorrecht en vertrouwelijk|beroepsgeheim|verschoningsrecht|advocaat-cliënt|juridisch advies|vertrouwelijk juridisch advies|zonder erkenning van aansprakelijkheid",
		pl: "tajemnica adwokacka|tajemnica radcowska|uprzywilejowane i poufne|porada prawna|opinia prawna|poufna korespondencja z prawnikiem|bez uznania",
		sv: "advokatsekretess|privilegierad och konfidentiell|juridisk rådgivning|juridiskt utlåtande|konfidentiell rådgivning|utan förpliktelse",
		ja: "弁護士秘匿特権|秘匿特権|弁護士と依頼者|弁護士・依頼者間|法律相談|法的助言|法律意見|守秘義務のある",
		zh: "律师保密|律师与客户|保密特权|律师-客户|法律意见|法律咨询|法律建议|受特权保护",
		hi: "विशेषाधिकार प्राप्त|अधिवक्ता-मुवक्किल|वकील-मुवक्किल|कानूनी सलाह|कानूनी राय|गोपनीय कानूनी",
		ar: "سرية المحامي|امتياز المحامي والعميل|مشورة قانونية|رأي قانوني|سري ومتمتع بالحصانة",
	}},
	// The legal professional as author or addressee.
	{"g.priv.counsel", langTerms{
		en: "counsel|attorney|lawyer|solicitor|barrister|law firm|outside counsel|general counsel|in-house counsel|legal department|legal team|our lawyers|our counsel|legal opinion",
		de: "rechtsanwalt|rechtsanwältin|anwalt|anwältin|kanzlei|syndikus|rechtsabteilung|justiziar|unsere anwälte|rechtsbeistand",
		fr: "avocat|avocate|cabinet d'avocats|cabinet juridique|conseil juridique|juriste|direction juridique|service juridique|notre conseil|maître",
		es: "abogado|abogada|bufete|despacho de abogados|asesor jurídico|asesoría jurídica|departamento legal|departamento jurídico|nuestros abogados|letrado",
		pt: "advogado|advogada|escritório de advocacia|assessor jurídico|assessoria jurídica|departamento jurídico|nossos advogados|consultor jurídico",
		it: "avvocato|avvocata|studio legale|consulente legale|ufficio legale|direzione legale|i nostri legali|legale interno",
		nl: "advocaat|advocate|advocatenkantoor|juridisch adviseur|juridische afdeling|onze advocaten|bedrijfsjurist|raadsman",
		pl: "adwokat|radca prawny|kancelaria prawna|kancelaria|dział prawny|nasi prawnicy|prawnik|pełnomocnik",
		sv: "advokat|jurist|advokatbyrå|juridiska avdelningen|våra jurister|bolagsjurist|ombud",
		ja: "弁護士|法律事務所|顧問弁護士|社内弁護士|法務部|代理人",
		zh: "律师|律师事务所|法务部|法律顾问|法务|代理人",
		hi: "वकील|अधिवक्ता|कानूनी सलाहकार|विधि फर्म|विधि विभाग|कानूनी टीम",
		ar: "محامي|محامية|مكتب محاماة|مستشار قانوني|الإدارة القانونية|فريقنا القانوني",
	}},
	// What a privileged advice is about.
	{"g.priv.matter", langTerms{
		en: "lawsuit|litigation|dispute|settlement|deposition|subpoena|discovery|plaintiff|defendant|claimant|injunction|liability|exposure|claim|court|trial|appeal|arbitration|regulator|investigation|demand letter|cease and desist|damages|counterclaim|statute of limitations|merits|case strategy|our position|legal risk|compliance review",
		de: "klage|rechtsstreit|prozess|vergleich|zeugenaussage|vorladung|kläger|beklagter|einstweilige verfügung|haftung|haftungsrisiko|anspruch|gericht|berufung|schiedsverfahren|behörde|ermittlung|abmahnung|schadensersatz|verjährung|erfolgsaussichten|prozessstrategie|unsere position|rechtliches risiko",
		fr: "procès|litige|contentieux|transaction|déposition|assignation|demandeur|défendeur|injonction|responsabilité|exposition|réclamation|tribunal|appel|arbitrage|autorité de régulation|enquête|mise en demeure|dommages et intérêts|prescription|stratégie contentieuse|notre position|risque juridique",
		es: "demanda|litigio|disputa|acuerdo extrajudicial|transacción|declaración jurada|citación|demandante|demandado|medida cautelar|responsabilidad|exposición|reclamación|tribunal|apelación|arbitraje|regulador|investigación|requerimiento|daños y perjuicios|prescripción|estrategia procesal|nuestra posición|riesgo legal",
		pt: "ação judicial|processo|litígio|disputa|acordo judicial|depoimento|intimação|autor|réu|liminar|responsabilidade|exposição|reclamação|tribunal|recurso|arbitragem|regulador|investigação|notificação extrajudicial|perdas e danos|prescrição|estratégia processual|nossa posição|risco jurídico",
		it: "causa|contenzioso|controversia|transazione|deposizione|citazione|attore|convenuto|provvedimento d'urgenza|responsabilità|esposizione|richiesta di risarcimento|tribunale|appello|arbitrato|autorità di vigilanza|indagine|diffida|risarcimento danni|prescrizione|strategia processuale|la nostra posizione|rischio legale",
		nl: "rechtszaak|geschil|procedure|schikking|getuigenverklaring|dagvaarding|eiser|gedaagde|kort geding|aansprakelijkheid|blootstelling|vordering|rechtbank|hoger beroep|arbitrage|toezichthouder|onderzoek|sommatie|schadevergoeding|verjaring|procesvoering|onze positie|juridisch risico",
		pl: "pozew|spór sądowy|proces|ugoda|zeznanie|wezwanie|powód|pozwany|zabezpieczenie|odpowiedzialność|ekspozycja|roszczenie|sąd|apelacja|arbitraż|organ nadzoru|postępowanie wyjaśniające|wezwanie do zapłaty|odszkodowanie|przedawnienie|strategia procesowa|nasze stanowisko|ryzyko prawne",
		sv: "stämning|tvist|rättegång|förlikning|vittnesmål|kallelse|kärande|svarande|föreläggande|ansvar|exponering|krav|domstol|överklagande|skiljeförfarande|tillsynsmyndighet|utredning|skadestånd|preskription|processtrategi|vår ståndpunkt|juridisk risk",
		ja: "訴訟|紛争|和解|証言録取|召喚状|原告|被告|差止|責任|請求|裁判所|控訴|仲裁|規制当局|調査|内容証明|損害賠償|時効|訴訟戦略|当社の立場|法的リスク",
		zh: "诉讼|纠纷|和解|证词|传票|原告|被告|禁令|责任|索赔|法院|上诉|仲裁|监管机构|调查|律师函|损害赔偿|诉讼时效|诉讼策略|我方立场|法律风险",
		hi: "मुकदमा|विवाद|समझौता|गवाही|सम्मन|वादी|प्रतिवादी|निषेधाज्ञा|दायित्व|दावा|अदालत|अपील|मध्यस्थता|नियामक|जांच|कानूनी नोटिस|हर्जाना|परिसीमा|मुकदमे की रणनीति|कानूनी जोखिम",
		ar: "دعوى|نزاع|تسوية|إفادة|استدعاء|المدعي|المدعى عليه|أمر قضائي|المسؤولية|مطالبة|المحكمة|استئناف|تحكيم|الجهة التنظيمية|تحقيق|إنذار قانوني|تعويضات|التقادم|استراتيجية التقاضي|موقفنا|مخاطر قانونية",
	}},
	// Phrases of advice: the lawyer tells the client what to do or expect.
	{"g.priv.advice", langTerms{
		en: "i advise|we advise|advises that|advised that|recommends that|recommend that we|they recommend|in their view|i recommend|we recommend|in my opinion|in our view|our assessment|my assessment|we believe that|you should|you may wish to|the risk is|likelihood|prospects|exposure is|should we|settle|do not forward|do not discuss|please keep",
		de: "ich rate|wir raten|ich empfehle|wir empfehlen|meiner meinung nach|unserer einschätzung|unsere einschätzung|meine einschätzung|sie sollten|das risiko|erfolgsaussichten|vergleich|bitte nicht weiterleiten",
		fr: "je conseille|nous conseillons|je recommande|nous recommandons|à mon avis|selon nous|notre analyse|mon analyse|vous devriez|le risque|chances de succès|transiger|merci de ne pas transférer",
		es: "aconsejo|aconsejamos|recomiendo|recomendamos|en mi opinión|a nuestro juicio|nuestra evaluación|mi evaluación|usted debería|el riesgo|probabilidad de éxito|transigir|por favor no reenvíe",
		pt: "aconselho|aconselhamos|recomendo|recomendamos|na minha opinião|a nosso ver|nossa avaliação|minha avaliação|o senhor deveria|o risco|chances de êxito|transigir|por favor não encaminhe",
		it: "consiglio|consigliamo|raccomando|raccomandiamo|a mio avviso|a nostro avviso|la nostra valutazione|la mia valutazione|dovreste|il rischio|probabilità di successo|transigere|si prega di non inoltrare",
		nl: "ik adviseer|wij adviseren|ik raad aan|wij raden aan|naar mijn mening|naar onze mening|onze beoordeling|mijn beoordeling|u zou moeten|het risico|slagingskans|schikken|niet doorsturen",
		pl: "radzę|doradzamy|zalecam|zalecamy|moim zdaniem|naszym zdaniem|nasza ocena|moja ocena|powinni państwo|ryzyko|szanse powodzenia|zawrzeć ugodę|prosimy nie przesyłać dalej",
		sv: "jag råder|vi råder|jag rekommenderar|vi rekommenderar|enligt min bedömning|enligt vår bedömning|vår bedömning|ni bör|risken|utsikter|förlikas|vidarebefordra inte",
		ja: "助言します|アドバイス|推奨します|私の見解|当職の見解|弊所の見解|評価としては|リスク|勝訴の見込み|和解すべき|転送しないで",
		zh: "我建议|我们建议|我认为|我们认为|据我们评估|风险|胜诉可能|建议和解|请勿转发",
		hi: "मैं सलाह देता|हम सलाह देते|मेरी राय में|हमारे आकलन|जोखिम|सफलता की संभावना|समझौता करना|आगे न भेजें",
		ar: "أنصح|ننصح|أوصي|نوصي|في رأيي|في تقديرنا|تقييمنا|المخاطرة|فرص النجاح|التسوية|لا تقم بإعادة التوجيه",
	}},
	// "This is not legal advice": the public disclaimers of articles.
	{"g.priv.notadvice", langTerms{
		en: "not legal advice|does not constitute legal advice|not intended as legal advice|for informational purposes only|general information only|consult a qualified|consult an attorney|consult a lawyer",
		de: "keine rechtsberatung|stellt keine rechtsberatung dar|nur zu informationszwecken|nur allgemeine informationen|konsultieren sie einen anwalt",
		fr: "ne constitue pas un conseil juridique|pas un avis juridique|à titre informatif|consultez un avocat",
		es: "no constituye asesoramiento legal|no es asesoramiento jurídico|solo con fines informativos|consulte a un abogado",
		pt: "não constitui aconselhamento jurídico|não é aconselhamento jurídico|apenas para fins informativos|consulte um advogado",
		it: "non costituisce consulenza legale|non è un parere legale|a solo scopo informativo|consulti un avvocato",
		nl: "geen juridisch advies|vormt geen juridisch advies|uitsluitend ter informatie|raadpleeg een advocaat",
		pl: "nie stanowi porady prawnej|wyłącznie w celach informacyjnych|skonsultuj się z prawnikiem",
		sv: "utgör inte juridisk rådgivning|endast i informationssyfte|kontakta en advokat",
		ja: "法的助言ではありません|法律相談に代わるものではありません|情報提供のみを目的|弁護士にご相談",
		zh: "不构成法律意见|不构成法律建议|仅供参考|请咨询律师",
		hi: "कानूनी सलाह नहीं|केवल सूचनात्मक उद्देश्य|वकील से परामर्श",
		ar: "لا يشكل مشورة قانونية|لأغراض إعلامية فقط|استشر محاميا",
	}},
}

var privilegedWordVocab = []genreTerm{
	// The word alone: strong beside a lawyer or a legal matter, ordinary in
	// "privileged access" in IT text, so it weighs less than a full marking.
	{"g.priv.word", langTerms{
		en: "privileged|legally privileged",
		de: "privilegiert|rechtlich geschützt",
		fr: "privilégié|privilégiée",
		es: "privilegiado|privilegiada",
		pt: "privilegiado|privilegiada",
		it: "privilegiato|privilegiata",
		nl: "bevoorrecht",
		pl: "uprzywilejowane|uprzywilejowana",
		sv: "privilegierad|privilegierat",
		ja: "秘匿特権",
		zh: "特权保护",
		hi: "विशेषाधिकार",
		ar: "امتياز قانوني",
	}},
}

var dealVocab = []genreTerm{
	// Words that name a transaction.
	{"g.deal.transaction", langTerms{
		en: "acquisition|acquire|merger|takeover|buyout|tender offer|the offer is|our offer|their offer|improved offer|revised offer|final offer|raise its offer|raised its offer|purchase price|share purchase|asset purchase|stock purchase|letter of intent|term sheet|heads of terms|divestiture|carve-out|spin-off|joint venture|management buyout|leveraged buyout|bid for|offer for|combination with|sale of the business|sale of the company|investment in|stake in|majority stake|minority stake|take private",
		de: "übernahme|akquisition|fusion|unternehmenskauf|anteilskauf|aktienkauf|kaufpreis|absichtserklärung|term sheet|eckpunktepapier|veräußerung|abspaltung|joint venture|managementbuyout|übernahmeangebot|beteiligung an|mehrheitsbeteiligung|minderheitsbeteiligung|unternehmensverkauf|zusammenschluss",
		fr: "acquisition|rachat|rapprochement|fusion|prise de contrôle|offre publique|prix d'acquisition|prix d'achat|lettre d'intention|term sheet|cession|scission|coentreprise|reprise de l'entreprise|participation majoritaire|participation minoritaire|offre d'achat|vente de la société|offre ferme",
		es: "adquisición|compra de|fusión|absorción|oferta pública|precio de compra|precio de adquisición|carta de intención|hoja de términos|term sheet|desinversión|escisión|empresa conjunta|compra apalancada|participación mayoritaria|participación minoritaria|venta de la empresa|oferta de adquisición",
		pt: "aquisição|compra de|fusão|incorporação|oferta pública|preço de compra|preço de aquisição|carta de intenções|term sheet|desinvestimento|cisão|joint venture|compra alavancada|participação majoritária|participação minoritária|venda da empresa|oferta de aquisição",
		it: "acquisizione|rilevamento|fusione|incorporazione|offerta pubblica|prezzo di acquisto|prezzo di acquisizione|lettera di intenti|term sheet|cessione|scissione|joint venture|leveraged buyout|partecipazione di maggioranza|partecipazione di minoranza|vendita della società|offerta di acquisto",
		nl: "overname|acquisitie|fusie|bod op|openbaar bod|koopprijs|intentieverklaring|term sheet|afstoting|splitsing|joint venture|management buy-out|meerderheidsbelang|minderheidsbelang|verkoop van het bedrijf|overnamebod",
		pl: "przejęcie|akwizycja|fuzja|połączenie spółek|oferta przejęcia|wezwanie do sprzedaży akcji|cena nabycia|cena zakupu|list intencyjny|term sheet|zbycie|wydzielenie|joint venture|wykup menedżerski|udział większościowy|udział mniejszościowy|sprzedaż spółki|oferta nabycia",
		sv: "förvärv|uppköp|fusion|offentligt uppköpserbjudande|köpeskilling|avsiktsförklaring|term sheet|avyttring|avknoppning|joint venture|management buy-out|majoritetsandel|minoritetsandel|försäljning av bolaget|bud på|samgående",
		ja: "買収|合併|経営統合|公開買付け|公開買付|株式譲渡|事業譲渡|買収価格|譲渡価格|基本合意書|意向表明書|タームシート|売却|分割|合弁|ジョイントベンチャー|経営陣による買収|過半数|少数株主|TOB|ＴＯＢ|M&A|ＭＡ",
		zh: "收购|并购|兼并|合并|要约收购|股权转让|资产收购|收购价格|购买价格|意向书|条款清单|出售|剥离|分拆|合资|管理层收购|控股权|少数股权|出售公司|竞购",
		hi: "अधिग्रहण|विलय|टेकओवर|खुली पेशकश|खरीद मूल्य|इरादे का पत्र|शर्त पत्र|विनिवेश|संयुक्त उद्यम|बहुलांश हिस्सेदारी|अल्पांश हिस्सेदारी|कंपनी की बिक्री|बोली",
		ar: "استحواذ|اندماج|الاستيلاء|عرض شراء|سعر الشراء|خطاب نوايا|ورقة الشروط|تصفية استثمار|مشروع مشترك|حصة الأغلبية|حصة الأقلية|بيع الشركة|عرض الاستحواذ",
	}},
	// The process around a transaction.
	{"g.deal.process", langTerms{
		en: "due diligence|data room|exclusivity|sellers|the seller|buyers|the buyer|~x ebitda|~x revenue|committed financing|financing is committed|best and final|definitive agreement|signing|closing|closing conditions|regulatory approval|antitrust|merger control|board approval|shareholder approval|fairness opinion|break fee|breakup fee|earn-out|escrow|synergies|valuation|enterprise value|multiple of|ebitda multiple|financing commitment|bridge loan|management presentation|management presentations|indicative offer|indicative offers|non-binding offer|binding offer|final bid|bidder|bidders|target|acquirer|seller|advisers|advisors|investment bank|sell-side|buy-side|integration plan|redundancies|code name|codename|project name",
		de: "due diligence|datenraum|exklusivität|kaufvertrag|signing|closing|vollzugsbedingungen|kartellrechtliche freigabe|fusionskontrolle|zustimmung des aufsichtsrats|zustimmung des vorstands|zustimmung der gesellschafter|fairness opinion|break fee|earn-out|treuhand|synergien|bewertung|unternehmenswert|ebitda-multiple|finanzierungszusage|brückenfinanzierung|managementpräsentation|indikatives angebot|unverbindliches angebot|verbindliches angebot|bieter|zielgesellschaft|erwerber|veräußerer|berater|investmentbank|integrationsplan|stellenabbau|codename|projektname",
		fr: "due diligence|audit d'acquisition|data room|salle de données|exclusivité|accord définitif|signature|réalisation|conditions suspensives|autorisation des autorités de concurrence|contrôle des concentrations|approbation du conseil|approbation des actionnaires|attestation d'équité|indemnité de rupture|complément de prix|séquestre|synergies|valorisation|valeur d'entreprise|multiple d'ebitda|engagement de financement|prêt relais|présentation du management|offre indicative|offre non engageante|offre ferme|candidat acquéreur|cible|acquéreur|vendeur|conseils|banque d'affaires|plan d'intégration|suppressions de postes|nom de code|nom du projet",
		es: "due diligence|auditoría de compraventa|data room|sala de datos|exclusividad|acuerdo definitivo|firma|cierre|condiciones suspensivas|autorización de competencia|control de concentraciones|aprobación del consejo|aprobación de los accionistas|opinión de imparcialidad|indemnización por ruptura|pago diferido|depósito en garantía|sinergias|valoración|valor empresa|múltiplo de ebitda|compromiso de financiación|préstamo puente|presentación de la dirección|oferta indicativa|oferta no vinculante|oferta vinculante|oferente|sociedad objetivo|adquirente|vendedor|asesores|banco de inversión|plan de integración|despidos|nombre en clave|nombre del proyecto",
		pt: "due diligence|auditoria de compra|data room|sala de dados|exclusividade|acordo definitivo|assinatura|fechamento|condições precedentes|aprovação do cade|aprovação antitruste|controle de concentrações|aprovação do conselho|aprovação dos acionistas|opinião de equidade|multa rescisória|earn-out|conta vinculada|sinergias|avaliação|valor da empresa|múltiplo de ebitda|compromisso de financiamento|empréstimo-ponte|apresentação da gestão|oferta indicativa|oferta não vinculante|oferta vinculante|proponente|empresa-alvo|adquirente|vendedor|assessores|banco de investimento|plano de integração|demissões|nome código|nome do projeto",
		it: "due diligence|data room|esclusiva|accordo definitivo|signing|closing|condizioni sospensive|autorizzazione antitrust|controllo delle concentrazioni|approvazione del consiglio|approvazione dei soci|fairness opinion|penale di recesso|earn-out|escrow|sinergie|valutazione|valore d'impresa|multiplo di ebitda|impegno di finanziamento|finanziamento ponte|presentazione del management|offerta indicativa|offerta non vincolante|offerta vincolante|offerente|società target|acquirente|venditore|advisor|banca d'affari|piano di integrazione|esuberi|nome in codice|nome del progetto",
		nl: "due diligence|datakamer|exclusiviteit|definitieve overeenkomst|ondertekening|closing|opschortende voorwaarden|goedkeuring van de mededingingsautoriteit|concentratiecontrole|goedkeuring van de raad van commissarissen|goedkeuring van aandeelhouders|fairness opinion|break fee|earn-out|escrow|synergieën|waardering|ondernemingswaarde|ebitda-multiple|financieringstoezegging|overbruggingskrediet|managementpresentatie|indicatief bod|niet-bindend bod|bindend bod|bieder|doelwit|overnemer|verkoper|adviseurs|investeringsbank|integratieplan|reorganisatie|codenaam|projectnaam",
		pl: "due diligence|badanie spółki|data room|wirtualny pokój danych|wyłączność|umowa ostateczna|podpisanie|zamknięcie transakcji|warunki zawieszające|zgoda urzędu antymonopolowego|kontrola koncentracji|zgoda rady nadzorczej|zgoda zgromadzenia wspólników|fairness opinion|opłata za zerwanie|earn-out|escrow|synergie|wycena|wartość przedsiębiorstwa|mnożnik ebitda|zobowiązanie finansowe|kredyt pomostowy|prezentacja zarządu|oferta indykatywna|oferta niewiążąca|oferta wiążąca|oferent|spółka docelowa|nabywca|sprzedawca|doradcy|bank inwestycyjny|plan integracji|zwolnienia|nazwa kodowa|nazwa projektu",
		sv: "due diligence|datarum|exklusivitet|slutligt avtal|signering|closing|villkor för genomförande|konkurrensmyndighetens godkännande|koncentrationskontroll|styrelsens godkännande|aktieägarnas godkännande|fairness opinion|brytavgift|earn-out|spärrat konto|synergier|värdering|företagsvärde|ebitda-multipel|finansieringsåtagande|brygglån|ledningspresentation|indikativt bud|icke bindande bud|bindande bud|budgivare|målbolag|köpare|säljare|rådgivare|investmentbank|integrationsplan|varsel|kodnamn|projektnamn",
		ja: "デューデリジェンス|データルーム|独占交渉権|最終契約|クロージング|前提条件|独占禁止法|企業結合審査|取締役会の承認|株主総会の承認|フェアネス・オピニオン|ブレークアップフィー|アーンアウト|エスクロー|シナジー|企業価値|評価額|EBITDA倍率|融資コミットメント|ブリッジローン|マネジメントプレゼンテーション|参考価格|拘束力のない|買い手|対象会社|売り手|アドバイザー|投資銀行|統合計画|コードネーム|案件名|プロジェクト名",
		zh: "尽职调查|数据室|排他性|最终协议|交割|先决条件|反垄断|经营者集中|董事会批准|股东大会批准|公平意见|分手费|业绩对赌|对价调整|托管|协同效应|估值|企业价值|EBITDA倍数|融资承诺|过桥贷款|管理层陈述|非约束性报价|约束性报价|投标人|目标公司|收购方|卖方|顾问|投资银行|整合计划|裁员|代号|项目名称",
		hi: "उचित परिश्रम|डेटा रूम|विशिष्टता|अंतिम समझौता|क्लोजिंग|पूर्व शर्तें|प्रतिस्पर्धा आयोग की मंजूरी|बोर्ड की मंजूरी|शेयरधारकों की मंजूरी|फेयरनेस ओपिनियन|एस्क्रो|तालमेल|मूल्यांकन|उद्यम मूल्य|वित्तपोषण प्रतिबद्धता|गैर-बाध्यकारी प्रस्ताव|बोलीदाता|लक्षित कंपनी|अधिग्रहणकर्ता|विक्रेता|सलाहकार|निवेश बैंक|एकीकरण योजना|कोड नाम|परियोजना का नाम",
		ar: "العناية الواجبة|غرفة البيانات|الحصرية|الاتفاقية النهائية|الإقفال|الشروط المسبقة|موافقة هيئة المنافسة|مراقبة التركزات|موافقة مجلس الإدارة|موافقة المساهمين|رأي الإنصاف|رسوم الانسحاب|الضمان|التآزر|التقييم|قيمة المنشأة|التزام التمويل|عرض غير ملزم|عرض ملزم|مقدم العرض|الشركة المستهدفة|المستحوذ|البائع|المستشارون|بنك الاستثمار|خطة الدمج|الاسم الرمزي|اسم المشروع",
	}},
	// A project code name introduces a deal in a board paper or e-mail.
	{"g.deal.codename", langTerms{
		en: "project",
		de: "projekt",
		fr: "projet",
		es: "proyecto",
		pt: "projeto",
		it: "progetto",
		nl: "project",
		pl: "projekt",
		sv: "projekt",
		ja: "プロジェクト",
		zh: "项目",
		hi: "परियोजना|प्रोजेक्ट",
		ar: "مشروع",
	}},
	// Public announcements of a completed deal.
	{"g.deal.completed", langTerms{
		en: "has completed|have completed|completed the acquisition|completed its acquisition|has acquired|have acquired|has agreed to acquire|announced today|today announced|announced that it has|successfully completed|closing of the acquisition|following the completion|welcomes|joins the|will continue to operate|has now completed|has closed|is pleased to announce|announces the acquisition|announced the completion|was completed on|transaction closed|has been completed",
		de: "hat abgeschlossen|hat übernommen|hat die übernahme abgeschlossen|hat vereinbart|gab heute bekannt|erfolgreich abgeschlossen|nach abschluss der|heißt willkommen|freut sich bekannt zu geben|wurde abgeschlossen|ist abgeschlossen|vollzogen|hat erworben",
		fr: "a finalisé|a conclu|a racheté|a acquis|a annoncé aujourd'hui|a finalisé l'acquisition|avec succès|à la suite de la finalisation|souhaite la bienvenue|a le plaisir d'annoncer|est finalisée|a été finalisée|a été conclue|annonce la finalisation|vient de finaliser",
		es: "ha completado|ha adquirido|ha cerrado|ha acordado adquirir|anunció hoy|completó la adquisición|con éxito|tras la finalización|da la bienvenida|se complace en anunciar|anuncia la finalización|se ha completado|quedó completada|ha finalizado",
		pt: "concluiu|completou|adquiriu|anunciou hoje|concluiu a aquisição|com sucesso|após a conclusão|dá as boas-vindas|tem o prazer de anunciar|foi concluída|foi finalizada|anuncia a conclusão|acaba de concluir",
		it: "ha completato|ha acquisito|ha concluso|ha annunciato oggi|ha completato l'acquisizione|con successo|dopo il completamento|dà il benvenuto|è lieta di annunciare|è stata completata|si è conclusa|annuncia il completamento|ha finalizzato",
		nl: "heeft afgerond|heeft overgenomen|heeft de overname afgerond|maakte vandaag bekend|met succes|na de afronding|heet welkom|is verheugd aan te kondigen|is afgerond|werd afgerond|kondigt de afronding aan",
		pl: "sfinalizował|przejął|ogłosił dziś|pomyślnie|po sfinalizowaniu|wita|z przyjemnością ogłasza|została sfinalizowana|zakończyła się|ogłasza sfinalizowanie",
		sv: "har slutfört|har förvärvat|meddelade idag|framgångsrikt|efter slutförandet|välkomnar|har nöjet att meddela|har slutförts|slutfördes|meddelar att förvärvet",
		ja: "を完了しました|を取得しました|本日発表|無事完了|完了後|買収を完了|完了したことをお知らせ|完了いたしました|取得いたしました|発表しました|完了を発表",
		zh: "已完成|已收购|今天宣布|成功完成|完成后|欢迎|已经完成|已经收购|宣布完成|宣布已经|交易已于|已正式完成|公告称",
		hi: "पूरा कर लिया|अधिग्रहण कर लिया|आज घोषणा की|सफलतापूर्वक|पूर्ण होने के बाद|पूरा हो गया|संपन्न हुआ|पूरा किया|खुशी है",
		ar: "أتمت|استحوذت على|أعلنت اليوم|بنجاح|بعد إتمام|تم الاستحواذ|اكتمل الاستحواذ|يسر|أعلنت إتمام",
	}},
}

var forecastVocab = []genreTerm{
	// Words that mark an estimate or an unpublished result.
	{"g.fc.estimate", langTerms{
		en: "forecast|forecasts|projected|projection|guidance|outlook|budget|reforecast|rolling forecast|preliminary results|preliminary|flash report|flash numbers|unaudited|pre-announcement|earnings release|ahead of the earnings|not yet published|not yet reported|quiet period|blackout period|board pack|management accounts|plan vs actual|variance to plan|we expect|expected to|estimate|estimates|run rate|pipeline coverage|bookings",
		de: "prognose|prognosen|hochrechnung|ausblick|planung|budget|forecast|vorläufige ergebnisse|vorläufig|ungeprüft|vorabinformation|ergebnisveröffentlichung|vor der veröffentlichung der zahlen|noch nicht veröffentlicht|handelsverbot|schweigeperiode|vorstandsunterlage|plan-ist-vergleich|soll-ist|wir erwarten|erwartet|schätzung|schätzungen|auftragseingang",
		fr: "prévisions|prévision|estimation|projection|perspectives|objectifs annuels|budget|réestimation|résultats préliminaires|préliminaire|non audité|pré-annonce|publication des résultats|avant la publication des résultats|pas encore publié|période de silence|dossier du conseil|comptes de gestion|réalisé versus budget|écart au budget|nous attendons|attendu|prises de commandes",
		es: "previsión|previsiones|pronóstico|proyección|perspectivas|guía de resultados|presupuesto|reproyección|resultados preliminares|preliminar|no auditado|preanuncio|publicación de resultados|antes de la publicación de resultados|aún no publicado|periodo de silencio|documentación del consejo|cuentas de gestión|real frente a presupuesto|desviación|esperamos|se espera|estimación|estimaciones|cartera de pedidos",
		pt: "previsão|previsões|projeção|perspectivas|guidance|orçamento|reprojeção|resultados preliminares|preliminar|não auditado|pré-anúncio|divulgação de resultados|antes da divulgação dos resultados|ainda não divulgado|período de silêncio|pacote do conselho|contas de gestão|realizado versus orçado|desvio|esperamos|espera-se|estimativa|estimativas|carteira de pedidos",
		it: "previsione|previsioni|proiezione|prospettive|guidance|budget|riprevisione|risultati preliminari|preliminare|non certificato|preannuncio|pubblicazione dei risultati|prima della pubblicazione dei risultati|non ancora pubblicato|periodo di silenzio|documentazione per il cda|conti gestionali|consuntivo contro budget|scostamento|ci aspettiamo|atteso|stima|stime|portafoglio ordini",
		nl: "prognose|prognoses|verwachting|vooruitzicht|outlook|begroting|budget|herprognose|voorlopige resultaten|voorlopig|ongecontroleerd|vooraankondiging|publicatie van de resultaten|voor de publicatie van de cijfers|nog niet gepubliceerd|stille periode|bestuursstukken|managementrapportage|werkelijk versus begroot|afwijking|wij verwachten|verwacht|raming|ramingen|orderportefeuille",
		pl: "prognoza|prognozy|projekcja|perspektywy|wytyczne|budżet|reforecast|wstępne wyniki|wstępne|niezbadane|zapowiedź wyników|publikacja wyników|przed publikacją wyników|jeszcze nie opublikowane|okres ciszy|materiały dla zarządu|rachunkowość zarządcza|wykonanie do planu|odchylenie od planu|spodziewamy się|oczekuje się|szacunek|szacunki|portfel zamówień",
		sv: "prognos|prognoser|beräkning|utsikter|vägledning|budget|omprognos|preliminära resultat|preliminär|ogranskad|förhandsbesked|publicering av resultatet|före resultatrapporten|ännu inte publicerat|tyst period|styrelsematerial|ledningsrapport|utfall mot budget|avvikelse|vi förväntar oss|förväntas|uppskattning|uppskattningar|orderingång",
		ja: "業績予想|見通し|予算|予測|修正予想|速報|未監査|決算発表前|決算発表|未公表|沈黙期間|取締役会資料|管理会計|予実|予算対比|差異|見込み|試算|受注残|ガイダンス|通期予想|上方修正|下方修正",
		zh: "预测|预计|展望|预算|滚动预测|初步业绩|初步|未经审计|预告|财报发布前|业绩发布|尚未公布|静默期|董事会材料|管理报表|预算对比|偏差|我们预计|估算|在手订单|业绩指引|全年预测|上调|下调",
		hi: "पूर्वानुमान|अनुमान|दृष्टिकोण|बजट|प्रारंभिक परिणाम|अनौपचारिक|अनऑडिटेड|परिणाम जारी होने से पहले|अभी प्रकाशित नहीं|शांत अवधि|बोर्ड पैक|प्रबंधन खाते|योजना बनाम वास्तविक|हम उम्मीद करते हैं|अपेक्षित|ऑर्डर बुक|मार्गदर्शन",
		ar: "توقعات|تقديرات|إسقاطات|آفاق|ميزانية|نتائج أولية|أولية|غير مدققة|قبل إعلان النتائج|لم تنشر بعد|فترة الصمت|حزمة مجلس الإدارة|حسابات الإدارة|الفعلي مقابل الخطة|الانحراف|نتوقع|متوقع|دفتر الطلبات|إرشادات",
	}},
	// Measures that appear in a table of results.
	{"g.fc.metric", langTerms{
		en: "revenue|revenues|net sales|sales|ebitda|ebit|operating income|operating profit|net income|net profit|gross margin|gross profit|operating margin|cash flow|free cash flow|capex|opex|eps|earnings per share|arr|mrr|churn|headcount|run rate|backlog|bookings|dso|working capital|debt|net debt|leverage|dividend|yoy|qoq|fy|full-year|full year|first quarter|second quarter|third quarter|fourth quarter|q1|q2|q3|q4|h1|h2",
		de: "umsatz|umsatzerlöse|nettoumsatz|ebitda|ebit|betriebsergebnis|operatives ergebnis|jahresüberschuss|nettogewinn|rohertrag|bruttomarge|marge|cashflow|free cashflow|investitionen|betriebskosten|ergebnis je aktie|mitarbeiterzahl|auftragsbestand|nettoverschuldung|verschuldung|dividende|vorjahr|gesamtjahr|geschäftsjahr|erstes quartal|zweites quartal|drittes quartal|viertes quartal|quartal|halbjahr",
		fr: "chiffre d'affaires|ventes nettes|ebitda|ebit|résultat d'exploitation|résultat opérationnel|résultat net|bénéfice net|marge brute|marge opérationnelle|flux de trésorerie|capex|opex|résultat par action|effectif|carnet de commandes|dette nette|endettement|dividende|exercice|premier trimestre|deuxième trimestre|troisième trimestre|quatrième trimestre|trimestre|semestre|sur un an",
		es: "ingresos|cifra de negocios|ventas netas|ebitda|ebit|resultado de explotación|resultado operativo|beneficio neto|margen bruto|margen operativo|flujo de caja|capex|opex|beneficio por acción|plantilla|cartera de pedidos|deuda neta|endeudamiento|dividendo|ejercicio|primer trimestre|segundo trimestre|tercer trimestre|cuarto trimestre|trimestre|semestre|interanual",
		pt: "receita|receita líquida|vendas líquidas|ebitda|ebit|resultado operacional|lucro operacional|lucro líquido|margem bruta|margem operacional|fluxo de caixa|capex|opex|lucro por ação|quadro de funcionários|carteira de pedidos|dívida líquida|endividamento|dividendo|exercício|primeiro trimestre|segundo trimestre|terceiro trimestre|quarto trimestre|trimestre|semestre|ano contra ano",
		it: "ricavi|fatturato|vendite nette|ebitda|ebit|risultato operativo|utile operativo|utile netto|margine lordo|margine operativo|flusso di cassa|capex|opex|utile per azione|organico|portafoglio ordini|indebitamento netto|debito|dividendo|esercizio|primo trimestre|secondo trimestre|terzo trimestre|quarto trimestre|trimestre|semestre|su base annua",
		nl: "omzet|netto omzet|ebitda|ebit|bedrijfsresultaat|operationeel resultaat|nettowinst|brutomarge|operationele marge|kasstroom|capex|opex|winst per aandeel|personeelsbestand|orderportefeuille|nettoschuld|schuld|dividend|boekjaar|eerste kwartaal|tweede kwartaal|derde kwartaal|vierde kwartaal|kwartaal|halfjaar|jaar op jaar",
		pl: "przychody|sprzedaż netto|ebitda|ebit|wynik operacyjny|zysk operacyjny|zysk netto|marża brutto|marża operacyjna|przepływy pieniężne|capex|opex|zysk na akcję|zatrudnienie|portfel zamówień|dług netto|zadłużenie|dywidenda|rok obrotowy|pierwszy kwartał|drugi kwartał|trzeci kwartał|czwarty kwartał|kwartał|półrocze|rok do roku",
		sv: "omsättning|nettoomsättning|ebitda|ebit|rörelseresultat|rörelsevinst|nettoresultat|bruttomarginal|rörelsemarginal|kassaflöde|capex|opex|resultat per aktie|antal anställda|orderstock|nettoskuld|skuldsättning|utdelning|räkenskapsår|första kvartalet|andra kvartalet|tredje kvartalet|fjärde kvartalet|kvartal|halvår|jämfört med föregående år",
		ja: "売上高|売上|営業利益|経常利益|純利益|当期純利益|粗利益|売上総利益|営業利益率|キャッシュフロー|設備投資|一株当たり利益|従業員数|受注残|純有利子負債|配当|通期|第1四半期|第2四半期|第3四半期|第4四半期|四半期|上期|下期|前年同期比|EBITDA",
		zh: "营收|收入|营业收入|销售额|营业利润|净利润|毛利|毛利率|营业利润率|现金流|资本支出|每股收益|员工人数|在手订单|净负债|股息|全年|第一季度|第二季度|第三季度|第四季度|季度|上半年|下半年|同比|环比|息税折旧摊销前利润",
		hi: "राजस्व|बिक्री|ईबीआईटीडीए|परिचालन लाभ|शुद्ध लाभ|सकल लाभ|सकल मार्जिन|नकदी प्रवाह|पूंजीगत व्यय|प्रति शेयर आय|कर्मचारी संख्या|ऑर्डर बुक|शुद्ध ऋण|लाभांश|पूर्ण वर्ष|पहली तिमाही|दूसरी तिमाही|तीसरी तिमाही|चौथी तिमाही|तिमाही|वर्ष-दर-वर्ष|करोड़|लाख",
		ar: "الإيرادات|المبيعات|الأرباح قبل الفوائد والضرائب|الربح التشغيلي|صافي الربح|إجمالي الربح|هامش الربح|التدفق النقدي|النفقات الرأسمالية|ربحية السهم|عدد الموظفين|دفتر الطلبات|صافي الدين|أرباح الأسهم|السنة الكاملة|الربع الأول|الربع الثاني|الربع الثالث|الربع الرابع|ربع سنوي|على أساس سنوي",
	}},
	// Words of public reporting that argue against an unreleased figure.
	{"g.fc.published", langTerms{
		en: "annual report|published|audited|10-k|10-q|investor presentation|shareholder letter|shareholders' letter|reported results|announced results|as reported|filed with|sec filing|stock exchange announcement|results for the year ended|consolidated financial statements|notes to the financial statements|independent auditor|report of the auditors|annual general meeting|proxy statement",
		de: "geschäftsbericht|veröffentlicht|geprüft|jahresabschluss|konzernabschluss|anhang|bestätigungsvermerk|abschlussprüfer|hauptversammlung|ad-hoc-mitteilung|aktionärsbrief|investorenpräsentation|berichtete ergebnisse|zum geschäftsjahr",
		fr: "rapport annuel|publié|audité|comptes consolidés|annexe aux comptes|rapport des commissaires aux comptes|assemblée générale|communiqué financier|lettre aux actionnaires|présentation investisseurs|résultats publiés|exercice clos",
		es: "informe anual|publicado|auditado|cuentas anuales|estados financieros consolidados|memoria|informe de los auditores|junta general|hecho relevante|carta a los accionistas|presentación a inversores|resultados publicados|ejercicio terminado",
		pt: "relatório anual|publicado|auditado|demonstrações financeiras|demonstrações consolidadas|notas explicativas|relatório dos auditores|assembleia geral|fato relevante|carta aos acionistas|apresentação a investidores|resultados divulgados|exercício encerrado",
		it: "relazione annuale|bilancio|pubblicato|certificato|bilancio consolidato|nota integrativa|relazione della società di revisione|assemblea degli azionisti|comunicato price sensitive|lettera agli azionisti|presentazione agli investitori|risultati pubblicati|esercizio chiuso",
		nl: "jaarverslag|gepubliceerd|gecontroleerd|jaarrekening|geconsolideerde jaarrekening|toelichting|accountantsverklaring|algemene vergadering|koersgevoelig|brief aan aandeelhouders|investeerderspresentatie|gerapporteerde resultaten|boekjaar geëindigd",
		pl: "raport roczny|opublikowane|zbadane|sprawozdanie finansowe|skonsolidowane sprawozdanie|noty objaśniające|opinia biegłego rewidenta|walne zgromadzenie|raport bieżący|list do akcjonariuszy|prezentacja dla inwestorów|opublikowane wyniki|rok zakończony",
		sv: "årsredovisning|publicerad|reviderad|koncernredovisning|noter|revisionsberättelse|årsstämma|pressmeddelande om resultat|brev till aktieägarna|investerarpresentation|rapporterade resultat|räkenskapsåret som avslutades",
		ja: "有価証券報告書|決算短信|公表済み|監査済み|連結財務諸表|注記|監査報告書|株主総会|適時開示|株主への手紙|投資家向け資料|発表済み|事業年度",
		zh: "年报|已发布|已审计|合并财务报表|财务报表附注|审计报告|股东大会|公告|致股东信|投资者演示|已公布业绩|年度报告",
		hi: "वार्षिक रिपोर्ट|प्रकाशित|लेखापरीक्षित|समेकित वित्तीय विवरण|लेखा परीक्षक की रिपोर्ट|वार्षिक आम बैठक|शेयरधारकों को पत्र|निवेशक प्रस्तुति|घोषित परिणाम",
		ar: "التقرير السنوي|منشور|مدقق|القوائم المالية الموحدة|تقرير المدقق|الجمعية العمومية|إفصاح|رسالة المساهمين|عرض المستثمرين|النتائج المعلنة",
	}},
}

var researchVocab = []genreTerm{
	// Words that mark material as not yet public or protected.
	{"g.res.protected", langTerms{
		en: "unpublished|patent pending|patent application|provisional patent|invention disclosure|prior art|trade secret|lab notebook|laboratory notebook|pre-publication|preprint|draft manuscript|do not cite|do not circulate|embargoed until|proprietary|confidential results|not yet submitted|not yet filed|freedom to operate|know-how|claims 1|inventors",
		de: "unveröffentlicht|patentanmeldung|zum patent angemeldet|erfindungsmeldung|stand der technik|betriebsgeheimnis|geschäftsgeheimnis|laborbuch|vorveröffentlichung|manuskriptentwurf|nicht zitieren|nicht weitergeben|sperrfrist|proprietär|noch nicht eingereicht|erfinder|know-how",
		fr: "inédit|non publié|demande de brevet|brevet en instance|déclaration d'invention|état de la technique|secret d'affaires|cahier de laboratoire|prépublication|manuscrit provisoire|ne pas citer|ne pas diffuser|sous embargo|propriétaire|pas encore déposé|inventeurs|savoir-faire",
		es: "inédito|no publicado|solicitud de patente|patente pendiente|declaración de invención|estado de la técnica|secreto comercial|cuaderno de laboratorio|prepublicación|borrador del manuscrito|no citar|no difundir|bajo embargo|propietario|aún no presentado|inventores|know-how",
		pt: "inédito|não publicado|pedido de patente|patente pendente|declaração de invenção|estado da técnica|segredo comercial|segredo industrial|caderno de laboratório|pré-publicação|rascunho do manuscrito|não citar|não divulgar|sob embargo|proprietário|ainda não depositado|inventores|know-how",
		it: "inedito|non pubblicato|domanda di brevetto|brevetto in corso|dichiarazione di invenzione|stato della tecnica|segreto commerciale|quaderno di laboratorio|pre-pubblicazione|bozza del manoscritto|non citare|non diffondere|sotto embargo|proprietario|non ancora depositato|inventori|know-how",
		nl: "niet gepubliceerd|ongepubliceerd|octrooiaanvraag|octrooi aangevraagd|uitvindingsmelding|stand van de techniek|bedrijfsgeheim|labjournaal|voorpublicatie|conceptmanuscript|niet citeren|niet verspreiden|onder embargo|eigen|nog niet ingediend|uitvinders|knowhow",
		pl: "niepublikowane|zgłoszenie patentowe|zgłoszono do opatentowania|zgłoszenie wynalazku|stan techniki|tajemnica przedsiębiorstwa|dziennik laboratoryjny|przed publikacją|wersja robocza manuskryptu|nie cytować|nie rozpowszechniać|embargo|zastrzeżone|jeszcze nie złożono|wynalazcy|know-how",
		sv: "opublicerad|patentansökan|patent sökt|uppfinningsanmälan|känd teknik|affärshemlighet|laboratorieanteckningsbok|förpublicering|utkast till manuskript|citera inte|sprid inte|embargo|proprietär|inte inlämnad|uppfinnare|know-how",
		ja: "未発表|特許出願|出願予定|特許出願中|発明届出|先行技術|営業秘密|実験ノート|ラボノート|論文投稿前|プレプリント|原稿案|引用禁止|公開禁止|エンバーゴ|社外秘|未出願|発明者|ノウハウ",
		zh: "未发表|专利申请|专利申请中|临时专利|发明披露|现有技术|商业秘密|实验记录本|预印本|论文草稿|请勿引用|请勿传播|禁发期|专有|尚未提交|尚未申请|发明人|技术诀窍",
		hi: "अप्रकाशित|पेटेंट आवेदन|पेटेंट लंबित|आविष्कार प्रकटीकरण|पूर्व कला|व्यापार रहस्य|प्रयोगशाला नोटबुक|प्रीप्रिंट|पांडुलिपि मसौदा|उद्धृत न करें|प्रसारित न करें|स्वामित्व|अभी दायर नहीं|आविष्कारक",
		ar: "غير منشور|طلب براءة اختراع|براءة اختراع معلقة|الإفصاح عن الاختراع|الفن السابق|سر تجاري|دفتر المختبر|نسخة أولية|مسودة المخطوطة|لا تقتبس|لا توزع|حظر النشر|ملكية خاصة|لم يقدم بعد|المخترعون",
	}},
	// The vocabulary of experiments, design and results.
	{"g.res.method", langTerms{
		en: "abstract|hypothesis|methodology|methods|experiment|experiments|findings|results|in our tests|test results|raw data|we measured|we observed|we tested|our results|our data|preliminary data|round of experiments|validated|reproducib|assay|specimen|samples|synthesis|synthesised|synthesized|compound|formulation|formula|prototype|trial|cohort|dataset|protocol|statistical|significant|p <|p=|p<|n=|confidence interval|control group|baseline|figure|table|supplementary|reviewer|manuscript|submitted to|journal|measurement|measured|yield|purity|temperature|concentration|tensile|fatigue|alloy|design document|architecture|algorithm|benchmark|simulation|model|training|accuracy",
		de: "zusammenfassung|hypothese|methodik|methoden|versuch|versuche|ergebnisse|assay|probe|proben|synthese|synthetisiert|verbindung|formulierung|formel|prototyp|studie|kohorte|datensatz|protokoll|statistisch|signifikant|konfidenzintervall|kontrollgruppe|ausgangswert|abbildung|tabelle|ergänzend|gutachter|manuskript|eingereicht bei|zeitschrift|messung|gemessen|ausbeute|reinheit|temperatur|konzentration|zugfestigkeit|ermüdung|legierung|entwurfsdokument|architektur|algorithmus|simulation|modell|training|genauigkeit",
		fr: "résumé|hypothèse|méthodologie|méthodes|expérience|expériences|résultats|essai|échantillon|échantillons|synthèse|synthétisé|composé|formulation|formule|prototype|étude|cohorte|jeu de données|protocole|statistique|significatif|intervalle de confiance|groupe témoin|référence|figure|tableau|supplémentaire|relecteur|manuscrit|soumis à|revue|mesure|mesuré|rendement|pureté|température|concentration|résistance à la traction|fatigue|alliage|document de conception|architecture|algorithme|simulation|modèle|entraînement|précision",
		es: "resumen|hipótesis|metodología|métodos|experimento|experimentos|resultados|ensayo|muestra|muestras|síntesis|sintetizado|compuesto|formulación|fórmula|prototipo|estudio|cohorte|conjunto de datos|protocolo|estadístico|significativo|intervalo de confianza|grupo de control|línea base|figura|tabla|suplementario|revisor|manuscrito|enviado a|revista|medición|medido|rendimiento|pureza|temperatura|concentración|resistencia a la tracción|fatiga|aleación|documento de diseño|arquitectura|algoritmo|simulación|modelo|entrenamiento|precisión",
		pt: "resumo|hipótese|metodologia|métodos|experimento|experimentos|resultados|ensaio|amostra|amostras|síntese|sintetizado|composto|formulação|fórmula|protótipo|estudo|coorte|conjunto de dados|protocolo|estatístico|significativo|intervalo de confiança|grupo controle|linha de base|figura|tabela|suplementar|revisor|manuscrito|submetido a|periódico|medição|medido|rendimento|pureza|temperatura|concentração|resistência à tração|fadiga|liga|documento de projeto|arquitetura|algoritmo|simulação|modelo|treinamento|precisão",
		it: "riassunto|ipotesi|metodologia|metodi|esperimento|esperimenti|risultati|saggio|campione|campioni|sintesi|sintetizzato|composto|formulazione|formula|prototipo|studio|coorte|dataset|protocollo|statistico|significativo|intervallo di confidenza|gruppo di controllo|baseline|figura|tabella|supplementare|revisore|manoscritto|inviato a|rivista|misurazione|misurato|resa|purezza|temperatura|concentrazione|resistenza a trazione|fatica|lega|documento di progetto|architettura|algoritmo|simulazione|modello|addestramento|accuratezza",
		nl: "samenvatting|hypothese|methodologie|methoden|experiment|experimenten|resultaten|assay|monster|monsters|synthese|gesynthetiseerd|verbinding|formulering|formule|prototype|studie|cohort|dataset|protocol|statistisch|significant|betrouwbaarheidsinterval|controlegroep|basislijn|figuur|tabel|aanvullend|reviewer|manuscript|ingediend bij|tijdschrift|meting|gemeten|opbrengst|zuiverheid|temperatuur|concentratie|treksterkte|vermoeiing|legering|ontwerpdocument|architectuur|algoritme|simulatie|model|training|nauwkeurigheid",
		pl: "streszczenie|hipoteza|metodologia|metody|eksperyment|eksperymenty|wyniki|test|próbka|próbki|synteza|zsyntetyzowany|związek|formulacja|wzór|prototyp|badanie|kohorta|zbiór danych|protokół|statystyczny|istotny|przedział ufności|grupa kontrolna|wartość wyjściowa|rysunek|tabela|uzupełniający|recenzent|manuskrypt|przesłano do|czasopismo|pomiar|zmierzono|wydajność|czystość|temperatura|stężenie|wytrzymałość na rozciąganie|zmęczenie|stop|dokument projektowy|architektura|algorytm|symulacja|model|trenowanie|dokładność",
		sv: "sammanfattning|hypotes|metodik|metoder|experiment|resultat|analys|prov|syntes|syntetiserad|förening|formulering|formel|prototyp|studie|kohort|dataset|protokoll|statistisk|signifikant|konfidensintervall|kontrollgrupp|baslinje|figur|tabell|kompletterande|granskare|manuskript|inskickad till|tidskrift|mätning|uppmätt|utbyte|renhet|temperatur|koncentration|draghållfasthet|utmattning|legering|designdokument|arkitektur|algoritm|simulering|modell|träning|noggrannhet",
		ja: "要旨|概要|仮説|方法|実験|結果|アッセイ|試料|サンプル|合成|化合物|配合|処方|式|試作|プロトタイプ|試験|コホート|データセット|プロトコル|統計|有意|信頼区間|対照群|図|表|補足|査読|原稿|投稿|収率|純度|温度|濃度|引張強度|疲労|合金|設計書|アーキテクチャ|アルゴリズム|シミュレーション|モデル|学習|精度",
		zh: "摘要|假设|方法|实验|结果|检测|样品|样本|合成|化合物|配方|公式|原型|试验|队列|数据集|方案|统计|显著|置信区间|对照组|基线|图|表|补充|审稿|稿件|投稿|产率|纯度|温度|浓度|抗拉强度|疲劳|合金|设计文档|架构|算法|仿真|模型|训练|准确率",
		hi: "सारांश|परिकल्पना|कार्यप्रणाली|विधियाँ|प्रयोग|परिणाम|परख|नमूना|संश्लेषण|यौगिक|सूत्रीकरण|सूत्र|प्रोटोटाइप|परीक्षण|डेटासेट|प्रोटोकॉल|सांख्यिकीय|महत्वपूर्ण|विश्वास अंतराल|नियंत्रण समूह|चित्र|तालिका|पूरक|समीक्षक|पांडुलिपि|प्रस्तुत|पत्रिका|माप|उपज|शुद्धता|तापमान|सांद्रता|मिश्र धातु|डिज़ाइन दस्तावेज़|आर्किटेक्चर|एल्गोरिदम|सिमुलेशन|मॉडल|सटीकता",
		ar: "ملخص|فرضية|منهجية|طرق|تجربة|تجارب|نتائج|مقايسة|عينة|عينات|تركيب|مركب|تركيبة|صيغة|نموذج أولي|تجربة سريرية|مجموعة بيانات|بروتوكول|إحصائي|دال|فاصل الثقة|مجموعة ضابطة|شكل|جدول|ملحق|محكم|مخطوطة|مقدم إلى|مجلة|قياس|مقاس|مردود|نقاء|درجة الحرارة|تركيز|قوة الشد|إجهاد|سبيكة|وثيقة التصميم|هندسة|خوارزمية|محاكاة|نموذج|تدريب|دقة",
	}},
	// Marks of a published paper rather than work in progress.
	{"g.res.published", langTerms{
		en: "doi:|doi.org|issn|published in|published online|open access|creative commons|received:|accepted:|peer reviewed|cite this|how to cite|et al.|references|acknowledgements|acknowledgments|conflict of interest|funding|orcid|arxiv|pubmed|copyright ©",
		de: "doi:|issn|veröffentlicht in|online veröffentlicht|open access|creative commons|eingegangen|angenommen|begutachtet|zitiervorschlag|literaturverzeichnis|danksagung|interessenkonflikt|förderung|orcid",
		fr: "doi:|issn|publié dans|publié en ligne|accès libre|creative commons|reçu le|accepté le|évalué par les pairs|comment citer|références|remerciements|conflit d'intérêts|financement|orcid",
		es: "doi:|issn|publicado en|publicado en línea|acceso abierto|creative commons|recibido|aceptado|revisado por pares|cómo citar|referencias|agradecimientos|conflicto de intereses|financiación|orcid",
		pt: "doi:|issn|publicado em|publicado online|acesso aberto|creative commons|recebido|aceito|revisado por pares|como citar|referências|agradecimentos|conflito de interesses|financiamento|orcid",
		it: "doi:|issn|pubblicato su|pubblicato online|accesso aperto|creative commons|ricevuto|accettato|sottoposto a revisione paritaria|come citare|riferimenti bibliografici|ringraziamenti|conflitto di interessi|finanziamento|orcid",
		nl: "doi:|issn|gepubliceerd in|online gepubliceerd|open access|creative commons|ontvangen|geaccepteerd|peer review|hoe te citeren|referenties|dankwoord|belangenverstrengeling|financiering|orcid",
		pl: "doi:|issn|opublikowano w|opublikowano online|otwarty dostęp|creative commons|otrzymano|zaakceptowano|recenzowane|jak cytować|bibliografia|podziękowania|konflikt interesów|finansowanie|orcid",
		sv: "doi:|issn|publicerad i|publicerad online|öppen tillgång|creative commons|mottagen|accepterad|referentgranskad|citera som|referenser|tack|intressekonflikt|finansiering|orcid",
		ja: "doi:|issn|掲載|オンライン公開|オープンアクセス|クリエイティブ・コモンズ|受理|査読済み|引用方法|参考文献|謝辞|利益相反|助成|orcid",
		zh: "doi:|issn|发表于|在线发表|开放获取|知识共享|收稿|接受|同行评审|引用格式|参考文献|致谢|利益冲突|基金|orcid",
		hi: "doi:|issn|में प्रकाशित|ऑनलाइन प्रकाशित|ओपन एक्सेस|क्रिएटिव कॉमन्स|प्राप्त|स्वीकृत|सहकर्मी समीक्षित|उद्धरण प्रारूप|संदर्भ|आभार|हितों का टकराव|वित्त पोषण",
		ar: "doi:|issn|نشر في|نشر على الإنترنت|وصول مفتوح|المشاع الإبداعي|استلم|قبل|محكم|طريقة الاقتباس|المراجع|شكر وتقدير|تضارب المصالح|التمويل",
	}},
}

var exportVocab = []genreTerm{
	// Control regimes, lists and markings.
	{"g.exp.regime", langTerms{
		en: "itar|ear99|eccn|export controlled|export-controlled|export administration regulations|international traffic in arms|usml|u.s. munitions list|munitions list|commerce control list|ear controlled|defense article|defence article|defense service|dual-use|dual use|wassenaar|deemed export|re-export|reexport|export license|export licence|license exception|end-user certificate|ccl category|bis|ddtc|ofac",
		de: "ausfuhrliste|ausfuhrgenehmigung|ausfuhrkontrolle|exportkontrolle|exportkontrollrecht|genehmigungspflichtig|dual-use|güter mit doppeltem verwendungszweck|dual use|bafa|al-nummer|ausfuhrlistennummer|wiederausfuhr|endverbleibserklärung|endverbleib|kriegswaffenliste|außenwirtschaftsverordnung|außenwirtschaftsgesetz|exportlizenz",
		fr: "contrôle des exportations|biens à double usage|double usage|liste des biens|licence d'exportation|autorisation d'exportation|réexportation|certificat d'utilisation finale|utilisateur final|matériel de guerre|règlement 2021/821|itar|ear99|eccn",
		es: "control de exportaciones|control de las exportaciones|bienes de doble uso|doble uso|lista de control|licencia de exportación|autorización de exportación|reexportación|certificado de usuario final|usuario final|material de defensa|reglamento 2021/821|itar|ear99|eccn",
		pt: "controle de exportação|controle de exportações|bens de uso duplo|uso duplo|lista de controle|licença de exportação|autorização de exportação|reexportação|certificado de usuário final|usuário final|material de defesa|regulamento 2021/821|itar|ear99|eccn",
		it: "controllo delle esportazioni|beni a duplice uso|duplice uso|lista di controllo|licenza di esportazione|autorizzazione all'esportazione|riesportazione|certificato di uso finale|utilizzatore finale|materiale d'armamento|regolamento 2021/821|itar|ear99|eccn",
		nl: "exportcontrole|producten voor tweeërlei gebruik|tweeërlei gebruik|controlelijst|exportvergunning|wederuitvoer|eindgebruikersverklaring|eindgebruiker|militaire goederen|verordening 2021/821|itar|ear99|eccn",
		pl: "kontrola eksportu|towary podwójnego zastosowania|podwójne zastosowanie|lista kontrolna|licencja eksportowa|zezwolenie na wywóz|reeksport|certyfikat użytkownika końcowego|użytkownik końcowy|sprzęt wojskowy|rozporządzenie 2021/821|itar|ear99|eccn",
		sv: "exportkontroll|produkter med dubbla användningsområden|dubbla användningsområden|kontrollista|exportlicens|exporttillstånd|återexport|slutanvändarintyg|slutanvändare|krigsmateriel|förordning 2021/821|itar|ear99|eccn",
		ja: "輸出管理|輸出規制|外為法|外国為替及び外国貿易法|安全保障貿易管理|該非判定|該非判定書|リスト規制|キャッチオール規制|デュアルユース|二重用途|輸出許可|輸出許可証|再輸出|最終需要者|エンドユーザー証明|武器|ITAR|EAR99|ECCN",
		zh: "出口管制|两用物项|两用|出口许可证|出口许可|再出口|最终用户证明|最终用户|军品|管制清单|管制物项|出口管制条例|ITAR|EAR99|ECCN",
		hi: "निर्यात नियंत्रण|दोहरे उपयोग|निर्यात लाइसेंस|पुन: निर्यात|अंतिम उपयोगकर्ता प्रमाणपत्र|रक्षा सामग्री|नियंत्रण सूची|ITAR|EAR99|ECCN",
		ar: "ضوابط التصدير|ثنائي الاستخدام|رخصة التصدير|إعادة التصدير|شهادة المستخدم النهائي|المستخدم النهائي|مواد دفاعية|قائمة المراقبة|ITAR|EAR99|ECCN",
	}},
	// Words that tell the reader what must not happen.
	{"g.exp.restriction", langTerms{
		en: "non-u.s. persons|non-us persons|requires authorization|authorization from|state department|department of commerce|without authorization|written authorization|do not release|do not export|may not be exported|must not be shared with|not to be disclosed to|only to u.s. persons|authorized recipients|license required|licence required|requires a license|requires an export|prior authorization|violations may|penalties|export license|distribution limited|distribution statement|distribution authorized|end use|foreign person|foreign national|us persons only|u.s. persons only|technical data|controlled technology",
		de: "nicht weitergeben|nicht ausführen|darf nicht ausgeführt werden|nicht an ausländische|genehmigungspflichtig|genehmigung erforderlich|ausfuhrgenehmigung erforderlich|verstöße|strafbar|verteilung beschränkt|vorherige genehmigung|ausländer|ausländische staatsangehörige|technische daten",
		fr: "ne pas communiquer|ne pas exporter|ne peut être exporté|ne pas divulguer à des ressortissants|licence requise|autorisation requise|autorisation préalable|infractions|sanctions|diffusion limitée|ressortissant étranger|personne étrangère|données techniques",
		es: "no divulgar|no exportar|no puede ser exportado|no compartir con nacionales extranjeros|licencia requerida|requiere licencia|autorización previa|infracciones|sanciones|distribución limitada|nacional extranjero|persona extranjera|datos técnicos",
		pt: "não divulgar|não exportar|não pode ser exportado|não compartilhar com estrangeiros|licença necessária|requer licença|autorização prévia|infrações|sanções|distribuição limitada|estrangeiro|pessoa estrangeira|dados técnicos",
		it: "non divulgare|non esportare|non può essere esportato|non condividere con cittadini stranieri|licenza richiesta|richiede una licenza|autorizzazione preventiva|violazioni|sanzioni|distribuzione limitata|cittadino straniero|persona straniera|dati tecnici",
		nl: "niet vrijgeven|niet exporteren|mag niet worden uitgevoerd|niet delen met buitenlandse|vergunning vereist|voorafgaande toestemming|overtredingen|sancties|beperkte verspreiding|buitenlandse onderdaan|buitenlander|technische gegevens",
		pl: "nie udostępniać|nie eksportować|nie może być eksportowane|nie ujawniać obcokrajowcom|wymagana licencja|wymagane zezwolenie|uprzednia zgoda|naruszenia|sankcje|ograniczona dystrybucja|obcokrajowiec|cudzoziemiec|dane techniczne",
		sv: "får inte lämnas ut|får inte exporteras|dela inte med utländska medborgare|licens krävs|tillstånd krävs|föregående tillstånd|överträdelser|sanktioner|begränsad spridning|utländsk medborgare|utlänning|tekniska data",
		ja: "輸出禁止|外国人への提供禁止|提供してはならない|許可が必要|事前承認|違反|罰則|配布制限|開示禁止|外国人|非居住者|技術データ",
		zh: "禁止出口|不得向外国人|不得出口|需要许可|须经许可|事先批准|违反|处罚|限制分发|不得披露|外国人|外国公民|技术数据",
		hi: "जारी न करें|निर्यात न करें|लाइसेंस आवश्यक|पूर्व अनुमति|उल्लंघन|दंड|सीमित वितरण|प्रकट न करें|विदेशी नागरिक|तकनीकी डेटा",
		ar: "لا تفرج|لا تصدر|يتطلب ترخيصا|موافقة مسبقة|مخالفات|عقوبات|توزيع محدود|لا يجوز الإفصاح|مواطن أجنبي|بيانات فنية",
	}},
	// Texts about export control rather than controlled content.
	{"g.exp.about", langTerms{
		en: "compliance training|this guide|guidance for exporters|overview of|introduction to|webinar|faq|frequently asked questions|federal register|code of federal regulations|cfr|§ 7|part 730|part 774|regulation (eu)|our policy|policy statement|case study|exporters should",
		de: "compliance-schulung|dieser leitfaden|merkblatt für ausführer|überblick über|einführung in|webinar|häufig gestellte fragen|bundesanzeiger|verordnung (eu)|unsere richtlinie|fallstudie|ausführer sollten",
		fr: "formation à la conformité|ce guide|guide à l'intention des exportateurs|aperçu de|introduction à|webinaire|foire aux questions|journal officiel|règlement (ue)|notre politique|étude de cas|les exportateurs doivent",
		es: "formación en cumplimiento|esta guía|guía para exportadores|resumen de|introducción a|seminario web|preguntas frecuentes|boletín oficial|reglamento (ue)|nuestra política|caso práctico|los exportadores deben",
		pt: "treinamento de conformidade|este guia|guia para exportadores|visão geral de|introdução a|webinar|perguntas frequentes|diário oficial|regulamento (ue)|nossa política|estudo de caso|os exportadores devem",
		it: "formazione sulla conformità|questa guida|guida per gli esportatori|panoramica di|introduzione a|webinar|domande frequenti|gazzetta ufficiale|regolamento (ue)|la nostra politica|caso di studio|gli esportatori devono",
		nl: "nalevingstraining|deze gids|gids voor exporteurs|overzicht van|inleiding tot|webinar|veelgestelde vragen|staatscourant|verordening (eu)|ons beleid|casestudy|exporteurs moeten",
		pl: "szkolenie z zakresu zgodności|ten przewodnik|przewodnik dla eksporterów|przegląd|wprowadzenie do|webinarium|często zadawane pytania|dziennik ustaw|rozporządzenie (ue)|nasza polityka|studium przypadku|eksporterzy powinni",
		sv: "utbildning i regelefterlevnad|den här guiden|vägledning för exportörer|översikt över|introduktion till|webbinarium|vanliga frågor|svensk författningssamling|förordning (eu)|vår policy|fallstudie|exportörer bör",
		ja: "コンプライアンス研修|このガイド|輸出者向け|概要|入門|ウェビナー|よくある質問|官報|規則（EU）|当社の方針|事例研究",
		zh: "合规培训|本指南|出口商指南|概述|简介|网络研讨会|常见问题|公报|条例（EU）|我们的政策|案例研究",
		hi: "अनुपालन प्रशिक्षण|यह गाइड|निर्यातकों के लिए मार्गदर्शन|अवलोकन|परिचय|वेबिनार|अक्सर पूछे जाने वाले प्रश्न|राजपत्र|हमारी नीति|केस स्टडी",
		ar: "تدريب الامتثال|هذا الدليل|إرشادات للمصدرين|نظرة عامة|مقدمة|ندوة عبر الإنترنت|الأسئلة الشائعة|الجريدة الرسمية|سياستنا|دراسة حالة",
	}},
}

var performanceVocab = []genreTerm{
	// The heading that names the document.
	{"g.perf.title", langTerms{
		en: "performance review|performance appraisal|annual review|annual appraisal|mid-year review|midyear review|probation review|360 feedback|360-degree feedback|performance improvement plan|pip|performance evaluation|employee evaluation|disciplinary notice|disciplinary letter|disciplinary action|written warning|final warning|verbal warning|formal warning|development plan|performance feedback|one-on-one notes|1:1 notes|exit interview|termination letter|notice of termination|calibration",
		de: "leistungsbeurteilung|mitarbeiterbeurteilung|mitarbeitergespräch|jahresgespräch|zielvereinbarung|zielvereinbarungsgespräch|probezeitbeurteilung|360-grad-feedback|leistungsverbesserungsplan|abmahnung|ermahnung|verwarnung|kündigungsschreiben|kündigung|entwicklungsplan|feedbackgespräch|zeugnisentwurf|personalgespräch|beurteilungsbogen",
		fr: "évaluation de performance|évaluation annuelle|entretien annuel d'évaluation|entretien d'évaluation|entretien professionnel|évaluation de la période d'essai|feedback 360|plan d'amélioration des performances|avertissement|lettre d'avertissement|mise en garde|sanction disciplinaire|lettre de licenciement|licenciement|plan de développement|fiche d'évaluation|entretien de départ",
		es: "evaluación de desempeño|evaluación del desempeño|evaluación anual|evaluación de rendimiento|revisión anual|evaluación del periodo de prueba|feedback 360|plan de mejora del rendimiento|amonestación|carta de amonestación|apercibimiento|sanción disciplinaria|carta de despido|despido|plan de desarrollo|ficha de evaluación|entrevista de salida",
		pt: "avaliação de desempenho|avaliação anual|avaliação do período de experiência|feedback 360|plano de melhoria de desempenho|advertência|carta de advertência|medida disciplinar|carta de demissão|demissão|plano de desenvolvimento|ficha de avaliação|entrevista de desligamento",
		it: "valutazione della performance|valutazione delle prestazioni|valutazione annuale|colloquio di valutazione|valutazione del periodo di prova|feedback 360|piano di miglioramento delle prestazioni|richiamo|lettera di richiamo|provvedimento disciplinare|lettera di licenziamento|licenziamento|piano di sviluppo|scheda di valutazione|colloquio di uscita",
		nl: "beoordelingsgesprek|functioneringsgesprek|jaarlijkse beoordeling|beoordeling proeftijd|360-gradenfeedback|verbeterplan|waarschuwing|officiële waarschuwing|disciplinaire maatregel|ontslagbrief|ontslag|ontwikkelplan|beoordelingsformulier|exitgesprek",
		pl: "ocena okresowa|ocena pracownika|ocena roczna|rozmowa oceniająca|ocena okresu próbnego|feedback 360|plan poprawy wyników|upomnienie|nagana|kara porządkowa|wypowiedzenie umowy|wypowiedzenie|plan rozwoju|arkusz oceny|rozmowa wyjściowa",
		sv: "medarbetarsamtal|utvecklingssamtal|årlig utvärdering|prestationsbedömning|bedömning under provanställning|360-feedback|åtgärdsplan|varning|skriftlig varning|disciplinär åtgärd|uppsägning|utvecklingsplan|bedömningsformulär|avslutningssamtal",
		ja: "人事評価|考課|業績評価|評価面談|目標管理|自己評価|上司評価|試用期間評価|360度評価|業績改善計画|警告書|厳重注意|懲戒処分|解雇通知|育成計画|評価シート|退職面談",
		zh: "绩效考核|绩效评估|绩效评价|年度考核|年度评估|试用期考核|360度评估|绩效改进计划|警告|书面警告|最终警告|纪律处分|解除劳动合同通知|解聘通知|发展计划|考核表|离职面谈",
		hi: "प्रदर्शन समीक्षा|प्रदर्शन मूल्यांकन|वार्षिक मूल्यांकन|परिवीक्षा समीक्षा|360 डिग्री फीडबैक|प्रदर्शन सुधार योजना|चेतावनी पत्र|अंतिम चेतावनी|अनुशासनात्मक कार्रवाई|बर्खास्तगी पत्र|विकास योजना|मूल्यांकन फॉर्म|निकासी साक्षात्कार",
		ar: "تقييم الأداء|تقييم سنوي|مراجعة الأداء|تقييم فترة التجربة|تقييم 360|خطة تحسين الأداء|إنذار|إنذار كتابي|إنذار أخير|إجراء تأديبي|خطاب إنهاء الخدمة|خطة التطوير|نموذج التقييم|مقابلة نهاية الخدمة",
	}},
	// Rating, assessment and consequence wording.
	{"g.perf.assess", langTerms{
		en: "rating|overall rating|exceeds expectations|meets expectations|below expectations|needs improvement|unsatisfactory|outstanding|satisfactory|strengths|areas for improvement|development areas|weaknesses|goals for next|objectives|achieved|missed targets|did not meet|attendance|punctuality|absenteeism|lateness|conduct|misconduct|insubordination|probation|failure to improve|may result in|further action|improvement within|30 days|60 days|90 days|manager comments|employee comments|reviewer|self-assessment|promotion|calibration|bonus eligibility|merit increase|underperform|performance concerns|coaching|support provided",
		de: "weiteren verstößen|verstöße|verstoß|kündigung|verspätungen|bewertung|gesamtbewertung|übertrifft die erwartungen|erfüllt die erwartungen|erfüllt die erwartungen teilweise|unter den erwartungen|verbesserungsbedarf|ungenügend|hervorragend|zufriedenstellend|stärken|verbesserungspotenzial|entwicklungsfelder|schwächen|ziele für das nächste|zielerreichung|ziele nicht erreicht|anwesenheit|pünktlichkeit|fehlzeiten|verspätungen|verhalten|fehlverhalten|arbeitsverweigerung|probezeit|keine verbesserung|kann zur kündigung führen|weitere maßnahmen|innerhalb von|30 tagen|kommentar der führungskraft|kommentar des mitarbeiters|beurteiler|selbsteinschätzung|beförderung|kalibrierung|gehaltserhöhung|leistungsprobleme|coaching|unterstützung",
		fr: "note globale|évaluation globale|dépasse les attentes|répond aux attentes|en dessous des attentes|à améliorer|insuffisant|exceptionnel|satisfaisant|points forts|axes d'amélioration|axes de développement|points faibles|objectifs pour l'année|objectifs atteints|objectifs non atteints|assiduité|ponctualité|absentéisme|retards|comportement|faute|insubordination|période d'essai|absence d'amélioration|peut entraîner|mesures supplémentaires|dans un délai de|30 jours|commentaires du manager|commentaires du salarié|évaluateur|auto-évaluation|promotion|calibrage|augmentation|difficultés de performance|accompagnement",
		es: "calificación|valoración global|supera las expectativas|cumple las expectativas|por debajo de las expectativas|necesita mejorar|insatisfactorio|sobresaliente|satisfactorio|fortalezas|áreas de mejora|áreas de desarrollo|debilidades|objetivos para el próximo|objetivos cumplidos|objetivos no alcanzados|asistencia|puntualidad|absentismo|retrasos|conducta|mala conducta|insubordinación|periodo de prueba|falta de mejora|puede dar lugar|medidas adicionales|en un plazo de|30 días|comentarios del responsable|comentarios del empleado|evaluador|autoevaluación|promoción|calibración|aumento salarial|problemas de rendimiento|coaching",
		pt: "nota geral|avaliação geral|supera as expectativas|atende às expectativas|abaixo das expectativas|precisa melhorar|insatisfatório|excelente|satisfatório|pontos fortes|pontos de melhoria|áreas de desenvolvimento|pontos fracos|metas para o próximo|metas atingidas|metas não atingidas|assiduidade|pontualidade|absenteísmo|atrasos|conduta|má conduta|insubordinação|período de experiência|falta de melhoria|pode resultar|medidas adicionais|no prazo de|30 dias|comentários do gestor|comentários do colaborador|avaliador|autoavaliação|promoção|calibragem|aumento salarial|problemas de desempenho|coaching",
		it: "valutazione complessiva|supera le aspettative|soddisfa le aspettative|al di sotto delle aspettative|da migliorare|insufficiente|eccellente|soddisfacente|punti di forza|aree di miglioramento|aree di sviluppo|punti deboli|obiettivi per il prossimo|obiettivi raggiunti|obiettivi non raggiunti|presenza|puntualità|assenteismo|ritardi|condotta|comportamento scorretto|insubordinazione|periodo di prova|mancato miglioramento|può comportare|ulteriori provvedimenti|entro|30 giorni|commenti del responsabile|commenti del dipendente|valutatore|autovalutazione|promozione|calibrazione|aumento|problemi di rendimento|coaching",
		nl: "algemene beoordeling|overtreft de verwachtingen|voldoet aan de verwachtingen|onder de verwachtingen|verbetering nodig|onvoldoende|uitstekend|voldoende|sterke punten|verbeterpunten|ontwikkelpunten|zwakke punten|doelen voor het komende|doelen behaald|doelen niet behaald|aanwezigheid|stiptheid|verzuim|te laat komen|gedrag|wangedrag|werkweigering|proeftijd|geen verbetering|kan leiden tot|verdere maatregelen|binnen|30 dagen|opmerkingen leidinggevende|opmerkingen medewerker|beoordelaar|zelfevaluatie|promotie|calibratie|salarisverhoging|prestatieproblemen|coaching",
		pl: "ocena ogólna|przekracza oczekiwania|spełnia oczekiwania|poniżej oczekiwań|wymaga poprawy|niezadowalający|wybitny|zadowalający|mocne strony|obszary do poprawy|obszary rozwoju|słabe strony|cele na przyszły|cele zrealizowane|cele niezrealizowane|obecność|punktualność|absencja|spóźnienia|zachowanie|niewłaściwe zachowanie|niesubordynacja|okres próbny|brak poprawy|może skutkować|dalsze kroki|w ciągu|30 dni|komentarz przełożonego|komentarz pracownika|oceniający|samoocena|awans|kalibracja|podwyżka|problemy z wynikami|coaching",
		sv: "helhetsbedömning|överträffar förväntningarna|uppfyller förväntningarna|under förväntningarna|behöver förbättras|otillfredsställande|enastående|tillfredsställande|styrkor|förbättringsområden|utvecklingsområden|svagheter|mål för nästa|uppnådda mål|ej uppnådda mål|närvaro|punktlighet|frånvaro|sen ankomst|uppträdande|misskötsamhet|arbetsvägran|provanställning|ingen förbättring|kan leda till|ytterligare åtgärder|inom|30 dagar|chefens kommentarer|medarbetarens kommentarer|bedömare|självskattning|befordran|kalibrering|löneökning|prestationsproblem|coachning",
		ja: "総合評価|期待を上回る|期待どおり|期待を下回る|要改善|不十分|優秀|良好|強み|改善点|課題|弱み|来期の目標|目標達成|未達|勤怠|遅刻|欠勤|勤務態度|服務規律違反|指示に従わない|試用期間|改善が見られない|場合には|さらなる措置|30日以内|上司コメント|本人コメント|評価者|自己評価|昇格|キャリブレーション|昇給|業績不振|指導|支援",
		zh: "综合评分|综合评价|超出预期|符合预期|低于预期|需要改进|不合格|优秀|合格|优势|待改进|发展方向|不足|下一年度目标|目标达成|未达成|出勤|守时|旷工|迟到|工作态度|违纪|不服从|试用期|未见改进|可能导致|进一步措施|30天内|上级评语|员工评语|评估人|自评|晋升|校准|加薪|绩效不佳|辅导|支持",
		hi: "समग्र रेटिंग|अपेक्षाओं से अधिक|अपेक्षाओं के अनुरूप|अपेक्षाओं से कम|सुधार की आवश्यकता|असंतोषजनक|उत्कृष्ट|संतोषजनक|ताकत|सुधार के क्षेत्र|विकास के क्षेत्र|कमजोरियाँ|अगले वर्ष के लक्ष्य|लक्ष्य प्राप्त|लक्ष्य अधूरे|उपस्थिति|समय की पाबंदी|अनुपस्थिति|देर से आना|आचरण|दुराचरण|अवज्ञा|परिवीक्षा|सुधार नहीं|परिणाम हो सकता है|आगे की कार्रवाई|30 दिनों के भीतर|प्रबंधक की टिप्पणी|कर्मचारी की टिप्पणी|मूल्यांकनकर्ता|स्व-मूल्यांकन|पदोन्नति|वेतन वृद्धि",
		ar: "التقييم العام|يتجاوز التوقعات|يلبي التوقعات|أقل من التوقعات|يحتاج إلى تحسين|غير مرض|متميز|مرض|نقاط القوة|مجالات التحسين|مجالات التطوير|نقاط الضعف|أهداف العام القادم|الأهداف المحققة|الأهداف غير المحققة|الحضور|الالتزام بالمواعيد|الغياب|التأخر|السلوك|سوء السلوك|العصيان|فترة التجربة|عدم التحسن|قد يؤدي إلى|إجراءات إضافية|خلال 30 يوما|تعليقات المدير|تعليقات الموظف|المقيم|التقييم الذاتي|الترقية|زيادة الراتب",
	}},
	// Public or generic HR material: job advertisements, policies, advice.
	{"g.perf.generic", langTerms{
		en: "we are looking for|we're looking for|apply now|how to write|tips for|best practices|our policy|this policy|all employees must|employees are expected|human resources policy|job description|responsibilities include|requirements|qualifications|what you'll do|about the role|equal opportunity|template|sample|guide to|checklist",
		de: "wir suchen|bewerben sie sich|so schreiben sie|tipps für|best practices|unsere richtlinie|diese richtlinie|alle mitarbeitenden müssen|stellenbeschreibung|aufgaben umfassen|anforderungen|qualifikationen|ihre aufgaben|über die stelle|chancengleichheit|vorlage|muster|leitfaden|checkliste",
		fr: "nous recherchons|postulez|comment rédiger|conseils pour|bonnes pratiques|notre politique|cette politique|tous les employés doivent|description du poste|les missions comprennent|exigences|qualifications|vos missions|à propos du poste|égalité des chances|modèle|exemple|guide|liste de contrôle",
		es: "buscamos|postule|cómo redactar|consejos para|buenas prácticas|nuestra política|esta política|todos los empleados deben|descripción del puesto|las funciones incluyen|requisitos|cualificaciones|sus funciones|sobre el puesto|igualdad de oportunidades|plantilla|ejemplo|guía|lista de verificación",
		pt: "procuramos|candidate-se|como redigir|dicas para|boas práticas|nossa política|esta política|todos os colaboradores devem|descrição da vaga|as atribuições incluem|requisitos|qualificações|suas atribuições|sobre a vaga|igualdade de oportunidades|modelo|exemplo|guia|lista de verificação",
		it: "cerchiamo|candidati|come scrivere|consigli per|buone pratiche|la nostra politica|questa politica|tutti i dipendenti devono|descrizione del ruolo|le mansioni includono|requisiti|qualifiche|le tue mansioni|il ruolo|pari opportunità|modello|esempio|guida|lista di controllo",
		nl: "wij zoeken|solliciteer|hoe schrijf je|tips voor|best practices|ons beleid|dit beleid|alle medewerkers moeten|functieomschrijving|taken omvatten|vereisten|kwalificaties|jouw taken|over de functie|gelijke kansen|sjabloon|voorbeeld|gids|checklist",
		pl: "poszukujemy|aplikuj|jak napisać|wskazówki dotyczące|dobre praktyki|nasza polityka|ta polityka|wszyscy pracownicy muszą|opis stanowiska|obowiązki obejmują|wymagania|kwalifikacje|twoje obowiązki|o stanowisku|równe szanse|szablon|przykład|przewodnik|lista kontrolna",
		sv: "vi söker|ansök nu|så skriver du|tips för|bästa praxis|vår policy|denna policy|alla anställda ska|rollbeskrivning|arbetsuppgifter inkluderar|krav|kvalifikationer|dina arbetsuppgifter|om rollen|lika möjligheter|mall|exempel|guide|checklista",
		ja: "募集|応募|書き方|ポイント|ベストプラクティス|当社の方針|本ポリシー|全従業員は|職務内容|業務内容|応募資格|必須条件|仕事内容|機会均等|テンプレート|サンプル|ガイド|チェックリスト",
		zh: "我们正在招聘|诚聘|立即申请|如何撰写|技巧|最佳实践|我们的政策|本政策|所有员工必须|职位描述|岗位职责|任职要求|资格|工作内容|平等机会|模板|范例|指南|清单",
		hi: "हम खोज रहे हैं|आवेदन करें|कैसे लिखें|सुझाव|सर्वोत्तम प्रथाएं|हमारी नीति|यह नीति|सभी कर्मचारियों को|नौकरी का विवरण|जिम्मेदारियां|आवश्यकताएं|योग्यताएं|समान अवसर|टेम्पलेट|नमूना|मार्गदर्शिका|चेकलिस्ट",
		ar: "نبحث عن|قدم الآن|كيفية كتابة|نصائح|أفضل الممارسات|سياستنا|هذه السياسة|يجب على جميع الموظفين|وصف الوظيفة|المسؤوليات|المتطلبات|المؤهلات|تكافؤ الفرص|قالب|نموذج|دليل|قائمة مراجعة",
	}},
}

var healthDocVocab = []genreTerm{
	// Headings of a clinical note, discharge summary or lab report.
	{"g.health.heading", langTerms{
		en: "discharge summary|clinical note|progress note|patient chart|medical record|history of present illness|chief complaint|past medical history|medications|allergies|vital signs|vitals|physical examination|assessment and plan|assessment|diagnosis|diagnoses|impression|lab results|laboratory results|radiology report|referral letter|consultation note|operative report|care plan|treatment plan|prescription|patient name|date of birth|mrn",
		de: "entlassbrief|entlassungsbericht|arztbrief|krankenakte|patientenakte|anamnese|aktuelle beschwerden|vorerkrankungen|medikation|allergien|vitalparameter|körperliche untersuchung|befund|beurteilung und procedere|diagnose|diagnosen|laborwerte|laborbefund|radiologischer befund|überweisung|konsiliarbericht|operationsbericht|behandlungsplan|rezept|patientenname|geburtsdatum",
		fr: "compte rendu d'hospitalisation|lettre de sortie|note clinique|dossier médical|dossier patient|antécédents|motif de consultation|histoire de la maladie|traitements|allergies|constantes|examen clinique|conclusion|diagnostic|diagnostics|résultats biologiques|bilan sanguin|compte rendu radiologique|lettre d'adressage|compte rendu opératoire|plan de soins|plan de traitement|ordonnance|nom du patient|date de naissance",
		es: "informe de alta|nota clínica|nota de evolución|historia clínica|historial médico|enfermedad actual|motivo de consulta|antecedentes personales|medicación|alergias|constantes vitales|exploración física|juicio clínico|diagnóstico|diagnósticos|resultados de laboratorio|analítica|informe radiológico|carta de derivación|informe quirúrgico|plan de cuidados|plan de tratamiento|receta|nombre del paciente|fecha de nacimiento",
		pt: "relatório de alta|sumário de alta|nota clínica|evolução|prontuário|história da doença atual|queixa principal|antecedentes|medicamentos|alergias|sinais vitais|exame físico|impressão diagnóstica|diagnóstico|diagnósticos|resultados de exames|exames laboratoriais|laudo radiológico|carta de encaminhamento|relatório cirúrgico|plano de cuidados|plano de tratamento|receita|nome do paciente|data de nascimento",
		it: "lettera di dimissione|nota clinica|diario clinico|cartella clinica|anamnesi patologica|motivo del ricovero|terapia|allergie|parametri vitali|esame obiettivo|conclusioni diagnostiche|diagnosi|esami di laboratorio|referto radiologico|lettera di invio|relazione operatoria|piano assistenziale|piano di trattamento|prescrizione|nome del paziente|data di nascita",
		nl: "ontslagbrief|klinische notitie|voortgangsnotitie|patiëntendossier|medisch dossier|anamnese|reden van komst|voorgeschiedenis|medicatie|allergieën|vitale functies|lichamelijk onderzoek|conclusie|diagnose|diagnoses|labuitslagen|radiologieverslag|verwijsbrief|operatieverslag|zorgplan|behandelplan|recept|naam patiënt|geboortedatum",
		pl: "karta informacyjna|epikryza|notatka kliniczna|dokumentacja medyczna|historia choroby|wywiad|dolegliwości|choroby przebyte|leki|alergie|parametry życiowe|badanie przedmiotowe|rozpoznanie|rozpoznania|wyniki badań laboratoryjnych|opis badania radiologicznego|skierowanie|protokół operacyjny|plan opieki|plan leczenia|recepta|imię i nazwisko pacjenta|data urodzenia",
		sv: "epikris|utskrivningsanteckning|journalanteckning|patientjournal|sjukjournal|anamnes|besvär|tidigare sjukdomar|läkemedel|allergier|vitalparametrar|status|bedömning|diagnos|diagnoser|laboratoriesvar|röntgensvar|remiss|operationsberättelse|vårdplan|behandlingsplan|recept|patientens namn|födelsedatum",
		ja: "退院サマリー|診療録|カルテ|経過記録|現病歴|主訴|既往歴|処方|内服薬|アレルギー|バイタルサイン|身体所見|診断|診断名|検査結果|画像診断報告書|紹介状|手術記録|看護計画|治療計画|処方箋|患者氏名|生年月日",
		zh: "出院小结|出院记录|病程记录|病历|现病史|主诉|既往史|用药|过敏史|生命体征|体格检查|诊断|初步诊断|检验结果|影像报告|转诊单|手术记录|护理计划|治疗方案|处方|患者姓名|出生日期",
		hi: "डिस्चार्ज सारांश|नैदानिक नोट|मरीज का चार्ट|चिकित्सा रिकॉर्ड|वर्तमान बीमारी का इतिहास|मुख्य शिकायत|पिछला चिकित्सा इतिहास|दवाइयां|एलर्जी|महत्वपूर्ण संकेत|शारीरिक परीक्षण|निदान|प्रयोगशाला परिणाम|रेडियोलॉजी रिपोर्ट|रेफरल पत्र|शल्य रिपोर्ट|उपचार योजना|नुस्खा|मरीज का नाम|जन्म तिथि",
		ar: "ملخص الخروج|ملاحظة سريرية|ملف المريض|السجل الطبي|تاريخ المرض الحالي|الشكوى الرئيسية|التاريخ المرضي|الأدوية|الحساسية|العلامات الحيوية|الفحص السريري|التشخيص|نتائج المختبر|تقرير الأشعة|خطاب إحالة|تقرير العملية|خطة العلاج|وصفة طبية|اسم المريض|تاريخ الميلاد",
	}},
	// Clinical wording of the running text.
	{"g.health.clinical", langTerms{
		en: "patient|admitted|discharged|presented with|complains of|reports|denies|history of|diagnosed with|prescribed|dosage|mg|tablets|twice daily|daily|bid|tid|prn|follow-up|referred to|symptoms|treatment|therapy|surgery|biopsy|blood pressure|heart rate|temperature|saturation|ward|clinic|physician|nurse|consultant|chronic|acute|mild|moderate|severe",
		de: "patient|patientin|aufgenommen|entlassen|stellte sich vor mit|klagt über|berichtet|verneint|anamnestisch|diagnostiziert|verordnet|dosierung|tabletten|zweimal täglich|täglich|nachkontrolle|überwiesen|symptome|behandlung|therapie|operation|biopsie|blutdruck|herzfrequenz|temperatur|sättigung|station|ambulanz|arzt|ärztin|pflegekraft|chronisch|akut|leicht|mittelschwer|schwer",
		fr: "patient|patiente|admis|sorti|se présente avec|se plaint de|signale|nie|antécédents de|diagnostiqué|prescrit|posologie|comprimés|deux fois par jour|par jour|suivi|adressé à|symptômes|traitement|thérapie|chirurgie|biopsie|tension artérielle|fréquence cardiaque|température|saturation|service|consultation|médecin|infirmier|infirmière|chronique|aigu|léger|modéré|sévère",
		es: "paciente|ingresado|dado de alta|acude con|refiere|niega|antecedentes de|diagnosticado|prescrito|dosis|comprimidos|dos veces al día|al día|seguimiento|derivado a|síntomas|tratamiento|terapia|cirugía|biopsia|presión arterial|frecuencia cardíaca|temperatura|saturación|planta|consulta|médico|enfermero|enfermera|crónico|agudo|leve|moderado|grave",
		pt: "paciente|internado|recebeu alta|apresentou-se com|queixa-se de|relata|nega|antecedentes de|diagnosticado|prescrito|dosagem|comprimidos|duas vezes ao dia|ao dia|acompanhamento|encaminhado para|sintomas|tratamento|terapia|cirurgia|biópsia|pressão arterial|frequência cardíaca|temperatura|saturação|enfermaria|ambulatório|médico|enfermeiro|enfermeira|crônico|agudo|leve|moderado|grave",
		it: "paziente|ricoverato|dimesso|si presenta con|lamenta|riferisce|nega|anamnesi di|diagnosticato|prescritto|dosaggio|compresse|due volte al giorno|al giorno|controllo|inviato a|sintomi|trattamento|terapia|chirurgia|biopsia|pressione arteriosa|frequenza cardiaca|temperatura|saturazione|reparto|ambulatorio|medico|infermiere|infermiera|cronico|acuto|lieve|moderato|grave",
		nl: "patiënt|opgenomen|ontslagen|presenteerde zich met|klaagt over|meldt|ontkent|voorgeschiedenis van|gediagnosticeerd|voorgeschreven|dosering|tabletten|tweemaal daags|dagelijks|controle|verwezen naar|symptomen|behandeling|therapie|operatie|biopsie|bloeddruk|hartfrequentie|temperatuur|saturatie|afdeling|polikliniek|arts|verpleegkundige|chronisch|acuut|licht|matig|ernstig",
		pl: "pacjent|pacjentka|przyjęty|wypisany|zgłosił się z|skarży się na|zgłasza|zaprzecza|w wywiadzie|zdiagnozowano|przepisano|dawkowanie|tabletki|dwa razy dziennie|dziennie|kontrola|skierowany do|objawy|leczenie|terapia|operacja|biopsja|ciśnienie tętnicze|tętno|temperatura|saturacja|oddział|poradnia|lekarz|pielęgniarka|przewlekły|ostry|łagodny|umiarkowany|ciężki",
		sv: "patient|inlagd|utskriven|sökte med|klagar över|rapporterar|förnekar|tidigare|diagnostiserad|ordinerad|dosering|tabletter|två gånger dagligen|dagligen|uppföljning|remitterad till|symtom|behandling|terapi|operation|biopsi|blodtryck|puls|temperatur|saturation|avdelning|mottagning|läkare|sjuksköterska|kronisk|akut|lindrig|måttlig|svår",
		ja: "患者|入院|退院|受診|訴え|既往|診断|処方|用量|錠|1日2回|1日|経過観察|紹介|症状|治療|療法|手術|生検|血圧|心拍数|体温|酸素飽和度|病棟|外来|医師|看護師|慢性|急性|軽度|中等度|重度",
		zh: "患者|病人|入院|出院|就诊|主诉|既往|诊断|处方|剂量|片|每日两次|每日|随访|转诊|症状|治疗|疗法|手术|活检|血压|心率|体温|血氧饱和度|病房|门诊|医生|护士|慢性|急性|轻度|中度|重度",
		hi: "मरीज|भर्ती|छुट्टी|शिकायत|इतिहास|निदान|दवा|खुराक|गोली|दिन में दो बार|प्रतिदिन|अनुवर्ती|रेफर|लक्षण|उपचार|चिकित्सा|सर्जरी|बायोप्सी|रक्तचाप|हृदय गति|तापमान|वार्ड|क्लिनिक|चिकित्सक|नर्स|दीर्घकालिक|तीव्र|हल्का|मध्यम|गंभीर",
		ar: "مريض|مريضة|دخل المستشفى|خرج من المستشفى|يشكو من|يفيد|ينفي|تاريخ من|شخص|وصف|الجرعة|أقراص|مرتين يوميا|يوميا|متابعة|أحيل إلى|أعراض|علاج|جراحة|خزعة|ضغط الدم|معدل ضربات القلب|درجة الحرارة|التشبع|جناح|عيادة|طبيب|ممرض|مزمن|حاد|خفيف|متوسط|شديد",
	}},
}
