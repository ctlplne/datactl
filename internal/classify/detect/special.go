package detect

import (
	"github.com/ctlplne/datactl/internal/classify"
)

// Special categories (religion, political opinion, sexual orientation) are
// rarely named by a field. They surface in sentences that a person writes
// about themselves: a request for leave for a religious festival, a mention of
// a union role, a same-sex partner. The dictionary detectors read fields and
// labelled words; this one reads the sentence: a term of the category, said
// about someone in the first or third person, in text that is not an article.

var specialVocab = []genreTerm{
	{"sc.religion", langTerms{
		en: "eid|eid al-fitr|eid al-adha|ramadan|umrah|hajj|friday prayers|jumu'ah|diwali|deepavali|chhath|navratri|hanukkah|yom kippur|rosh hashanah|passover|shabbat|sabbath|synagogue|mosque|vesak|ash wednesday|good friday|lent|puja|gurdwara|my faith|my religion|religious holiday|religious observance|prayer",
		de: "jom-kippur|jom kippur|ramadan|zuckerfest|opferfest|chanukka|pessach|schabbat|synagoge|moschee|freitagsgebet|fastenzeit|aschermittwoch|karfreitag|religiöse|glaube|gebet",
		fr: "aïd|ramadan|omra|hajj|prière du vendredi|yom kippour|chabbat|synagogue|mosquée|carême|pâque juive|ma religion|ma foi|prière",
		es: "eid|ramadán|umrah|oración del viernes|yom kipur|sabbat|sinagoga|mezquita|cuaresma|semana santa|mi religión|mi fe|oración",
		pt: "ramadã|oração de sexta|yom kipur|sinagoga|mesquita|quaresma|minha religião|minha fé|oração",
		it: "ramadan|preghiera del venerdì|yom kippur|sinagoga|moschea|quaresima|la mia religione|la mia fede|preghiera",
		nl: "ramadan|offerfeest|suikerfeest|vrijdaggebed|synagoge|moskee|vastentijd|mijn geloof|gebed",
		pl: "ramadan|modlitwa piątkowa|jom kipur|synagoga|meczet|wielki post|moja wiara|modlitwa",
		sv: "ramadan|fredagsbön|jom kippur|synagoga|moské|fastan|min tro|bön",
		ja: "ラマダン|断食月|礼拝|ディワリ|ヨム・キプール|シナゴーグ|モスク|ミサ|巡礼|信仰|宗教",
		zh: "斋月|开斋节|古尔邦节|朝觐|礼拜|赎罪日|犹太教堂|清真寺|排灯节|信仰|宗教",
		hi: "दीपावली|दिवाली|छठ|ईद|रमज़ान|रमजान|नवरात्रि|पूजा|हज|उमराह|नमाज़|गुरुद्वारा|मंदिर|मस्जिद|धर्म|आस्था",
		ar: "عيد الفطر|عيد الأضحى|رمضان|العمرة|الحج|صلاة الجمعة|مسجد|كنيسة|كنيس|صلاة|ديني",
	}},
	{"sc.political", langTerms{
		en: "party congress|party convention|party conference|party delegate|delegate|trade union|union role|union representative|branch representative|shop steward|party member|member of the party|labour-affiliated|affiliated union|political party|political activity|campaign for|running for office|elected as",
		de: "parteitag|delegierter|gewerkschaft|gewerkschaftsfunktion|betriebsrat|parteimitglied|mitglied der partei|politisch|kandidatur|gemeinderat",
		fr: "congrès du parti|délégué|syndicat|représentant syndical|délégué syndical|militant|membre du parti|parti politique|candidat aux élections|conseiller municipal",
		es: "congreso del partido|delegado|sindicato|representante sindical|delegado sindical|militante|miembro del partido|partido político|candidato|concejal",
		pt: "congresso do partido|delegado|sindicato|representante sindical|militante|membro do partido|partido político|candidato|vereador",
		it: "congresso del partito|delegato|sindacato|rappresentante sindacale|militante|iscritto al partito|partito politico|candidato|consigliere comunale",
		nl: "partijcongres|afgevaardigde|vakbond|vakbondsvertegenwoordiger|partijlid|politieke partij|kandidaat|gemeenteraad",
		pl: "kongres partii|delegat|związek zawodowy|przedstawiciel związkowy|członek partii|partia polityczna|kandydat|radny",
		sv: "partikongress|ombud|fackförening|fackligt uppdrag|partimedlem|politiskt parti|kandidat|kommunfullmäktige",
		ja: "党大会|代議員|労働組合|組合|党員|政党|立候補|議員",
		zh: "党大会|党代表|代表|工会|党员|政党|竞选|议员",
		hi: "पार्टी सम्मेलन|प्रतिनिधि|यूनियन|ट्रेड यूनियन|दल का सदस्य|राजनीतिक दल|चुनाव लड़",
		ar: "المؤتمر الحزبي|مندوب|نقابة|ممثل نقابي|عضو حزب|حزب سياسي|ترشح",
	}},
	{"sc.orientation", langTerms{
		en: "same-sex|same sex|gay|lesbian|bisexual|my husband and i|my wife and i|civil partner|civil partnership|coming out|sexual orientation|homosexual|lgbt",
		de: "gleichgeschlechtlich|homosexuell|lesbisch|schwul|bisexuell|eingetragene lebenspartnerschaft|lebenspartner|sexuelle orientierung|lgbt",
		fr: "de même sexe|homosexuel|lesbienne|gay|bisexuel|partenaire de même sexe|orientation sexuelle|lgbt",
		es: "del mismo sexo|homosexual|lesbiana|gay|bisexual|orientación sexual|lgbt",
		pt: "do mesmo sexo|homossexual|lésbica|gay|bissexual|orientação sexual|lgbt",
		it: "dello stesso sesso|omosessuale|lesbica|gay|bisessuale|orientamento sessuale|lgbt",
		nl: "van hetzelfde geslacht|homoseksueel|lesbisch|homo|biseksueel|seksuele geaardheid|lgbt",
		pl: "tej samej płci|homoseksualny|lesbijka|gej|biseksualny|orientacja seksualna|lgbt",
		sv: "samma kön|homosexuell|lesbisk|bisexuell|samkönad|sexuell läggning|hbtq",
		ja: "同性|同性愛|同性カップル|レズビアン|ゲイ|バイセクシャル|性的指向|LGBT",
		zh: "同性|同性恋|同性伴侣|男同|女同|双性恋|性取向|LGBT",
		hi: "समलैंगिक|समान लिंग|एलजीबीटी|यौन अभिविन्यास",
		ar: "مثلي|المثلية|نفس الجنس|ثنائي الميول|ميول جنسية",
	}},
	// A person speaking or written about: a request, a statement about oneself.
	{"sc.personal", langTerms{
		en: "i would like|i request|i am requesting|i need|i am a|i am an|i am the|please note|please also note|my husband|my wife|my partner|my husband and i|leave|day off|days off|time off|absence|my union|my faith|he is a|she is a|is a member|has been|requested",
		de: "ich beantrage|ich bitte|ich bin|bitte beachten|mein mann|meine frau|mein partner|urlaub|sonderurlaub|freistellung|abwesenheit|er ist|sie ist|mitglied",
		fr: "je demande|je souhaite|je suis|veuillez noter|mon mari|ma femme|mon partenaire|congé|absence|il est|elle est|membre",
		es: "solicito|quisiera|soy|tenga en cuenta|mi marido|mi esposa|mi pareja|permiso|día libre|ausencia|él es|ella es|miembro",
		pt: "solicito|gostaria|sou|note que|meu marido|minha esposa|meu parceiro|licença|folga|ausência|ele é|ela é|membro",
		it: "chiedo|vorrei|sono|si noti|mio marito|mia moglie|il mio partner|permesso|giorno libero|assenza|lui è|lei è|membro|iscritto",
		nl: "ik vraag|ik wil|ik ben|let op|mijn man|mijn vrouw|mijn partner|verlof|vrije dag|afwezigheid|hij is|zij is|lid",
		pl: "wnioskuję|proszę|jestem|proszę zauważyć|mój mąż|moja żona|mój partner|urlop|dzień wolny|nieobecność|on jest|ona jest|członek",
		sv: "jag ansöker|jag vill|jag är|observera|min man|min fru|min partner|ledighet|ledig dag|frånvaro|han är|hon är|medlem",
		ja: "申請|お願い|私は|休暇|欠勤|休み|夫|妻|パートナー|メンバー",
		zh: "申请|请假|休假|我是|我的丈夫|我的妻子|我的伴侣|成员|请批准",
		hi: "मैं|मेरा|मेरी|अवकाश|छुट्टी|कृपया स्वीकृत|मेरे पति|मेरी पत्नी",
		ar: "أرجو|أطلب|أنا|إجازة|زوجي|زوجتي|شريكي|عضو",
	}},
}

func specialDetectors() []*detector {
	var out []*detector
	for _, sp := range []struct{ class, set, title, explain string }{
		{"personal.religion", "sc.religion", "Religious belief in a sentence", "A religious festival, practice or place named in a sentence a person writes about themselves or someone else, as in a request for leave."},
		{"personal.political", "sc.political", "Political opinion or affiliation in a sentence", "A party, union role or political activity named in a sentence about a person."},
		{"personal.orientation", "sc.orientation", "Sexual orientation in a sentence", "A same-sex partner or an orientation named in a sentence about a person."},
	} {
		out = append(out, specialDetector(sp.class, sp.set, sp.title, sp.explain))
	}
	return out
}

func specialDetector(class, set, title, explain string) *detector {
	return newDetector(class+"/sentence-text", "context", title, explain, 400, []string{class}, func(c *ctx, emit func(classify.Match)) {
		if len(c.text) < 40 || !c.hasHits() || len(c.hitsOf(set)) == 0 {
			return
		}
		g := &genreEval{c: c, info: &genreInfo{firstContent: -1}, end: c.coreEnd()}
		e := newEv(-3.6 + shortBoost(g.end)*0.5)
		g.e = e
		terms := g.distinct(set)
		g.add("context_term", itoa(terms)+" terms of the category in the text", ramp(terms, 2.0, 2.8, 3.2))
		if n := g.distinct("sc.personal"); n > 0 {
			g.add("context_term", itoa(n)+" phrases that make the text about a person (a request, a statement about oneself)", ramp(n, 1.4, 2.0, 2.4))
		}
		if n := g.distinct("g.public"); n > 0 {
			g.against("wording of a public article or advertisement", ramp(n, 1.8, 3.0))
		}
		if n := g.distinct("g.public.weak"); n > 0 {
			g.against("wording of an article or a course", ramp(n, 0.6, 1.2))
		}
		if g.kinds < 2 {
			return
		}
		e.labelled = true
		c.testFieldEv(e)
		h := c.hitsOf(set)[0]
		a, b := sentenceAround(c.text, h.Start, h.End)
		c.report(emit, class, a, b, e, 0.9)
	})
}

// sentenceAround returns the sentence that holds [start,end), at most 400
// bytes: from the previous full stop or line break to the next.
func sentenceAround(t string, start, end int) (int, int) {
	a := start
	for a > 0 && start-a < 200 && !isStop(t, a-1) {
		a--
	}
	b := end
	for b < len(t) && b-end < 200 && !isStop(t, b) {
		b++
	}
	if b < len(t) && b-a < 400 {
		b++ // keep the full stop
	}
	for a < b && (t[a] == ' ' || t[a] == '\t') {
		a++
	}
	return a, min(b, a+400)
}

func isStop(t string, i int) bool {
	switch t[i] {
	case '\n', '.', '!', '?':
		return i+1 >= len(t) || t[i+1] == ' ' || t[i+1] == '\n' || t[i] == '\n'
	}
	return false
}
