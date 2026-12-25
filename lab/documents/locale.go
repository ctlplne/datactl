package documents

import (
	"fmt"
	"strings"

	"github.com/ctlplne/datactl/lab/dataset/synth"
)

// Loc describes how one language and country write names, addresses, dates
// and money. The data is invented; city names are ordinary place names.
type Loc struct {
	Tag    string // language tag written to the labels
	Base   string // name pool: en de fr es it pt nl ja zh hi pl sv ar
	Phone  string // synth region with a reserved fiction range, or ""
	IBAN   string // country for IBAN values, "" when none applies
	Gid    string // slot kind of the national identifier
	Latin1 bool   // every character the corpus writes in this language fits Windows-1252
	RTL    bool

	addr  func(g *G) string
	date  func(d synth.Date, long bool) string
	money func(n int) string
}

// Tags lists the language tags in a fixed order.
var Tags = []string{"en-US", "en-GB", "en-IN", "de", "fr", "es", "pt", "it", "nl", "pl", "sv", "ja", "zh", "hi", "ar"}

var months = map[string][]string{
	"en": {"January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"},
	"de": {"Januar", "Februar", "März", "April", "Mai", "Juni", "Juli", "August", "September", "Oktober", "November", "Dezember"},
	"fr": {"janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre", "novembre", "décembre"},
	"es": {"enero", "febrero", "marzo", "abril", "mayo", "junio", "julio", "agosto", "septiembre", "octubre", "noviembre", "diciembre"},
	"pt": {"janeiro", "fevereiro", "março", "abril", "maio", "junho", "julho", "agosto", "setembro", "outubro", "novembro", "dezembro"},
	"it": {"gennaio", "febbraio", "marzo", "aprile", "maggio", "giugno", "luglio", "agosto", "settembre", "ottobre", "novembre", "dicembre"},
	"nl": {"januari", "februari", "maart", "april", "mei", "juni", "juli", "augustus", "september", "oktober", "november", "december"},
	"pl": {"stycznia", "lutego", "marca", "kwietnia", "maja", "czerwca", "lipca", "sierpnia", "września", "października", "listopada", "grudnia"},
	"sv": {"januari", "februari", "mars", "april", "maj", "juni", "juli", "augusti", "september", "oktober", "november", "december"},
	"hi": {"जनवरी", "फ़रवरी", "मार्च", "अप्रैल", "मई", "जून", "जुलाई", "अगस्त", "सितंबर", "अक्टूबर", "नवंबर", "दिसंबर"},
	"ar": {"يناير", "فبراير", "مارس", "أبريل", "مايو", "يونيو", "يوليو", "أغسطس", "سبتمبر", "أكتوبر", "نوفمبر", "ديسمبر"},
}

func group3(n int, sep string) string {
	s := fmt.Sprint(n)
	var parts []string
	for len(s) > 3 {
		parts = append([]string{s[len(s)-3:]}, parts...)
		s = s[:len(s)-3]
	}
	parts = append([]string{s}, parts...)
	return strings.Join(parts, sep)
}

func lakh(n int) string {
	s := fmt.Sprint(n)
	if len(s) <= 3 {
		return s
	}
	head, tail := s[:len(s)-3], s[len(s)-3:]
	var parts []string
	for len(head) > 2 {
		parts = append([]string{head[len(head)-2:]}, parts...)
		head = head[:len(head)-2]
	}
	parts = append([]string{head}, parts...)
	return strings.Join(parts, ",") + "," + tail
}

func monthDate(tag string, d synth.Date) string {
	switch tag {
	case "en-US":
		return fmt.Sprintf("%s %d, %d", months["en"][d.M-1], d.D, d.Y)
	case "en-GB", "en-IN":
		return fmt.Sprintf("%d %s %d", d.D, months["en"][d.M-1], d.Y)
	case "de":
		return fmt.Sprintf("%d. %s %d", d.D, months["de"][d.M-1], d.Y)
	case "pl":
		return fmt.Sprintf("%d %s %d", d.D, months["pl"][d.M-1], d.Y)
	case "pt", "es":
		return fmt.Sprintf("%d de %s de %d", d.D, months[tag][d.M-1], d.Y)
	case "ja", "zh":
		return fmt.Sprintf("%d年%d月%d日", d.Y, d.M, d.D)
	}
	return fmt.Sprintf("%d %s %d", d.D, months[tag][d.M-1], d.Y)
}

func pick(g *G, s ...string) string { return synth.Pick(g.R, s) }

func suffixNum(g *G) int { return g.R.Range(1, 188) }

// Locs holds the locale of every tag.
var Locs = map[string]*Loc{
	"en-US": {Tag: "en-US", Base: "en", Phone: "US", IBAN: "", Gid: "ssn", Latin1: true,
		addr: func(g *G) string {
			c := pick(g, "Columbus, OH 432", "Tucson, AZ 857", "Raleigh, NC 276", "Spokane, WA 992", "Omaha, NE 681", "Albany, NY 122", "Boise, ID 837")
			st := pick(g, "Marlow Avenue", "Birchwood Lane", "Quarry Street", "Tanner Road", "Willet Court", "Harbor View Drive", "Orchard Place")
			return fmt.Sprintf("%d %s, %s%02d", suffixNum(g)*3, st, c, g.R.Intn(100))
		},
		date: func(d synth.Date, long bool) string {
			if long {
				return monthDate("en-US", d)
			}
			return fmt.Sprintf("%02d/%02d/%d", d.M, d.D, d.Y)
		},
		money: func(n int) string { return "$" + group3(n, ",") }},
	"en-GB": {Tag: "en-GB", Base: "en", Phone: "UK", IBAN: "GB", Gid: "nino", Latin1: true,
		addr: func(g *G) string {
			c := pick(g, "Leeds LS", "Bristol BS", "Norwich NR", "Exeter EX", "Sheffield S", "Cardiff CF", "Lincoln LN")
			st := pick(g, "Wexcombe Road", "Priory Gardens", "Mill Lane", "Station Approach", "Fairfield Terrace", "Chantry Close", "Alder Way")
			return fmt.Sprintf("%d %s, %s%d %d%s", suffixNum(g)/2+1, st, c, g.R.Range(1, 9), g.R.Range(1, 9), g.R.Chars(2, "ABDEFGHJLNPQRSTUWXYZ"))
		},
		date: func(d synth.Date, long bool) string {
			if long {
				return monthDate("en-GB", d)
			}
			return fmt.Sprintf("%02d/%02d/%d", d.D, d.M, d.Y)
		},
		money: func(n int) string { return "£" + group3(n, ",") }},
	"en-IN": {Tag: "en-IN", Base: "hi", Phone: "", IBAN: "", Gid: "aadhaar",
		addr: func(g *G) string {
			c := pick(g, "Pune 4110", "Jaipur 3020", "Lucknow 2260", "Coimbatore 6410", "Nagpur 4400", "Indore 4520", "Kochi 6820")
			st := pick(g, "Gandhi Nagar Road", "MG Road", "Temple Street", "Lake View Colony", "Station Road", "Sector 14 Main")
			return fmt.Sprintf("Flat %d%s, %d %s, %s%02d", g.R.Range(1, 12), pick(g, "A", "B", "C"), suffixNum(g), st, c, g.R.Intn(100))
		},
		date: func(d synth.Date, long bool) string {
			if long {
				return monthDate("en-IN", d)
			}
			return fmt.Sprintf("%02d/%02d/%d", d.D, d.M, d.Y)
		},
		money: func(n int) string { return "₹" + lakh(n) }},
	"de": {Tag: "de", Base: "de", Phone: "DE", IBAN: "DE", Gid: "detax", Latin1: true,
		addr: func(g *G) string {
			st := pick(g, "Lindenweg", "Gerberstraße", "Am Mühlbach", "Kirchgasse", "Hauptstraße", "Schillerplatz", "Bahnhofstraße", "Eichenallee")
			c := pick(g, "München", "Hannover", "Dresden", "Freiburg", "Kassel", "Rostock", "Würzburg")
			return fmt.Sprintf("%s %d, %05d %s", st, g.R.Range(1, 120), g.R.Range(1000, 99000), c)
		},
		date: func(d synth.Date, long bool) string {
			if long {
				return monthDate("de", d)
			}
			return fmt.Sprintf("%02d.%02d.%d", d.D, d.M, d.Y)
		},
		money: func(n int) string { return group3(n, ".") + ",00 €" }},
	"fr": {Tag: "fr", Base: "fr", Phone: "FR", IBAN: "FR", Gid: "nir", Latin1: true,
		addr: func(g *G) string {
			st := pick(g, "rue des Tilleuls", "avenue du Maréchal Leclerc", "impasse des Lilas", "boulevard Saint-Michel", "rue du Moulin", "chemin des Vignes", "place de la Mairie")
			c := pick(g, "Lyon", "Nantes", "Toulouse", "Strasbourg", "Rennes", "Dijon", "Grenoble")
			return fmt.Sprintf("%d %s, %05d %s", g.R.Range(1, 96), st, g.R.Range(10000, 95999), c)
		},
		date: func(d synth.Date, long bool) string {
			if long {
				return monthDate("fr", d)
			}
			return fmt.Sprintf("%02d/%02d/%d", d.D, d.M, d.Y)
		},
		money: func(n int) string { return group3(n, " ") + " €" }},
	"es": {Tag: "es", Base: "es", Phone: "", IBAN: "ES", Gid: "dni", Latin1: true,
		addr: func(g *G) string {
			st := pick(g, "Calle del Olmo", "Avenida de la Constitución", "Plaza Mayor", "Calle de los Naranjos", "Paseo de las Acacias", "Calle Real")
			c := pick(g, "Madrid", "Sevilla", "Valencia", "Zaragoza", "Bilbao", "Málaga", "Murcia")
			return fmt.Sprintf("%s %d, %dº %s, %05d %s", st, g.R.Range(1, 90), g.R.Range(1, 6), pick(g, "A", "B", "C", "D"), g.R.Range(1001, 52999), c)
		},
		date: func(d synth.Date, long bool) string {
			if long {
				return monthDate("es", d)
			}
			return fmt.Sprintf("%02d/%02d/%d", d.D, d.M, d.Y)
		},
		money: func(n int) string { return group3(n, ".") + " €" }},
	"pt": {Tag: "pt", Base: "pt", Phone: "", IBAN: "", Gid: "cpf", Latin1: true,
		addr: func(g *G) string {
			st := pick(g, "Rua das Palmeiras", "Avenida Brasil", "Travessa do Sol", "Rua Doutor Almeida", "Alameda dos Ipês", "Rua XV de Novembro")
			c := pick(g, "São Paulo", "Curitiba", "Recife", "Belo Horizonte", "Porto Alegre", "Salvador")
			return fmt.Sprintf("%s, %d - %s, %05d-%03d", st, g.R.Range(10, 2400), c, g.R.Range(1000, 89999), g.R.Intn(1000))
		},
		date: func(d synth.Date, long bool) string {
			if long {
				return monthDate("pt", d)
			}
			return fmt.Sprintf("%02d/%02d/%d", d.D, d.M, d.Y)
		},
		money: func(n int) string { return "R$ " + group3(n, ".") + ",00" }},
	"it": {Tag: "it", Base: "it", Phone: "", IBAN: "IT", Gid: "cf", Latin1: true,
		addr: func(g *G) string {
			st := pick(g, "Via dei Gelsi", "Corso Garibaldi", "Piazza della Repubblica", "Via Roma", "Viale dei Pini", "Vicolo del Forno")
			c := pick(g, "Bologna", "Torino", "Verona", "Bari", "Perugia", "Trieste", "Parma")
			return fmt.Sprintf("%s %d, %05d %s", st, g.R.Range(1, 150), g.R.Range(10010, 98999), c)
		},
		date: func(d synth.Date, long bool) string {
			if long {
				return monthDate("it", d)
			}
			return fmt.Sprintf("%02d/%02d/%d", d.D, d.M, d.Y)
		},
		money: func(n int) string { return "€ " + group3(n, ".") + ",00" }},
	"nl": {Tag: "nl", Base: "nl", Phone: "", IBAN: "NL", Gid: "bsn", Latin1: true,
		addr: func(g *G) string {
			st := pick(g, "Kerkstraat", "Molenweg", "Julianalaan", "Prins Hendrikkade", "Veldhoven", "Lindengracht", "Bloemstraat")
			c := pick(g, "Utrecht", "Eindhoven", "Groningen", "Zwolle", "Breda", "Arnhem", "Leiden")
			return fmt.Sprintf("%s %d, %d %s %s", st, g.R.Range(1, 210), g.R.Range(1011, 9899), g.R.Chars(2, "ABCDEFGHJKLMNPRSTVWXZ"), c)
		},
		date: func(d synth.Date, long bool) string {
			if long {
				return monthDate("nl", d)
			}
			return fmt.Sprintf("%02d-%02d-%d", d.D, d.M, d.Y)
		},
		money: func(n int) string { return "€ " + group3(n, ".") + ",-" }},
	"pl": {Tag: "pl", Base: "pl", Phone: "", IBAN: "", Gid: "pesel",
		addr: func(g *G) string {
			st := pick(g, "ul. Lipowa", "ul. Krótka", "al. Wolności", "ul. Ogrodowa", "ul. Piłsudskiego", "os. Słoneczne")
			c := pick(g, "Warszawa", "Kraków", "Gdańsk", "Poznań", "Wrocław", "Lublin", "Katowice")
			return fmt.Sprintf("%s %d/%d, %02d-%03d %s", st, g.R.Range(1, 90), g.R.Range(1, 60), g.R.Range(0, 99), g.R.Intn(1000), c)
		},
		date: func(d synth.Date, long bool) string {
			if long {
				return monthDate("pl", d)
			}
			return fmt.Sprintf("%02d.%02d.%d", d.D, d.M, d.Y)
		},
		money: func(n int) string { return group3(n, " ") + ",00 zł" }},
	"sv": {Tag: "sv", Base: "sv", Phone: "", IBAN: "", Gid: "pnr", Latin1: true,
		addr: func(g *G) string {
			st := pick(g, "Björkgatan", "Storgatan", "Kyrkvägen", "Skolgränd", "Ringvägen", "Lindvägen")
			c := pick(g, "Stockholm", "Göteborg", "Uppsala", "Västerås", "Umeå", "Örebro", "Linköping")
			return fmt.Sprintf("%s %d, %d %02d %s", st, g.R.Range(1, 80), g.R.Range(100, 989), g.R.Intn(100), c)
		},
		date: func(d synth.Date, long bool) string {
			if long {
				return monthDate("sv", d)
			}
			return fmt.Sprintf("%d-%02d-%02d", d.Y, d.M, d.D)
		},
		money: func(n int) string { return group3(n, " ") + " kr" }},
	"ja": {Tag: "ja", Base: "ja", Phone: "", IBAN: "", Gid: "mynum",
		addr: func(g *G) string {
			c := pick(g, "大阪府大阪市北区梅田", "東京都世田谷区桜丘", "愛知県名古屋市中区栄", "北海道札幌市中央区北三条西", "福岡県福岡市博多区博多駅前", "宮城県仙台市青葉区中央")
			return fmt.Sprintf("〒%03d-%04d %s%d-%d-%d", g.R.Range(100, 899), g.R.Intn(10000), c, g.R.Range(1, 5), g.R.Range(1, 30), g.R.Range(1, 20))
		},
		date:  func(d synth.Date, long bool) string { return fmt.Sprintf("%d年%d月%d日", d.Y, d.M, d.D) },
		money: func(n int) string { return "¥" + group3(n, ",") }},
	"zh": {Tag: "zh", Base: "zh", Phone: "", IBAN: "", Gid: "cnid",
		addr: func(g *G) string {
			c := pick(g, "北京市朝阳区建国路", "上海市浦东新区世纪大道", "广州市天河区体育西路", "成都市武侯区人民南路", "杭州市西湖区文三路", "武汉市洪山区珞喻路")
			return fmt.Sprintf("%s%d号%d栋%d单元%d室", c, g.R.Range(1, 300), g.R.Range(1, 20), g.R.Range(1, 4), g.R.Range(101, 2802))
		},
		date: func(d synth.Date, long bool) string {
			if long {
				return fmt.Sprintf("%d年%d月%d日", d.Y, d.M, d.D)
			}
			return fmt.Sprintf("%d-%02d-%02d", d.Y, d.M, d.D)
		},
		money: func(n int) string { return "¥" + group3(n, ",") }},
	"hi": {Tag: "hi", Base: "hi", Phone: "", IBAN: "", Gid: "aadhaar",
		addr: func(g *G) string {
			c := pick(g, "जयपुर 3020", "लखनऊ 2260", "भोपाल 4620", "पटना 8000", "वाराणसी 2210", "इंदौर 4520")
			st := pick(g, "गांधी नगर", "शिव कॉलोनी", "स्टेशन रोड", "नेहरू मार्ग", "राम बाग")
			return fmt.Sprintf("मकान नं. %d, %s, %s%02d", g.R.Range(1, 400), st, c, g.R.Intn(100))
		},
		date: func(d synth.Date, long bool) string {
			if long {
				return fmt.Sprintf("%d %s %d", d.D, months["hi"][d.M-1], d.Y)
			}
			return fmt.Sprintf("%02d/%02d/%d", d.D, d.M, d.Y)
		},
		money: func(n int) string { return "₹" + lakh(n) }},
	"ar": {Tag: "ar", Base: "ar", Phone: "", IBAN: "", Gid: "passport", RTL: true,
		addr: func(g *G) string {
			st := pick(g, "شارع الملك فهد", "طريق العليا", "شارع الأمير سلطان", "حي النخيل", "شارع التحلية")
			c := pick(g, "الرياض", "جدة", "الدمام", "أبها", "المدينة المنورة")
			return fmt.Sprintf("%s %d، %s %05d", st, g.R.Range(1, 90), c, g.R.Range(11000, 34999))
		},
		date: func(d synth.Date, long bool) string {
			if long {
				return fmt.Sprintf("%d %s %d", d.D, months["ar"][d.M-1], d.Y)
			}
			return fmt.Sprintf("%02d/%02d/%d", d.D, d.M, d.Y)
		},
		money: func(n int) string { return group3(n, ",") + " ريال" }},
}

// Region reports the document region of a tag for IBAN and phone choices.
func (l *Loc) Region() string { return l.Phone }
