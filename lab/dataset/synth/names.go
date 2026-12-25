package synth

import "strings"

// Name is an invented person name. Display is how the name is written in a
// document of the language; Latin is an ASCII form used in addresses.
type Name struct {
	Given, Family string
	Display       string
	Latin         string
}

type pair struct{ native, latin string }

type nameSet struct {
	given, family []pair
	familyFirst   bool
	joiner        string
}

func pairs(s string) []pair {
	var out []pair
	for _, f := range strings.Fields(s) {
		n, l, ok := strings.Cut(f, "/")
		if !ok {
			l = fold(n)
		}
		out = append(out, pair{n, l})
	}
	return out
}

var sets = map[string]nameSet{
	"en": {given: pairs("James Olivia Henry Amelia Oliver Charlotte Jack Grace Samuel Eleanor Thomas Hannah Daniel Megan Lucas Ruth Owen Cora Wesley Mabel"),
		family: pairs("Whitfield Harlow Ashdown Pemberton Calloway Thornbury Fairbanks Lockhart Winslow Redfern Hargrove Dunmore Keswick Brannigan Ellsworth Tamsin Garrick Holloway Penhale Roscoe"), joiner: " "},
	"de": {given: pairs("Lukas Hannah Felix Lena Jonas Mia Maximilian Emma Tobias Clara Florian Sophie Matthias Greta Jörg Ilse Dieter Ursula"),
		family: pairs("Brandl Kellner Vogelsang Hartmann Eichhorn Lindner Zielinski Wagenknecht Rothfuss Hartwig Fiedler Schwarzkopf Neumaier Gerlach Ammann Büchner Köhler Strohmeier"), joiner: " "},
	"fr": {given: pairs("Lucas Camille Hugo Léa Théo Manon Antoine Inès Julien Margaux Étienne Océane Baptiste Élodie Mathis Chloé"),
		family: pairs("Lefèvre Marchetti Duvernay Bellamy Castellane Fontaine Girardet Montclair Rousseau Villeneuve Delacroix Perrault Saint-Amand Beaulieu Chevalier Moreau"), joiner: " "},
	"es": {given: pairs("Mateo Lucía Santiago Valentina Sebastián Camila Joaquín Elena Nicolás Isabel Álvaro Marta Iván Pilar Rodrigo Noelia"),
		family: pairs("Ortigosa Valdivieso Arce Caballero Maldonado Quintana Barragán Echeverría Salcedo Montero Olmedo Cisneros Villalba Peñalver Guevara Zamora"), joiner: " "},
	"it": {given: pairs("Leonardo Giulia Lorenzo Aurora Matteo Chiara Edoardo Beatrice Riccardo Elisa Tommaso Francesca Gianluca Sofia Fabrizio Ludovica"),
		family: pairs("Bellandi Cortesi Montanari Fratini Lombardozzi Quadrelli Ruggeri Zanotti Benedetti Carbonari Pellegrini Sartorelli Vannucci Tedeschi Mazzanti Lucarelli"), joiner: " "},
	"pt": {given: pairs("Miguel Beatriz Gabriel Mariana Rafael Leonor Tiago Inês Gonçalo Carolina Henrique Matilde Rodrigo Ana Vasco Joana"),
		family: pairs("Albuquerque Figueiredo Carvalhais Nogueira Teixeira Vasconcelos Mendonça Pimentel Sequeira Cavalcanti Bragança Magalhães Fontoura Camargo Tavares Esteves"), joiner: " "},
	"nl": {given: pairs("Daan Sanne Bram Fleur Joost Lotte Thijs Femke Ruben Maaike Sander Anouk Wouter Isabel Niels Marit"),
		family: pairs("Vermeulen Hoekstra Brouwers Zandvliet Oostdijk Kuipers Bosman Verhoeven Dekkers Schouten Veldkamp Rijnders Wittebrood Haverkamp Lindeboom Terpstra"), joiner: " "},
	"ja": {given: pairs("陽翔/Haruto 結衣/Yui 蓮/Ren 美咲/Misaki 大輝/Daiki 彩花/Ayaka 健太/Kenta 里奈/Rina 翔太/Shota 優子/Yuko"),
		family: pairs("佐伯/Saeki 久保田/Kubota 森山/Moriyama 近藤/Kondo 安藤/Ando 岡崎/Okazaki 水野/Mizuno 浅野/Asano 坂本/Sakamoto 小松/Komatsu"), familyFirst: true, joiner: " "},
	"zh": {given: pairs("浩然/Haoran 子涵/Zihan 梓萱/Zixuan 俊杰/Junjie 雨欣/Yuxin 志强/Zhiqiang 婷婷/Tingting 明辉/Minghui 嘉怡/Jiayi 文博/Wenbo"),
		family: pairs("王/Wang 李/Li 张/Zhang 刘/Liu 陈/Chen 杨/Yang 黄/Huang 赵/Zhao 吴/Wu 周/Zhou 徐/Xu 孙/Sun"), familyFirst: true, joiner: ""},
	"hi": {given: pairs("आरव/Aarav अनन्या/Ananya विवेक/Vivek प्रिया/Priya रोहन/Rohan कविता/Kavita अमित/Amit सुनीता/Sunita नीरज/Neeraj दीपिका/Deepika"),
		family: pairs("शर्मा/Sharma वर्मा/Verma गुप्ता/Gupta मिश्रा/Mishra चौधरी/Chaudhary त्रिपाठी/Tripathi नायर/Nair राव/Rao देशमुख/Deshmukh कपूर/Kapoor"), joiner: " "},
}

// Languages lists the language codes the corpus covers.
var Languages = []string{"en", "de", "fr", "es", "it", "pt", "nl", "ja", "zh", "hi"}

// NameIn returns an invented name in the style of lang.
func NameIn(r *Rand, lang string) Name {
	s, ok := sets[lang]
	if !ok {
		s = sets["en"]
	}
	g, f := Pick(r, s.given), Pick(r, s.family)
	n := Name{Given: g.native, Family: f.native, Latin: g.latin + " " + f.latin}
	if s.familyFirst {
		n.Display = f.native + s.joiner + g.native
	} else {
		n.Display = g.native + s.joiner + f.native
	}
	return n
}

// Intl returns a name drawn from a random region, written in Latin letters.
func Intl(r *Rand) Name {
	lang := Pick(r, []string{"en", "en", "de", "fr", "es", "it", "pt", "nl", "ja", "zh", "hi"})
	n := NameIn(r, lang)
	if lang == "ja" || lang == "zh" || lang == "hi" {
		g, f, _ := strings.Cut(n.Latin, " ")
		n.Given, n.Family = g, f
	}
	n.Display = n.Latin
	if lang != "ja" && lang != "zh" && lang != "hi" {
		n.Display = n.Given + " " + n.Family
	}
	return n
}

var foldMap = strings.NewReplacer("ä", "a", "ö", "o", "ü", "u", "ß", "ss", "é", "e", "è", "e", "ê", "e", "ë", "e", "à", "a", "â", "a", "ç", "c",
	"î", "i", "ï", "i", "ô", "o", "ù", "u", "û", "u", "á", "a", "í", "i", "ó", "o", "ú", "u", "ñ", "n", "Ä", "A", "Ö", "O", "Ü", "U",
	"É", "E", "Á", "A", "Í", "I", "Ó", "O", "Ú", "U", "È", "E", "Ê", "E", "Ï", "I", "Ô", "O", "Œ", "Oe", "œ", "oe", "ã", "a", "õ", "o", "Ã", "A", "Õ", "O", "'", "", "-", "")

func fold(s string) string { return foldMap.Replace(s) }

// Slug returns an ASCII lower-case form of s usable in a mailbox or host name.
func Slug(s string) string {
	s = strings.ToLower(fold(s))
	var b strings.Builder
	for _, c := range s {
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' {
			b.WriteRune(c)
		} else if c == ' ' {
			b.WriteByte('.')
		}
	}
	return b.String()
}
