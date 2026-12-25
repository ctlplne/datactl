package documents

import (
	"strings"

	"github.com/ctlplne/datactl/lab/dataset/synth"
)

type namePair struct{ native, latin string }

func pairsOf(s string) []namePair {
	var out []namePair
	for _, f := range strings.Fields(s) {
		n, l, ok := strings.Cut(f, "/")
		if !ok {
			l = n
		}
		out = append(out, namePair{n, l})
	}
	return out
}

var extraNames = map[string][2][]namePair{
	"pl": {pairsOf("Piotr Agnieszka Tomasz Katarzyna Michał/Michal Magdalena Krzysztof Joanna Wojciech Ewa Łukasz/Lukasz Zofia Bartosz Iwona"),
		pairsOf("Orzechowski Sadowski Bielecki Gąsiorek/Gasiorek Nowicki Jaworski Kaczmarek Pawlak Sobczak Czerwiński/Czerwinski Mroczek Wrona Kłos/Klos Różański/Rozanski")},
	"sv": {pairsOf("Erik Linnea Oskar Elsa Gustav Maja Anders Sofia Lars Ingrid Viktor Astrid Henrik Åsa/Asa Börje/Borje"),
		pairsOf("Lindqvist Bergström/Bergstrom Hedlund Sjöberg/Sjoberg Ekström/Ekstrom Nyberg Holmgren Wikström/Wikstrom Axelsson Forsberg Eklöf/Eklof Strand Östlund/Ostlund")},
	"ar": {pairsOf("خالد/Khalid ليلى/Layla يوسف/Yusuf مريم/Maryam عمر/Omar نور/Nour حسن/Hassan سارة/Sara طارق/Tariq هدى/Huda ماجد/Majed ريم/Reem"),
		pairsOf("الحربي/Alharbi القحطاني/Alqahtani الشمري/Alshammari العتيبي/Alotaibi المنصوري/Almansouri الزهراني/Alzahrani البلوشي/Albalushi السويدي/Alsuwaidi الغامدي/Alghamdi الدوسري/Aldosari")},
}

// nameFor invents a person for the locale.
func nameFor(r *synth.Rand, l *Loc) synth.Name {
	if p, ok := extraNames[l.Base]; ok {
		g, f := synth.Pick(r, p[0]), synth.Pick(r, p[1])
		return synth.Name{Given: g.native, Family: f.native, Display: g.native + " " + f.native, Latin: g.latin + " " + f.latin}
	}
	n := synth.NameIn(r, l.Base)
	if l.Tag == "en-IN" {
		g, f, _ := strings.Cut(n.Latin, " ")
		return synth.Name{Given: g, Family: f, Display: n.Latin, Latin: n.Latin}
	}
	return n
}
