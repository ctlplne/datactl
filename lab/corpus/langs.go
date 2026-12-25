package corpus

import (
	"fmt"
	"strings"

	"github.com/ctlplne/datactl/lab/dataset/synth"
)

type langInfo struct {
	labels, misc, sem, neg map[string][]string
}

var extraLabels = map[string]string{
	"en": "site=warehouse coordinates|depot location\nchecksum=checksum|sha256",
	"de": "site=Lagerkoordinaten|Standort Depot\nchecksum=Prüfsumme|SHA-256",
	"fr": "site=coordonnées de l'entrepôt|position du dépôt\nchecksum=somme de contrôle|SHA-256",
	"es": "site=coordenadas del almacén|ubicación del depósito\nchecksum=suma de verificación|SHA-256",
	"it": "site=coordinate del magazzino|posizione del deposito\nchecksum=checksum|SHA-256",
	"pt": "site=coordenadas do armazém|localização do depósito\nchecksum=soma de verificação|SHA-256",
	"nl": "site=magazijncoördinaten|locatie depot\nchecksum=controlesom|SHA-256",
	"ja": "site=倉庫の座標|配送拠点の位置\nchecksum=チェックサム|SHA-256",
	"zh": "site=仓库坐标|仓库位置\nchecksum=校验和|SHA-256",
	"hi": "site=गोदाम निर्देशांक|डिपो स्थान\nchecksum=चेकसम|SHA-256",
}

var langs = func() map[string]*langInfo {
	out := map[string]*langInfo{}
	for code, src := range langSource {
		li := &langInfo{labels: map[string][]string{}, misc: map[string][]string{}, sem: map[string][]string{}, neg: map[string][]string{}}
		sections := map[string]map[string][]string{"labels": li.labels, "misc": li.misc, "sem": li.sem, "neg": li.neg}
		var cur map[string][]string
		for _, line := range strings.Split(src+"\n"+"[labels]\n"+extraLabels[code], "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			if strings.HasPrefix(line, "[") {
				cur = sections[strings.Trim(line, "[]")]
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if !ok || cur == nil {
				panic("corpus: bad language line: " + line)
			}
			cur[k] = strings.Split(v, "|")
		}
		out[code] = li
	}
	return out
}()

func (l *langInfo) pick(r *synth.Rand, section map[string][]string, key string) string {
	v, ok := section[key]
	if !ok {
		panic("corpus: missing language entry " + key)
	}
	return synth.Pick(r, v)
}

var months = map[string][]string{
	"en": {"January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"},
	"de": {"Januar", "Februar", "März", "April", "Mai", "Juni", "Juli", "August", "September", "Oktober", "November", "Dezember"},
	"fr": {"janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre", "novembre", "décembre"},
	"es": {"enero", "febrero", "marzo", "abril", "mayo", "junio", "julio", "agosto", "septiembre", "octubre", "noviembre", "diciembre"},
	"it": {"gennaio", "febbraio", "marzo", "aprile", "maggio", "giugno", "luglio", "agosto", "settembre", "ottobre", "novembre", "dicembre"},
	"pt": {"janeiro", "fevereiro", "março", "abril", "maio", "junho", "julho", "agosto", "setembro", "outubro", "novembro", "dezembro"},
	"nl": {"januari", "februari", "maart", "april", "mei", "juni", "juli", "augustus", "september", "oktober", "november", "december"},
	"hi": {"जनवरी", "फ़रवरी", "मार्च", "अप्रैल", "मई", "जून", "जुलाई", "अगस्त", "सितंबर", "अक्टूबर", "नवंबर", "दिसंबर"},
}

// dateIn writes a date the way the language's documents do, in one of several layouts.
func dateIn(r *synth.Rand, lang string, d synth.Date) string {
	switch lang {
	case "ja", "zh":
		return synth.Pick(r, []string{fmt.Sprintf("%d年%d月%d日", d.Y, d.M, d.D), fmt.Sprintf("%04d-%02d-%02d", d.Y, d.M, d.D), fmt.Sprintf("%04d/%02d/%02d", d.Y, d.M, d.D)})
	case "en":
		return synth.Pick(r, []string{fmt.Sprintf("%s %d, %d", months["en"][d.M-1], d.D, d.Y), fmt.Sprintf("%d %s %d", d.D, months["en"][d.M-1], d.Y), fmt.Sprintf("%04d-%02d-%02d", d.Y, d.M, d.D), fmt.Sprintf("%02d/%02d/%d", d.M, d.D, d.Y)})
	case "de":
		return synth.Pick(r, []string{fmt.Sprintf("%02d.%02d.%d", d.D, d.M, d.Y), fmt.Sprintf("%d. %s %d", d.D, months["de"][d.M-1], d.Y), fmt.Sprintf("%04d-%02d-%02d", d.Y, d.M, d.D)})
	case "es", "pt":
		return synth.Pick(r, []string{fmt.Sprintf("%02d/%02d/%d", d.D, d.M, d.Y), fmt.Sprintf("%d de %s de %d", d.D, months[lang][d.M-1], d.Y), fmt.Sprintf("%04d-%02d-%02d", d.Y, d.M, d.D)})
	case "nl":
		return synth.Pick(r, []string{fmt.Sprintf("%02d-%02d-%d", d.D, d.M, d.Y), fmt.Sprintf("%d %s %d", d.D, months["nl"][d.M-1], d.Y), fmt.Sprintf("%04d-%02d-%02d", d.Y, d.M, d.D)})
	}
	return synth.Pick(r, []string{fmt.Sprintf("%02d/%02d/%d", d.D, d.M, d.Y), fmt.Sprintf("%d %s %d", d.D, months[lang][d.M-1], d.Y), fmt.Sprintf("%04d-%02d-%02d", d.Y, d.M, d.D)})
}

// addressIn returns an invented street address in the style of the language.
func addressIn(r *synth.Rand, lang string) string {
	n := r.Range(1, 199)
	switch lang {
	case "de":
		return fmt.Sprintf("%s %d, %s %s", synth.Pick(r, []string{"Birkenweg", "Mühlgasse", "Am Lindenhof", "Wiesenstraße"}), n, r.Digits(5), synth.Pick(r, []string{"Wiesenau", "Eichfeld", "Rottenbach", "Lindenhain"}))
	case "fr":
		return fmt.Sprintf("%d %s, %s %s", n, synth.Pick(r, []string{"rue des Tilleuls", "avenue du Moulin", "impasse des Lilas", "chemin de la Source"}), r.Digits(5), synth.Pick(r, []string{"Valmont-sur-Aure", "Saint-Aubrac", "Beaurepaire-le-Haut", "Clairval"}))
	case "es":
		return fmt.Sprintf("Calle %s %d, %s %s", synth.Pick(r, []string{"de los Olmos", "del Molino", "de las Acacias", "Mayor"}), n, r.Digits(5), synth.Pick(r, []string{"Villarrubia del Norte", "Alcornoque", "San Millán de Arce", "Tormosa"}))
	case "it":
		return fmt.Sprintf("Via %s %d, %s %s", synth.Pick(r, []string{"dei Gelsi", "del Mulino", "delle Querce", "Maggiore"}), n, r.Digits(5), synth.Pick(r, []string{"Castelnuovo Alto", "Borgovalle", "San Rocco al Piano", "Montefalco Nuovo"}))
	case "pt":
		return fmt.Sprintf("Rua %s %d, %s-%s %s", synth.Pick(r, []string{"das Oliveiras", "do Moinho", "das Camélias", "Direita"}), n, r.Digits(4), r.Digits(3), synth.Pick(r, []string{"Vila Nova do Rio", "Soutelo Alto", "Ribeira Seca", "Montemor-a-Velha Nova"}))
	case "nl":
		return fmt.Sprintf("%s %d, %s %s %s", synth.Pick(r, []string{"Berkenlaan", "Molenstraat", "Lindehof", "Kerkpad"}), n, r.Digits(4), r.Chars(2, synth.Upper), synth.Pick(r, []string{"Zandvoorde", "Wijnegem-Noord", "Heiloo Oost", "Veldwijk"}))
	case "ja":
		return fmt.Sprintf("〒%s-%s 北斗県若葉市%s町%d丁目%d-%d", r.Digits(3), r.Digits(4), synth.Pick(r, []string{"緑", "桜", "松", "朝日"}), r.Range(1, 6), r.Range(1, 30), r.Range(1, 20))
	case "zh":
		return fmt.Sprintf("%s%s%s%d号", synth.Pick(r, []string{"青山省临江市", "云岭省安平市", "东海省清河市"}), synth.Pick(r, []string{"和平区", "新城区", "河西区"}), synth.Pick(r, []string{"和平路", "文化街", "解放大道"}), n)
	case "hi":
		return fmt.Sprintf("%d, %s, %s, पिन %s", n, synth.Pick(r, []string{"गुलमोहर मार्ग", "नेहरू पथ", "शांति विहार"}), synth.Pick(r, []string{"नीलगिरि नगर", "हरितपुर", "सूर्यनगर"}), r.Digits(6))
	}
	return fmt.Sprintf("%d %s, %s %s", n, synth.Pick(r, []string{"Fernhollow Lane", "Quarry Street", "Tamarack Drive", "Millrace Road"}), synth.Pick(r, []string{"Alder Falls", "Stonebridge", "Marrow Creek", "Eastmere"}), r.Digits(5))
}

// amountIn writes a money amount with the currency layout of the language.
func amountIn(r *synth.Rand, lang string) string {
	v := r.Range(28, 190) * 1000
	grp := func(n int, sep string) string {
		s := fmt.Sprint(n)
		if len(s) > 3 {
			return s[:len(s)-3] + sep + s[len(s)-3:]
		}
		return s
	}
	switch lang {
	case "de", "es", "it", "pt":
		return grp(v, ".") + " EUR"
	case "fr":
		return grp(v, " ") + " €"
	case "nl":
		return "€ " + grp(v, ".")
	case "ja":
		return fmt.Sprintf("%s円", grp(v*80, ","))
	case "zh":
		return fmt.Sprintf("%d万元", v/10000+r.Intn(3))
	case "hi":
		return "₹" + grp(v*6, ",")
	}
	return synth.Pick(r, []string{"$" + grp(v, ","), grp(v, ",") + " USD", "£" + grp(v, ",")})
}
