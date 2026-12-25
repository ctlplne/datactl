package documents

import (
	"fmt"
	"strings"

	"github.com/ctlplne/datactl/lab/dataset/synth"
)

// The practice split is a fourth set of documents, written by an author who
// read neither the detectors nor the prose of the other splits. It is meant to
// be read and tuned against: it shows detector authors wording they have not
// seen, and many more things that only look sensitive.
const prSplit = "practice"

var (
	prWide  = []string{"txt", "md", "html", "docx", "pdf", "odt", "rtf"}
	prOffi  = []string{"docx", "pdf", "odt", "rtf", "txt"}
	prNotes = []string{"txt", "md", "html", "docx"}
	prMails = []string{"eml", "mbox", "txt"}
	prSlide = []string{"pptx", "pdf", "docx"}
	prGrid  = []string{"csv", "tsv", "xlsx", "ods", "json", "ndjson", "xml", "yaml", "sql", "html"}
	prSheet = []string{"xlsx", "ods", "csv"}
	prDump  = []string{"csv", "json", "ndjson", "sql", "tsv", "xml"}
)

// prLangs turns a short list such as "en-GB de" into language tags.
func prLangs(s string) []string { return strings.Fields(s) }

// prExpand resolves the two constructs that make files of one type differ:
// a block between a line "«3-8" and a line "»" is written that many times,
// each time with new values, and ‹a|b|c› is replaced by one of its parts.
func prExpand(g *G, frame string) string {
	lines := strings.Split(frame, "\n")
	var out []string
	for i := 0; i < len(lines); i++ {
		bounds, ok := strings.CutPrefix(lines[i], "«")
		if !ok {
			out = append(out, lines[i])
			continue
		}
		var lo, hi int
		if _, err := fmt.Sscanf(bounds, "%d-%d", &lo, &hi); err != nil {
			panic("documents: repeat block needs bounds: " + lines[i])
		}
		end := i + 1
		for end < len(lines) && lines[end] != "»" {
			end++
		}
		body := strings.Join(lines[i+1:end], "\n")
		for n, count := 0, g.R.Range(lo, hi); n < count; n++ {
			out = append(out, prChoose(g, prSuffix(body, fmt.Sprintf("r%d", n))))
		}
		i = end
	}
	return prChoose(g, strings.Join(out, "\n"))
}

// prSuffix renames the persons and values of a repeated block, so that each
// repetition has its own.
func prSuffix(body, suffix string) string {
	parts := strings.Split(body, "§")
	for i := 1; i < len(parts); i += 2 {
		t := parts[i]
		if t == "" || t[0] == '!' || t[0] == '~' {
			continue
		}
		name, n, _ := strings.Cut(t, "#")
		if n == "" {
			n = "1"
		}
		parts[i] = name + "#" + n + suffix
	}
	return strings.Join(parts, "§")
}

func prChoose(g *G, s string) string {
	var sb strings.Builder
	for {
		i := strings.Index(s, "‹")
		if i < 0 {
			sb.WriteString(s)
			return sb.String()
		}
		j := strings.Index(s[i:], "›")
		if j < 0 {
			panic(fmt.Sprintf("documents: unbalanced choice in %.60q", s))
		}
		sb.WriteString(s[:i])
		sb.WriteString(synth.Pick(g.R, strings.Split(s[i+len("‹"):i+j], "|")))
		s = s[i+j+len("›"):]
	}
}

// prDoc registers a document written in the small markup of G.Doc. Each
// language has one or more frames. A file of type eml or mbox gets two
// invented correspondents, so types that must stay clean do not list them.
func prDoc(id, dept, tier string, n int, formats []string, frames map[string][]string) {
	var langs []string
	for _, t := range Tags {
		if len(frames[t]) > 0 {
			langs = append(langs, t)
		}
	}
	s := &Spec{ID: "pr_" + id, Dept: dept, Slug: strings.ReplaceAll(id, "_", "-"), Split: prSplit, N: n, Langs: langs, Formats: formats, Prose: true, Tier: tierOf(tier)}
	s.Gen = func(g *G) []byte {
		fs := frames[g.Lang]
		return prRender(g, g.Doc(prExpand(g, fs[g.I%len(fs)])))
	}
	reg(s)
}

// prRender also writes a document as a worksheet, the way a form or a roster
// is often kept: headings and paragraphs become single cells.
func prRender(g *G, d *Doc) []byte {
	if g.Fmt != "xlsx" && g.Fmt != "ods" && g.Fmt != "csv" {
		return g.Render(d)
	}
	var rows [][]string
	for _, b := range d.Blocks {
		if b.K == "table" {
			rows = append(rows, b.Rows...)
			continue
		}
		rows = append(rows, []string{b.T})
	}
	switch g.Fmt {
	case "xlsx":
		return renderXLSX([]Sheet{{Name: "Sheet1", Rows: rows}}, g.R.Chance(1, 2))
	case "ods":
		return renderODS([]Sheet{{Name: "Sheet1", Rows: rows}})
	}
	return g.Text(renderDelimited(&Table{Cols: rows[0], Rows: rows[1:]}, g.delim(), false, true, "\n"))
}

// prOne is prDoc for a type written in one language.
func prOne(id, dept, tier, lang string, n int, formats []string, frames ...string) {
	prDoc(id, dept, tier, n, formats, map[string][]string{lang: frames})
}

// prPlain registers a text file that is written as the frame says: logs,
// configuration, code, exports of chat tools. No typing errors are added.
func prPlain(id, dept, tier, ext string, n int, langs string, frames ...string) {
	s := &Spec{ID: "pr_" + id, Dept: dept, Slug: strings.ReplaceAll(id, "_", "-"), Split: prSplit, N: n, Langs: prLangs(langs), Formats: []string{ext}, Tier: tierOf(tier)}
	s.Gen = func(g *G) []byte {
		g.typos = false
		g.region = "body"
		return g.Text(g.S(prExpand(g, frames[g.I%len(frames)])) + "\n")
	}
	reg(s)
}

// prScan registers the text that optical character recognition produced from
// a scanned page. The errors are made in the printed wording only: values are
// left intact, because a label must hold exactly.
func prScan(id, dept, tier, lang string, n int, frames ...string) {
	s := &Spec{ID: "pr_" + id, Dept: dept, Slug: strings.ReplaceAll(id, "_", "-"), Split: prSplit, N: n, Langs: []string{lang}, Formats: []string{"txt"}, Prose: true, Tier: tierOf(tier)}
	s.Gen = func(g *G) []byte {
		g.typos = false
		g.region = "body"
		g.Note("text as recognised from a scan, with recognition errors in the printed wording")
		parts := strings.Split(prExpand(g, frames[g.I%len(frames)]), "§")
		for i := 0; i < len(parts); i += 2 {
			parts[i] = prMisread(g, parts[i])
		}
		return g.Text(g.S(strings.Join(parts, "§")) + "\n")
	}
	reg(s)
}

var prConfusions = [][2]string{{"rn", "m"}, {"m", "rn"}, {"l", "1"}, {"O", "0"}, {"e", "c"}, {"i", "í"}, {"  ", " "}, {" ", "  "}, {"ll", "il"}, {".", " ."}}

func prMisread(g *G, s string) string {
	// Passage brackets name a class; damaging them would break the label.
	if strings.ContainsAny(s, "⟦⟧|") {
		return s
	}
	for k := g.R.Intn(4); k > 0; k-- {
		c := synth.Pick(g.R, prConfusions)
		if i := strings.Index(s, c[0]); i >= 0 && len(s) > 6 {
			s = s[:i] + c[1] + s[i+len(c[0]):]
		}
	}
	return s
}

// prMail registers a message between role mailboxes, for notices that must
// not carry a person's name.
func prMail(id, dept string, n int, lang, subject string, bodies ...string) {
	s := &Spec{ID: "pr_" + id, Dept: dept, Slug: strings.ReplaceAll(id, "_", "-"), Split: prSplit, N: n, Langs: []string{lang}, Formats: []string{"eml"}, Prose: true, Tier: tierOf("internal")}
	s.Gen = func(g *G) []byte {
		g.region = "header"
		from, to := g.S("§rolemail#1§"), "all@"+g.Domain
		g.region = "body"
		body := g.S(prExpand(g, bodies[g.I%len(bodies)]))
		return renderEML(g, Mail{From: from, To: to, Subject: subject, Days: g.R.Intn(300), Body: body})
	}
	reg(s)
}

// prTab describes a grid. Cols use the column language of the dev tables.
// Bare says that every sensitive column can be recognised from its values
// alone, so the header may be missing or meaningless.
type prTab struct {
	ID, Dept, Tier, Lang string
	N                    int
	Formats              []string
	Cols                 []string
	Rows                 [2]int
	Pre, Post            []string
	Bare                 bool
}

func prGridSpec(t prTab) {
	cols := parseCols(t.Cols)
	if t.Rows == [2]int{} {
		t.Rows = [2]int{8, 30}
	}
	if t.N == 0 {
		t.N = 9
	}
	s := &Spec{ID: "pr_" + t.ID, Dept: t.Dept, Slug: strings.ReplaceAll(t.ID, "_", "-"), Split: prSplit, N: t.N, Langs: prLangs(t.Lang), Formats: t.Formats, Tier: tierOf(t.Tier)}
	s.Gen = func(g *G) []byte {
		g.typos = false
		tb := &Table{Name: t.ID}
		for _, c := range cols {
			tb.Cols = append(tb.Cols, c.head)
		}
		bare := t.Bare && g.I%3 == 1
		if bare {
			g.Note("column names carry no meaning")
			for i := range tb.Cols {
				tb.Cols[i] = fmt.Sprintf("%s%d", synth.Pick(g.R, []string{"c", "field", "spalte", "F"}), i+1)
			}
		}
		for _, p := range t.Pre {
			g.region = "body"
			tb.Preamble = append(tb.Preamble, g.S(prChoose(g, p)))
		}
		for r, n := 0, g.R.Range(t.Rows[0], t.Rows[1]); r < n; r++ {
			clear(g.slots)
			g.idents = map[string]synth.Name{}
			row := make([]string, len(cols))
			for i, c := range cols {
				g.region = "column:" + tb.Cols[i]
				row[i] = g.cell(c, r)
			}
			tb.Rows = append(tb.Rows, row)
		}
		for _, p := range t.Post {
			g.region = "body"
			tb.Trailer = append(tb.Trailer, g.S(prChoose(g, p)))
		}
		if g.Fmt == "csv" || g.Fmt == "tsv" {
			header := !bare || g.R.Chance(1, 2)
			if !header {
				g.Note("no header line")
			}
			return g.Text(renderDelimited(tb, g.delim(), g.R.Chance(1, 4), header, "\n"))
		}
		return g.RenderTable(tb)
	}
	reg(s)
}

// prBundle registers an archive of several small files, the way an export or
// a handover is sent around. Parts are name and frame pairs.
func prBundle(id, dept, tier, lang string, n int, parts ...[2]string) {
	s := &Spec{ID: "pr_" + id, Dept: dept, Slug: strings.ReplaceAll(id, "_", "-"), Split: prSplit, N: n, Langs: []string{lang}, Formats: []string{"zip"}, Prose: true, Tier: tierOf(tier)}
	s.Gen = func(g *G) []byte {
		g.typos = false
		files := map[string][]byte{}
		var order []string
		for _, p := range parts {
			g.region = "part:" + p[0]
			files[p[0]] = []byte(g.S(prExpand(g, p[1])) + "\n")
			order = append(order, p[0])
		}
		return zipOf(files, order)
	}
	reg(s)
}

func init() {
	// The quoted reply and the covering note of messages with attachments.
	note := func(quote, cover string) pack { return pack{quote: quote, note: cover} }
	registerPacks(prSplit, map[string]pack{
		"en-GB": note("> Thanks, that works for me. Can you send the signed copy over when you get a minute?", "Attached as discussed. Shout if the file will not open."),
		"en-US": note("> Got it. I will circle back once the team has had a look.", "Sending this over as an attachment so the layout survives."),
		"en-IN": note("> Noted. Kindly do the needful and revert by tomorrow.", "PFA the document for your perusal."),
		"de":    note("> Alles klar, ich melde mich, sobald ich drübergeschaut habe.", "Die Unterlage hängt an, bitte kurz bestätigen, dass sie lesbar ist."),
		"fr":    note("> Bien reçu, je regarde cela dans la journée.", "Vous trouverez le document en pièce jointe."),
		"es":    note("> Recibido, lo reviso esta tarde.", "Te paso el documento adjunto."),
		"it":    note("> Ricevuto, ci guardo nel pomeriggio.", "Invio il documento in allegato."),
		"nl":    note("> Top, ik kijk er vanmiddag naar.", "Zie het document in de bijlage."),
		"pl":    note("> Dzięki, zajrzę do tego po południu.", "Przesyłam dokument w załączniku."),
		"sv":    note("> Tack, jag tittar på det i eftermiddag.", "Dokumentet ligger bifogat."),
		"pt":    note("> Certo, vejo isso ainda hoje.", "Segue o documento em anexo."),
		"ja":    note("> 承知しました。確認して折り返します。", "資料を添付いたします。"),
		"zh":    note("> 好的，我下午看一下。", "文件见附件。"),
		"hi":    note("> ठीक है, मैं आज देख लूँगा।", "दस्तावेज़ संलग्न है।"),
		"ar":    note("> وصلني، سأطلع عليه اليوم.", "المستند مرفق."),
	})
}

// The kinds below are the values this split needs beyond the shared ones.
// Their names start with pr_ so that no other split can redefine them.
func init() {
	val("pr_age", "personal.age", func(g *G, _ string) string { return fmt.Sprint(g.R.Range(17, 93)) })
	val("pr_geo", "personal.geolocation", func(g *G, _ string) string {
		return fmt.Sprintf("%d.%06d,%d.%06d", g.R.Range(36, 61), g.R.Intn(1000000), g.R.Range(1, 23), g.R.Intn(1000000))
	})
	val("pr_ip6", "personal.ip_address", func(g *G, _ string) string { return synth.IPv6Doc(g.R) })
	val("pr_adid", "personal.device_id", func(g *G, _ string) string { return strings.ToUpper(synth.UUID(g.R)) })
	val("pr_voice", "personal.biometric", func(g *G, _ string) string {
		return synth.Pick(g.R, []string{"vp_", "faceid:", "FMR-", "iris-"}) + g.R.Chars(40, synth.Base62)
	})
	val("pr_handle", "personal.username", func(g *G, n string) string {
		p := g.ident(n)
		given, family, _ := strings.Cut(p.Latin, " ")
		return synth.Slug(given) + synth.Pick(g.R, []string{".", "_", "-"}) + synth.Slug(family[:min(len(family), 3)]) + g.R.Digits(1)
	})
	val("pr_empno", "employment.employee_id", func(g *G, _ string) string { return fmt.Sprint(g.R.Range(1, 9)) + g.R.Digits(5) })
	val("pr_sas", "credential.azure_secret", func(g *G, _ string) string { return synth.AzureSAS(g.R) })
	val("pr_stripe_r", "credential.stripe_key", func(g *G, _ string) string { return "rk" + "_live_" + g.R.Chars(32, synth.Base62) })
	val("pr_md5pw", "credential.password", func(g *G, _ string) string {
		return "$6$" + g.R.Chars(8, synth.Base62) + "$" + g.R.Chars(86, synth.Base62)
	})
	val("pr_track1", "payment.track_data", func(g *G, n string) string {
		p := g.ident("card" + n)
		given, family, _ := strings.Cut(p.Latin, " ")
		return "%B" + synth.PAN(g.R, "mastercard") + "^" + strings.ToUpper(synth.Slug(family)+"/"+synth.Slug(given)) + "^" + fmt.Sprintf("%02d%02d", g.R.Range(26, 31), g.R.Range(1, 12)) + "201" + g.R.Digits(10) + "?"
	})
	val("pr_exp", "payment.expiry", func(g *G, _ string) string {
		return fmt.Sprintf("%02d/%d", g.R.Range(1, 12), g.R.Range(2026, 2031))
	})
	val("pr_dlic", "personal.gov_id.us_drivers_license", func(g *G, _ string) string {
		return synth.Pick(g.R, []string{g.R.Chars(1, synth.Upper) + "-" + g.R.Digits(3) + "-" + g.R.Digits(3) + "-" + g.R.Digits(3), g.R.Digits(9), g.R.Chars(2, synth.Upper) + g.R.Digits(6)})
	})

	// Writes nothing: whether the authors of a cited work are personal data
	// that a scan should report is a question reasonable people answer
	// differently, so their names are neither expected nor forbidden.
	plain("pr_authors", func(g *G, _ string) string {
		g.Note("names of authors in the reference list are not asserted either way")
		return ""
	})

	look("pr_order", "payment.pan", "sales order number of card length that passes the Luhn check but has no issuer prefix", func(g *G, _ string) string {
		return luhnNumber(g.R, synth.Pick(g.R, []string{"10", "12", "70", "98"}), g.R.Range(13, 16))
	})
	look("pr_consign", "payment.pan", "consignment number in an issuer range that fails the Luhn check", func(g *G, _ string) string {
		return synth.FailLuhnFrom(g.R, synth.Pick(g.R, []string{"4", "51", "37"}), 16)
	})
	look("pr_imeistock", "payment.pan", "IMEI of a handset in stock: fifteen digits with a Luhn digit", func(g *G, _ string) string { return synth.IMEI(g.R) })
	look("pr_serial", "personal.gov_id.passport", "serial number of a piece of equipment", func(g *G, _ string) string {
		return g.R.Chars(2, synth.Upper) + g.R.Digits(7)
	})
	look("pr_partno", "personal.gov_id.us_ssn", "part number in the shape of three, two and four digits", func(g *G, _ string) string {
		return fmt.Sprintf("9%02d-%02d-%04d", g.R.Intn(100), g.R.Intn(100), g.R.Intn(10000))
	})
	look("pr_batch", "personal.gov_id.nl_bsn", "production batch number that happens to pass the eleven test", func(g *G, _ string) string { return synth.BSN(g.R) })
	look("pr_meter", "personal.gov_id.uk_nhs", "meter point reference that happens to pass the modulus eleven check", func(g *G, _ string) string { return synth.NHS(g.R) })
	look("pr_asset", "personal.gov_id.pl_pesel", "asset register number that happens to look like a national number", func(g *G, _ string) string { return synth.PESEL(g.R) })
	look("pr_gtin", "payment.pan", "article number (GTIN-13) from a product list", func(g *G, _ string) string { return ean13(g.R, "40") })
	look("pr_docnum", "personal.phone", "document reference made of digit groups", func(g *G, _ string) string {
		return g.R.Digits(4) + "-" + g.R.Digits(3) + "-" + g.R.Digits(4)
	})
	look("pr_hash", "credential.generic_secret", "checksum of a published file", func(g *G, _ string) string { return g.R.Chars(64, synth.Hex) })
	look("pr_digest", "credential.generic_secret", "container image digest", func(g *G, _ string) string { return "sha256:" + g.R.Chars(64, synth.Hex) })
	look("pr_reqid", "credential.generic_secret", "request identifier in a log", func(g *G, _ string) string { return synth.UUID(g.R) })
	look("pr_coord", "personal.geolocation", "published position of a site, not of a person", func(g *G, _ string) string {
		return fmt.Sprintf("%d.%04d, %d.%04d", g.R.Range(36, 61), g.R.Intn(10000), g.R.Range(1, 23), g.R.Intn(10000))
	})
	look("pr_shopaddr", "personal.address", "address of a shop or branch, printed for customers", func(g *G, _ string) string { return g.L.addr(g) })
	look("pr_hotline", "personal.phone", "service line of a company", func(g *G, _ string) string { return g.phone() })
	look("pr_rolebox", "personal.email", "shared mailbox of a team, not a person", func(g *G, _ string) string {
		return synth.Pick(g.R, []string{"orders", "returns", "facilities", "accounts.payable", "noreply", "helpdesk", "reception", "ops-alerts"}) + "@" + g.Domain
	})
	look("pr_firm", "personal.name", "company named after surnames", func(g *G, _ string) string {
		return synth.Pick(g.R, []string{"Whitcombe & Daughters", "Harker Brothers Haulage", "J. R. Ellery Ltd", "Marten-Voss Elektrotechnik", "Dubreuil Frères", "Peralta e Hijos", "Sorensen Marine Supply", "Bartholomew Keane LLP"})
	})
	look("pr_ship", "personal.name", "name of a vessel", func(g *G, _ string) string {
		return synth.Pick(g.R, []string{"MV Eleanor Vance", "MS Clara Juliane", "MV Saint Brendan", "MT Augusta Rowe", "MS Friedrich Ahrens", "MV Lady Ottoline"})
	})
	look("pr_street", "personal.name", "street or building named after a person", func(g *G, _ string) string {
		return synth.Pick(g.R, []string{"Robert Stephenson Way", "Emmeline Pankhurst House", "Avenue Victor Hugo", "Konrad-Adenauer-Allee", "Nelson Mandela Building", "Rosa Parks Wing"})
	})
	look("pr_drug", "personal.name", "brand or generic name of a medicine or material", func(g *G, _ string) string {
		return synth.Pick(g.R, []string{"Amoxicillin Sandoz", "Ventolin Evohaler", "Ibuprofen Ratiopharm", "Marlin Blue 40", "Stella Forte", "Victoria Plum base oil"})
	})
	look("pr_team", "personal.name", "name of a team or project that reads like a person", func(g *G, _ string) string {
		return synth.Pick(g.R, []string{"Project Amber Rose", "Team Kingfisher", "Ashton Rovers", "Operation Silver Birch", "Harrow Harriers", "Projekt Morgenstern"})
	})
	look("pr_historic", "personal.name", "historic or fictional person named as a subject, a room or an example", func(g *G, _ string) string {
		return synth.Pick(g.R, []string{"Florence Nightingale", "Isaac Newton", "Ada Lovelace", "Marie Curie", "Sherlock Holmes", "Elizabeth Bennet", "Alan Turing", "Jules Verne"})
	})
	look("pr_placename", "personal.name", "place whose name is also a surname", func(g *G, _ string) string {
		return synth.Pick(g.R, []string{"Washington", "Kingston", "Bradford", "Hamilton", "Churchill", "Lincoln", "Preston", "Sydney"})
	})
	look("pr_testpan", "payment.pan", "published test card number quoted in documentation", func(g *G, _ string) string {
		return grp(synth.Pick(g.R, synth.TestPANs), 4, 4, 4, 4)
	})
	look("pr_docip", "personal.ip_address", "address from a documentation block used as an example", func(g *G, _ string) string {
		return fmt.Sprintf("192.0.2.%d", g.R.Range(1, 254))
	})
	look("pr_charityiban", "financial.iban", "account an organisation publishes so that anyone can pay into it", func(g *G, _ string) string {
		return grp(synth.IBAN(g.R, synth.Pick(g.R, []string{"DE", "GB", "NL", "FR"})), 4, 4, 4, 4, 4, 4, 4)
	})
	look("pr_masked", "payment.pan", "card number with all but the last four digits masked", func(g *G, _ string) string {
		return synth.Pick(g.R, []string{"**** **** **** ", "XXXX-XXXX-XXXX-", "•••• "}) + g.R.Digits(4)
	})
	look("pr_ticketno", "health.mrn", "ticket or case number of seven or eight digits", func(g *G, _ string) string { return g.R.Digits(g.R.Range(7, 8)) })
	look("pr_listprice", "employment.compensation", "price of goods or services, not anyone's pay", func(g *G, _ string) string { return g.Money(20000, 160000) })
}
