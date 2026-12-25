package corpus

import (
	"fmt"
	"strings"

	"github.com/ctlplne/datactl/lab/dataset/synth"
)

// Span marks a labelled value. Offsets are byte offsets into the UTF-8 text,
// start inclusive and end exclusive.
type Span struct {
	Start int    `json:"start"`
	End   int    `json:"end"`
	Class string `json:"class"`
}

// Record is one line of the corpus.
type Record struct {
	ID           string   `json:"id"`
	Family       string   `json:"family"`
	Organisation string   `json:"organisation"`
	Language     string   `json:"language"`
	Format       string   `json:"format"`
	Text         string   `json:"text"`
	Field        string   `json:"field,omitempty"`
	Spans        []Span   `json:"spans"`
	NegativesFor []string `json:"negatives_for"`
	// Implied lists classes that follow from the labelled values together and
	// that a scan of the whole document can see, but a single piece of text
	// cannot when the evidence is in a column header: a name beside a bare
	// national number is an identifying combination only because the header says
	// what the number is.
	Implied     []string `json:"implied,omitempty"`
	Environment string   `json:"environment"`
}

type org struct{ name, domain string }

var (
	orgStems = []string{"Kestrel", "Nordvik", "Pellar", "Tamsin", "Oakhurst", "Brannock", "Vireo", "Calder"}
	orgTails = []string{"Forge", "Logistics", "Systems", "Provisions", "Labs", "Textiles", "Foods", "Partners"}
)

func orgList() []*org {
	var out []*org
	for _, s := range orgStems {
		for _, t := range orgTails {
			out = append(out, &org{s + " " + t, strings.ToLower(s) + "-" + strings.ToLower(t) + ".example"})
		}
	}
	return out
}

// Families lists the document families.
var Families = []string{"support_chat", "email", "hr_letter", "invoice", "log_file", "config_file", "csv_rows", "json_records", "contract", "wiki_page"}

type tb struct {
	sb    strings.Builder
	spans []Span
}

func (b *tb) w(s string) { b.sb.WriteString(s) }

// sp writes v and, for a labelled class, records its span.
func (b *tb) sp(class, v string) {
	start := b.sb.Len()
	b.sb.WriteString(v)
	if class != "" {
		b.spans = append(b.spans, Span{start, b.sb.Len(), class})
	}
}

// item writes the item's value, its span, and the spans of values inside it.
func (b *tb) item(it item) {
	start := b.sb.Len()
	b.sp(it.class, it.value)
	if it.class == "" {
		return
	}
	for _, in := range it.inner {
		b.spans = append(b.spans, Span{start + in.Start, start + in.End, in.Class})
	}
}

// item is one value to place in a document. An empty class is a negative.
type item struct {
	class    string
	value    string
	key      string
	native   []string
	field    string
	multi    bool
	semantic bool
	bare     bool
	inner    []Span // labelled values inside the value, relative to its start
}

func itemFor(c *gctx, s *spec) item {
	c.label, c.field, c.inner = "", "", nil
	v := s.val(c)
	it := item{class: s.id, value: v, key: s.key, native: s.native, multi: s.multi || strings.Contains(v, "\n"), semantic: s.semantic, bare: s.bare}
	if c.label != "" {
		it.key = c.label
	}
	it.field = c.field
	it.inner = c.inner
	if it.field == "" && len(s.fields) > 0 {
		it.field = synth.Pick(c.r, s.fields)
	}
	if it.field == "" {
		it.field = "value"
	}
	return it
}

type fam struct {
	r      *synth.Rand
	lang   string
	li     *langInfo
	org    *org
	people bool
	test   bool
}

func (f *fam) misc(key string) string { return f.li.pick(f.r, f.li.misc, key) }

func (f *fam) labelFor(it item) string {
	pool := f.li.labels[it.key]
	if len(pool) == 0 && len(it.native) == 0 {
		return it.field
	}
	if len(it.native) > 0 && (len(pool) == 0 || f.r.Chance(1, 2)) {
		return synth.Pick(f.r, it.native)
	}
	return synth.Pick(f.r, pool)
}

// prose places the item inside a sentence of the language.
func (f *fam) prose(b *tb, it item) {
	switch {
	case it.semantic:
		b.item(it)
	case it.multi:
		b.w(f.labelFor(it) + ":\n")
		b.item(it)
	case it.bare && f.r.Chance(1, 4):
		b.item(it)
	default:
		frame := f.misc("frame")
		i := strings.Index(frame, "{v}")
		label := f.labelFor(it)
		b.w(strings.ReplaceAll(frame[:i], "{l}", label))
		b.item(it)
		b.w(strings.ReplaceAll(frame[i+3:], "{l}", label))
	}
}

func (f *fam) personLine() (string, string) {
	n := synth.NameIn(f.r, f.lang)
	return n.Display, synth.Email(f.r, n, f.org.domain)
}

func fixedTime(r *synth.Rand) string {
	return fmt.Sprintf("2025-%02d-%02dT%02d:%02d:%02dZ", r.Range(1, 9), r.Range(1, 28), r.Intn(24), r.Intn(60), r.Intn(60))
}

func orderRef(r *synth.Rand) string { return fmt.Sprintf("ORD-2025-%06d", r.Range(100000, 999999)) }

type result struct {
	format, field, lang string
	b                   *tb
}

func (f *fam) chat(it item) result {
	b := &tb{}
	if f.people {
		n, e := f.personLine()
		b.w("Chat with ")
		b.sp("personal.name", n)
		b.w(" <")
		b.sp("personal.email", e)
		b.w(">\n")
	}
	ts := func() string { return fmt.Sprintf("[%02d:%02d] ", f.r.Intn(24), f.r.Intn(60)) }
	b.w(ts() + f.misc("cust") + ": " + f.misc("greet") + "\n")
	b.w(ts() + f.misc("agent") + ": " + f.misc("filler") + "\n")
	b.w(ts() + f.misc("cust") + ": ")
	f.prose(b, it)
	b.w("\n" + ts() + f.misc("agent") + ": " + f.misc("filler") + "\n")
	b.w(ts() + f.misc("cust") + ": " + f.misc("close") + "\n")
	return result{"chat", "", f.lang, b}
}

func (f *fam) email(it item) result {
	b := &tb{}
	n, e := f.personLine()
	b.w("From: ")
	if f.people {
		b.sp("personal.name", n)
		b.w(" <")
		b.sp("personal.email", e)
		b.w(">\n")
	} else {
		b.w("Notifications Service\n")
	}
	b.w("To: Support Desk\nSubject: Re: " + orderRef(f.r) + "\nDate: Tue, 04 Mar 2025 09:14:00 +0000\n\n")
	b.w(f.misc("greet") + "\n\n")
	f.prose(b, it)
	b.w("\n" + f.misc("filler") + "\n\n" + f.misc("close") + "\n")
	if f.people {
		b.sp("personal.name", n)
		b.w("\n")
	}
	return result{"eml", "", f.lang, b}
}

func (f *fam) hrLetter(it item) result {
	b := &tb{}
	b.w(f.org.name + "\n" + fmt.Sprintf("2025-%02d-%02d", f.r.Range(1, 9), f.r.Range(1, 28)) + "\n\n")
	dear := f.misc("dear")
	if i := strings.Index(dear, "{n}"); i >= 0 && f.people {
		b.w(dear[:i])
		b.sp("personal.name", synth.NameIn(f.r, f.lang).Display)
		b.w(dear[i+3:])
	} else {
		b.w(f.misc("greet"))
	}
	b.w("\n\n" + f.misc("filler") + " ")
	f.prose(b, it)
	b.w("\n\n" + f.misc("filler") + "\n\n" + f.misc("close") + "\nHR\n")
	return result{"txt", "", f.lang, b}
}

func (f *fam) invoice(it item) result {
	b := &tb{}
	b.w(fmt.Sprintf("INVOICE INV-2025-%05d\nIssued by %s\nDate: 2025-%02d-%02d\n", f.r.Range(1, 99999), f.org.name, f.r.Range(1, 9), f.r.Range(1, 28)))
	if f.people {
		b.w("Bill to: ")
		b.sp("personal.name", synth.NameIn(f.r, f.lang).Display)
		b.w("\n")
	}
	b.w("\nItem                     Qty    Amount\n")
	total := 0
	for i := 0; i < 3; i++ {
		q, a := f.r.Range(1, 5), f.r.Range(10, 400)
		total += q * a
		b.w(fmt.Sprintf("Part %s-%s %*d %9d.00\n", f.r.Chars(2, synth.Upper), f.r.Digits(4), 8, q, a))
	}
	b.w(fmt.Sprintf("Total                          %d.00 EUR\n\n", total))
	f.prose(b, it)
	b.w("\n")
	return result{"txt", "", f.lang, b}
}

func (f *fam) logFile(it item) result {
	b := &tb{}
	if f.test {
		b.w(fixedTime(f.r) + " INFO  boot env=staging build=" + fmt.Sprintf("%d.%d.%d.%d", f.r.Range(1, 9), f.r.Range(0, 30), f.r.Range(0, 20), f.r.Range(1, 99)) + "\n")
	}
	for i := 0; i < 2; i++ {
		b.w(fixedTime(f.r) + " INFO  gateway request_id=" + synth.UUID(f.r) + " path=/v1/orders status=200 dur=" + fmt.Sprint(f.r.Range(3, 400)) + "ms\n")
	}
	b.w(fixedTime(f.r) + " WARN  profile-svc ")
	if it.semantic || it.multi || strings.ContainsAny(it.value, " ") {
		b.w("msg=\"")
		b.item(it)
		b.w("\"")
	} else {
		b.w(strings.ToLower(it.field) + "=")
		b.item(it)
	}
	b.w("\n" + fixedTime(f.r) + " INFO  scheduler job=nightly-sync items=" + fmt.Sprint(f.r.Range(10, 5000)) + " ok=true\n")
	return result{"log", it.field, f.lang, b}
}

func (f *fam) config(it item) result {
	b := &tb{}
	style := f.r.Intn(3)
	if it.multi && style != 1 {
		style = 1
	}
	envName := "production"
	if f.test {
		envName = synth.Pick(f.r, []string{"staging", "sandbox", "test"})
	}
	port := fmt.Sprint(f.r.Range(3000, 9000))
	switch style {
	case 0:
		b.w("# " + f.org.name + " service settings\nENVIRONMENT=" + envName + "\nLOG_LEVEL=info\nPORT=" + port + "\n" + strings.ToUpper(it.field) + "=")
		b.item(it)
		b.w("\nBUILD_ID=" + fmt.Sprintf("%d.%d.%d", f.r.Range(1, 9), f.r.Range(0, 30), f.r.Range(0, 99)) + "\n")
	case 1:
		b.w("service:\n  environment: " + envName + "\n  port: " + port + "\n")
		if it.multi {
			b.w("  " + strings.ToLower(it.field) + ": |\n")
			lines := strings.Split(it.value, "\n")
			for i, l := range lines {
				b.w("    ")
				if i == 0 {
					start := b.sb.Len()
					b.w(l)
					b.spans = append(b.spans, Span{start, start, it.class})
				} else {
					b.w(l)
				}
				if i < len(lines)-1 {
					b.w("\n")
				}
			}
			b.spans[len(b.spans)-1].End = b.sb.Len()
			b.w("\n")
		} else {
			b.w("  " + strings.ToLower(it.field) + ": ")
			b.item(it)
			b.w("\n")
		}
		b.w("  retries: 3\n")
	default:
		b.w("[service]\nenvironment = " + envName + "\nport = " + port + "\n" + strings.ToLower(it.field) + " = ")
		b.item(it)
		b.w("\ntimeout = 30\n")
	}
	format := []string{"env", "yaml", "ini"}[style]
	return result{format, it.field, f.lang, b}
}

func csvItem(b *tb, it item) {
	if strings.ContainsAny(it.value, ",\"\n") {
		b.w("\"")
		b.item(it)
		b.w("\"")
		return
	}
	b.item(it)
}

func (f *fam) csvRows(it item) result {
	b := &tb{}
	hdr := "order_id,customer," + strings.ToLower(it.field) + ",status"
	if f.test {
		hdr += ",env"
	}
	b.w(hdr + "\n")
	target := f.r.Intn(3)
	for i := 0; i < 3; i++ {
		b.w(orderRef(f.r) + ",")
		if f.people {
			csvItem(b, item{class: "personal.name", value: synth.NameIn(f.r, f.lang).Display})
		} else {
			b.w("customer-" + f.r.Digits(4))
		}
		b.w(",")
		if i == target {
			csvItem(b, it)
		}
		b.w("," + synth.Pick(f.r, []string{"shipped", "pending", "returned"}))
		if f.test {
			b.w(",staging")
		}
		b.w("\n")
	}
	return result{"csv", strings.ToLower(it.field), f.lang, b}
}

func (f *fam) jsonRecords(it item) result {
	b := &tb{}
	field := strings.ToLower(it.field)
	b.w("{\n  \"order_id\": \"" + orderRef(f.r) + "\",\n")
	if f.people {
		b.w("  \"customer\": \"")
		b.sp("personal.name", synth.NameIn(f.r, f.lang).Display)
		b.w("\",\n")
	}
	b.w("  \"" + field + "\": \"")
	b.item(it)
	b.w("\",\n")
	if f.test {
		b.w("  \"env\": \"sandbox\",\n")
	}
	b.w("  \"status\": \"" + synth.Pick(f.r, []string{"shipped", "pending", "returned"}) + "\"\n}\n")
	return result{"json", field, f.lang, b}
}

func (f *fam) contract(it item) result {
	b := &tb{}
	b.w("SERVICES AGREEMENT\n\n1. ")
	li := f.li
	para := fill(&gctx{r: f.r, lang: f.lang, org: f.org}, li.pick(f.r, li.sem, "contract"))
	b.sp("legal.contract", para)
	b.w("\n\n2. ")
	f.prose(b, it)
	b.w("\n\n3. " + f.misc("filler") + "\n")
	return result{"txt", "", f.lang, b}
}

func (f *fam) wiki(it item) result {
	b := &tb{}
	b.w("# " + f.org.name + " wiki: operations contacts\n\nLast edited 2025-" + fmt.Sprintf("%02d-%02d", f.r.Range(1, 9), f.r.Range(1, 28)) + "\n")
	if f.test {
		b.w("\nEnvironment: sandbox\n")
	}
	b.w("\n## Details\n\n- ")
	f.prose(b, it)
	b.w("\n\n## Notes\n\n" + f.misc("filler") + "\n")
	return result{"md", "", f.lang, b}
}

// render builds the document of a family around an item.
func (f *fam) render(family string, it item) result {
	switch family {
	case "support_chat":
		return f.chat(it)
	case "email":
		return f.email(it)
	case "hr_letter":
		return f.hrLetter(it)
	case "invoice":
		return f.invoice(it)
	case "log_file":
		return f.logFile(it)
	case "config_file":
		return f.config(it)
	case "csv_rows":
		return f.csvRows(it)
	case "json_records":
		return f.jsonRecords(it)
	case "contract":
		return f.contract(it)
	default:
		return f.wiki(it)
	}
}

// familiesFor lists the families that can hold the item.
func familiesFor(it item) []string {
	var out []string
	for _, fm := range Families {
		if it.multi && (fm == "csv_rows" || fm == "json_records") {
			continue
		}
		if strings.ContainsAny(it.value, "\"\\") && (fm == "json_records" || fm == "log_file") {
			continue
		}
		out = append(out, fm)
	}
	return out
}
