package detect

import (
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/ctlplne/datactl/internal/classify"
)

// A telephone number, a postal address or a set of coordinates is personal data
// when it is a person's. The same digits printed as the line of a company, the
// door of a shop or the meeting point of a tour identify nobody. Whose a contact
// point is stands in the text around it, so it is decided from there: what the
// organisation says about it, against what says that a person owns it.

// orgContactTerm names the channels and places of an organisation: how to reach
// it, where it receives visitors and goods.
var orgContactTerm = termDef{"org.contact", "contact line|helpline|help line|support line|service line|customer line|customer service|customer services|enquiries|inquiries|media enquiries|press office|press contact|bookings|reservations|reserve on|reserve at|book on|quay office|gatehouse|front desk|call centre|call center|helpdesk|help desk|for queries|queries write|questions?|observations|hiring at|is hiring|deliveries are received|received at|report to the|night shelter|our shelter|" +
	"kundenservice|kundendienst|rückfragen|fragen an|servicenummer|service-hotline|hotline|pressekontakt|pforte|filiale|unsere filialen|unsere geschäfte|abholstelle|annahme|buchungen|reservierung|" +
	"service client|service clientèle|assistance|renseignements|réservations|réservez|contact presse|accueil|point de retrait|magasin|boutique|nos magasins|agence|observations à|" +
	"atención al cliente|atencion al cliente|línea de apoyo|linea de apoyo|consultas|reservas|reserve en|reserve al|contacto de prensa|nuestras tiendas|tienda|sucursal|recepción de mercancías|" +
	"servizio clienti|assistenza|prenotazioni|informazioni|ufficio stampa|i nostri negozi|negozio|punto vendita|" +
	"linha de apoio|apoio ao cliente|atendimento|reservas pelo|assessoria de imprensa|loja|nossas lojas|" +
	"klantenservice|vragen|reserveren|boeken|persvragen|onze winkels|winkel|vestiging|breng het|" +
	"kundtjänst|frågor|bokning|presskontakt|våra butiker|butik|" +
	"obsługa klienta|infolinia|pytania|rezerwacje|nasze sklepy|sklep|oddział|biuro prasowe|" +
	"お問い合わせ|お問合せ|窓口|ご予約|店舗|当社|受取場所|" +
	"咨询|客服|热线|预订|门店|网点|受理|" +
	"पूछताछ|हेल्पलाइन|ग्राहक सेवा|आरक्षण|शाखा|दुकान|" +
	"للاستفسار|خدمة العملاء|الحجز|فروعنا|الخط الساخن"}

// ownContactTerm says that the contact point is a person's own.
var ownContactTerm = termDef{"own.contact", "direct line|direct dial|ligne directe|línea directa|linea diretta|linha direta|doorkiesnummer|direktnummer|anknytning|bezpośredni|内線|直通|分机|सीधा|my|mine|reach me|call me|text me|me on|me at|i live|lives at|living at|residing|resident|home address|personal number|mobile|mob.|cell phone|" +
	"mein|meine|mich|mir|wohnt|wohnhaft|privat|mobil|handy|durchwahl|" +
	"mon|ma|mes|moi|habite|domicile|portable|" +
	"mi|mis|mío|vivo en|domicilio|móvil|movil|celular|" +
	"mio|mia|abito|abita|residente|cellulare|" +
	"meu|minha|moro|mora em|residência|telemóvel|" +
	"mijn|woon|woont|mobiel|" +
	"min|mitt|bor på|hemadress|mobiltelefon|" +
	"mój|moja|mieszka|komórka|" +
	"私の|自宅|携帯|我的|住址|手机|मेरा|मेरी|घर का|निवास|मोबाइल|رقمي|عنواني|جوال"}

// ownResidenceTerm says that an address is where somebody lives, or labels it
// in the record of a person.
var ownResidenceTerm = termDef{"own.residence", "घर का पता|आवासीय पता|adresse du domicile|privatanschrift|residential address|endereço residencial|dirección residencial|wohnanschrift|adresse de résidence|indirizzo di residenza|dear|estimado|estimada|sehr geehrte|sehr geehrter|cher|chère|gentile|egregio|prezado|prezada|geachte|bäste|szanowny|szanowna|尊敬的|敬启者|प्रिय|عزيزي|home address|resident of|residing at|moved to|redirect post|postal address of|address:|address→|demeurant|domicilié|habitant|adresse personnelle|wohnhaft|anschrift:|woonadres|woonachtig|domicilio:|domicilio particular|dirección:|residente en|indirizzo di residenza|residente in|endereço:|morada:|residente em|hemadress|bosatt|adress:|adres zamieszkania|zamieszkały|住所|現住所|住址|家庭住址|निवासी|पता:|العنوان:|عنوان السكن|يقيم في"}

// premisesTerm marks a published position of a place.
var placeTerm = termDef{"neg.place", "meeting point|site position|station|venue|couriers|punto de encuentro|punto di ritrovo|point de rendez-vous|treffpunkt|ponto de encontro|ontmoetingspunt|mötesplats|miejsce zbiórki|集合場所|集合地点|मिलन स्थल|نقطة التجمع"}

// publishedAccountTerm marks an account that is printed so that anyone can pay
// into it: an appeal for donations.
var publishedAccountTerm = termDef{"org.donate", "donation|donations|donate|gift aid|reference gift|bank transfers|appeal|spendenkonto|spenden|faire un don|vos dons|donativo|donación|donazione|donazioni|doação|doações|donatie|gåva|gåvor|darowizn|wpłaty|寄付|振込先|捐款|दान|تبرع"}

// attributionWindow is how far before a value the words that say whose it is
// may stand.
const attributionWindow = 140

// organisationContact reports that the text gives the value at start as an
// organisation's and nothing gives it to a person.
func (c *ctx) organisationContact(start, end int) bool {
	lo := max(0, start-attributionWindow)
	if k := strings.LastIndex(c.text[lo:start], "\n\n\n"); k >= 0 {
		lo += k
	}
	if !c.organisationEvidence(lo, start) && !c.alternativeMailbox(end) && (!c.wholeValue(start, end) || !c.neighbourOrganisation()) {
		return false
	}
	return !c.personEvidence(start, end)
}

func (c *ctx) organisationEvidence(lo, start int) bool {
	if c.roleMailboxIn(lo, start) {
		return true
	}
	for _, set := range []string{"org.contact", "biz.place", "biz.switchboard", "neg.premises"} {
		if c.hitWithin(set, lo, start) {
			return true
		}
	}
	// "Or phone 020 ...", printed after an account for donations.
	return c.hitWithin("org.donate", lo, start)
}

// roleMailboxIn reports an address of a function or a team between lo and hi.
func (c *ctx) roleMailboxIn(lo, hi int) bool {
	t := c.text
	for _, at := range c.atsIn(lo, hi) {
		s := at
		for s > 0 && at-s < 64 && isLocalByte(t[s-1]) && t[s-1] < utf8.RuneSelf {
			s--
		}
		if roleMailbox(t[s:at]) {
			return true
		}
	}
	return false
}

// neighbourOrganisation reports a table whose other columns describe shops,
// suppliers or sites and none of them a person.
func (c *ctx) neighbourOrganisation() bool {
	if c.in.Field == "" || c.neighborIs("personal.name", "personal.dob", "personal.email", "employment.employee_id") {
		return false
	}
	for _, nb := range c.in.Neighbors {
		if containsAny(nb, "company", "vendor", "supplier", "store", "branch", "shop", "outlet", "depot", "warehouse", "filiale", "standort", "sucursal", "magasin", "sklep", "winkel") {
			return true
		}
	}
	return false
}

// signatureReach is how far above a value the name of a signature block may
// stand, and signatureLines how many lines: name, role, company, then numbers.
const (
	signatureReach = 220
	signatureLines = 4
)

// ownerNameFloor is the confidence from which a name beside a contact point is
// taken to own it: a dictionary given name and a capitalised word suffice.
const ownerNameFloor = 0.2

// personEvidence reports words, a mailbox or a name that give the value to a
// person: wording such as "my", "mobile" or "direct line" on its line, a
// mailbox of a person beside it, or a name on the line or in the lines above, as
// in a signature block.
func (c *ctx) personEvidence(start, end int) bool {
	ls, le := c.lineOf(start)
	for _, h := range c.hitsFrom("own.contact", ls) {
		if h.Start >= le {
			break
		}
		if h.End <= le && (h.End <= start || h.Start >= end) && c.standaloneWord(h) {
			return true
		}
	}
	if c.personMailboxIn(ls, le) {
		return true
	}
	from := ls
	for n := 0; n < signatureLines && from > 0 && start-from < signatureReach; n++ {
		prev, prevEnd := c.lineOf(from - 1)
		if strings.TrimSpace(c.text[prev:prevEnd]) == "" {
			break
		}
		from = prev
	}
	for _, m := range c.namesFrom(from) {
		if m.Start >= le {
			break
		}
		floor := classify.DefaultFloor
		if m.Start >= ls {
			floor = ownerNameFloor
		}
		if m.Start >= ls && m.Confidence < classify.DefaultFloor && !c.givenNameLeads(m.Start, m.End) {
			continue // a weak guess on the same line counts only when it opens with a given name
		}
		if m.Confidence >= floor && m.End <= le && (m.Start >= end || start >= m.End) && !c.namesAThing(m.Start, m.End) {
			return true
		}
	}
	return false
}

// thingBefore are the words that make the name after them something's and not
// somebody's: a ship, a room, a product. legalSuffix after a name makes it a
// company's.
var thingBefore = []string{"MV ", "MS ", "SS ", "HMS ", "M/V ", "product ", "Product ", "produit ", "Produit ", "product «", "Produkt ", "producto ", "prodotto ", "produto ", "artikel ", "Artikel "}

var legalSuffix = []string{"Ltd", "Limited", "GmbH", "SAS", "SARL", "S.A.", "S.L.", "S.r.l.", "SpA", "B.V.", "BV", "N.V.", "Inc", "LLC", "plc", "AB", "Oy", "A/S", "sp. z o.o.", "株式会社", "有限公司"}

func (c *ctx) namesAThing(start, end int) bool {
	before := c.text[:start]
	for _, p := range thingBefore {
		if strings.HasSuffix(before, p) {
			return true
		}
	}
	rest := strings.TrimLeft(c.text[end:min(len(c.text), end+24)], "\"'»” ")
	for _, s := range legalSuffix {
		if strings.HasPrefix(rest, s) && (len(rest) == len(s) || !isWordByteLetter(rest[len(s)])) {
			return true
		}
	}
	return false
}

// alternativeMailbox reports "... or office@example.com" after a number: the
// two ways are offered to reach one organisation.
func (c *ctx) alternativeMailbox(end int) bool {
	_, le := c.lineOf(end)
	rest := c.text[end:min(le, end+48)]
	at := strings.IndexByte(rest, '@')
	if at < 0 {
		return false
	}
	s := at
	for s > 0 && rest[s-1] < utf8.RuneSelf && isLocalByte(rest[s-1]) {
		s--
	}
	if s == 0 || !roleMailbox(rest[s:at]) {
		return false
	}
	switch strings.TrimSpace(strings.ToLower(rest[:s])) {
	case "or", "of", "ou", "oder", "o", "en", "a", "eller", "lub", "au", "·", "أو", "または", "或", "या":
		return true
	}
	return false
}

// documentSize is the length from which a text has room to say whose an address
// is. A line or a sentence handed to the detectors by itself may have been cut
// from the record that says it, so an address in it stands as found.
const documentSize = 200

// addressReach is how far around a postal address the rest of a person's
// record may stand.
const addressReach = 260

// addressAttributed reports that running text ties a postal address to a
// person. An address alone identifies a building; it is personal when the
// text around it is about somebody: the name above it, a date of birth, a
// personal mailbox, wording of residence or a label of a person's address.
func (c *ctx) addressAttributed(start, end int) bool {
	if c.assigned(start) || c.personEvidence(start, end) {
		return true
	}
	lo, hi := max(0, start-addressReach), min(len(c.text), end+addressReach)
	for _, m := range c.namesFrom(lo) {
		if m.Start >= hi {
			break
		}
		if m.Confidence >= classify.DefaultFloor && m.End <= hi && (m.Start >= end || start >= m.End) && !c.namesAThing(m.Start, m.End) {
			return true
		}
	}
	dobs := c.cached("dob", dobRun)
	first, _ := slices.BinarySearchFunc(dobs, lo, func(m classify.Match, p int) int { return m.Start - p })
	for _, m := range dobs[first:] {
		if m.Start >= hi {
			break
		}
		if m.Confidence >= classify.DefaultFloor && m.End <= hi {
			return true
		}
	}
	return c.personMailboxIn(lo, hi) || c.hitWithin("own.residence", lo, start)
}

// assigned reports a value that a record assigns to a key, as in a log line
// (msg="...", pos=...) or a geo: URI: it is a field of somebody's record, not a
// place that prose mentions.
func (c *ctx) assigned(start int) bool {
	head := c.text[max(0, start-4):start]
	return strings.HasSuffix(head, "=") || strings.HasSuffix(head, "= ") || strings.HasSuffix(head, "=\"") || strings.HasSuffix(head, "geo:")
}

// personMailboxIn reports an address between lo and hi that is not a role's.
func (c *ctx) personMailboxIn(lo, hi int) bool {
	t := c.text
	for _, at := range c.atsIn(lo, hi) {
		s := at
		for s > 0 && at-s < 64 && isLocalByte(t[s-1]) && t[s-1] < utf8.RuneSelf {
			s--
		}
		if s < at && !roleMailbox(t[s:at]) && !placeholderMailbox(t[s:at]) {
			return true
		}
	}
	return false
}

// publishedPosition reports coordinates that the text gives as a place's, such
// as a meeting point or a gatehouse, and that no person is tied to.
func (c *ctx) publishedPosition(start, end int) bool {
	lo := max(0, start-attributionWindow)
	for _, set := range []string{"neg.place", "neg.geo"} {
		if c.hitWithin(set, lo, start) {
			return !c.personEvidence(start, end)
		}
	}
	return false
}

// publishedAccount reports an account that an appeal for donations prints.
func (c *ctx) publishedAccount(start, end int) bool {
	lo := max(0, start-2*attributionWindow)
	return c.hitWithin("org.donate", lo, start) && !c.personEvidence(start, end)
}

// givenNameLeads reports a candidate that begins with a given name of the
// dictionary, which a street or a company seldom does.
func (c *ctx) givenNameLeads(start, end int) bool {
	first, _, _ := strings.Cut(c.s.Lower[start:end], " ")
	return names().first[first]
}

// The lookups below search in the sorted hits, names and at signs, because a
// large text holds thousands of each and they are asked once for every value.

// hitsFrom returns the hits of the set from the first one that ends after pos.
func (c *ctx) hitsFrom(set string, pos int) []classify.Hit {
	hs := c.hitsOf(set)
	i, _ := slices.BinarySearchFunc(hs, pos, func(h classify.Hit, p int) int { return h.End - p })
	return hs[i:]
}

// hitWithin reports a hit of the set that starts at or after lo and ends at or
// before hi.
func (c *ctx) hitWithin(set string, lo, hi int) bool {
	for _, h := range c.hitsFrom(set, lo) {
		if h.End > hi {
			return false
		}
		if h.Start >= lo {
			return true
		}
	}
	return false
}

// namesFrom returns the name candidates from the first that starts at or after
// pos.
func (c *ctx) namesFrom(pos int) []classify.Match {
	ms := c.cached("name", nameRun)
	i, _ := slices.BinarySearchFunc(ms, pos, func(m classify.Match, p int) int { return m.Start - p })
	return ms[i:]
}

func (c *ctx) atsIn(lo, hi int) []int {
	a, _ := slices.BinarySearch(c.s.Ats, lo)
	b, _ := slices.BinarySearch(c.s.Ats, hi)
	return c.s.Ats[a:b]
}
