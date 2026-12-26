package detect

import (
	"sort"
	"strings"
	"sync"
	"unicode/utf8"
)

// genericNegFields are column names of identifiers and measures that look like
// the numeric classes without being them. They count against strict classes.
const genericNegFields = "order|order_id|order_no|order_number|invoice|invoice_id|invoice_no|invoice_number|tracking|tracking_id|tracking_number|track|version|ver|build|build_id|build_number|count|qty|quantity|sku|zip|zipcode|zip_code|postal|postal_code|postcode|plz|timestamp|ts|epoch|created|created_at|updated|updated_at|hash|checksum|digest|isbn|issn|barcode|upc|ean|gtin|serial|serial_number|lot|batch|batch_id|ticket|ticket_id|ticket_number|case_id|case_number|reference|ref|ref_no|po_number|price|total|subtotal|tax|rate|score|year|month|day|line|row|index|idx|seq|sequence|offset|size|length|duration|port|pid|uid_int|revision|rev|commit|sha|md5|uuid|guid|session_id|request_id|trace_id|transaction_id|txn_id|shipment|parcel|consignment|bestellnummer|rechnungsnummer|sendungsnummer|numero_de_commande|numero_de_suivi|numero_de_pedido|numero_d_ordine|bestelnummer|ordernummer|numer_zamowienia|注文番号|订单号|आदेश_संख्या"

const testFieldSegs = "test|tests|testing|example|examples|sample|samples|dummy|fake|mock|mocks|demo|fixture|fixtures|synthetic|lorem|placeholder|testdata|test_data"

// sharedFields name a kind of identifier that every country has. They speak for
// all classes of that kind and for none in particular; the check digits and the
// other values of the column decide which one it is.
var sharedFields = map[string]string{
	"ctx.govid": "national_id|nationalid|national_identifier|national_identity_number|national_insurance_or_id|id_number|id_no|identity_number|identity_no|identification_number|identification_no|government_id|govt_id|gov_id|personal_id|personal_id_number|personal_identification_number|" +
		"citizen_id|citizen_number|identity_card|identity_card_number|id_card|id_card_number|ausweisnummer|personalausweisnummer|numero_identite|numero_d_identite|numero_identidad|numero_de_identidad|documento_identidad|numero_identita|numero_documento|documento_identidade|identiteitsnummer|numer_dowodu|身分証番号|身份证号|पहचान_संख्या",
	"ctx.taxid": "tax_id|taxid|tax_id_number|tax_identifier|tax_identification_number|tax_number|tax_no|tax_ref|taxpayer_id|taxpayer_number|taxpayer_identification_number|tin|tin_number|fiscal_number|fiscal_id|numero_fiscal|numero_fiscale|belastingnummer|skattenummer|numer_podatkowy|税番号|税号|कर_संख्या",
}

var sharedField = func() map[string]string {
	m := map[string]string{}
	for set, terms := range sharedFields {
		for _, t := range strings.Split(terms, "|") {
			m[t] = set
		}
	}
	return m
}()

type fieldHit struct {
	term   string
	strong bool
	medium bool // a name that usually, but not always, holds this class
}

type classHit struct {
	class string
	fieldHit
}

type classNegHit struct{ class, term string }

type fieldInfo struct {
	empty    bool
	classes  []classHit // few entries, so a linear scan beats a map
	classNeg []classNegHit
	generic  string
	other    string
	shared   string // set of shared identifier names the field name belongs to
	term     string // the shared name itself
	test     bool

	// What a token-like name refers to, see tokens.go; computed with the rest.
	tokClass   string
	tokGeneric bool
	tokOK      bool
}

// get returns the column-name evidence for class.
func (f *fieldInfo) get(class string) (fieldHit, bool) {
	for _, h := range f.classes {
		if h.class == class {
			return h.fieldHit, true
		}
	}
	return fieldHit{}, false
}

func (f *fieldInfo) negFor(class string) (string, bool) {
	for _, h := range f.classNeg {
		if h.class == class {
			return h.term, true
		}
	}
	return "", false
}

type fieldRule struct {
	term   string
	class  string
	strong bool
	medium bool
	neg    bool // class-specific negative
	gen    bool // generic negative
	shared string
	sub    bool
}

type fieldIndex struct {
	exact map[string][]fieldRule
	subs  []fieldRule
	maxN  int

	mu    sync.Mutex
	cache map[fieldKey]*fieldInfo
}

type fieldKey struct{ field, container string }

func buildFieldIndex() *fieldIndex {
	fi := &fieldIndex{exact: map[string][]fieldRule{}, cache: map[fieldKey]*fieldInfo{}, maxN: 4}
	add := func(r fieldRule) {
		if r.term == "" {
			return
		}
		if r.sub {
			fi.subs = append(fi.subs, r)
			return
		}
		fi.exact[r.term] = append(fi.exact[r.term], r)
	}
	isSub := func(t string) bool {
		return len(t) >= 7 || len(t) != utf8.RuneCountInString(t)
	}
	for _, l := range lexicon {
		for _, t := range strings.Split(l.field, "|") {
			strong, medium := true, false
			if strings.HasPrefix(t, "~") {
				strong, t = false, t[1:]
			} else if strings.HasPrefix(t, "^") {
				strong, medium, t = false, true, t[1:]
			}
			if sharedField[t] != "" {
				continue
			}
			add(fieldRule{term: t, class: l.class, strong: strong, medium: medium, sub: isSub(t)})
		}
		for _, t := range strings.Split(l.negf, "|") {
			add(fieldRule{term: t, class: l.class, neg: true, sub: isSub(t)})
		}
	}
	for _, t := range strings.Split(genericNegFields, "|") {
		add(fieldRule{term: t, gen: true, sub: isSub(t)})
	}
	for t, set := range sharedField {
		add(fieldRule{term: t, shared: set})
	}
	// card_token, customer_token and vault_ref name tokenised data, not secrets.
	for q := range tokenQualifiers {
		for _, w := range []string{"token", "tok", "ref", "reference", "surrogate", "alias"} {
			for _, t := range []string{q + "_" + w, w + "_" + q} {
				for _, class := range []string{"credential.generic_secret", "credential.password"} {
					add(fieldRule{term: t, class: class, neg: true, sub: isSub(t)})
				}
			}
		}
	}
	for _, t := range []string{"vault_ref", "vault_token", "vault_id", "token_ref", "tokenized_value", "tokenised_value", "surrogate", "vault_reference"} {
		for _, class := range []string{"credential.generic_secret", "credential.password"} {
			add(fieldRule{term: t, class: class, neg: true, sub: isSub(t)})
		}
	}
	sort.SliceStable(fi.subs, func(a, b int) bool { return len(fi.subs[a].term) > len(fi.subs[b].term) })
	return fi
}

func normField(s string) string {
	b := make([]byte, 0, len(s))
	last := byte('_')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z':
			c += 32
		case c == '.' || c == '-' || c == ' ' || c == '/' || c == ':' || c == '[' || c == ']' || c == '$' || c == '#':
			c = '_'
		}
		if c == '_' && last == '_' {
			continue
		}
		b = append(b, c)
		last = c
	}
	return strings.Trim(string(b), "_")
}

type claim struct {
	a, b int
	r    fieldRule
}

func (fi *fieldIndex) lookup(field, container string) *fieldInfo {
	if field == "" && container == "" {
		return &fieldInfo{empty: true}
	}
	key := fieldKey{field, container}
	fi.mu.Lock()
	if v, ok := fi.cache[key]; ok {
		fi.mu.Unlock()
		return v
	}
	fi.mu.Unlock()
	v := fi.compute(field, container)
	fi.mu.Lock()
	if len(fi.cache) >= 8192 {
		fi.cache = map[fieldKey]*fieldInfo{}
	}
	fi.cache[key] = v
	fi.mu.Unlock()
	return v
}

func (fi *fieldIndex) compute(field, container string) *fieldInfo {
	info := &fieldInfo{}
	testSegs := strings.Split(testFieldSegs, "|")
	for _, name := range []string{normField(field), normField(container)} {
		for _, seg := range strings.Split(name, "_") {
			for _, t := range testSegs {
				if seg == t {
					info.test = true
				}
			}
		}
	}
	norm := normField(field)
	if strings.HasSuffix(field, ".name") && norm != "name" {
		norm = "name" // the key "name" of a nested record: user.name is not user_name
	}
	if norm == "" {
		info.empty = true
		return info
	}
	info.tokClass, info.tokGeneric, info.tokOK = tokenFieldClass(norm)
	// Collect candidate matches with their spans.
	var cands []claim
	segs := strings.Split(norm, "_")
	offs := make([]int, len(segs)+1)
	for i, s := range segs {
		offs[i+1] = offs[i] + len(s) + 1
	}
	for i := range segs {
		for j := i; j < len(segs) && j-i < fi.maxN; j++ {
			term := strings.Join(segs[i:j+1], "_")
			for _, r := range fi.exact[term] {
				cands = append(cands, claim{offs[i], offs[j+1] - 1, r})
			}
		}
	}
	for _, r := range fi.subs {
		from := 0
		for {
			k := strings.Index(norm[from:], r.term)
			if k < 0 {
				break
			}
			p := from + k
			from = p + 1
			if p > 0 && norm[p-1] != '_' {
				continue
			}
			cands = append(cands, claim{p, p + len(r.term), r})
		}
	}
	sort.SliceStable(cands, func(x, y int) bool { return cands[x].b-cands[x].a > cands[y].b-cands[y].a })
	var accepted []claim
	for _, c := range cands {
		ok := true
		for _, a := range accepted {
			if c.a < a.b && a.a < c.b && (a.a != c.a || a.b != c.b) {
				ok = false
				break
			}
		}
		if ok {
			accepted = append(accepted, c)
		}
	}
	// In a dotted path the last key names the value. A word of the envelope
	// around it ("data.records.attributes.age") is nothing against that.
	leaf := ""
	if k := strings.LastIndexByte(field, '.'); k >= 0 {
		leaf = normField(field[k+1:])
	}
	for _, c := range accepted {
		r := c.r
		switch {
		case r.neg && leaf != "" && !strings.Contains(leaf, r.term) && leafNames(fi, leaf, r.class):
			continue
		case r.gen:
			if info.generic == "" {
				info.generic = r.term
			}
		case r.shared != "":
			info.shared, info.term = r.shared, r.term
		case r.neg:
			if r.term == "column" && positionalName(norm) {
				continue // column_1 and column_a are positions, not columns named "column"
			}
			info.classNeg = append(info.classNeg, classNegHit{r.class, r.term})
		default:
			info.setClass(r.class, fieldHit{term: r.term, strong: r.strong, medium: r.medium})
			if r.strong && info.other == "" {
				info.other = shortClass(r.class)
			}
		}
	}
	return info
}

func (f *fieldInfo) setClass(class string, h fieldHit) {
	for i := range f.classes {
		if f.classes[i].class == class {
			old := f.classes[i].fieldHit
			if h.strong && !old.strong || h.medium && !old.strong && !old.medium {
				f.classes[i].fieldHit = h
			}
			return
		}
	}
	f.classes = append(f.classes, classHit{class, h})
}

// positionalName reports a name a parser gave a column that had none:
// column_1, column_a, col3.
func positionalName(norm string) bool {
	rest, ok := strings.CutPrefix(norm, "column_")
	if !ok {
		return false
	}
	return rest != "" && len(rest) <= 3 && !strings.Contains(rest, "_")
}

// leafNames reports that the key on its own is a name for the class.
func leafNames(fi *fieldIndex, leaf, class string) bool {
	for _, r := range fi.exact[leaf] {
		if r.class == class && !r.neg && !r.gen && r.shared == "" {
			return true
		}
	}
	return false
}
