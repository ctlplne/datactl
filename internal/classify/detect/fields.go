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
	test     bool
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
			add(fieldRule{term: t, class: l.class, strong: strong, medium: medium, sub: isSub(t)})
		}
		for _, t := range strings.Split(l.negf, "|") {
			add(fieldRule{term: t, class: l.class, neg: true, sub: isSub(t)})
		}
	}
	for _, t := range strings.Split(genericNegFields, "|") {
		add(fieldRule{term: t, gen: true, sub: isSub(t)})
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
	if norm == "" {
		info.empty = true
		return info
	}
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
	for _, c := range accepted {
		r := c.r
		switch {
		case r.gen:
			if info.generic == "" {
				info.generic = r.term
			}
		case r.neg:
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
