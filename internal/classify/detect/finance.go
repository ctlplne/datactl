package detect

import (
	"regexp"
	"strings"

	"github.com/ctlplne/datactl/internal/classify"
)

// issuerOf names the card scheme when the number's prefix and length fit a
// published issuer range.
func issuerOf(d string) (string, bool) {
	n := len(d)
	p := func(k int) int {
		if len(d) < k {
			return -1
		}
		return atoi(d[:k])
	}
	switch {
	case d[0] == '4' && (n == 13 || n == 16 || n == 19):
		return "Visa", true
	case (p(2) >= 51 && p(2) <= 55 || p(4) >= 2221 && p(4) <= 2720) && n == 16:
		return "Mastercard", true
	case (p(2) == 34 || p(2) == 37) && n == 15:
		return "American Express", true
	case (p(4) == 6011 || p(3) >= 644 && p(3) <= 649 || p(2) == 65 || p(6) >= 622126 && p(6) <= 622925) && n >= 16 && n <= 19:
		return "Discover", true
	case (p(3) >= 300 && p(3) <= 305 || p(2) == 36 || p(2) == 38 || p(2) == 39) && n >= 14 && n <= 19:
		return "Diners Club", true
	case p(4) >= 3528 && p(4) <= 3589 && n >= 16 && n <= 19:
		return "JCB", true
	case p(2) == 62 && n >= 16 && n <= 19:
		return "UnionPay", true
	case p(4) >= 2200 && p(4) <= 2204 && n == 16:
		return "Mir", true
	case (p(2) == 50 || p(2) >= 56 && p(2) <= 69) && n >= 12 && n <= 19:
		return "Maestro", true
	}
	return "", false
}

var panShapes = [][]int{{4, 4, 4, 4}, {4, 6, 5}, {4, 6, 4}, {4, 4, 4, 4, 3}, {4, 4, 4, 2}}

func financeDetectors() []*detector {
	return []*detector{panDetector().withChance(0.1), panMaskedDetector(), trackDetector(), ibanDetector(), cryptoDetector(), transactionDetector()}
}

func panDetector() *detector {
	class := "payment.pan"
	return newDetector(class+"/luhn", "checksum", "Payment card number", "Thirteen to nineteen digits that pass the Luhn check and fit a card issuer range.", wide(25), []string{class}, func(c *ctx, emit func(classify.Match)) {
		for _, d := range c.digitCands() {
			if d.n < 13 || d.n > 19 || d.slice && !c.field.hasClass(class) {
				continue
			}
			grouped := d.gk != d.gi
			if grouped {
				ok := false
				for _, sh := range panShapes {
					if c.shape(d, sh...) {
						ok = true
						break
					}
				}
				if !ok || d.sep == 'm' || d.sep == '/' {
					continue
				}
			}
			if d.end < len(c.text) && (c.text[d.end] == '^' || c.text[d.end] == '=' && d.start > 0 && c.text[d.start-1] == ';') {
				continue // the number inside magnetic stripe data
			}
			digits := c.digitsOf(d)
			pass := luhn(digits)
			issuer, okIssuer := issuerOf(digits)
			if !pass && !c.field.hasClass(class) && !c.near(ctxSet(class), d.start, d.end) {
				continue
			}
			e := newEv(priorBareDigits + 0.1)
			if grouped {
				e.pos("format", "grouped in blocks the way cards are printed", wGrouping+1.0)
			}
			if pass {
				e.pos("checksum", "Luhn check passed", checkWeight(10))
				e.checked = true
			} else {
				e.neg("checksum", "Luhn check failed", wChecksumFail)
			}
			if okIssuer {
				e.pos("issuer_range", issuer+" prefix and length match", wIssuer)
			} else {
				e.neg("issuer_range", "prefix and length match no card issuer", wIssuer)
			}
			c.fieldEv(e, class, true)
			c.ctxEv(e, class, d.start, d.end)
			if c.near("card.brand", d.start, d.end) {
				e.pos("context_term", "a card scheme name is nearby", wContextExtra+0.5)
				e.labelled = true
			}
			c.gluedEv(e, d)
			c.testValueEv(e, digits, testPANs)
			c.testFieldEv(e)
			if c.tokenMarkerBefore(d.start) {
				e.neg("state", "a vault token prefix precedes the digits", wTestContext)
				e.setState(classify.StateTokenized)
			}
			c.stateContext(e, d.start, d.end)
			// A number outside every issuer's range, or with the check digit of
			// an article number, is a card only when its own label or column
			// says so: the word "card" somewhere nearby does not.
			if (!okIssuer || len(digits) == 13 && ean13Valid(digits)) && !c.field.hasClass(class) && !e.adjacent {
				continue
			}
			c.report(emit, class, d.start, d.end, e, 0)
		}
	})
}

func panMaskedDetector() *detector {
	class := "payment.pan"
	return newDetector(class+"/surrogate", "pattern", "Masked or tokenised payment card number", "A card number hidden by asterisks or X characters with the last digits visible, or replaced by a vault or processor token.", 96, []string{class}, func(c *ctx, emit func(classify.Match)) {
		for _, h := range c.hitsOf("pfx.tok") {
			e := h.End
			for e < len(c.text) && e-h.End < 64 && (isAlnum(c.text[e]) || c.text[e] == '_' || c.text[e] == '-') {
				e++
			}
			if e-h.End < 8 || e < len(c.text) && wordAt(c.text, e) {
				continue
			}
			ev := newEv(-2.6)
			ev.pos("format", "vault or processor token prefix followed by an opaque identifier", 1.0)
			ev.setState(classify.StateTokenized)
			c.fieldEv(ev, class, true)
			c.ctxEv(ev, class, h.Start, e)
			if !ev.labelled {
				continue
			}
			c.report(emit, class, h.Start, e, ev, 0.8)
		}
		for _, g := range c.s.Groups {
			if g.N != 4 || g.Start < 4 || g.End < len(c.text) && wordAt(c.text, g.End) {
				continue
			}
			ms, ok := maskedBefore(c.text, g.Start)
			if !ok {
				continue
			}
			masks := 0
			for i := ms; i < g.Start; i++ {
				if c.text[i] == '*' || c.text[i] == 'X' || c.text[i] == 'x' || c.text[i] == '#' {
					masks++
				}
			}
			masks += strings.Count(c.text[ms:g.Start], "•") + strings.Count(c.text[ms:g.Start], "●")
			e := newEv(-2.5)
			if masks >= 8 {
				e.pos("format", "twelve or more hidden characters before four visible digits", 1.5)
			} else {
				e.pos("format", "hidden characters before four visible digits", 0.5)
			}
			e.setState(classify.StateMasked)
			c.fieldEv(e, class, true)
			c.ctxEv(e, class, ms, g.End)
			if masks < 8 && !e.labelled {
				continue
			}
			c.report(emit, class, ms, g.End, e, 0.8)
		}
	})
}

func trackDetector() *detector {
	class := "payment.track_data"
	return newDetector(class+"/format", "structure", "Magnetic stripe track data", "Track 1 (%B...^NAME^) or track 2 (;PAN=YYMM...?) layouts around a card number.", 128, []string{class}, func(c *ctx, emit func(classify.Match)) {
		for _, g := range c.s.Groups {
			if g.N < 13 || g.N > 19 || g.Start < 1 || g.Wide {
				continue
			}
			t := c.text
			var start int
			track1 := false
			switch {
			case t[g.Start-1] == ';':
				start = g.Start - 1
			case g.Start >= 2 && t[g.Start-2:g.Start] == "%B":
				start, track1 = g.Start-2, true
			case g.End < len(t) && t[g.End] == '^' && strings.IndexByte(t[g.End+1:min(len(t), g.End+40)], '^') >= 0:
				// Format code B with the cardholder name before or after the number.
				start, track1 = g.Start, true
				if i := strings.LastIndexByte(t[max(0, g.Start-48):g.Start], '%'); i >= 0 && !strings.Contains(t[max(0, g.Start-48)+i:g.Start], "\n") {
					start = max(0, g.Start-48) + i
				}
			default:
				continue
			}
			if g.End >= len(t) || (t[g.End] != '=' && t[g.End] != '^') {
				continue
			}
			if t[g.End] == '=' && t[g.Start-1] != ';' || t[g.End] == '^' && !track1 {
				continue
			}
			end := g.End
			for end < len(t) && end-start < 100 && t[end] != '?' && t[end] != '\n' && t[end] != ',' {
				end++
			}
			if end < len(t) && t[end] == '?' {
				end++
			}
			digits := c.s.Digits(indexGroup(c.s.Groups, g), indexGroup(c.s.Groups, g))
			e := newEv(-0.5)
			e.pos("structure", "start sentinel, card number and field separator in track layout", 2.0)
			if track1 && !strings.Contains(t[g.End:end], "^") {
				continue
			}
			if luhn(digits) {
				e.pos("checksum", "card number inside the track passes the Luhn check", checkWeight(10))
				e.checked = true
			}
			c.fieldEv(e, class, true)
			c.ctxEv(e, class, start, end)
			c.testValueEv(e, digits, testPANs)
			c.report(emit, class, start, end, e, 0)
		}
	})
}

func indexGroup(gs []classify.Group, g classify.Group) int {
	lo, hi := 0, len(gs)
	for lo < hi {
		m := (lo + hi) / 2
		if gs[m].Start < g.Start {
			lo = m + 1
		} else {
			hi = m
		}
	}
	return lo
}

func ibanDetector() *detector {
	class := "financial.iban"
	return newDetector(class+"/mod97", "checksum", "IBAN", "A country-specific length and layout with a valid ISO 7064 mod 97 check.", 48, []string{class}, func(c *ctx, emit func(classify.Match)) {
		for _, ic := range c.idCands() {
			s := ic.compact
			if len(s) < 15 || !isUpper(s[0]) || !isUpper(s[1]) || !isDigit(s[2]) || !isDigit(s[3]) {
				continue
			}
			n, ok := ibanLengths[s[:2]]
			if !ok {
				continue
			}
			end, ok := ic.endFor(n)
			if !ok {
				continue
			}
			v := s[:n]
			pass := ibanValid(v)
			if !pass && !c.field.hasClass(class) && !c.near(ctxSet(class), ic.start, end) {
				continue
			}
			e := newEv(priorCodeShape)
			e.pos("format", "country code, length and layout follow the IBAN registry", wStructure)
			if pass {
				e.pos("checksum", "mod 97 check passed", checkWeight(97))
				e.checked = true
			} else {
				e.neg("checksum", "mod 97 check failed", wChecksumFail)
			}
			c.fieldEv(e, class, true)
			c.ctxEv(e, class, ic.start, end)
			if wordAt(c.text, ic.start-1) || wordAt(c.text, end) {
				e.neg("format", "value is attached to letters or digits, which suggests a code", wGlued)
			}
			c.testValueEv(e, v, testIBANs)
			c.testFieldEv(e)
			if c.publishedAccount(ic.start, end) {
				e.organisation = "an account that an appeal for donations prints"
			}
			c.report(emit, class, ic.start, end, e, 0)
		}
	})
}

func cryptoDetector() *detector {
	class := "financial.crypto_wallet"
	return newDetector(class+"/checksum", "checksum", "Cryptocurrency address", "Bitcoin base58check or bech32 and Ethereum addresses with their checksums.", 90, []string{class}, func(c *ctx, emit func(classify.Match)) {
		for _, tk := range c.s.Tokens {
			n := tk.Len()
			if n < 26 || n > 90 {
				continue
			}
			v := c.text[tk.Start:tk.End]
			var e *ev
			switch {
			case v[0] == '0' && (v[1] == 'x') && n == 42:
				ok, cs := ethValid(v)
				if !ok {
					continue
				}
				e = newEv(priorBareDigits)
				if cs {
					e.pos("checksum", "EIP-55 mixed-case checksum verified", 6.0)
					e.checked = true
				} else {
					e.pos("format", "0x followed by 40 hex digits (no case checksum)", wFormat+1.0)
				}
			case (v[0] == '1' || v[0] == '3') && n <= 35:
				if !base58CheckValid(v) {
					continue
				}
				e = newEv(priorBareDigits)
				e.pos("checksum", "base58check checksum verified", 6.0)
				e.checked = true
			case (strings.HasPrefix(v, "bc1") || strings.HasPrefix(v, "BC1") || strings.HasPrefix(v, "tb1")) && n >= 14:
				if !bech32Valid(v) {
					continue
				}
				e = newEv(priorBareDigits)
				e.pos("checksum", "bech32 checksum verified", 6.0)
				e.checked = true
			default:
				continue
			}
			c.fieldEv(e, class, true)
			c.ctxEv(e, class, tk.Start, tk.End)
			c.testFieldEv(e)
			c.report(emit, class, tk.Start, tk.End, e, 0)
		}
	})
}

var amountRe = regexp.MustCompile(`^\s*[-+(]?[$€£¥₹]?\s?(?:[0-9]{1,3}(?:[,. \x{202f}\x{00a0}][0-9]{3})+(?:[.,][0-9]{1,2})?|[0-9]+(?:[.,][0-9]{1,2})?)`)
var amountEndRe = regexp.MustCompile(`[0-9]+(?:[.,][0-9]{1,2})?(?:[,. \x{202f}\x{00a0}][0-9]{3})*\s*$`)

func transactionDetector() *detector {
	class := "financial.transaction"
	return newDetector(class+"/amount", "context", "Transaction amount", "A currency amount in a transaction record or beside transaction wording, or a dated row of an account statement.", 256, []string{class}, func(c *ctx, emit func(classify.Match)) {
		report := func(a, b int, cur bool) {
			e := newEv(-3.0)
			if cur {
				e.pos("format", "amount carries a currency symbol or code", 1.0)
			}
			c.fieldEv(e, class, false)
			c.ctxEv(e, class, a, b)
			if !e.labelled {
				return
			}
			if c.productContext() {
				e.neg("structure", "the table holds products: an amount here is a price, not a transaction", 3.6)
			}
			if c.neighborIs("financial.", "personal.name", "personal.gov_id") {
				e.pos("structure", "the record also holds an account or person field", 0.8)
			}
			if c.neighborIs("financial.transaction") && e.logit < 0 {
				e.pos("structure", "the table also has balance, debit or credit columns", 1.8)
			}
			c.testFieldEv(e)
			c.report(emit, class, a, b, e, 0.85)
		}
		c.statementRows(emit)
		for _, sp := range c.valueSpans(class) {
			a, b := sp.a, sp.b
			if loc := amountRe.FindStringIndex(c.text[a:b]); loc != nil && loc[1] > 0 && (a+loc[1] == b || cutCurrency(c.text[a+loc[1]:b])) {
				report(a, b, containsAny(c.text[a:b], "$", "€", "£", "¥", "₹"))
			}
		}
		for _, h := range c.hitsOf("money.cur") {
			t := c.text
			// Number after the currency marker.
			if loc := amountRe.FindStringIndex(t[h.End:min(len(t), h.End+24)]); loc != nil && loc[1] > 0 {
				a, b := h.Start, h.End+loc[1]
				if !wordAt(t, b) {
					report(a, b, true)
					continue
				}
			}
			// Number before the marker.
			lo := max(0, h.Start-24)
			if loc := amountEndRe.FindStringIndex(t[lo:h.Start]); loc != nil {
				a, b := lo+loc[0], h.End
				if !wordAt(t, a-1) {
					report(a, b, true)
				}
			}
		}
	})
}

func cutCurrency(s string) bool {
	s = strings.TrimSpace(s)
	return s == "" || len(s) <= 4 && !strings.ContainsAny(s, "0123456789")
}

// neighborIs reports whether any sibling field belongs to a class matching one
// of the given patterns.
func (c *ctx) neighborIs(patterns ...string) bool {
	for _, n := range c.in.Neighbors {
		info := c.ix.fields.lookup(n, "")
		for _, h := range info.classes {
			if !h.strong {
				continue
			}
			for _, p := range patterns {
				if strings.HasPrefix(h.class, p) {
					return true
				}
			}
		}
	}
	return false
}

// statementRowRe is a row of an account statement: a date, a description, an
// optional debit or credit mark, an amount and the running balance.
var statementRowRe = regexp.MustCompile(`^(?:[0-9]{1,2}[./-][0-9]{1,2}[./-][0-9]{2,4}|[0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{1,2}\.? \p{L}{3,12}\.? [0-9]{4}|[0-9]{4}年[0-9]{1,2}月[0-9]{1,2}日)\s+\S.*?\s+(?:[DCSH]\s+)?[-+]?[0-9][0-9., ]*[.,][0-9]{2}\s+[-+]?[0-9][0-9., ]*[.,][0-9]{2}\s*$`)

// statementRows reports the rows of an account statement as transaction
// records: three rows or more that pair a date with an amount and a balance
// make a statement, wherever the columns' names went.
func (c *ctx) statementRows(emit func(classify.Match)) {
	t := c.text
	if len(c.s.Lines) < 3 || len(t) < 120 {
		return
	}
	type row struct{ a, b int }
	var rows []row
	for i, ls := range c.s.Lines {
		if i >= 3000 {
			break
		}
		end := len(t)
		if i+1 < len(c.s.Lines) {
			end = c.s.Lines[i+1] - 1
		}
		a, b := trimSpan(t, ls, end)
		if b-a < 20 || b-a > 240 || t[a] < '0' || t[a] > '9' || !dateLead(t[a:b]) {
			continue
		}
		if statementRowRe.MatchString(t[a:b]) {
			rows = append(rows, row{a, b})
		}
	}
	if len(rows) < 3 {
		return
	}
	for _, r := range rows {
		e := newEv(-1.0)
		e.pos("structure", "a dated row with an amount and a running balance, one of "+itoa(len(rows))+" rows of a statement", 2.6)
		e.labelled = true
		c.fieldEv(e, "financial.transaction", false)
		c.testFieldEv(e)
		c.report(emit, "financial.transaction", r.a, r.b, e, 0.9)
	}
}

// dateLead reports a line that starts with a date-like token: digits and the
// separators of a date, then a space or a letter (a month name), not a comma
// or a semicolon as in a delimited record.
func dateLead(l string) bool {
	n := 0
	for n < len(l) && n < 12 {
		ch := l[n]
		if ch >= '0' && ch <= '9' || ch == '.' || ch == '/' || ch == '-' {
			n++
			continue
		}
		break
	}
	if n < 2 || n >= len(l) {
		return false
	}
	return l[n] == ' ' || l[n] >= 0x80 || l[n] >= 'A' && l[n] <= 'z'
}
