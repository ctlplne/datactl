package detect

import (
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ctlplne/datactl/internal/classify"
)

func contactDetectors() []*detector {
	return []*detector{emailDetector(), phoneDetector(), ipDetector(), macDetector(), geoDetector(), hostDetector(), homeDirectoryDetector()}
}

func isLocalByte(b byte) bool {
	return isAlnum(b) || b >= 0x80 || strings.IndexByte("._%+-'*", b) >= 0
}

func isDomainByte(b byte) bool { return isAlnum(b) || b >= 0x80 || b == '.' || b == '-' }

var fileLikeTLDs = toSet("png", "jpg", "jpeg", "gif", "svg", "webp", "css", "js", "json", "html", "htm", "txt", "pdf", "zip", "gz", "tar",
	"yml", "yaml", "xml", "csv", "log", "tmp", "bak", "ico", "woff", "woff2", "ttf", "mp3", "mp4", "wav", "lock", "map")

func emailDetector() *detector {
	class := "personal.email"
	return newDetector(class+"/format", "pattern", "Email address", "A local part, an at sign and a domain with a valid top-level label.", 64+1+256+8, []string{class}, func(c *ctx, emit func(classify.Match)) {
		t := c.text
		for _, at := range c.s.Ats {
			ls := at
			for ls > 0 && at-ls < 64 && isLocalByte(t[ls-1]) {
				if t[ls-1] >= 0x80 {
					// A multi-byte character belongs to the local part only if
					// it is a letter that is not Han or kana: full-width spaces,
					// colons and ideographs end the address.
					r, w := utf8.DecodeLastRuneInString(t[:ls])
					if r == utf8.RuneError || !unicode.IsLetter(r) || isCJKRune(r) {
						break
					}
					ls -= w
					continue
				}
				ls--
			}
			for ls < at && (t[ls] == '.' || t[ls] == '-' || t[ls] == '\'') {
				ls++
			}
			de := at + 1
			for de < len(t) && de-at <= 255 && isDomainByte(t[de]) {
				if t[de] >= 0x80 {
					// The first mark of punctuation in another script ends the
					// address: "…@example.org。よろしく".
					if r, _ := utf8.DecodeRuneInString(t[de:]); !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.IsMark(r) {
						break
					}
				}
				de++
			}
			for de > at+1 {
				// A full stop, a hyphen or a closing mark of another script
				// ("。", "、", "»") ends the sentence, not the address.
				r, w := utf8.DecodeLastRuneInString(t[at+1 : de])
				if t[de-1] == '.' || t[de-1] == '-' || r >= 0x80 && !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.IsMark(r) {
					de -= w
					continue
				}
				break
			}
			if ls == at || de-at < 4 {
				continue
			}
			domain := t[at+1 : de]
			dot := strings.LastIndexByte(domain, '.')
			if dot < 1 || strings.Contains(domain, "..") || domain[0] == '-' {
				continue
			}
			tld := strings.ToLower(domain[dot+1:])
			if len(tld) < 2 || len(tld) > 24 || fileLikeTLDs[tld] || containsDigitByte(tld) && !strings.HasPrefix(tld, "xn--") {
				continue
			}
			local := t[ls:at]
			if strings.HasSuffix(strings.ToLower(domain), "gserviceaccount.com") {
				continue // a cloud service account identity, not a person's mailbox
			}
			if remoteLogin(t, ls) && privateZone(domain) {
				continue // "ssh deploy@db01.internal" names an account on a machine
			}
			e := newEv(priorEmail)
			e.selfEvident = true
			e.pos("format", "local part, @ and a domain with a valid top-level label", 1.0)
			switch {
			case placeholderMailbox(local):
				e.test("test_value", "the local part is the words for a name, as in a sample")
			case roleMailbox(local):
				e.organisation = "the local part names a function or a team, not a person"
			}
			if strings.Contains(local, "*") {
				e.setState(classify.StateMasked)
				e.neg("state", "local part is partly masked", wNegContext)
			}
			if strings.ToLower(local) == "git" && de < len(t) && t[de] == ':' {
				e.neg("negative_term", "looks like a git remote address", 3.0)
			}
			if isReservedDomain(domain) {
				e.test("test_value", "domain is reserved for documentation and tests")
				e.setState(classify.StateTest)
			}
			c.fieldEv(e, class, false)
			c.ctxEv(e, class, ls, de)
			c.testFieldEv(e)
			c.stateContext(e, ls, de)
			c.report(emit, class, ls, de, e, 0)
		}
	})
}

func containsDigitByte(s string) bool { return strings.ContainsAny(s, "0123456789") }

// Phone number plausibility.

var ccTwo = toSet(strings.Fields("20 27 30 31 32 33 34 36 39 40 41 43 44 45 46 47 48 49 51 52 53 54 55 56 57 58 60 61 62 63 64 65 66 81 82 84 86 90 91 92 93 94 95 98")...)
var ccThree = toSet(strings.Fields("212 213 216 218 233 234 254 255 256 351 352 353 354 355 356 357 358 359 370 371 372 373 374 375 376 377 378 380 381 382 383 385 386 387 389 420 421 423 852 853 855 856 880 886 961 962 963 964 965 966 967 968 971 972 973 974 975 976 977 992 993 994 995 996 998")...)

// ccNational gives the national significant number length range per country
// code where it is well defined.
var ccNational = map[string][2]int{
	"1": {10, 10}, "7": {10, 10}, "20": {8, 10}, "27": {9, 9}, "30": {10, 10}, "31": {9, 9}, "32": {8, 9}, "33": {9, 9},
	"34": {9, 9}, "36": {8, 9}, "39": {6, 11}, "40": {9, 9}, "41": {9, 9}, "43": {4, 13}, "44": {9, 10}, "45": {8, 8},
	"46": {7, 10}, "47": {8, 8}, "48": {9, 9}, "49": {7, 11}, "52": {10, 10}, "55": {10, 11}, "61": {9, 9}, "81": {9, 10},
	"82": {8, 10}, "86": {10, 11}, "91": {10, 10}, "351": {9, 9}, "353": {7, 9}, "358": {5, 12},
}

func splitCC(d string) (string, string, bool) {
	if len(d) < 8 {
		return "", "", false
	}
	if d[0] == '1' || d[0] == '7' {
		return d[:1], d[1:], true
	}
	if ccTwo[d[:2]] {
		return d[:2], d[2:], true
	}
	if len(d) > 3 && ccThree[d[:3]] {
		return d[:3], d[3:], true
	}
	return "", "", false
}

type phoneKind struct {
	name     string
	prior    float64
	selfEv   bool
	cc, nat  string
	hasPlus  bool
	paren    bool
	trunkTag bool
}

func (c *ctx) classifyPhone(i, k int) (phoneKind, bool) {
	gs := c.s.Groups
	first, last := gs[i], gs[k]
	_ = last
	digits := c.s.Digits(i, k)
	t := c.text
	plus := first.Start > 0 && (t[first.Start-1] == '+' || first.Start > 2 && t[first.Start-3:first.Start] == "＋")
	if plus && k > i+1 && gs[i+1].N == 1 && t[gs[i+1].Start] == '0' && gs[i+1].Sep == 'p' && gs[i+2].Sep == 'p' && len(digits) > gs[i].N+1 {
		// "+49 (0)30 / 23125-870": the (0) is the trunk digit that callers from
		// abroad leave out.
		digits = digits[:gs[i].N] + digits[gs[i].N+1:]
	}
	n := len(digits)
	if n < 7 || n > 15 {
		return phoneKind{}, false
	}
	paren := first.Start > 0 && t[first.Start-1] == '('
	for j := i + 1; j <= k; j++ {
		if gs[j].Sep == 'p' {
			paren = true
		}
	}
	// Dates, IPs and decimals are not phone numbers.
	if gs[i].N == 4 && k > i && gs[i+1].N <= 2 && (digits[:2] == "19" || digits[:2] == "20") {
		return phoneKind{}, false
	}
	if k-i == 3 && gs[i].N <= 3 && gs[i+1].N <= 3 && gs[i+2].N <= 3 && gs[k].N <= 3 && gs[i+1].Sep == '.' && gs[i+2].Sep == '.' {
		return phoneKind{}, false
	}
	if n == 13 && (digits[:3] == "978" || digits[:3] == "979") && !plus {
		return phoneKind{}, false
	}
	pk := phoneKind{hasPlus: plus, paren: paren}
	if plus || strings.HasPrefix(digits, "00") && n >= 11 {
		d := digits
		if !plus {
			d = digits[2:]
		}
		cc, nat, ok := splitCC(d)
		if !ok {
			return phoneKind{}, false
		}
		r, known := ccNational[cc]
		if !known {
			r = [2]int{6, 12}
		}
		if len(nat) < r[0] || len(nat) > r[1] {
			return phoneKind{}, false
		}
		pk.name, pk.prior, pk.selfEv, pk.cc, pk.nat = "international", -0.8, true, cc, nat
		return pk, true
	}
	grouped := k > i
	// North American.
	d10 := digits
	if n == 11 && digits[0] == '1' {
		d10 = digits[1:]
	}
	if len(d10) == 10 && d10[0] >= '2' && d10[3] >= '2' && (n == 10 || n == 11) && (!grouped || c.shapeOK(i, k, [][]int{{3, 3, 4}, {1, 3, 3, 4}})) {
		pk.cc, pk.nat = "1", d10
		switch {
		case !grouped:
			pk.name, pk.prior = "nanp-bare", -3.5
		case paren || gs[k].Sep == '-' || gs[k].Sep == '.':
			pk.name, pk.prior, pk.selfEv = "nanp", -1.3, true
		default:
			pk.name, pk.prior = "nanp-spaced", -2.4
		}
		return pk, true
	}
	if digits[0] == '0' && n >= 9 && n <= 11 {
		if grouped {
			for j := i; j <= k; j++ {
				if gs[j].N > 8 {
					return phoneKind{}, false
				}
			}
			pk.name, pk.prior, pk.trunkTag = "trunk", -2.2, true
		} else {
			pk.name, pk.prior, pk.trunkTag = "trunk-bare", -3.5, true
		}
		pk.cc, pk.nat = "", digits[1:]
		return pk, true
	}
	if grouped && !plus && digits[0] != '0' && n >= 8 && n <= 10 && k-i <= 3 && gs[i].N <= 4 {
		// A national number written in groups, such as "22 0336298": it counts
		// only beside a phone label, which the caller checks.
		if !c.lineHasAt(gs[i].Start) && (!c.hasHits() || !c.near(ctxSet("personal.phone"), gs[i].Start, gs[k].End)) {
			return phoneKind{}, false
		}
		pk.name, pk.prior, pk.cc, pk.nat = "national", -2.8, "", digits
		return pk, true
	}
	if n == 11 && digits[0] == '1' && digits[1] >= '3' && digits[1] <= '9' && (!grouped || c.shapeOK(i, k, [][]int{{3, 4, 4}})) {
		pk.name, pk.prior, pk.cc, pk.nat = "cn-mobile", -2.6, "86", digits
		if !grouped {
			pk.prior = -3.6
		}
		return pk, true
	}
	if n == 10 && digits[0] >= '6' && digits[0] <= '9' && grouped && c.shapeOK(i, k, [][]int{{5, 5}}) {
		pk.name, pk.prior, pk.cc, pk.nat = "in-mobile", -2.2, "91", digits
		return pk, true
	}
	if n == 9 && (digits[0] == '6' || digits[0] == '7' || digits[0] == '9') && grouped && c.shapeOK(i, k, [][]int{{3, 3, 3}, {3, 2, 2, 2}}) {
		pk.name, pk.prior, pk.nat = "nine-digit", -2.8, digits
		return pk, true
	}
	return phoneKind{}, false
}

func (c *ctx) shapeOK(i, k int, shapes [][]int) bool {
	for _, sh := range shapes {
		if k-i+1 != len(sh) {
			continue
		}
		ok := true
		for x, l := range sh {
			if c.s.Groups[i+x].N != l {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func phoneDetector() *detector {
	class := "personal.phone"
	return newDetector(class+"/format", "pattern", "Phone number", "International (+CC) and national formats for many countries, with reserved test ranges recognised.", wide(32), []string{class}, func(c *ctx, emit func(classify.Match)) {
		gs := c.s.Groups
		for i := 0; i < len(gs); i++ {
			if gs[i].N > 15 {
				continue
			}
			// Longest linked chain from i.
			j := i
			total := gs[i].N
			for j+1 < len(gs) && gs[j+1].Sep != 0 && j-i < 6 && total+gs[j+1].N <= 15 {
				j++
				total += gs[j].N
			}
			matched := false
			for k := j; k >= i; k-- {
				pk, ok := c.classifyPhone(i, k)
				if !ok {
					continue
				}
				start, end := gs[i].Start, gs[k].End
				if pk.hasPlus {
					start--
					if gs[i].Start >= 3 && c.text[gs[i].Start-3:gs[i].Start] == "＋" {
						start -= 2
					}
				} else if pk.paren && gs[i].Start > 0 && c.text[gs[i].Start-1] == '(' {
					start--
				}
				e := newEv(pk.prior)
				e.selfEvident = pk.selfEv
				e.pos("format", "number layout matches "+pk.name+" phone numbers", wFormat)
				if c.switchboard(start) {
					e.organisation = "a switchboard or reception number: the organisation's line"
				}
				if pk.selfEv {
					e.pos("structure", "country code, length and grouping are consistent", wStructure)
				}
				c.fieldEv(e, class, true)
				c.ctxEv(e, class, start, end)
				if !e.labelled && !pk.selfEv && c.lineHasAt(start) && k > i {
					// "020 0578773 | name@example.org": a contact line.
					e.pos("structure", "the line also holds an e-mail address: a contact line", 2.4)
					e.labelled = true
				}
				if !e.labelled && !pk.selfEv && (c.text[start] == '0' || c.text[start] == '(') && k > i && c.personOnLine(start) {
					// "Client Anne Morel, 3 rue Haute, Lyon, 01 99 00 88 60."
					e.pos("structure", "a number in national form on the line of a named person", 2.4)
					e.labelled = true
				}
				if !e.labelled && !pk.selfEv {
					i = k
					matched = true
					break
				}
				if wordAt(c.text, start-1) || wordAt(c.text, end) {
					e.neg("format", "value is attached to letters or digits, which suggests a code", wGlued)
				}
				if k < j {
					e.neg("format", "value is a slice of a longer run of numbers", wGlued/2)
				}
				if pk.cc != "" && isTestPhone(pk.cc, pk.nat) {
					e.test("test_value", "number is in a range reserved for fiction and tests")
					e.setState(classify.StateTest)
				}
				if isFiller(strings.TrimLeft(c.s.Digits(i, k), "0")) {
					e.test("test_value", "digits are sequential or repeated filler")
					e.setState(classify.StateTest)
				}
				if c.near("phone.ext", end, end) {
					e.pos("format", "an extension follows", 0.3)
				}
				c.testFieldEv(e)
				c.stateContext(e, start, end)
				c.whose(e, e.organisation, start, end, true)
				c.report(emit, class, start, end, e, 0)
				i = k
				matched = true
				break
			}
			_ = matched
		}
	})
}

func ipDetector() *detector {
	return newDetector("personal.ip_address/format", "pattern", "IP address", "IPv4 and IPv6 literals; private and documentation ranges are told apart from public ones.", 45, []string{"personal.ip_address", "network.private_ip"}, func(c *ctx, emit func(classify.Match)) {
		gs := c.s.Groups
		t := c.text
		for i := 0; i+3 < len(gs); i++ {
			if gs[i+1].Sep != '.' || gs[i+2].Sep != '.' || gs[i+3].Sep != '.' {
				continue
			}
			var oct [4]int
			ok := true
			for k := 0; k < 4; k++ {
				g := gs[i+k]
				if g.N < 1 || g.N > 3 || g.Wide {
					ok = false
					break
				}
				v := atoi(t[g.Start:g.End])
				if v > 255 || g.N > 1 && t[g.Start] == '0' {
					ok = false
					break
				}
				oct[k] = v
			}
			// A longer dotted chain is a version string or similar.
			if !ok || i > 0 && gs[i].Sep == '.' || i+4 < len(gs) && gs[i+4].Sep == '.' {
				continue
			}
			start, end := gs[i].Start, gs[i+3].End
			if wordAt(t, start-1) || wordAt(t, end) {
				continue
			}
			c.ipMatch(emit, start, end, oct[0], oct[1], oct[2])
		}
		c.ipv6(emit)
	})
}

func (c *ctx) ipMatch(emit func(classify.Match), start, end, a, b, cc int) {
	private := a == 10 || a == 172 && b >= 16 && b <= 31 || a == 192 && b == 168 || a == 169 && b == 254
	doc := a == 192 && b == 0 && cc == 2 || a == 198 && b == 51 && cc == 100 || a == 203 && b == 0 && cc == 113
	switch {
	case a == 0 || a == 127 || a >= 224 && a < 240 || a == 255:
		return
	case private:
		class := "network.private_ip"
		e := newEv(-1.2)
		e.pos("format", "dotted quad in an RFC 1918 or link-local range", 1.2)
		e.selfEvident = true
		if c.wholeValue(start, end) {
			// A dotted quad alone in a cell is an address whatever the column
			// is called; a column named "address" or "name" does not argue.
			e.pos("structure", "the whole value is a dotted quad in a private range", 3.4)
			e.labelled = true
			c.fieldEvInfo(e, class, false, c.field)
		} else {
			c.fieldEv(e, class, true)
		}
		c.ctxEv(e, class, start, end)
		c.versionEv(e, start, end, false)
		c.testFieldEv(e)
		c.report(emit, class, start, end, e, 0)
	default:
		class := "personal.ip_address"
		e := newEv(-2.0)
		e.pos("format", "valid public dotted quad", 2.4)
		e.selfEvident = true
		if doc {
			e.test("test_value", "address is in a documentation range (RFC 5737)")
			e.setState(classify.StateTest)
		}
		if c.wholeValue(start, end) {
			e.pos("structure", "the whole value is a valid public dotted quad", 2.4)
			e.labelled = true
			c.fieldEvInfo(e, class, false, c.field)
		} else {
			c.fieldEv(e, class, true)
		}
		c.ctxEv(e, class, start, end)
		c.versionEv(e, start, end, a <= 31 && b <= 99 && cc <= 99)
		c.testFieldEv(e)
		c.report(emit, class, start, end, e, 0)
	}
}

// versionEv adds the evidence that a dotted quad is a version or build number:
// a column named version or build, the word "version", "build" or "release"
// just before it, a release-notes or changelog file, a heading that is only the
// number. smallQuad marks four small numbers such as 21.4.9.100.
func (c *ctx) versionEv(e *ev, start, end int, smallQuad bool) {
	t := c.text
	if f := c.fieldAt(start); f != nil && f.generic != "" && !f.test && c.startsValue(start) {
		e.neg("field_name", "the column name "+f.generic+" says this is a number, not an address", 6.0)
		e.labelled = false
		return
	}
	ls, _ := c.lineOf(start)
	head := strings.ToLower(t[max(ls, start-28):start])
	for _, w := range []string{"version", "build", "release", "ver.", "rev.", "revision", "v.", "changelog", "release notes"} {
		if k := strings.LastIndex(head, w); k >= 0 && strings.Trim(head[k+len(w):], " :=#v.\t") == "" {
			e.neg("negative_term", "the word \""+strings.TrimSpace(w)+"\" stands before the number: a version or build", 3.4)
			return
		}
	}
	if tail := strings.ToLower(t[end:min(len(t), end+16)]); strings.HasPrefix(tail, " and later") || strings.HasPrefix(tail, " or later") {
		e.neg("negative_term", "\"and later\" follows the number: a version", 3.4)
		return
	}
	if f := c.in.Field; f != "" && versionField(f) {
		e.neg("field_name", "the column names software or its version", 6.0)
		return
	}
	cont := c.in.Container
	if containsAny(cont, "release", "changelog", "change_log", "versions", "version_history") {
		e.neg("negative_term", "the file is a set of release notes or a changelog", 2.4)
	}
	if smallQuad {
		e.neg("format", "four small numbers read as a build number", 0.8)
	}
	if start > 0 && t[start-1] == ':' && start >= 2 && isAlnum(t[start-2]) && !strings.HasPrefix(t[max(0, start-8):start], "http:") {
		e.neg("format", "the number follows a colon after a name: an image tag or a version", 3.0)
	}
	if ls, _ := c.lineOf(start); !c.ipIntro(start) {
		head := strings.TrimRight(t[ls:start], " \t")
		if strings.HasSuffix(head, "#") || strings.HasSuffix(head, "//") || strings.HasSuffix(head, ".sh") || strings.HasSuffix(head, ".py") || strings.HasSuffix(head, ".js") {
			e.neg("format", "a bare number after a comment mark or a script name: a version, not a host", 1.8)
		}
	}
	if parts := strings.Split(t[start:end], "."); len(parts) == 4 && parts[0] == "10" {
		if o1, o2 := atoi(parts[1]), atoi(parts[2]); o1 <= 31 && o2 <= 31 && !c.ipIntro(start) {
			e.neg("format", "small numbers after a ten with no word that introduces an address: a version, not a host", 1.4)
		}
	}
	if q := c.s.Groups; len(q) > 0 {
		var o [4]int
		n, p := 0, start
		for n < 4 && p < end {
			k := p
			for k < end && t[k] >= '0' && t[k] <= '9' {
				k++
			}
			o[n] = atoi(t[p:k])
			n++
			p = k + 1
		}
		if n == 4 && o[0] >= 19 && o[0] <= 30 && o[1] >= 1 && o[1] <= 12 && o[2] >= 1 && o[2] <= 31 {
			e.neg("format", "year, month and day lead the number: a date-based build", 3.8)
		}
	}
}

func (c *ctx) ipv6(emit func(classify.Match)) {
	t := c.text
	for _, tk := range c.s.Tokens {
		if tk.Len() > 4 || tk.End >= len(t)-1 || t[tk.End] != ':' || tk.Start > 0 && (t[tk.Start-1] == ':' || isAlnum(t[tk.Start-1])) {
			continue
		}
		if tk.Letters+tk.Digits != tk.Len() {
			continue
		}
		end := tk.Start
		colons := 0
		for end < len(t) && end-tk.Start < 45 && (isHex(t[end]) || t[end] == ':') {
			if t[end] == ':' {
				colons++
			}
			end++
		}
		if colons < 2 {
			continue
		}
		for end > tk.Start && t[end-1] == ':' && (end-2 < tk.Start || t[end-2] != ':') {
			end--
		}
		addr, err := netip.ParseAddr(t[tk.Start:end])
		if err != nil || !addr.Is6() || addr.Is4In6() {
			continue
		}
		if end < len(t) && wordAt(t, end) {
			continue
		}
		b := addr.As16()
		class := "personal.ip_address"
		e := newEv(-2.0)
		switch {
		case b[0]&0xfe == 0xfc || b[0] == 0xfe && b[1]&0xc0 == 0x80:
			class = "network.private_ip"
			e.logit = -1.2
			e.pos("format", "IPv6 unique local or link-local address", 1.2)
			e.selfEvident = true
		case b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8:
			e.pos("format", "valid IPv6 address", 1.0)
			e.test("test_value", "address is in the documentation prefix 2001:db8::/32")
			e.setState(classify.StateTest)
		case addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast():
			continue
		default:
			e.pos("format", "valid IPv6 address", 1.0)
		}
		c.fieldEv(e, class, true)
		c.ctxEv(e, class, tk.Start, end)
		c.testFieldEv(e)
		c.report(emit, class, tk.Start, end, e, 0)
	}
}

func isHex(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F'
}

func macDetector() *detector {
	class := "personal.device_id"
	return newDetector(class+"/mac", "pattern", "MAC address", "Six hexadecimal pairs joined by colons or hyphens.", 17, []string{class}, func(c *ctx, emit func(classify.Match)) {
		t := c.text
		for _, tk := range c.s.Tokens {
			if tk.Len() != 2 || tk.End+1 >= len(t) || t[tk.End] != ':' && t[tk.End] != '-' || !isHex(t[tk.Start]) || !isHex(t[tk.Start+1]) {
				continue
			}
			sep := t[tk.End]
			if tk.Start+17 > len(t) {
				continue
			}
			ok := true
			for k := 0; k < 6; k++ {
				p := tk.Start + k*3
				if !isHex(t[p]) || !isHex(t[p+1]) || k < 5 && t[p+2] != sep {
					ok = false
					break
				}
			}
			if !ok || wordAt(t, tk.Start-1) || wordAt(t, tk.Start+17) || tk.Start > 0 && (t[tk.Start-1] == ':' || t[tk.Start-1] == '-') {
				continue
			}
			s := strings.ToLower(t[tk.Start : tk.Start+17])
			e := newEv(-1.8)
			e.selfEvident = true
			e.pos("format", "six hexadecimal pairs with one separator", 2.5)
			if s == "00"+string(sep)+"00"+string(sep)+"00"+string(sep)+"00"+string(sep)+"00"+string(sep)+"00" || strings.Count(s, "ff") == 6 {
				e.test("test_value", "all-zero or broadcast address")
				e.setState(classify.StateTest)
			}
			c.fieldEv(e, class, true)
			c.ctxEv(e, class, tk.Start, tk.Start+17)
			c.testFieldEv(e)
			c.report(emit, class, tk.Start, tk.Start+17, e, 0)
		}
	})
}

func geoDetector() *detector {
	class := "personal.geolocation"
	return newDetector(class+"/coordinates", "pattern", "Geographic coordinates", "Decimal latitude and longitude with four or more decimals, alone in a labelled field or as a pair.", wide(40), []string{class}, func(c *ctx, emit func(classify.Match)) {
		gs := c.s.Groups
		t := c.text
		type dec struct {
			start, end int
			v          float64
			decimals   int
		}
		var decs []dec
		for i := 1; i < len(gs); i++ {
			g := gs[i]
			if g.Sep != '.' || g.N < 3 || g.N > 12 || g.Wide || g.N == 3 && hemisphereAfter(t, g.End) == 0 || gs[i-1].N > 3 || gs[i-1].Wide || i > 1 && gs[i-1].Sep == '.' || i+1 < len(gs) && gs[i+1].Sep == '.' {
				continue
			}
			s := gs[i-1].Start
			neg := false
			if s > 0 && (t[s-1] == '-' || t[s-1] == '+') {
				neg = t[s-1] == '-'
				s--
			}
			f := float64(atoi(t[gs[i-1].Start:gs[i-1].End]))
			frac := 0.0
			scale := 0.1
			for _, ch := range []byte(t[g.Start:min(g.End, g.Start+8)]) {
				frac += float64(ch-'0') * scale
				scale /= 10
			}
			v := f + frac
			if neg {
				v = -v
			}
			if wordAt(t, s-1) || wordAt(t, g.End) {
				continue
			}
			end := g.End
			if q := hemisphereAfter(t, end); q > 0 {
				end = q
			}
			decs = append(decs, dec{s, end, v, g.N})
		}
		for i := 0; i < len(decs); i++ {
			d := decs[i]
			pair := false
			end := d.end
			if i+1 < len(decs) {
				n := decs[i+1]
				gap := t[d.end:n.start]
				if len(gap) <= 4 && strings.Trim(gap, ", ;/|") == "" && gap != "" && d.v >= -90 && d.v <= 90 && n.v >= -180 && n.v <= 180 {
					pair, end = true, n.end
				}
			}
			e := newEv(-3.0)
			if pair {
				e.logit = -1.5
				e.pos("structure", "latitude and longitude pair in range", wStructure+0.5)
				if d.decimals >= 5 {
					e.pos("format", "five or more decimals give a precise position", 0.8)
				}
				e.selfEvident = true
			} else if d.v < -180 || d.v > 180 {
				continue
			}
			c.fieldEv(e, class, true)
			c.ctxEv(e, class, d.start, end)
			if !pair && !e.labelled {
				continue
			}
			c.testFieldEv(e)
			switch {
			case c.publishedPosition(d.start, end):
				e.organisation = "the text gives it as the position of a place"
			case c.in.Field == "" && len(c.text) > documentSize && !c.addressAttributed(d.start, end):
				e.untied = true
			}
			c.report(emit, class, d.start, end, e, 0)
			if pair {
				i++
			}
		}
	})
}

// homeDirs are the parents of users' home directories.
var homeDirs = []string{"/home/", "/Users/", `\Users\`}

// homeDirectoryDetector reads the account name in a home directory path.
func homeDirectoryDetector() *detector {
	class := "personal.username"
	return newDetector(class+"/homedir", "structure", "Account name in a home directory", "The directory under /home/ or /Users/ is named after the account.", 80, []string{class}, func(c *ctx, emit func(classify.Match)) {
		t := c.text
		for _, dir := range homeDirs {
			for from := 0; from < len(t); {
				k := strings.Index(t[from:], dir)
				if k < 0 {
					break
				}
				a := from + k + len(dir)
				e := a
				for e < len(t) && e-a < 33 && (isAlnum(t[e]) || t[e] == '_' || t[e] == '-' || t[e] == '.') {
					e++
				}
				from = a
				name := strings.ToLower(strings.Trim(t[a:e], "."))
				if len(name) < 3 || !isLower(name[0]) || sharedHomes[name] {
					continue
				}
				ev := newEv(-1.0)
				ev.pos("structure", "the name of a home directory", 2.2)
				ev.labelled = true
				c.testFieldEv(ev)
				c.report(emit, class, a, a+len(strings.TrimRight(t[a:e], ".")), ev, 0.8)
			}
		}
	})
}

// sharedHomes are home directories that belong to no person.
var sharedHomes = toSet("runner", "ubuntu", "ec2-user", "admin", "root", "app", "deploy", "vagrant", "node", "user", "username", "you", "yourname", "shared", "public", "default", "www", "git", "jenkins", "postgres", "linuxbrew", "docker")

func isLower(b byte) bool { return b >= 'a' && b <= 'z' }

func hostDetector() *detector {
	class := "network.internal_host"
	return newDetector(class+"/zone", "pattern", "Internal host name", "A host name that ends in a private DNS zone such as .internal, .corp or .lan.", 280, []string{class}, func(c *ctx, emit func(classify.Match)) {
		t := c.text
		for _, h := range c.hitsOf("host.suffix") {
			if h.End < len(t) && (t[h.End] == '.' && h.End+1 < len(t) && isAlnum(t[h.End+1]) && !reservedTailAt(t[h.End:]) || t[h.End] == '@') {
				continue
			}
			s := h.Start
			for s > 0 && h.Start-s < 250 && (isAlnum(t[s-1]) || t[s-1] == '-' || t[s-1] == '.' || t[s-1] == '_') {
				s--
			}
			for s < h.Start && (t[s] == '.' || t[s] == '-') {
				s++
			}
			if s == h.Start || s > 0 && t[s-1] == '@' && !remoteLogin(t, loginStart(t, s-1)) {
				continue
			}
			if k := strings.LastIndexAny(t[max(0, s-14):s], "=\n"); k >= 0 && containsAny(strings.ToLower(t[max(0, s-14)+k:s]), "server=", "host=", "source=") {
				continue // inside a connection string
			}
			end := h.End
			for _, tld := range []string{".example", ".test", ".invalid"} {
				if reservedTailAt(t[end:]) && strings.HasPrefix(t[end:], tld) {
					end += len(tld)
					break
				}
			}
			e := newEv(-1.2)
			e.pos("format", "ends in a private DNS zone", 1.4)
			e.selfEvident = true
			if c.wholeValue(s, end) {
				e.pos("structure", "the whole value is a host name in a private DNS zone", 3.0)
				e.labelled = true
			}
			c.fieldEv(e, class, false)
			c.ctxEv(e, class, s, end)
			c.testFieldEv(e)
			c.report(emit, class, s, end, e, 0)
		}
		c.innerZoneHosts(emit)
		c.roleHost(emit)
	})
}

// innerZoneHosts finds names with a private zone label inside a longer
// domain ("db01.corp.example.com"): the label that marks a company network
// stands between the machine and the public registration.
func (c *ctx) innerZoneHosts(emit func(classify.Match)) {
	class := "network.internal_host"
	t := c.text
	last := -1
	for _, h := range c.hitsOf("host.inner") {
		s := h.Start
		for s > 0 && h.Start-s < 120 && (isAlnum(t[s-1]) || t[s-1] == '-' || t[s-1] == '.' || t[s-1] == '_') {
			s--
		}
		for s < h.Start && (t[s] == '.' || t[s] == '-') {
			s++
		}
		e := h.End
		for e < len(t) && e-h.End < 120 && (isAlnum(t[e]) || t[e] == '-' || t[e] == '.') {
			e++
		}
		for e > h.End && (t[e-1] == '.' || t[e-1] == '-') {
			e--
		}
		if s >= h.Start || e <= h.End || s <= last || s > 0 && (t[s-1] == '@' || t[s-1] == '/' && !strings.HasSuffix(t[:s], "://")) {
			continue // no machine name before the zone label, nothing after it, or part of an address
		}
		if tail := strings.ToLower(t[h.End:e]); !strings.Contains(tail, ".") && fileExtensions[tail] {
			continue // settings.local.json, docker-compose.local.yml
		}
		label := t[h.Start+1 : h.End-1]
		first := strings.ToLower(t[s:h.Start])
		if label == "ad" || label == "ad." {
			if !hostRole(first) {
				continue // ad.example.com is as likely an advertising host
			}
		}
		last = e
		ev := newEv(-1.2)
		ev.pos("format", "a private zone label ("+strings.ToLower(label)+") inside the domain", 1.6)
		if hostRole(first) {
			ev.pos("structure", "the first label is a machine name (role and number)", 0.8)
		}
		ev.selfEvident = true
		if c.wholeValue(s, e) {
			ev.pos("structure", "the whole value is a host name with a private zone label", 2.6)
			ev.labelled = true
		}
		c.fieldEv(ev, class, false)
		c.ctxEv(ev, class, s, e)
		c.testFieldEv(ev)
		c.report(emit, class, s, e, ev, 0)
	}
}

// hostRoles are the words that name what a machine does, as in web-01,
// db03, dc1 or app-server-03.
var hostRoles = toSet("web", "app", "api", "db", "sql", "mysql", "pg", "postgres", "mongo", "redis", "cache", "mail", "smtp", "imap", "mx", "dns", "ns", "dhcp", "dc", "ldap", "ntp", "fw", "vpn", "lb", "proxy", "gw", "gateway", "rtr", "router", "sw", "switch", "nas", "san", "esx", "vm", "srv", "svr", "server", "host", "node", "git", "ci", "jenkins", "build", "file", "fs", "print", "backup", "bkp", "nfs", "kafka", "mq", "wsus", "sccm", "jump", "bastion", "monitor", "nagios", "grafana", "prom", "elk", "vault", "docker", "k8s", "kube", "worker", "master", "edge", "core", "dist", "ap", "wlc", "ws", "pc", "lap", "exch", "sharepoint", "citrix", "rdp", "ts", "sftp", "ftp", "oracle", "hyperv", "vcenter", "idm", "ipa", "radius", "syslog", "splunk", "zabbix")

// hostRole reports a single-label machine name made of a role word, optional
// words, and a number: web-01, db03, dc1, app-server-03, sql_prod_02.
func hostRole(s string) bool {
	if len(s) < 3 || len(s) > 40 {
		return false
	}
	i := len(s)
	for i > 0 && s[i-1] >= '0' && s[i-1] <= '9' {
		i--
	}
	if i == len(s) || len(s)-i > 3 {
		return false
	}
	words := strings.FieldsFunc(s[:i], func(r rune) bool { return r == '-' || r == '_' })
	if len(words) == 0 || len(words) > 3 {
		return false
	}
	role := false
	for _, w := range words {
		if len(w) < 2 || len(w) > 10 || strings.Trim(w, "abcdefghijklmnopqrstuvwxyz") != "" {
			return false
		}
		if hostRoles[w] {
			role = true
		}
	}
	return role
}

// roleHost finds a machine name alone in a cell, or beside a word such as
// "host" or "server" in text.
func (c *ctx) roleHost(emit func(classify.Match)) {
	t := c.text
	if len(t) < 3 || len(t) > 44 || t[len(t)-1] < '0' || t[len(t)-1] > '9' && (t[len(t)-1] != ' ' && t[len(t)-1] != '\n') {
		return
	}
	a, b := c.trimmed()
	if a >= b || b-a > 40 || b-a < 3 || t[b-1] < '0' || t[b-1] > '9' || !c.wholeValue(a, b) {
		return
	}
	if !hostRole(strings.ToLower(t[a:b])) {
		return
	}
	class := "network.internal_host"
	e := newEv(-1.2)
	e.pos("format", "a machine name: a role word and a number", 1.4)
	e.pos("structure", "the whole value is a machine name", 3.0)
	e.labelled = true
	c.fieldEvInfo(e, class, false, c.field)
	c.testFieldEv(e)
	c.report(emit, class, a, b, e, 0.97)
}

// reservedTailAt recognises the reserved example and test top-level domains
// that follow a private zone label ("db.internal.example").
func reservedTailAt(s string) bool {
	for _, tld := range []string{".example", ".test", ".invalid"} {
		if strings.HasPrefix(s, tld) && (len(s) == len(tld) || !isAlnum(s[len(tld)])) {
			return true
		}
	}
	return false
}

// hemisphereAfter returns the offset just past a hemisphere letter (N, S, E or
// W, optionally after a space) that follows a decimal at p, or 0 when there is none.
func hemisphereAfter(t string, p int) int {
	q := p
	if q < len(t) && t[q] == ' ' {
		q++
	}
	if q < len(t) && strings.IndexByte("NSEWnsew", t[q]) >= 0 && (q+1 >= len(t) || !isAlnum(t[q+1])) {
		return q + 1
	}
	return 0
}

var fileExtensions = toSet("json", "yaml", "yml", "js", "mjs", "ts", "tsx", "jsx", "py", "env", "conf", "cfg", "ini", "toml", "xml", "txt", "md", "sh", "log", "php", "rb", "go", "rs", "html", "css", "properties", "lock", "bak", "sample", "example", "dist", "tmpl", "tpl", "sql", "csv", "pem", "key", "crt", "cer", "gradle", "plist", "bat", "ps1", "java", "cs", "scss", "vue", "svelte")

// startsValue reports whether the match opens the value of its column or key,
// so that the name speaks for it; a second value further along the line does
// not belong to the first key.
func (c *ctx) startsValue(start int) bool {
	if c.in.Field != "" {
		a, _ := c.trimmed()
		return start == a
	}
	p := c.pairContaining(start)
	return p == nil || p.vs == start
}

// roleLocalParts are mailbox names of a function: nobody's own address.
var roleLocalParts = toSet("info", "contact", "contacts", "support", "help", "helpdesk", "sales", "press", "media", "pr", "careers", "career", "jobs", "job", "recruiting", "recruitment", "recruiter", "hr", "privacy", "dpo", "legal", "compliance", "billing", "accounts", "accounting", "finance", "admin", "administrator", "office", "hello", "hi", "team", "service", "services", "customerservice", "customer-service", "customercare", "noreply", "no-reply", "donotreply", "do-not-reply", "postmaster", "webmaster", "hostmaster", "abuse", "security", "marketing", "newsletter", "news", "feedback", "enquiries", "enquiry", "inquiries", "inquiry", "orders", "order", "booking", "bookings", "reservations", "reception", "general", "mail", "post", "kontakt", "datenschutz", "presse", "bewerbung", "bewerbungen", "karriere", "vertrieb", "kundenservice", "zentrale", "buero", "büro", "contacto", "ventas", "soporte", "rrhh", "privacidad", "prensa", "atencion", "atención", "contato", "privacidade", "imprensa", "vendas", "suporte", "contatti", "vendite", "assistenza", "stampa", "klantenservice", "persbericht", "verkoop", "biuro", "obsluga", "kundtjanst", "kundtjänst", "kontor", "お問い合わせ", "info-de", "info-fr", "mailbox", "alerts", "notifications", "notify", "status", "ops", "devops", "it", "itsupport", "security-team", "trust", "ethics", "whistleblower", "speakers", "events", "partners", "partnerships", "investors", "ir", "membership", "donations", "volunteer", "studio", "shop", "store", "reservierung", "anfragen", "empfang",
	"returns", "return", "all", "everyone", "staff", "facilities", "payable", "receivable", "payroll", "purchasing", "procurement", "claims", "complaints", "safety", "warehouse", "logistics", "dispatch", "shipping", "comptabilite", "compta", "facturation", "rechnung", "buchhaltung", "contabilidad", "facturas", "contabilita", "fatture", "contabilidade", "boekhouding", "faktura", "fakturor", "ksiegowosc")

// roleMailbox reports a local part that names a function or a team: every word
// of it is a role word ("accounts.payable", "ops-alerts", "press+uk").
func roleMailbox(local string) bool {
	l := strings.ToLower(local)
	if i := strings.IndexByte(l, '+'); i > 0 {
		l = l[:i]
	}
	if roleLocalParts[l] {
		return true
	}
	words := strings.FieldsFunc(l, func(r rune) bool { return r == '.' || r == '-' || r == '_' })
	if len(words) < 2 {
		return false
	}
	for _, w := range words {
		if !roleLocalParts[w] && !roleWords[w] {
			return false
		}
	}
	return true
}

// roleWords complete a role in a local part of several words.
var roleWords = toSet("payable", "receivable", "department", "dept", "group", "desk", "line", "request", "requests", "request", "service", "de", "uk", "us", "fr", "es", "it", "nl", "se", "pl", "jp", "cn", "in", "emea", "apac", "global")

// placeholderMailboxes are the words that stand where a name would be in a
// sample address.
var placeholderMailboxes = toSet("first.last", "firstname.lastname", "firstname", "lastname", "name", "your.name", "yourname", "your.email", "youremail", "email", "user", "username", "someone", "somebody", "example", "vorname.nachname", "max.mustermann", "erika.mustermann", "prenom.nom", "jean.dupont", "nombre.apellido", "nome.cognome", "nome.sobrenome", "voornaam.achternaam", "fornamn.efternamn", "imie.nazwisko", "john.doe", "jane.doe", "test.user", "xxx")

func placeholderMailbox(local string) bool { return placeholderMailboxes[strings.ToLower(local)] }

// switchboard reports a word such as "Zentrale", "standard" or "reception"
// right before a number on the same line.
func (c *ctx) switchboard(start int) bool {
	ls, _ := c.lineOf(start)
	for _, h := range c.hitsOf("biz.switchboard") {
		if h.End <= start && h.Start >= max(ls, start-40) {
			return true
		}
	}
	return false
}

// lineHasAt reports an at sign on the line of the offset.
func (c *ctx) lineHasAt(p int) bool {
	ls, le := c.lineOf(p)
	for _, a := range c.s.Ats {
		if a >= ls && a < le {
			return true
		}
	}
	return false
}

// ipIntro reports a word right before a dotted quad that introduces an
// address: from, to, at, via, host, server and the like, or an equals sign.
func (c *ctx) ipIntro(start int) bool {
	ls, _ := c.lineOf(start)
	head := strings.ToLower(c.text[max(ls, start-24):start])
	if strings.Contains(head, "://") || strings.HasSuffix(strings.TrimRight(head, " "), "=") {
		return true
	}
	words := strings.FieldsFunc(head, func(r rune) bool { return !unicode.IsLetter(r) && r != '-' })
	for k := len(words) - 1; k >= 0 && k >= len(words)-2; k-- {
		if ipIntroWords[words[k]] {
			return true
		}
	}
	return false
}

var ipIntroWords = toSet("from", "to", "at", "on", "via", "host", "hostname", "ip", "addr", "address", "gateway", "server", "ssh", "ping", "dns", "src", "dst", "for", "by", "listen", "allow", "deny", "peer", "next-hop", "route", "connect", "connected", "client", "remote", "target", "scanned", "reached", "port")

// versionField reports a column or key that holds software or its release.
func versionField(f string) bool {
	if i := strings.LastIndexByte(f, '.'); i >= 0 {
		f = f[i+1:]
	}
	if containsAny(f, "version", "firmware", "software", "release", "build") {
		return true
	}
	switch f {
	case "app", "application", "sdk", "ver", "os":
		return true
	}
	return false
}

var remoteCommands = []string{"ssh ", "scp ", "sftp ", "rsync "}

// loginStart finds where the account name before an @ begins.
func loginStart(t string, at int) int {
	for at > 0 && isMailByte(t[at-1]) {
		at--
	}
	return at
}

// remoteLogin reports that the account@host at p is an argument of a command
// that opens a session on a machine.
func remoteLogin(t string, p int) bool {
	line := t[max(strings.LastIndexByte(t[:p], '\n')+1, p-80):p]
	for _, cmd := range remoteCommands {
		if strings.HasPrefix(line, cmd) || strings.Contains(line, " "+cmd) {
			return true
		}
	}
	return false
}

func privateZone(domain string) bool {
	d := strings.ToLower(domain)
	for _, z := range []string{".internal", ".corp", ".lan", ".intranet", ".intra", ".local", ".localdomain", ".home.arpa"} {
		if strings.HasSuffix(d, z) {
			return true
		}
	}
	return false
}
