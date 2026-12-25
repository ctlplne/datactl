package classify

import (
	"math/rand/v2"
	"strings"
	"testing"
)

func TestScanGroupsAndSeparators(t *testing.T) {
	s := NewScan("SSN 123-45-6789, call (415) 555-0132 or +44 20 7946 0958; ２０２４－０１－１５ १४/०३/१९८५ x12y")
	var got []string
	for _, g := range s.Groups {
		got = append(got, string(s.AppendDigits(nil, g)))
	}
	want := []string{"123", "45", "6789", "415", "555", "0132", "44", "20", "7946", "0958", "2024", "01", "15", "14", "03", "1985", "12"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("groups = %v", got)
	}
	// 123-45-6789 is one chain joined by hyphens; the comma breaks the chain.
	if s.Groups[1].Sep != '-' || s.Groups[2].Sep != '-' || s.Groups[3].Sep != 0 {
		t.Errorf("separators: %q %q %q", s.Groups[1].Sep, s.Groups[2].Sep, s.Groups[3].Sep)
	}
	if s.Groups[4].Sep != 'p' || s.Groups[5].Sep != '-' {
		t.Errorf("parenthesis chain: %q %q", s.Groups[4].Sep, s.Groups[5].Sep)
	}
	if !s.Groups[10].Wide || s.Groups[10].Sep != 0 && s.Groups[11].Sep != '-' {
		t.Errorf("full-width digits and hyphen not recognised: %+v %+v", s.Groups[10], s.Groups[11])
	}
	if s.Digits(0, 2) != "123456789" {
		t.Errorf("Digits = %q", s.Digits(0, 2))
	}
	if e := s.ChainEnd(0, 8); e != 2 {
		t.Errorf("ChainEnd = %d", e)
	}
}

func TestScanTokensLinesAts(t *testing.T) {
	text := "Hello wörld a@b.c\nsecond_line 42\r\nÜber"
	s := NewScan(text)
	if len(s.Lines) != 3 || s.Lines[0] != 0 || text[s.Lines[1]-1] != '\n' {
		t.Errorf("lines = %v", s.Lines)
	}
	if len(s.Ats) != 1 || text[s.Ats[0]] != '@' {
		t.Errorf("ats = %v", s.Ats)
	}
	if len(s.Lower) != len(text) {
		t.Fatalf("folded text length %d != %d", len(s.Lower), len(text))
	}
	if !strings.Contains(s.Lower, "über") || !strings.Contains(s.Lower, "hello") {
		t.Errorf("fold: %q", s.Lower)
	}
	var toks []string
	for _, tk := range s.Tokens {
		toks = append(toks, text[tk.Start:tk.End])
	}
	if strings.Join(toks, "|") != "Hello|wörld|a|b|c|second_line|42|Über" {
		t.Errorf("tokens = %v", toks)
	}
	if tk := s.Tokens[5]; tk.Letters != 10 || tk.Digits != 0 {
		t.Errorf("token shape %+v", tk)
	}
}

func TestMatcherAgainstNaiveSearch(t *testing.T) {
	pats := []Pattern{
		{Text: "ssn", Flags: WordStart | WordEnd}, {Text: "social security", Flags: WordStart | WordEnd},
		{Text: "AKIA", Flags: CaseSensitive | WordStart}, {Text: "straße", Flags: WordEnd},
		{Text: "年"}, {Text: "a"}, {Text: "ab"}, {Text: "abab"},
	}
	m := NewMatcher(pats)
	rng := rand.New(rand.NewPCG(5, 6))
	alphabet := []string{"a", "b", " ", "ssn", "SSN", "Social Security", "AKIA", "akia", "Straße", "年", "_", "x"}
	for iter := 0; iter < 300; iter++ {
		var b strings.Builder
		for k := 0; k < rng.IntN(30); k++ {
			b.WriteString(alphabet[rng.IntN(len(alphabet))])
		}
		text := b.String()
		s := NewScan(text)
		got := map[[3]int]bool{}
		for _, h := range s.Hits(m) {
			got[[3]int{h.Start, h.End, h.Pat}] = true
		}
		want := map[[3]int]bool{}
		for pi, p := range pats {
			for i := 0; i+len(p.Text) <= len(text); i++ {
				seg := text[i : i+len(p.Text)]
				fold := foldString(seg)
				ok := fold == foldString(p.Text)
				if p.Flags&CaseSensitive != 0 {
					ok = ok && seg == p.Text
				}
				if ok && p.Flags&WordStart != 0 && i > 0 && isWordByte(text[i-1]) {
					ok = false
				}
				if ok && p.Flags&WordEnd != 0 && i+len(p.Text) < len(text) && isWordByte(text[i+len(p.Text)]) {
					ok = false
				}
				if ok {
					want[[3]int{i, i + len(p.Text), pi}] = true
				}
			}
		}
		if len(got) != len(want) {
			t.Fatalf("text %q: got %d hits, want %d", text, len(got), len(want))
		}
		for k := range want {
			if !got[k] {
				t.Fatalf("text %q: missing hit %v", text, k)
			}
		}
	}
}

func TestInputScanIsCachedAndRefreshed(t *testing.T) {
	in := Input{Text: "abc 123"}
	a := in.Scan()
	if in.Scan() != a {
		t.Error("scan not cached")
	}
	in.Text = "abc 1234"
	if b := in.Scan(); b == a || b.Text != in.Text {
		t.Error("scan not rebuilt after the text changed")
	}
}

func TestScanHandlesTruncatedUTF8(t *testing.T) {
	for _, s := range []string{"\xef", "\xef\xbc", "a\xe0\xa5", "\xd9", "１２\xef\xbc", "\xff\xff"} {
		sc := NewScan(s)
		for _, g := range sc.Groups {
			if g.Start < 0 || g.End > len(s) || g.Start >= g.End {
				t.Errorf("%q: bad group %+v", s, g)
			}
			sc.AppendDigits(nil, g)
		}
	}
}
