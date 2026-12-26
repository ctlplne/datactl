package crypto

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"strings"
	"testing"
)

func names(t *testing.T) NameKey {
	t.Helper()
	k, _ := GenerateKey()
	return NameKeyFrom(k)
}

func TestSealedNamesOpenWithTheirKeyOnly(t *testing.T) {
	a, b := names(t), names(t)
	r := rand.New(rand.NewPCG(1, 2))
	for range 2000 {
		raw := make([]byte, 1+r.IntN(300))
		for i := range raw {
			raw[i] = byte(r.IntN(256))
		}
		name := string(raw)
		s := a.Seal(name)
		if s != a.Seal(name) {
			t.Fatal("the same name has two seals")
		}
		if got, err := a.Open(s); err != nil || got != name {
			t.Fatalf("%q came back as %q: %v", name, got, err)
		}
		if _, err := b.Open(s); !errors.Is(err, ErrSeal) {
			t.Fatalf("another key opens a seal: %v", err)
		}
		if strings.ContainsAny(s[1:], "/*~ \n\"'.") || Seals.FindString(s) != s {
			t.Fatalf("a seal that cannot stand in a path or a text: %s", s)
		}
		if !strings.Contains(name, "\x00") && len(name) > 3 && strings.Contains(s, name) {
			t.Fatalf("a seal shows its name: %s", s)
		}
		// One changed character is noticed.
		at := 1 + r.IntN(len(s)-1)
		c := byte('a')
		if s[at] == c {
			c = 'b'
		}
		if got, err := a.Open(s[:at] + string(c) + s[at+1:]); err == nil && got == name && at < len(s)-1 {
			t.Fatalf("a changed seal opens")
		} else if err == nil && got != name {
			t.Fatalf("a changed seal opens as %q", got)
		}
	}
	if a.Seal("") != "" {
		t.Error("an empty name has a seal")
	}
	if a.ID() == b.ID() || strings.Contains(a.ID(), string(a.mac)) {
		t.Error("the identity of a key")
	}
}

// Names that differ only in what padding looks like stay different names.
func TestPaddingIsNotPartOfAName(t *testing.T) {
	k := names(t)
	seen := map[string]string{}
	for _, n := range []string{"a", "a\x00", "a\x01", "a\x01\x00", "\x00", "\x01", strings.Repeat("x", 15), strings.Repeat("x", 16), strings.Repeat("x", 15) + "\x01"} {
		s := k.Seal(n)
		if other, dup := seen[s]; dup {
			t.Errorf("%q and %q have one seal", n, other)
		}
		seen[s] = n
		if got, err := k.Open(s); err != nil || got != n {
			t.Errorf("%q came back as %q: %v", n, got, err)
		}
	}
	// The length shows only in steps.
	if len(k.Seal("a")) != len(k.Seal(strings.Repeat("a", 15))) {
		t.Error("the length of a short name shows")
	}
}

func TestOpenRefusesWhatIsNoSeal(t *testing.T) {
	k := names(t)
	for _, s := range []string{"", "~", "report.csv", "~report.csv", "~$letter.docx", "~abc", SealMark + strings.Repeat("a", 45), SealMark + strings.Repeat("a", 46), strings.TrimPrefix(k.Seal("x"), SealMark)} {
		if got, err := k.Open(s); !errors.Is(err, ErrSeal) || got != "" {
			t.Errorf("%q opens as %q: %v", s, got, err)
		}
	}
}

func TestRevealOpensEveryNameInAText(t *testing.T) {
	k, other := names(t), names(t)
	foreign := other.Seal("somebody else")
	text := "share/" + k.Seal("hr") + "/" + k.Seal("people \"new\".csv") + " is read by " + k.Seal("Ilse") + ", not by " + foreign + " or ~$lock"
	if got, want := k.Reveal(text, nil), `share/hr/people "new".csv is read by Ilse, not by `+foreign+` or ~$lock`; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	inJSON, _ := json.Marshal(map[string]string{"path": k.Seal("a \"b\"\\c")})
	out := k.Reveal(string(inJSON), func(s string) string { b, _ := json.Marshal(s); return string(b[1 : len(b)-1]) })
	var back map[string]string
	if err := json.Unmarshal([]byte(out), &back); err != nil || back["path"] != "a \"b\"\\c" {
		t.Errorf("%s: %v", out, err)
	}
}

func TestDigestsOfASiteAreItsOwn(t *testing.T) {
	a, b := names(t), names(t)
	if !bytes.Equal(a.Digest([]byte("x"), 8), a.Digest([]byte("x"), 8)) || bytes.Equal(a.Digest([]byte("x"), 8), b.Digest([]byte("x"), 8)) || bytes.Equal(a.Digest([]byte("x"), 8), a.Digest([]byte("y"), 8)) {
		t.Error("digests")
	}
	if n := len(a.Digest([]byte("x"), 8)); n != 8 {
		t.Errorf("%d bytes", n)
	}
}

func FuzzOpenName(f *testing.F) {
	k, _ := GenerateKey()
	n := NameKeyFrom(k)
	f.Add(n.Seal("report.csv"))
	f.Add("~aaaa")
	f.Fuzz(func(t *testing.T, s string) {
		if name, err := n.Open(s); err == nil && n.Seal(name) != s {
			// Only the unused bits at the end of the text may differ.
			if again, err := n.Open(n.Seal(name)); err != nil || again != name {
				t.Fatalf("%q opens as %q", s, name)
			}
		}
	})
}
