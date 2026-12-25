package connector

import "testing"

func TestScopeMatch(t *testing.T) {
	cases := []struct {
		name string
		s    Scope
		path string
		want bool
	}{
		{"everything", Scope{}, "public/orders", true},
		{"exact", Scope{Include: []string{"public/orders"}}, "public/orders", true},
		{"prefix covers children", Scope{Include: []string{"public"}}, "public/orders", true},
		{"prefix does not cover similar name", Scope{Include: []string{"public"}}, "public2/orders", false},
		{"star is one element", Scope{Include: []string{"public/*"}}, "public/a/b", false},
		{"double star", Scope{Include: []string{"exports/**/*.csv"}}, "exports/2026/q1/pay.csv", true},
		{"double star direct child", Scope{Include: []string{"exports/**/*.csv"}}, "exports/pay.csv", true},
		{"exclude wins", Scope{Include: []string{"public"}, Exclude: []string{"public/tmp_*"}}, "public/tmp_1", false},
	}
	for _, c := range cases {
		if got, _ := c.s.Match(c.path); got != c.want {
			t.Errorf("%s: Match(%q) = %v, want %v", c.name, c.path, got, c.want)
		}
	}
}

func TestScopeMayContainNeverSkipsMatches(t *testing.T) {
	scopes := []Scope{
		{},
		{Include: []string{"public/orders"}},
		{Include: []string{"exports/**/*.csv"}},
		{Include: []string{"a/*/c"}},
		{Exclude: []string{"archive/**"}},
	}
	paths := []string{"public/orders", "exports/2026/q1/pay.csv", "exports/pay.csv", "a/b/c", "a/x/c", "archive/old", "other"}
	for _, s := range scopes {
		for _, p := range paths {
			ok, _ := s.Match(p)
			if !ok {
				continue
			}
			for i := range p {
				if p[i] == '/' && !s.MayContain(p[:i]) {
					t.Errorf("scope %+v skips container %q although %q matches", s, p[:i], p)
				}
			}
		}
	}
	if (Scope{Exclude: []string{"archive/**"}}).MayContain("archive") {
		t.Error("an excluded branch should be skipped")
	}
}
