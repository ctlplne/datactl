package mysql

import "testing"

func TestDatabasePatterns(t *testing.T) {
	cases := []struct {
		pattern, name string
		wild, fold    bool
		want          bool
	}{
		{"app", "app", true, false, true},
		{"app", "App", true, false, false},
		{"app", "App", true, true, true},
		{"app%", "application", true, false, true},
		{"app%", "ap", true, false, false},
		{"%", "anything", true, false, true},
		{"%app%", "myapplication", true, false, true},
		{"a_p", "app", true, false, true},
		{"a_p", "aapp", true, false, false},
		{`a\_p`, "a_p", true, false, true},
		{`a\_p`, "app", true, false, false},
		{`a\%p`, "a%p", true, false, true},
		{`a\%p`, "axp", true, false, false},
		{`a\\p`, `a\p`, true, false, true},
		{"app_1", "appX1", true, false, true},
		{"app_1", "app_1", true, false, true},
		{"a%b%c", "aXXbYYc", true, false, true},
		{"a%b%c", "aXXbYY", true, false, false},
		{"%%x", "x", true, false, true},
		// With partial revokes on, wildcards are plain characters.
		{"app_1", "appX1", false, false, false},
		{"app_1", "app_1", false, false, true},
		{"app%", "app%", false, false, true},
		{"app%", "application", false, false, false},
		{`app\_1`, "app_1", false, false, false}, // no escapes either: the pattern is a literal name
		{`app\_1`, `app\_1`, false, false, true},
	}
	for _, c := range cases {
		if got := matchDB(c.pattern, c.name, c.wild, c.fold); got != c.want {
			t.Errorf("matchDB(%q, %q, wild=%v, fold=%v) = %v, want %v", c.pattern, c.name, c.wild, c.fold, got, c.want)
		}
	}
}

func TestPatternRankFollowsTheServersSortOrder(t *testing.T) {
	if patternRank("appdb", true) != 128 || patternRank(`app\_db`, true) != 128 {
		t.Error("a pattern without wildcards ranks highest, escapes included")
	}
	if patternRank("app%", true) <= patternRank("ap%", true) || patternRank("ap%", true) <= patternRank("%", true) {
		t.Error("a longer literal prefix ranks higher")
	}
	if patternRank("a_b", true) != 2 || patternRank(`a\_b%`, true) != 5 {
		t.Errorf("positions: %d %d", patternRank("a_b", true), patternRank(`a\_b%`, true))
	}
	if patternRank("app_%", false) != 128 {
		t.Error("with wildcards off every pattern is exact")
	}
	if patternRank("a"+string(make([]byte, 0))+"%", true) != 2 || patternRank("%", true) != 1 {
		t.Error("rank of a leading wildcard")
	}
	long := make([]byte, 200)
	for i := range long {
		long[i] = 'a'
	}
	if patternRank(string(long)+"%", true) != 127 {
		t.Error("rank is capped at 127")
	}
}

func TestHasWildcardIgnoresEscapes(t *testing.T) {
	if hasWildcard("plain") || hasWildcard(`a\_b`) || hasWildcard(`a\%`) {
		t.Error("escaped characters are not wildcards")
	}
	if !hasWildcard("a_b") || !hasWildcard("ab%") {
		t.Error("unescaped wildcards missed")
	}
	if unescapeDB(`a\_b\\c`) != `a_b\c` {
		t.Errorf("unescape: %q", unescapeDB(`a\_b\\c`))
	}
}
