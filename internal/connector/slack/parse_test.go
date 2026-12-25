package slack

import (
	"encoding/json"
	"testing"
	"unicode/utf8"
)

// What Slack answers and what is on record are input that nobody controls.
func FuzzAnswers(f *testing.F) {
	f.Add(`{"id":"F1","shares":{"public":{"C1":[]}},"channels":["C1"],"url_private":"https://files.slack.com/x"}`, "1512085950.000216", "slack://T0001/day/C0GEN/2026-03-10")
	f.Add(`{"ts":"x","edited":{"ts":"-1"},"reply_count":-5}`, "9999999999999999999.1", `{"v":1,"op":"kick","c":"C","u":"U"}`)
	f.Fuzz(func(t *testing.T, doc, when, ref string) {
		var x file
		_ = json.Unmarshal([]byte(doc), &x)
		var m message
		_ = json.Unmarshal([]byte(doc), &m)
		_ = fileHost(x.Download)
		if at := stamp(when); !at.IsZero() && at.Unix() < 0 {
			t.Fatal("a time before 1970")
		}
		_, _ = parseRef(ref)
		_, _ = parseCursor(ref)
		if parts, ok := parseID(team, ref); ok {
			for _, p := range parts {
				if p == "" || p == "." || p == ".." {
					t.Fatalf("%q", ref)
				}
			}
		}
		if msg := (apiError{code: when, needed: safeScope(ref)}).wrap("m").Error(); !utf8.ValidString(safeScope(ref)) || msg == "" {
			t.Fatal("unreadable")
		}
	})
}
