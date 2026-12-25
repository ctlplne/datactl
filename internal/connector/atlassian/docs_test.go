package atlassian

import (
	"os"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/connector"
)

// The operator page is checked against the code so that it cannot drift.
func TestTheOperatorPageDescribesTheSettingsScopesAndErrors(t *testing.T) {
	b, err := os.ReadFile("../../../docs/operators/sources/atlassian.md")
	if err != nil {
		t.Fatal(err)
	}
	page := string(b)
	for _, d := range []connector.Descriptor{confluenceDescriptor, jiraDescriptor} {
		for _, s := range d.Settings {
			if !strings.Contains(page, "`"+s.Key+"`") {
				t.Errorf("the page does not describe the setting %s", s.Key)
			}
		}
		for _, p := range d.Permissions {
			if !strings.Contains(page, "`"+p.Grant+"`") {
				t.Errorf("the page does not mention the scope %s", p.Grant)
			}
		}
	}
	for _, want := range []string{"`ErrCredential`", "`ErrThrottled`", "`connector.ErrDenied`", "`connector.ErrNotFound`", "`connector.ErrCursorExpired`",
		"## What has been tested", "## Set up", "## What is read", "## Who can read", "## Changes", "## Load", "## Limits", "## Removing access",
		"Nothing has run against a real Atlassian site"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
}

func TestLeavingNamesWhatWasSetUp(t *testing.T) {
	text := func(c connector.Leaver, set map[string]string) string {
		var out []string
		for _, s := range c.Leaving(connector.Config{Settings: set}, "") {
			out = append(out, s.Title)
		}
		return strings.Join(out, "\n")
	}
	if v := text(&confluenceKind{}, nil); strings.Contains(v, "changes") || !strings.Contains(v, "Confluence token") {
		t.Errorf("%s", v)
	}
	if v := text(&confluenceKind{}, map[string]string{"change_user": "x"}); !strings.Contains(v, "token for changes") {
		t.Errorf("%s", v)
	}
	if v := text(&jiraKind{}, nil); !strings.Contains(v, "Jira token") {
		t.Errorf("%s", v)
	}
}

// Markup and answers come from content that anybody may write.
func FuzzContent(f *testing.F) {
	f.Add(`<p>a &amp; b<![CDATA[c]]></p><`, `{"v":1,"op":"restriction","page":"1","user":"u"}`)
	f.Add(`<![CDATA[`, `{}`)
	f.Fuzz(func(t *testing.T, markup, ref string) {
		if len(plain(markup)) > len(markup)+1 {
			t.Fatal("text grew")
		}
		if r, err := parseRef(ref); err == nil && !r.whole() {
			t.Fatal("half a reference")
		}
		b := base{cl: &client{product: Confluence}, set: &settings{cloud: "c"}}
		if parts, ok := b.parseID(ref); ok {
			for _, p := range parts {
				if p == "" || p == "." || p == ".." {
					t.Fatalf("%q", ref)
				}
			}
		}
	})
}
