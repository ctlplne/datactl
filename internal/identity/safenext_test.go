package identity_test

import (
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/identity"
)

func TestSafeNextKeepsRedirectsInsideTheConsole(t *testing.T) {
	cases := map[string]string{
		"":                             "/",
		"/":                            "/",
		"/people":                      "/people",
		"/people?q=a&b=c#x":            "/people?q=a&b=c#x",
		"/explore/findings/fnd_1":      "/explore/findings/fnd_1",
		"//x":                          "/",
		"//evil.example/a":             "/",
		"/\\x":                         "/",
		"/\t/x":                        "/",
		"/\n/x":                        "/",
		"/\r/x":                        "/",
		"/\x00/x":                      "/",
		"/\x7f/x":                      "/",
		"/a\tb":                        "/",
		"/a\\b":                        "/",
		"/%09/x":                       "/%09/x", // stays text: the browser does not decode it before it decides where to go
		"/%2F/x":                       "/",      // decodes to a second slash
		"https:x":                      "/",
		"https://evil.example":         "/",
		"javascript:alert(1)":          "/",
		"people":                       "/",
		"/\u202e/x":                    "/",
		"/é":                           "/",
		"/" + strings.Repeat("a", 600): "/",
	}
	for in, want := range cases {
		if got := identity.SafeNext(in); got != want {
			t.Errorf("SafeNext(%q) = %q, want %q", in, got, want)
		}
	}
}
