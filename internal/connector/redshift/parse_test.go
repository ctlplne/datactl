package redshift

import (
	"slices"
	"testing"
)

func FuzzProviderAnswers(f *testing.F) {
	f.Add(`["email"]`, `"a"."b""c"`, "a/b")
	f.Add(`[`, "permission denied for relation x", "%2F")
	f.Fuzz(func(t *testing.T, columns, text, path string) {
		_ = columnList(columns)
		_ = databaseError(text).Error()
		if r, err := parseRef(text); err == nil {
			_ = r.revoke() + r.grant(true)
		}
		if _, err := parseRef(columns); err == nil {
			t.Log("a reference")
		}
		if got := pathNames(objectPath(path, text)); !slices.Equal(got, []string{path, text}) {
			t.Errorf("%q %q: %q", path, text, got)
		}
	})
}
