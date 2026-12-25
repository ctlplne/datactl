package db_test

import (
	"os"
	"regexp"
	"testing"
)

func documentedFunctions(t *testing.T) []string {
	t.Helper()
	body, err := os.ReadFile("../../docs/architecture/tenancy.md")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, m := range regexp.MustCompile("(?m)^\\| `([a-z_]+)`").FindAllStringSubmatch(string(body), -1) {
		out = append(out, m[1])
	}
	return out
}
