package parse

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestEveryReasonIsExplained: an operator who sees a code has to find it in the
// reference, and the reference must not describe codes that no longer exist.
func TestEveryReasonIsExplained(t *testing.T) {
	page, err := os.ReadFile("../../docs/reference/file-formats.md")
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	call := regexp.MustCompile(`\b(?:degrade|Degrade|AddReason|fail|warn)\((?:Status\w+, )?"([a-z_0-9]+)"`)
	used := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range call.FindAllStringSubmatch(string(src), -1) {
			used[m[1]] = true
		}
	}
	if len(used) < 40 {
		t.Fatalf("only %d codes were found in the code: this test looks in the wrong place", len(used))
	}
	_, table, _ := strings.Cut(string(page), "## Reasons")
	told := map[string]bool{}
	for _, m := range regexp.MustCompile("`([a-z]+_[a-z_]+|truncated|canceled)`").FindAllStringSubmatch(table, -1) {
		told[m[1]] = true
	}
	for code := range used {
		if !told[code] {
			t.Errorf("%s is not explained in docs/reference/file-formats.md", code)
		}
	}
	for code := range told {
		if !used[code] {
			t.Errorf("docs/reference/file-formats.md explains %s, which the parser never reports", code)
		}
	}
	for _, s := range []Status{StatusComplete, StatusPartial, StatusUnsupported, StatusEncrypted, StatusCorrupt, StatusEmpty} {
		if !strings.Contains(string(page), "| `"+string(s)+"` |") {
			t.Errorf("the status %s is not explained", s)
		}
	}
}
