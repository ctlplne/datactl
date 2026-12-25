package archtest

import (
	"os"
	"regexp"
	"testing"
)

// TestTheGateAndCIUseTheSameLinter compares the linter that `make lint`
// installs with the one of the CI job. With two versions a push that passed
// here fails there.
func TestTheGateAndCIUseTheSameLinter(t *testing.T) {
	version := func(file, pattern string) string {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		m := regexp.MustCompile(pattern).FindSubmatch(b)
		if m == nil {
			t.Fatalf("%s does not pin golangci-lint as this test expects: %s", file, pattern)
		}
		return string(m[1])
	}
	local := version("../../Makefile", `(?m)^GOLANGCI_VERSION := (v\d+\.\d+\.\d+)$`)
	remote := version("../../.github/workflows/ci.yml", `golangci/golangci-lint-action@[^\n]*\n\s+with:\n\s+version: (v\d+\.\d+\.\d+)\n`)
	if local != remote {
		t.Errorf("make lint uses golangci-lint %s, CI uses %s", local, remote)
	}
}
