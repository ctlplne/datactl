package archtest

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// outbound matches the ways product code can reach another host or program:
// dialling, HTTP and mail clients, database connections, name lookups and
// starting a program.
var outbound = regexp.MustCompile(`\bnet\.(Dial|DialTimeout|DialTCP|DialUDP|DialUnix|DialIP|Dialer|DefaultResolver|Resolver|Lookup[A-Za-z]*)\b` +
	`|\bhttp\.(Client\{|Transport\{|DefaultClient|DefaultTransport|Get\(|Head\(|Post\(|PostForm\(|NewRequest)` +
	`|\btls\.(Dial|DialWithDialer|Dialer)\b|\bsmtp\.(Dial|NewClient|SendMail)\(|\bpgx(pool)?\.(Connect|ConnectConfig|NewWithConfig)\(|\bexec\.Command(Context)?\(`)

// Test helpers are not linked into a product.
var testHelpers = []string{"internal/api/apitest", "internal/connector/connectortest", "internal/db/dbtest", "internal/testminio", "internal/testpg"}

const flowsPage = "../../docs/architecture/data-flows.md"

// opensOutbound says whether the source of one Go file can open a connection or
// start a program. Importing the egress policy or the S3 client counts.
func opensOutbound(t *testing.T, path string, src []byte) bool {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), path, src, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	for _, im := range f.Imports {
		p, err := strconv.Unquote(im.Path.Value)
		if err != nil {
			t.Fatal(err)
		}
		if p == module+"/internal/netx" || p == "github.com/aws/aws-sdk-go-v2/service/s3" {
			return true
		}
	}
	for line := range strings.Lines(string(src)) {
		if code, _, _ := strings.Cut(line, "//"); outbound.MatchString(code) || strings.Contains(line, "://") && outbound.MatchString(line) {
			return true
		}
	}
	return false
}

// TestEveryOutboundPackageIsInTheDataFlows keeps docs/architecture/data-flows.md
// complete: a new package that can reach another host has to be described there,
// and a row for code that no longer can has to go.
func TestEveryOutboundPackageIsInTheDataFlows(t *testing.T) {
	found := map[string]bool{}
	for _, dir := range []string{"../../cmd", "../../internal"} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			rel := filepath.ToSlash(strings.TrimPrefix(filepath.Dir(path), "../../"))
			// The lab and the qualification tool are not product.
			if rel == "cmd/datactl-lab" || rel == "cmd/datactl-qual" || slices.ContainsFunc(testHelpers, func(h string) bool { return rel == h || strings.HasPrefix(rel, h+"/") }) {
				return nil
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if opensOutbound(t, path, src) {
				found[rel] = true
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	page, err := os.ReadFile(flowsPage)
	if err != nil {
		t.Fatal(err)
	}
	_, table, ok := strings.Cut(string(page), "\n## Code that can open a connection or start a program\n")
	if !ok {
		t.Fatal("data-flows.md has no list of the code that can open a connection")
	}
	listed := map[string]bool{}
	for _, m := range regexp.MustCompile("(?m)^\\| `((?:internal|cmd)/[^`]+)` \\|").FindAllStringSubmatch(table, -1) {
		listed[m[1]] = true
	}
	for p := range found {
		if !listed[p] {
			t.Errorf("%s can open a connection or start a program and is not listed in docs/architecture/data-flows.md: describe what it sends and add it", p)
		}
	}
	for p := range listed {
		if !found[p] {
			t.Errorf("docs/architecture/data-flows.md lists %s, which opens nothing", p)
		}
	}
}

func TestOutboundDetection(t *testing.T) {
	for src, want := range map[string]bool{
		"package a\nimport \"net/http\"\nvar c = &http.Client{}\n":                         true,
		"package a\nimport \"net\"\nfunc f() { net.Dial(\"tcp\", \"x:1\") }\n":             true,
		"package a\nimport \"os/exec\"\nvar c = exec.Command(\"x\")\n":                     true,
		"package a\nimport _ \"" + module + "/internal/netx\"\n":                           true,
		"package a\nimport \"net/http\"\nfunc f(w http.ResponseWriter) {}\n":               false,
		"package a\n// A comment about http.Get( does not count.\n":                        false,
		"package a\nimport \"net/http\"\nfunc f() { http.Get(\"https://example.com\") }\n": true,
	} {
		if got := opensOutbound(t, "a.go", []byte(src)); got != want {
			t.Errorf("%q: detected %v, want %v", src, got, want)
		}
	}
}
