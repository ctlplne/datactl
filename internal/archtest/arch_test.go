// Package archtest enforces the import rules in AGENTS.md.
package archtest

import (
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const module = "github.com/ctlplne/datactl"

type pkg struct {
	ImportPath string
	Imports    []string
}

func packages(t *testing.T) []pkg {
	t.Helper()
	trackSources(t)
	cmd := exec.Command("go", "list", "-json=ImportPath,Imports", "./...")
	cmd.Dir = "../.."
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	dec := json.NewDecoder(strings.NewReader(string(out)))
	var pkgs []pkg
	for dec.More() {
		var p pkg
		if err := dec.Decode(&p); err != nil {
			t.Fatal(err)
		}
		pkgs = append(pkgs, p)
	}
	if len(pkgs) < 5 {
		t.Fatalf("suspiciously few packages: %d", len(pkgs))
	}
	return pkgs
}

// trackSources stats every Go file. The test cache follows files that the test
// itself touches and knows nothing about what "go list" reads, so without this
// a new violation could hide behind a cached result.
func trackSources(t *testing.T) {
	t.Helper()
	for _, dir := range []string{"../../cmd", "../../internal", "../../lab"} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if strings.HasSuffix(path, ".go") {
				_, err = os.Stat(path)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func under(path, dir string) bool {
	p := module + "/" + dir
	return path == p || strings.HasPrefix(path, p+"/")
}

func isProduct(path string) bool {
	return !under(path, "lab") && !under(path, "cmd/datactl-lab")
}

func TestProductNeverImportsLab(t *testing.T) {
	for _, p := range packages(t) {
		if !isProduct(p.ImportPath) {
			continue
		}
		for _, imp := range p.Imports {
			if under(imp, "lab") {
				t.Errorf("%s imports %s; the lab must stay outside the product", p.ImportPath, imp)
			}
		}
	}
}

// TestCryptographyStaysInOnePackage keeps primitives behind internal/crypto.
// The evidence verifier is the documented exception: it must not share code
// with the server.
func TestCryptographyStaysInOnePackage(t *testing.T) {
	allowedAnywhere := []string{"crypto/tls", "crypto/subtle", "crypto/rand", "crypto/x509"}
	// Checksums of public content are not a security boundary. Each exception
	// says why a direct hash is acceptable.
	exceptions := map[string][]string{
		module + "/cmd/datactl-verify":         {"crypto/ed25519", "crypto/sha256"},                                                         // independent verifier
		module + "/cmd/datactl-verify-release": {"crypto/ed25519", "crypto/sha256"},                                                         // independent check of a download
		module + "/internal/netx":              {"golang.org/x/crypto/x509roots/fallback", "golang.org/x/crypto/x509roots/fallback/bundle"}, // public roots, no primitives
		module + "/packaging":                  {"crypto/md5"},                                                                              // the md5sums file that the Debian package format requires; a checklist, not a security boundary
	}
	for _, p := range packages(t) {
		if !isProduct(p.ImportPath) || under(p.ImportPath, "internal/crypto") {
			continue
		}
		for _, imp := range p.Imports {
			if !strings.HasPrefix(imp, "crypto/") && imp != "crypto" && !strings.HasPrefix(imp, "golang.org/x/crypto") {
				continue
			}
			if slices.Contains(allowedAnywhere, imp) || slices.Contains(exceptions[p.ImportPath], imp) {
				continue
			}
			t.Errorf("%s imports %s; use internal/crypto", p.ImportPath, imp)
		}
	}
}

func TestVerifiersUseOnlyTheStandardLibrary(t *testing.T) {
	for _, cmd := range []string{"cmd/datactl-verify", "cmd/datactl-verify-release"} {
		found := false
		for _, p := range packages(t) {
			if p.ImportPath != module+"/"+cmd {
				continue
			}
			found = true
			for _, imp := range p.Imports {
				if strings.Contains(strings.Split(imp, "/")[0], ".") {
					t.Errorf("%s imports %s; it must stay standard library only", cmd, imp)
				}
			}
		}
		if !found {
			t.Errorf("%s was not found, so nothing was checked", cmd)
		}
	}
}
