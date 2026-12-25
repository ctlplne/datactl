package archtest

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// modulesOf lists the modules that the given packages link, with their directories.
func modulesOf(t *testing.T, pkgs ...string) map[string]string {
	t.Helper()
	trackSources(t)
	out := map[string]string{}
	for _, goos := range []string{"linux", "darwin"} {
		cmd := exec.Command("go", append([]string{"list", "-deps", "-f", "{{with .Module}}{{.Path}}\t{{.Dir}}{{end}}"}, pkgs...)...)
		cmd.Dir, cmd.Env = "../..", append(os.Environ(), "GOOS="+goos, "CGO_ENABLED=0")
		b, err := cmd.Output()
		if err != nil {
			t.Fatalf("go list %v for %s: %v", pkgs, goos, err)
		}
		for l := range strings.Lines(string(b)) {
			if path, dir, ok := strings.Cut(strings.TrimSpace(l), "\t"); ok && path != module {
				out[path] = dir
			}
		}
	}
	return out
}

// TestPackagingToolsStayOutOfTheProduct keeps the release tools and the product
// apart: a module that only the packager needs is recorded in the packaging
// section of docs/architecture/dependencies.md, is in go.mod, has the stated
// licence, and is not linked by any shipped program.
func TestPackagingToolsStayOutOfTheProduct(t *testing.T) {
	doc, err := os.ReadFile("../../docs/architecture/dependencies.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(doc), "## Release packaging tools")
	if !ok {
		t.Fatal("docs/architecture/dependencies.md has no section \"Release packaging tools\"")
	}
	section, _, _ = strings.Cut(section, "\n## ")
	recorded := map[string]string{}
	for _, m := range regexp.MustCompile("(?m)^\\| `([^`]+)` \\| ([^|]+) \\|").FindAllStringSubmatch(section, -1) {
		recorded[m[1]] = strings.TrimSpace(m[2])
	}
	if len(recorded) == 0 {
		t.Fatal("the packaging section lists no modules")
	}
	gomod, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	product := modulesOf(t, "./cmd/datactl", "./cmd/datactl-verify", "./cmd/datactl-verify-release", "./packaging/cmd/datactl-init")
	packager := modulesOf(t, "./packaging/...")
	for path, licence := range recorded {
		if !strings.Contains(string(gomod), path+" ") {
			t.Errorf("%s is recorded for packaging but is not in go.mod", path)
		}
		if _, linked := product[path]; linked {
			t.Errorf("%s is a packaging tool but the product links it", path)
		}
		dir, used := packager[path]
		if !used {
			t.Errorf("%s is recorded for packaging but the packager does not use it", path)
			continue
		}
		files, _ := os.ReadDir(dir)
		text := ""
		for _, f := range files {
			if n := strings.ToLower(f.Name()); strings.HasPrefix(n, "licen") || strings.HasPrefix(n, "copying") {
				b, _ := os.ReadFile(filepath.Join(dir, f.Name()))
				text += string(b)
			}
		}
		for _, name := range regexp.MustCompile(`, | and `).Split(licence, -1) {
			words, known := licenceText[name]
			if !known {
				t.Errorf("%s: %q is not an accepted licence", path, name)
			} else if !strings.Contains(text, words) {
				t.Errorf("%s: its licence file does not look like %s", path, name)
			}
		}
	}
	for path := range packager {
		if _, inProduct := product[path]; inProduct {
			continue
		}
		if _, ok := recorded[path]; !ok {
			t.Errorf("%s is linked by the packager only but is missing in the packaging section of docs/architecture/dependencies.md", path)
		}
	}
}
