package archtest

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// licenceText recognises a licence by its words.
var licenceText = map[string]string{
	"MIT":          "Permission is hereby granted, free of charge",
	"BSD-2-Clause": "Redistribution and use in source and binary forms",
	"BSD-3-Clause": "Redistribution and use in source and binary forms",
	"Apache-2.0":   "Apache License",
	"MPL-2.0":      "Mozilla Public License",
	"ISC":          "Permission to use, copy, modify",
}

// TestDependenciesAreRecorded compares what the product links with the public
// dependency record and checks each stated licence against the module itself.
func TestDependenciesAreRecorded(t *testing.T) {
	trackSources(t)
	doc, err := os.ReadFile("../../docs/architecture/dependencies.md")
	if err != nil {
		t.Fatal(err)
	}
	recorded := map[string]string{}
	for _, m := range regexp.MustCompile("(?m)^\\| `([^`]+)` \\| ([^|]+) \\|").FindAllStringSubmatch(string(doc), -1) {
		recorded[m[1]] = m[2]
	}
	linked := map[string]string{}
	for _, goos := range []string{"linux", "darwin"} {
		cmd := exec.Command("go", "list", "-deps", "-f", "{{with .Module}}{{.Path}}\t{{.Dir}}{{end}}", "./cmd/datactl")
		cmd.Dir, cmd.Env = "../..", append(os.Environ(), "GOOS="+goos, "CGO_ENABLED=0")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("go list for %s: %v", goos, err)
		}
		for l := range strings.Lines(string(out)) {
			if path, dir, ok := strings.Cut(strings.TrimSpace(l), "\t"); ok && path != module {
				linked[path] = dir
			}
		}
	}
	if len(linked) < 5 {
		t.Fatalf("suspiciously few modules: %v", linked)
	}
	for path, dir := range linked {
		stated, ok := recorded[path]
		for row, licence := range recorded { // a row ending in /... covers a family of modules
			if family, isFamily := strings.CutSuffix(row, "/..."); isFamily && strings.HasPrefix(path+"/", family+"/") {
				stated, ok = licence, true
			}
		}
		if !ok {
			t.Errorf("%s is linked into the product but missing in docs/architecture/dependencies.md", path)
			continue
		}
		files, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		text := ""
		for _, f := range files {
			if n := strings.ToLower(f.Name()); strings.HasPrefix(n, "licen") || strings.HasPrefix(n, "copying") {
				b, err := os.ReadFile(filepath.Join(dir, f.Name()))
				if err != nil {
					t.Fatal(err)
				}
				text += string(b)
			}
		}
		for _, name := range regexp.MustCompile(`, | and `).Split(strings.TrimSpace(stated), -1) {
			words, known := licenceText[name]
			if !known {
				t.Errorf("%s: %q is not an accepted licence", path, name)
			} else if !strings.Contains(text, words) {
				t.Errorf("%s: its licence file does not look like %s", path, name)
			}
		}
	}
	var names []string
	for p := range recorded {
		names = append(names, p)
	}
	if !slices.Contains(names, "github.com/jackc/pgx/v5") {
		t.Fatal("the dependency record could not be read")
	}
}
