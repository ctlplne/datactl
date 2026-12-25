package packaging

import (
	"bytes"
	"debug/buildinfo"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/ctlplne/datactl/internal/crypto"
)

// Module is one Go module that is compiled into a binary.
type Module struct {
	Path, Version, Sum string
}

// BinaryModules reads the modules that a Go binary was built from, from the
// build information the linker stored in it. It is the same list that
// "go version -m" prints.
func BinaryModules(file string) (goVersion string, mods []Module, err error) {
	bi, err := buildinfo.ReadFile(file)
	if err != nil {
		return "", nil, err
	}
	for _, d := range bi.Deps {
		for d.Replace != nil {
			d = d.Replace
		}
		mods = append(mods, Module{Path: d.Path, Version: d.Version, Sum: d.Sum})
	}
	sort.Slice(mods, func(i, j int) bool { return mods[i].Path < mods[j].Path })
	return bi.GoVersion, mods, nil
}

// licenceWords recognises a licence by its words, as the dependency check of
// the repository does.
var licenceWords = []struct{ id, words string }{
	{"MIT", "Permission is hereby granted, free of charge"},
	{"Apache-2.0", "Apache License"},
	{"MPL-2.0", "Mozilla Public License"},
	{"ISC", "Permission to use, copy, modify"},
	{"BSD-3-Clause", "Neither the name of"},
	{"BSD-2-Clause", "Redistribution and use in source and binary forms"},
}

// moduleLicences finds the licence of each module in the module cache. A
// module that cannot be read or recognised gets NOASSERTION.
func moduleLicences(root string, mods []Module) map[string][]string {
	out := map[string][]string{}
	dirs := moduleDirs(root)
	for _, m := range mods {
		var text string
		if ents, err := os.ReadDir(dirs[m.Path]); err == nil {
			for _, e := range ents {
				if n := strings.ToLower(e.Name()); strings.HasPrefix(n, "licen") || strings.HasPrefix(n, "copying") {
					if b, err := os.ReadFile(filepath.Join(dirs[m.Path], e.Name())); err == nil {
						text += string(b)
					}
				}
			}
		}
		for _, l := range licenceWords {
			if strings.Contains(text, l.words) && (l.id != "BSD-2-Clause" || !strings.Contains(text, "Neither the name of")) {
				out[m.Path] = append(out[m.Path], l.id)
			}
		}
		if len(out[m.Path]) == 0 {
			out[m.Path] = []string{"NOASSERTION"}
		}
	}
	return out
}

var (
	dirsMu    sync.Mutex
	dirsCache = map[string]map[string]string{}
)

// moduleDirs lists the directory of every module, once per repository root.
func moduleDirs(root string) map[string]string {
	dirsMu.Lock()
	defer dirsMu.Unlock()
	if d, ok := dirsCache[root]; ok {
		return d
	}
	cmd := exec.Command("go", "list", "-m", "-json", "all")
	cmd.Dir, cmd.Env = root, append(os.Environ(), "GOFLAGS=-mod=readonly", "GOTOOLCHAIN=local")
	raw, err := cmd.Output()
	dirs := map[string]string{}
	if err == nil {
		dec := json.NewDecoder(bytes.NewReader(raw))
		for dec.More() {
			var m struct{ Path, Dir string }
			if dec.Decode(&m) != nil {
				break
			}
			dirs[m.Path] = m.Dir
		}
	}
	dirsCache[root] = dirs
	return dirs
}

// Component describes something besides Go modules that ships in the release.
type Component struct {
	Name, Version, Licence, SHA256, Note string
}

var uuidShape = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// BuildSBOM writes a CycloneDX 1.5 document for the product binary of every
// platform plus the extra components. The module list comes from the binaries
// themselves, never from go.mod, so a module that is only needed by tests
// does not appear and one that is linked always does. The document has no
// random parts: its serial number comes from the commit.
func BuildSBOM(root string, r Release, bins []Binaries, extra []Component) ([]byte, error) {
	type seen struct {
		Module
		platforms []string
	}
	all := map[string]*seen{}
	goVersion := ""
	for _, b := range bins {
		gv, mods, err := BinaryModules(b.Path("datactl"))
		if err != nil {
			return nil, err
		}
		goVersion = gv
		for _, m := range mods {
			key := m.Path + "@" + m.Version
			if all[key] == nil {
				all[key] = &seen{Module: m}
			}
			all[key].platforms = append(all[key].platforms, b.Target.String())
		}
	}
	keys := make([]string, 0, len(all))
	var mods []Module
	for k, s := range all {
		keys = append(keys, k)
		mods = append(mods, s.Module)
	}
	sort.Strings(keys)
	licences := moduleLicences(root, mods)

	type licence struct {
		ID   string `json:"id,omitempty"`
		Name string `json:"name,omitempty"`
	}
	type licenceChoice struct {
		Licence licence `json:"license"`
	}
	type hash struct {
		Alg     string `json:"alg"`
		Content string `json:"content"`
	}
	type property struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	type component struct {
		Type       string          `json:"type"`
		BOMRef     string          `json:"bom-ref"`
		Name       string          `json:"name"`
		Version    string          `json:"version"`
		PURL       string          `json:"purl,omitempty"`
		Licenses   []licenceChoice `json:"licenses,omitempty"`
		Hashes     []hash          `json:"hashes,omitempty"`
		Properties []property      `json:"properties,omitempty"`
	}
	lic := func(ids []string) []licenceChoice {
		var out []licenceChoice
		for _, id := range ids {
			if id == "NOASSERTION" {
				out = append(out, licenceChoice{licence{Name: "NOASSERTION"}})
			} else {
				out = append(out, licenceChoice{licence{ID: id}})
			}
		}
		return out
	}
	var comps []component
	for _, k := range keys {
		s := all[k]
		sort.Strings(s.platforms)
		c := component{Type: "library", BOMRef: "pkg:golang/" + k, Name: s.Path, Version: s.Version, PURL: "pkg:golang/" + s.Path + "@" + s.Version,
			Licenses:   lic(licences[s.Path]),
			Properties: []property{{"datactl:platforms", strings.Join(s.platforms, ",")}}}
		if s.Sum != "" {
			c.Properties = append(c.Properties, property{"go:module-sum", s.Sum})
		}
		comps = append(comps, c)
	}
	comps = append(comps, component{Type: "library", BOMRef: "golang-stdlib", Name: "go-standard-library", Version: goVersion,
		PURL: "pkg:golang/std@" + strings.TrimPrefix(goVersion, "go"), Licenses: lic([]string{"BSD-3-Clause"})})
	for _, e := range extra {
		c := component{Type: "application", BOMRef: "extra:" + e.Name + "@" + e.Version, Name: e.Name, Version: e.Version, Licenses: lic([]string{e.Licence})}
		if e.SHA256 != "" {
			c.Hashes = []hash{{"SHA-256", e.SHA256}}
		}
		if e.Note != "" {
			c.Properties = []property{{"datactl:note", e.Note}}
		}
		comps = append(comps, c)
	}
	sum := crypto.HashBytes([]byte("datactl sbom " + r.Commit + " " + r.Version))
	serial := fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
	if !uuidShape.MatchString(strings.TrimPrefix(serial, "urn:uuid:")) {
		return nil, fmt.Errorf("sbom serial %q is malformed", serial)
	}
	doc := map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": serial, "version": 1,
		"metadata": map[string]any{
			"timestamp": r.Epoch.UTC().Format("2006-01-02T15:04:05Z"),
			"component": component{Type: "application", BOMRef: "datactl", Name: "datactl", Version: r.Version,
				Properties: []property{{"datactl:commit", r.Commit}}},
			"tools": []map[string]string{{"name": "datactl-dist", "version": r.Version}},
		},
		"components": comps,
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
