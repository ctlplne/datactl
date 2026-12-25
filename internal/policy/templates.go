package policy

import (
	"embed"
	"fmt"
	"path"
	"sort"
	"strings"
)

//go:embed templates/*.yaml
var templateFS embed.FS

// Template is a ready-made policy with comments that explain it.
type Template struct {
	Name   string // file name without extension
	Source []byte // YAML with its comments
}

// Templates lists the embedded templates by name.
func Templates() []Template {
	entries, err := templateFS.ReadDir("templates")
	if err != nil {
		return nil
	}
	out := make([]Template, 0, len(entries))
	for _, e := range entries {
		b, err := templateFS.ReadFile(path.Join("templates", e.Name()))
		if err != nil {
			continue
		}
		out = append(out, Template{Name: strings.TrimSuffix(e.Name(), ".yaml"), Source: b})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// LoadTemplate parses the named template.
func LoadTemplate(name string) (*Document, error) {
	b, err := templateFS.ReadFile(path.Join("templates", name+".yaml"))
	if err != nil {
		return nil, fmt.Errorf("policy: no template named %q", name)
	}
	return Parse(b)
}
