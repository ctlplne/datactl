package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/ctlplne/datactl/internal/decision"
)

type fixtureFile struct {
	Cases []struct {
		Name    string         `yaml:"name"`
		Request map[string]any `yaml:"request"`
		Outcome string         `yaml:"outcome"`
		Codes   []string       `yaml:"codes"`
	} `yaml:"cases"`
}

func readYAMLMap(t *testing.T, file string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", file))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := yaml.Unmarshal(b, &m); err != nil {
		t.Fatalf("%s: %v", file, err)
	}
	return m
}

func deepMerge(dst, src map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range dst {
		out[k] = v
	}
	for k, v := range src {
		if v == nil {
			delete(out, k)
			continue
		}
		sm, sok := v.(map[string]any)
		dm, dok := out[k].(map[string]any)
		if sok && dok {
			out[k] = deepMerge(dm, sm)
		} else {
			out[k] = v
		}
	}
	return out
}

func toRequest(t *testing.T, m map[string]any) *decision.Request {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var r decision.Request
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return &r
}

func TestTemplatesAreClean(t *testing.T) {
	ts := Templates()
	if len(ts) < 6 {
		t.Fatalf("only %d templates", len(ts))
	}
	for _, tpl := range ts {
		t.Run(tpl.Name, func(t *testing.T) {
			doc, err := Parse(tpl.Source)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Compile(doc, CompileOptions{Sum: testSum}); err != nil {
				t.Fatal(err)
			}
			for _, f := range Lint(doc, LintOptions{}) {
				t.Errorf("lint: %s", f)
			}
			if _, err := os.Stat(filepath.Join("testdata", tpl.Name+".fixtures.yaml")); err != nil {
				t.Errorf("template has no fixtures: %v", err)
			}
		})
	}
}

func TestTemplateFixtures(t *testing.T) {
	base := readYAMLMap(t, "base_request.yaml")
	for _, tpl := range Templates() {
		p := mustCompile(t, string(tpl.Source))
		b, err := os.ReadFile(filepath.Join("testdata", tpl.Name+".fixtures.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		var ff fixtureFile
		if err := yaml.Unmarshal(b, &ff); err != nil {
			t.Fatalf("%s: %v", tpl.Name, err)
		}
		if len(ff.Cases) < 4 {
			t.Errorf("%s: only %d fixtures", tpl.Name, len(ff.Cases))
		}
		for _, c := range ff.Cases {
			t.Run(tpl.Name+"/"+c.Name, func(t *testing.T) {
				req := toRequest(t, deepMerge(base, c.Request))
				d := p.Evaluate(req)
				if string(d.Outcome) != c.Outcome {
					t.Fatalf("outcome %s, want %s; reasons %+v", d.Outcome, c.Outcome, d.Reasons)
				}
				var codes []string
				for _, r := range d.Reasons {
					codes = append(codes, r.Code)
				}
				if codes[0] != c.Codes[0] {
					t.Fatalf("primary code %s, want %s (all %v)", codes[0], c.Codes[0], codes)
				}
				for _, want := range c.Codes {
					if !slices.Contains(codes, want) {
						t.Fatalf("codes %v lack %s", codes, want)
					}
				}
			})
		}
	}
}
