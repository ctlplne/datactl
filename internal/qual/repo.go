package qual

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// repository is what the ledgers may refer to, read from the files themselves
// so that a renamed test or a removed operation breaks the ledger.
type repository struct {
	root        string
	tests       map[string]string // "dir.TestName" to the CI suite that runs it
	steps       map[string]bool   // "scenario/step"
	operations  map[string]bool
	routes      map[string]bool
	commands    map[string]bool
	binaries    map[string]bool
	sourcePages []string
}

var (
	routeRE    = regexp.MustCompile(`<Route (?:path="([^"]+)"|(index))`)
	commandRE  = regexp.MustCompile(`\{name: "([a-z][a-z-]*)", summary`)
	stepRE     = regexp.MustCompile(`\.step\("([a-z][a-z-]*)"`)
	scenarioRE = regexp.MustCompile(`(?m)^\t"([a-z-]+)":\s+[a-zA-Z]+,$`)
)

func scanRepo(root string) (*repository, error) {
	r := &repository{root: root, tests: map[string]string{}, steps: map[string]bool{}, operations: map[string]bool{},
		routes: map[string]bool{}, commands: map[string]bool{}, binaries: map[string]bool{}}
	for _, step := range []func() error{r.scanTests, r.scanAPI, r.scanConsole, r.scanCommands, r.scanTrial} {
		if err := step(); err != nil {
			return nil, err
		}
	}
	pages, err := filepath.Glob(filepath.Join(root, "docs", "operators", "sources", "*.md"))
	if err != nil {
		return nil, err
	}
	for _, p := range pages {
		r.sourcePages = append(r.sourcePages, "docs/operators/sources/"+filepath.Base(p))
	}
	return r, nil
}

// read returns the text of a file, and nothing for a file that is not there:
// every reference to its content then fails.
func (r *repository) read(name string) (string, error) {
	b, err := os.ReadFile(filepath.Join(r.root, filepath.FromSlash(name)))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	return string(b), err
}

func (r *repository) exists(name string) bool {
	if !fs.ValidPath(name) {
		return false
	}
	_, err := os.Stat(filepath.Join(r.root, filepath.FromSlash(name)))
	return err == nil
}

func (r *repository) scanTests() error {
	return filepath.WalkDir(r.root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != r.root && (strings.HasPrefix(d.Name(), ".") || d.Name() == "node_modules" || d.Name() == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.ParseComments)
		if err != nil {
			return fmt.Errorf("read tests: %w", err)
		}
		rel, err := filepath.Rel(r.root, filepath.Dir(p))
		if err != nil {
			return err
		}
		dir := filepath.ToSlash(rel)
		suite := "go"
		for _, g := range f.Comments {
			if g.Pos() < f.Package && strings.HasPrefix(g.List[0].Text, "//go:build channels") {
				suite = "channels"
			}
			if g.Pos() < f.Package && strings.Contains(g.List[0].Text, "go:build") && strings.Contains(g.List[0].Text, "connectors") {
				suite = "connectors"
				if dir == "internal/connector/ldap" || dir == "internal/identity" {
					suite = "directories"
				}
			}
		}
		for _, decl := range f.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && strings.HasPrefix(fn.Name.Name, "Test") && fn.Name.Name != "TestMain" {
				r.tests[dir+"."+fn.Name.Name] = suite
			}
		}
		return nil
	})
}

func (r *repository) scanAPI() error {
	text, err := r.read("api/openapi.json")
	if err != nil || text == "" {
		return err
	}
	var doc struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		return fmt.Errorf("read api/openapi.json: %w", err)
	}
	for _, methods := range doc.Paths {
		for _, raw := range methods {
			var op struct {
				ID string `json:"operationId"`
			}
			// A path item also holds lists, such as shared parameters.
			if json.Unmarshal(raw, &op) == nil && op.ID != "" {
				r.operations[op.ID] = true
			}
		}
	}
	return nil
}

func (r *repository) scanConsole() error {
	text, err := r.read("web/src/App.tsx")
	for _, m := range routeRE.FindAllStringSubmatch(text, -1) {
		switch {
		case m[2] != "":
			r.routes["/"] = true
		case m[1] != "*": // the page for unknown addresses
			r.routes[path.Join("/", m[1])] = true
		}
	}
	return err
}

func (r *repository) scanCommands() error {
	text, err := r.read("internal/cli/cli.go")
	for _, m := range commandRE.FindAllStringSubmatch(text, -1) {
		r.commands[m[1]] = true
	}
	for _, b := range []string{"datactl", "datactl-verify", "datactl-verify-release", "datactl-lab", "datactl-qual"} {
		r.binaries[b] = r.exists("cmd/" + b)
	}
	return err
}

func (r *repository) scanTrial() error {
	files, err := filepath.Glob(filepath.Join(r.root, "lab", "trial", "*.go"))
	if err != nil {
		return err
	}
	var steps, scenarios []string
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		for _, m := range stepRE.FindAllStringSubmatch(string(b), -1) {
			steps = append(steps, m[1])
		}
		for _, m := range scenarioRE.FindAllStringSubmatch(string(b), -1) {
			scenarios = append(scenarios, m[1])
		}
	}
	for _, sc := range scenarios {
		for _, st := range steps {
			r.steps[sc+"/"+st] = true
		}
	}
	return nil
}

// resolve checks that the thing a proof names exists and says which CI suite
// runs it.
func (r *repository) resolve(p Proof) (suite, problem string) {
	switch {
	case p.Test != "":
		suite, ok := r.tests[p.Test]
		if !ok {
			return "", "test " + p.Test + " does not exist"
		}
		// What a file talks to limits what its tests can show.
		dir, name, _ := strings.Cut(p.Test, ".")
		return suite, r.kindProblem(dir, name, p.Kind)
	case p.Spec != "":
		text, err := r.read(p.Spec)
		if err != nil || text == "" || !strings.HasPrefix(p.Spec, "web/e2e/") {
			return "", "spec " + p.Spec + " does not exist"
		}
		if p.Title != "" && !strings.Contains(text, p.Title) {
			return "", "spec " + p.Spec + " has no test titled " + p.Title
		}
		return "console", ""
	default:
		if !r.steps[p.Trial] {
			return "", "trial step " + p.Trial + " does not exist"
		}
		return "", ""
	}
}

func (r *repository) kindProblem(dir, name, kind string) string {
	files, err := filepath.Glob(filepath.Join(r.root, filepath.FromSlash(dir), "*_test.go"))
	if err != nil {
		return err.Error()
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return err.Error()
		}
		if !strings.Contains(string(b), "\nfunc "+name+"(") {
			continue
		}
		base := filepath.Base(f)
		switch {
		case (base == "contract_test.go" || base == "fake_test.go" || base == "aws_test.go" || dir == "lab/receivers") && kind != "stand_in" && kind != "":
			return dir + "." + name + " talks to a stand-in and cannot be " + kind + " evidence"
		case (base == "azurite_test.go" || base == "fakegcs_test.go") && kind == "real":
			return dir + "." + name + " talks to an emulator and cannot be real evidence"
		}
	}
	return ""
}
