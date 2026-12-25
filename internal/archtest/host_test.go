package archtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// openers read the host by a name or a variable. A connector that calls one
// reads what somebody typed into the console, with the rights of datactl.
var openers = map[string][]string{
	"os":         {"ReadFile", "Open", "OpenFile", "OpenRoot", "OpenInRoot", "Stat", "Lstat", "ReadDir", "DirFS", "Readlink", "CopyFS", "Getenv", "LookupEnv", "Environ", "ExpandEnv", "UserHomeDir", "UserConfigDir"},
	"os/exec":    {"Command", "CommandContext", "LookPath"},
	"syscall":    {"Open", "Getenv", "Environ"},
	"io/ioutil":  {"ReadFile", "ReadDir"},
	"crypto/tls": {"LoadX509KeyPair"},
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds": {"IdentityTokenFile"},
	"github.com/aws/aws-sdk-go-v2/config":               {"LoadDefaultConfig", "LoadSharedConfigProfile"},
}

// TestConnectorsReachTheHostOnlyThroughTheirConfiguration keeps files of the
// host behind connector.Config.File, where the operator of the host decides.
// The files connector walks folders by handle; what it may open is checked in
// scan.Lent and in its own walk.
func TestConnectorsReachTheHostOnlyThroughTheirConfiguration(t *testing.T) {
	seen := 0
	err := filepath.WalkDir("../connector", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "files" || d.Name() == "connectortest") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		seen++
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		names := map[string][]string{} // the name of an import in this file, to what it must not call
		for _, im := range f.Imports {
			p, _ := strconv.Unquote(im.Path.Value)
			if fns := openers[p]; fns != nil {
				name := p[strings.LastIndex(p, "/")+1:]
				if im.Name != nil {
					name = im.Name.Name
				}
				names[name] = fns
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			s, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if x, ok := s.X.(*ast.Ident); ok && x.Obj == nil && slices.Contains(names[x.Name], s.Sel.Name) {
				t.Errorf("%s calls %s.%s; read files through connector.Config.File", fset.Position(s.Pos()), x.Name, s.Sel.Name)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen < 40 {
		t.Fatalf("only %d files were looked at", seen)
	}
}
