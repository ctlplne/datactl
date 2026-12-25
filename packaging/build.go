package packaging

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Commands of the product that every platform archive carries, with the
// package that builds each of them.
var Commands = []struct{ Name, Package string }{
	{"datactl", "./cmd/datactl"},
	{"datactl-verify", "./cmd/datactl-verify"},
	{"datactl-verify-release", "./cmd/datactl-verify-release"},
}

// InitCommand is the first-start helper of the container image.
var InitCommand = struct{ Name, Package string }{"datactl-init", "./packaging/cmd/datactl-init"}

// Compiler builds one command for one platform into out.
type Compiler func(ctx context.Context, t Target, pkg, out string) error

// GoCompiler returns a Compiler that runs the Go toolchain with flags that
// make the result depend only on the source, the toolchain and the release
// description: no build id, no paths, no VCS stamp, no cgo.
func GoCompiler(root string, r Release, jobs int) Compiler {
	ld := fmt.Sprintf("-s -w -buildid= -X github.com/ctlplne/datactl/internal/version.Version=%s -X github.com/ctlplne/datactl/internal/version.Commit=%s", r.Version, r.Commit)
	return func(ctx context.Context, t Target, pkg, out string) error {
		cmd := exec.CommandContext(ctx, "go", "build", "-p", fmt.Sprint(jobs), //nolint:gosec // a build tool: the arguments are its own
			"-trimpath", "-buildvcs=false", "-ldflags", ld, "-o", out, pkg)
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "GOOS="+t.OS, "GOARCH="+t.Arch, "CGO_ENABLED=0", "GOFLAGS=-mod=readonly", "GOTOOLCHAIN=local")
		if b, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("go build %s for %s: %w\n%s", pkg, t, err, strings.TrimSpace(string(b)))
		}
		return nil
	}
}

// Binaries holds the compiled commands of one platform.
type Binaries struct {
	Target Target
	Dir    string
}

// Path returns the file of a command.
func (b Binaries) Path(name string) string { return filepath.Join(b.Dir, name) }

// Read returns the bytes of a command.
func (b Binaries) Read(name string) ([]byte, error) { return os.ReadFile(b.Path(name)) }

// CompileAll builds every command for a platform below work/bin/<os>_<arch>.
// Linux also gets the container helper.
func CompileAll(ctx context.Context, c Compiler, work string, t Target) (Binaries, error) {
	dir := filepath.Join(work, "bin", t.OS+"_"+t.Arch)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return Binaries{}, err
	}
	cmds := Commands
	if t.OS == "linux" {
		cmds = append(append(cmds[:0:0], cmds...), InitCommand)
	}
	for _, cm := range cmds {
		if err := c(ctx, t, cm.Package, filepath.Join(dir, cm.Name)); err != nil {
			return Binaries{}, err
		}
	}
	return Binaries{Target: t, Dir: dir}, nil
}
