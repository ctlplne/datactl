package packaging

import (
	"os/exec"
	"path/filepath"
	"testing"
)

// TestInstallScript runs the shell test of install.sh against a release that
// was just built, for the platform this test runs on.
func TestInstallScript(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	buildRelease(t, out, []Target{hostTarget()}, "2.0.0-rehearsal.1")
	script, _ := filepath.Abs("tests/install_test.sh")
	cmd := exec.Command(sh, script, out)
	b, err := cmd.CombinedOutput()
	t.Logf("%s", b)
	if err != nil {
		t.Fatalf("install_test.sh: %v", err)
	}
}
