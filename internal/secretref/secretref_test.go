package secretref

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolve(t *testing.T) {
	t.Setenv("DATACTL_TEST_SECRET", "s3cret")
	file := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(file, []byte("from file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for ref, want := range map[string]string{"env:DATACTL_TEST_SECRET": "s3cret", "file:" + file: "from file"} {
		if got, err := Resolve(ref); err != nil || got != want || !Valid(ref) {
			t.Errorf("%s: %q %v", ref, got, err)
		}
	}
	for _, ref := range []string{"env:DATACTL_MISSING_SECRET", "file:relative", "vault:x", "plain", "env:"} {
		if _, err := Resolve(ref); err == nil {
			t.Errorf("%q resolved", ref)
		}
	}
}
