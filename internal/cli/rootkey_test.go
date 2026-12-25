package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRootKeyCommandNeverOverwrites(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "root.key")
	if err := rootKey(context.Background(), []string{"--out", p}); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(p)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode: %v %v", st, err)
	}
	before, _ := os.ReadFile(p)
	if err := rootKey(context.Background(), []string{"--out", p}); err == nil || strings.Contains(err.Error(), strings.TrimSpace(string(before))) {
		t.Fatalf("second run: %v", err)
	}
	after, _ := os.ReadFile(p)
	if string(before) != string(after) {
		t.Fatal("the key was replaced")
	}
}
