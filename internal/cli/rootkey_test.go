package cli

import (
	"context"
	"errors"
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

// TestReplacingTheRootKeyCanBeCutOffAnywhere: whatever files are there after a
// crash, the command goes on from them and no key is lost.
func TestReplacingTheRootKeyCanBeCutOffAnywhere(t *testing.T) {
	read := func(p string) string { b, _ := os.ReadFile(p); return string(b) }
	setup := func(t *testing.T) (path, first string) {
		t.Helper()
		path = filepath.Join(t.TempDir(), "root.key")
		if err := rootKey(context.Background(), []string{"--out", path}); err != nil {
			t.Fatal(err)
		}
		return path, read(path)
	}
	rotate := func(path string, more ...string) error {
		return rootKey(context.Background(), append([]string{"rotate", "--file", path}, more...))
	}
	for name, cut := range map[string]func(t *testing.T, path string){
		"nothing happened": func(*testing.T, string) {},
		"the new key is written": func(t *testing.T, path string) {
			if err := rotate(path, "--prepare"); err != nil {
				t.Fatal(err)
			}
		},
		"the old key is kept too": func(t *testing.T, path string) {
			if err := errors.Join(rotate(path, "--prepare"), os.Link(path, path+".old")); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			path, first := setup(t)
			cut(t, path)
			prepared := read(path + ".next")
			if err := rotate(path); err != nil {
				t.Fatal(err)
			}
			if read(path+".old") != first || read(path) == first || read(path) == "" || prepared != "" && read(path) != prepared || read(path+".next") != "" {
				t.Errorf("the files after it: old kept %v, new in place %v", read(path+".old") == first, read(path) != first)
			}
			for _, p := range []string{path, path + ".old"} {
				if st, err := os.Stat(p); err != nil || st.Mode().Perm() != 0o600 {
					t.Errorf("%s: %v %v", p, st, err)
				}
			}
			// Again before a server took over: the first key would be lost.
			second := read(path)
			if err := rotate(path); err == nil || !strings.Contains(err.Error(), "Start datactl once") || read(path) != second || read(path+".old") != first {
				t.Errorf("a second replacement before the first one was taken over: %v", err)
			}
		})
	}
	t.Run("no key to replace", func(t *testing.T) {
		if err := rotate(filepath.Join(t.TempDir(), "root.key")); err == nil {
			t.Error("a key appeared out of nothing")
		}
	})
}
