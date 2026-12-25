package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/ctlplne/datactl/internal/crypto"
)

// release writes a small signed release into a directory and returns the key text.
func release(t *testing.T) (dir, keyText string) {
	t.Helper()
	dir = t.TempDir()
	k := crypto.NewSigningKey(crypto.PurposeRelease)
	file := []byte("the archive")
	if err := os.WriteFile(filepath.Join(dir, "a.tar.gz"), file, 0o644); err != nil {
		t.Fatal(err)
	}
	manifest := fmt.Sprintf("datactl-release-manifest 1\nversion: 1.0.0\ntrust-root: rehearsal\nartifact: %s %d a.tar.gz\nartifact: %s 3 missing.bin\n",
		crypto.Digest(file)[len("sha256:"):], len(file), "0000000000000000000000000000000000000000000000000000000000000000")
	if err := os.WriteFile(filepath.Join(dir, "m.txt"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "m.txt.sig"), []byte(encode(k.Sign([]byte(manifest)))+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir, k.Public().Text()
}

func encode(b []byte) string { return base64Std(b) }

func check(dir, key string, extra ...string) (int, string) {
	var out, errb bytes.Buffer
	code := run(append([]string{"--key", key, "--manifest", filepath.Join(dir, "m.txt")}, extra...), &out, &errb)
	return code, out.String() + errb.String()
}

func TestVerifyRelease(t *testing.T) {
	dir, key := release(t)
	if code, out := check(dir, key); code != 0 {
		t.Fatalf("a good release: %d %s", code, out)
	}
	if code, _ := check(dir, key, "--all"); code != 1 {
		t.Errorf("--all must fail when a listed file is missing, got %d", code)
	}
	other := crypto.NewSigningKey(crypto.PurposeRelease).Public().Text()
	if code, out := check(dir, other); code != 1 {
		t.Errorf("the wrong key was accepted: %d %s", code, out)
	}
	evidence := crypto.NewSigningKey(crypto.PurposeEvidence).Public().Text()
	if code, _ := check(dir, evidence); code != 3 {
		t.Errorf("a key of another purpose must be refused as unusable, got %d", code)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.tar.gz"), []byte("the archivE"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out := check(dir, key); code != 1 {
		t.Errorf("a changed file was accepted: %d %s", code, out)
	}
	if code, _ := check(dir, key, "--signature-only"); code != 0 {
		t.Errorf("--signature-only must not look at files, got %d", code)
	}
	m, _ := os.ReadFile(filepath.Join(dir, "m.txt"))
	if err := os.WriteFile(filepath.Join(dir, "m.txt"), bytes.Replace(m, []byte("1.0.0"), []byte("1.0.1"), 1), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out := check(dir, key, "--signature-only"); code != 1 {
		t.Errorf("a changed manifest was accepted: %d %s", code, out)
	}
}
