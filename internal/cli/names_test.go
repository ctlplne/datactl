package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNamesOfASiteAreSealedAndRevealed(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "names.key")
	if err := newNamesKey([]string{"--out", key}); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(key)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", st.Mode(), err)
	}
	was, _ := os.ReadFile(key)
	if err := newNamesKey([]string{"--out", key}); err == nil {
		t.Error("the key of a site was replaced")
	}
	if now, _ := os.ReadFile(key); !bytes.Equal(was, now) {
		t.Error("the key of a site was changed")
	}

	var out bytes.Buffer
	if err := sealNames([]string{"--key", key, "Personalakten", `HR/Liste "neu".csv`}, &out); err != nil {
		t.Fatal(err)
	}
	seals := strings.Fields(out.String())
	if len(seals) != 2 || strings.Contains(out.String(), "Personal") || strings.Count(seals[1], "/") != 1 {
		t.Fatalf("seals: %q", seals)
	}
	out.Reset()
	if err := revealNames([]string{"--key", key}, strings.NewReader("see "+seals[0]+" and "+seals[1]+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != "see Personalakten and HR/Liste \"neu\".csv\n" {
		t.Errorf("%q", out.String())
	}

	// A file, as JSON that stays JSON.
	doc := filepath.Join(dir, "answer.json")
	if err := os.WriteFile(doc, []byte(`{"path":"`+seals[1]+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := revealNames([]string{"--key", key, "--json", doc}, nil, &out); err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || got["path"] != `HR/Liste "neu".csv` {
		t.Errorf("%s: %v", out.String(), err)
	}

	// Another key reveals nothing, and a key that others can read is refused.
	other := filepath.Join(dir, "other.key")
	if err := newNamesKey([]string{"--out", other}); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := revealNames([]string{"--key", other}, strings.NewReader(seals[0]), &out); err != nil || out.String() != seals[0] {
		t.Errorf("another key: %q %v", out.String(), err)
	}
	if err := os.Chmod(key, 0o644); err != nil { //nolint:gosec // the test is about this
		t.Fatal(err)
	}
	if err := sealNames([]string{"--key", key, "x"}, &out); err == nil {
		t.Error("a key that everybody can read is used")
	}
}

func TestTheCopyOfWhatWasSentStaysSmall(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sent.jsonl")
	f, err := openSent(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	line := []byte(strings.Repeat("x", 39) + "\n")
	for range 11 {
		if _, err := f.Write(line); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	now, _ := os.ReadFile(path)
	old, _ := os.ReadFile(path + ".old")
	if len(now) != 40 || len(old) != 80 {
		t.Errorf("%d and %d bytes", len(now), len(old))
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Errorf("others can read it: %v", st.Mode())
	}
	if _, err := openSent(t.TempDir(), 100); err == nil {
		t.Error("a folder is taken for a file")
	}
}
