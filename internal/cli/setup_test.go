package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ctlplne/datactl/internal/authn"
	"github.com/ctlplne/datactl/internal/crypto"
)

func TestSetupCodeOnlyReadsAPrivateClaim(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "setup-code")
	claim := crypto.NewToken(authn.TokenClaim)
	var out bytes.Buffer
	read := func() error {
		out.Reset()
		return writeSetupCode(dir, &out)
	}
	refuse := func() {
		t.Helper()
		err := read()
		if err == nil || strings.Contains(err.Error(), claim) || out.Len() != 0 {
			t.Fatal("expected refusal without printing file contents")
		}
	}
	refuse()
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(crypto.NewToken("other"))
	refuse()
	write(claim + strings.Repeat("x", 256))
	refuse()
	write(claim)
	if err := read(); err != nil || out.String() != claim+"\n" {
		t.Fatal("operator did not receive exactly the host setup code")
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	refuse()
	target := filepath.Join(dir, "original")
	if err := os.Rename(path, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	refuse()
}
