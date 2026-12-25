//go:build unix

package server

import (
	"os"
	"path/filepath"
	"testing"
)

func TestKeyFileModeAllowed(t *testing.T) {
	cases := []struct {
		name   string
		perm   os.FileMode
		uid    uint32
		gid    uint32
		groups []uint32
		want   bool
	}{
		{"owner only", 0o600, 1000, 1000, []uint32{1000}, true},
		{"owner read only", 0o400, 1000, 1000, nil, true},
		{"root owned, own group, read", 0o440, 0, 65532, []uint32{65532}, true},
		{"root owned, supplementary group", 0o440, 0, 65532, []uint32{1, 65532}, true},
		{"root owned, group not ours", 0o440, 0, 65532, []uint32{1000}, false},
		{"group may write", 0o460, 0, 65532, []uint32{65532}, false},
		{"others may read", 0o444, 0, 65532, []uint32{65532}, false},
		{"others may read, owner only group", 0o604, 0, 0, []uint32{0}, false},
		{"owned by a user, group readable", 0o640, 1000, 65532, []uint32{65532}, false},
		{"root owned, group has no read", 0o010, 0, 65532, []uint32{65532}, false},
		{"world writable", 0o666, 0, 0, []uint32{0}, false},
	}
	for _, c := range cases {
		if got := keyFileModeAllowed(c.perm, c.uid, c.gid, c.groups); got != c.want {
			t.Errorf("%s: %o uid %d gid %d: got %v, want %v", c.name, c.perm, c.uid, c.gid, got, c.want)
		}
	}
}

// TestRootKeyFilesOfAnOrdinaryUser tries every mode that a normal user can make.
func TestRootKeyFilesOfAnOrdinaryUser(t *testing.T) {
	dir := t.TempDir()
	_, text := mustKey(t)
	for mode, want := range map[os.FileMode]bool{0o600: true, 0o400: true, 0o640: false, 0o660: false, 0o644: false, 0o604: false, 0o666: false} {
		p := filepath.Join(dir, "key")
		if err := os.WriteFile(p, []byte(text+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		_, _, err := RootKey(p, false)
		if (err == nil) != want {
			t.Errorf("mode %o: error %v, want accepted %v", mode, err, want)
		}
		_ = os.Remove(p)
	}
}

func mustKey(t *testing.T) (struct{}, string) {
	t.Helper()
	dir := t.TempDir()
	_, created, err := RootKey(filepath.Join(dir, "k"), true)
	if err != nil || !created {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "k"))
	return struct{}{}, string(b[:len(b)-1])
}
