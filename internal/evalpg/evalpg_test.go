package evalpg

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/ulikunitz/xz"
)

func options(t *testing.T, dir string) Options {
	t.Helper()
	initdb, err := exec.LookPath("initdb")
	if err != nil {
		t.Fatal("this test needs PostgreSQL programs: put initdb and postgres on PATH")
	}
	if initdb, err = filepath.EvalSymlinks(initdb); err != nil {
		t.Fatal(err)
	}
	return Options{Dir: dir, Bin: filepath.Dir(initdb), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func query(t *testing.T, dsn, sql string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx) //nolint:errcheck // test connection
	var out string
	if err := c.QueryRow(ctx, sql).Scan(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestRestartAfterCrash starts the private database, abandons it the way a
// killed datactl does, and starts again on the same directory.
func TestRestartAfterCrash(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	first, err := Start(ctx, options(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(first.Stop)
	if got := query(t, first.AppDSN, "SELECT current_user::text || ' ' || current_setting('listen_addresses')"); got != "datactl_app " {
		t.Fatalf("the runtime connection is %q", got)
	}
	started := query(t, first.OwnerDSN, "SELECT pg_postmaster_start_time()::text")

	second, err := Start(ctx, options(t, dir))
	if err != nil {
		t.Fatalf("the second start failed: %v", err)
	}
	if again := query(t, second.OwnerDSN, "SELECT pg_postmaster_start_time()::text"); again != started {
		t.Error("a second server was started on the same data")
	}
	second.Stop()
	select {
	case <-first.Done():
	case <-time.After(30 * time.Second):
		t.Fatal("stopping did not stop the adopted server")
	}
	// A clean start afterwards finds the data and an unused lock file name.
	if err := os.WriteFile(filepath.Join(dir, "data", "postmaster.pid"), []byte("999999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	third, err := Start(ctx, options(t, dir))
	if err != nil {
		t.Fatalf("a stale lock file stopped the start: %v", err)
	}
	third.Stop()
	for _, f := range []string{"owner.password", "app.password", "postgres.log"} {
		if st, err := os.Stat(filepath.Join(dir, f)); err != nil || st.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s must be private: %v %v", f, st, err)
		}
	}
}

func tarball(t *testing.T, headers ...*tar.Header) []byte {
	t.Helper()
	var b bytes.Buffer
	xw, err := xz.NewWriter(&b)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(xw)
	for _, h := range headers {
		body := []byte("x")
		if h.Typeflag == tar.TypeReg {
			h.Size, h.Mode = int64(len(body)), 0o755
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := tw.Write(body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := xw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestUnpackStaysInside(t *testing.T) {
	ok := tarball(t, &tar.Header{Name: "bin/postgres", Typeflag: tar.TypeReg}, &tar.Header{Name: "lib/libpq.5.dylib", Typeflag: tar.TypeReg}, &tar.Header{Name: "lib/libpq.dylib", Linkname: "libpq.5.dylib", Typeflag: tar.TypeSymlink})
	dir := t.TempDir()
	if err := unpack(ok, dir); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "lib", "libpq.dylib")); err != nil || string(b) != "x" {
		t.Fatalf("%q %v", b, err)
	}
	for name, h := range map[string]*tar.Header{
		"parent path":   {Name: "../evil", Typeflag: tar.TypeReg},
		"absolute path": {Name: "/evil", Typeflag: tar.TypeReg},
		"outside link":  {Name: "bin/x", Linkname: "../../etc/passwd", Typeflag: tar.TypeSymlink},
		"absolute link": {Name: "bin/y", Linkname: "/etc/passwd", Typeflag: tar.TypeSymlink},
	} {
		if err := unpack(tarball(t, h), t.TempDir()); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// TestArchiveMustMatchItsDigest checks that programs run only from the pinned
// archive and that nothing is downloaded unasked.
func TestArchiveMustMatchItsDigest(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "postgres.txz")
	if err := os.WriteFile(fake, tarball(t, &tar.Header{Name: "bin/postgres", Typeflag: tar.TypeReg}), 0o600); err != nil {
		t.Fatal(err)
	}
	o := options(t, filepath.Join(dir, "data"))
	o.Bin, o.Archive = "", fake
	if _, err := Start(context.Background(), o); err == nil || !strings.Contains(err.Error(), "was not used") {
		t.Fatalf("a changed archive: %v", err)
	}
	o.Archive = ""
	if _, err := Start(context.Background(), o); err == nil || !strings.Contains(err.Error(), "--download-postgres") {
		t.Fatalf("without an archive: %v", err)
	}
}
