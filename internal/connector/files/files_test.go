package files

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ctlplne/datactl/internal/connector"
)

func open(t *testing.T, roots []string, extra map[string]string, budget connector.Budget) *session {
	t.Helper()
	settings := map[string]string{"roots": strings.Join(roots, "\n")}
	for k, v := range extra {
		settings[k] = v
	}
	sess, err := New().Open(context.Background(), connector.Config{SourceID: "src_files", Settings: settings, Budget: budget})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	return sess.(*session)
}

// realRoot resolves the temporary directory, which is a symbolic link on macOS.
func realRoot(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func write(t *testing.T, p, body string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func run(t *testing.T, s *session, scope connector.Scope) (map[string]connector.Object, []connector.Object, []string) {
	t.Helper()
	by := map[string]connector.Object{}
	var order []connector.Object
	var cps []string
	err := s.Discover(context.Background(), scope, "", func(o connector.Object) error {
		order = append(order, o)
		if o.Ref.Path != "" {
			by[o.Ref.Path] = o
		}
		return nil
	}, func(c string) error { cps = append(cps, c); return nil })
	if err != nil {
		t.Fatal(err)
	}
	return by, order, cps
}

func TestSettingsAndEndpoints(t *testing.T) {
	c := New()
	rules, err := c.Endpoints(connector.Config{Settings: map[string]string{"roots": "/srv/a\n/srv/b"}})
	if err != nil || len(rules) != 0 {
		t.Fatalf("rules %v err %v", rules, err)
	}
	for _, bad := range []string{"", "relative/path", "/srv/a\n/srv/a/b", "/srv/a\n/srv/a", "/srv/a\x00b"} {
		if _, err := c.Endpoints(connector.Config{Settings: map[string]string{"roots": bad}}); err == nil {
			t.Errorf("roots %q accepted", bad)
		}
	}
	if _, err := c.Endpoints(connector.Config{Settings: map[string]string{"roots": "/srv/a", "max_depth": "0"}}); err == nil {
		t.Error("max_depth 0 accepted")
	}
}

func TestDiscoverKindsStatesAndIdentity(t *testing.T) {
	root := realRoot(t)
	outside := realRoot(t)
	write(t, filepath.Join(outside, "secret.txt"), "outside", 0o644)
	write(t, filepath.Join(root, "docs/a.txt"), "alpha", 0o640)
	write(t, filepath.Join(root, "docs/sub/b.txt"), "bravo!", 0o600)
	write(t, filepath.Join(root, ".git/config"), "hidden", 0o644)
	write(t, filepath.Join(root, "ünï cödé/файл.txt"), "unicode", 0o644)
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(root, "docs/escape")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a.txt", filepath.Join(root, "docs/inside")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "docs/dirlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..", filepath.Join(root, "docs/loop")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(root, "docs/pipe"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(root, "docs/a.txt"), filepath.Join(root, "docs/z-hardlink.txt")); err != nil {
		t.Fatal(err)
	}
	s := open(t, []string{root}, nil, connector.Budget{})
	by, order, _ := run(t, s, connector.Scope{})

	for _, forbidden := range []string{"secret.txt", "dirlink/secret.txt", "loop/docs"} {
		for p := range by {
			if strings.HasSuffix(p, forbidden) {
				t.Errorf("walk followed a link: %s", p)
			}
		}
	}
	if o := by["docs/escape"]; o.Kind != "symlink" || o.State != connector.StateUnsupported || o.Attributes["link_target_inside_root"] != "false" || !strings.HasSuffix(o.Attributes["link_target"], "secret.txt") {
		t.Errorf("escaping link %+v", o)
	}
	if o := by["docs/inside"]; o.Kind != "symlink" || o.Attributes["link_target_inside_root"] != "true" || o.Attributes["link_target"] != "a.txt" {
		t.Errorf("inside link %+v", o)
	}
	if o := by["docs/dirlink"]; o.Kind != "symlink" {
		t.Errorf("dir link %+v", o)
	}
	if o := by["docs/pipe"]; o.Kind != "special" || o.State != connector.StateUnsupported || !strings.Contains(o.StateNote, "named pipe") {
		t.Errorf("fifo %+v", o)
	}
	a := by["docs/a.txt"]
	if a.Kind != "file" || a.Size != 5 || a.Protection["mode"] != "0640" || a.Protection["permissions"] != "-rw-r-----" || a.Attributes["hard_links"] != "2" || a.State != connector.StatePresent {
		t.Errorf("a.txt %+v", a)
	}
	if _, dup := by["docs/z-hardlink.txt"]; dup {
		t.Error("second hard link reported separately")
	}
	if me, err := user.Current(); err == nil && a.Owner != me.Username {
		t.Errorf("owner %q want %q", a.Owner, me.Username)
	}
	if _, ok := by["ünï cödé/файл.txt"]; !ok {
		t.Error("unicode path missing")
	}
	if by["docs/sub/b.txt"].Parent != by["docs/sub"].Ref.ID || by["docs/sub"].Parent != by["docs"].Ref.ID || by["docs"].Parent != order[0].Ref.ID {
		t.Error("parent chain is wrong")
	}
	if order[0].Kind != "folder" || order[0].Ref.Namespace != root {
		t.Errorf("first object %+v", order[0])
	}
	ids := map[string]bool{}
	for _, o := range order {
		if ids[o.Ref.ID] {
			t.Errorf("duplicate ID %s", o.Ref.ID)
		}
		ids[o.Ref.ID] = true
	}

	// A rename keeps the identity; a write changes the revision.
	if err := os.Rename(filepath.Join(root, "docs/sub/b.txt"), filepath.Join(root, "docs/renamed.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "docs/a.txt"), []byte("alpha-longer"), 0o640); err != nil {
		t.Fatal(err)
	}
	by2, _, _ := run(t, s, connector.Scope{})
	if by2["docs/renamed.txt"].Ref.ID != by["docs/sub/b.txt"].Ref.ID {
		t.Errorf("rename changed identity: %s -> %s", by["docs/sub/b.txt"].Ref.ID, by2["docs/renamed.txt"].Ref.ID)
	}
	if by2["docs/a.txt"].Ref.ID != a.Ref.ID || by2["docs/a.txt"].Ref.Revision == a.Ref.Revision {
		t.Errorf("rewrite: id same=%v revision same=%v", by2["docs/a.txt"].Ref.ID == a.Ref.ID, by2["docs/a.txt"].Ref.Revision == a.Ref.Revision)
	}
}

func TestScopePatternsDecideHiddenDirectories(t *testing.T) {
	root := realRoot(t)
	write(t, filepath.Join(root, "a/keep.txt"), "x", 0o644)
	write(t, filepath.Join(root, "a/.git/config"), "x", 0o644)
	write(t, filepath.Join(root, ".cache/z"), "x", 0o644)
	s := open(t, []string{root}, nil, connector.Budget{})
	rel := strings.TrimPrefix(root, "/")
	all, _, _ := run(t, s, connector.Scope{})
	if _, ok := all["a/.git/config"]; !ok {
		t.Fatal("hidden files are skipped without a scope pattern")
	}
	scoped, _, _ := run(t, s, connector.Scope{Exclude: []string{rel + "/**/.git/**", rel + "/.cache/**"}})
	if _, ok := scoped["a/.git/config"]; ok {
		t.Error("excluded hidden directory was read")
	}
	if _, ok := scoped[".cache/z"]; ok {
		t.Error("excluded root-level hidden directory was read")
	}
	if _, ok := scoped["a/keep.txt"]; !ok {
		t.Error("file lost")
	}
}

func TestResumeFromEveryCheckpoint(t *testing.T) {
	root := realRoot(t)
	for _, d := range []string{"a", "a/b", "c", "d/e/f"} {
		for i := range 12 {
			write(t, filepath.Join(root, d, fmt.Sprintf("f%02d.txt", i)), "x", 0o644)
		}
	}
	s := open(t, []string{root}, map[string]string{"checkpoint_every": "5", "directory_chunk": "100"}, connector.Budget{})
	full, order, cps := run(t, s, connector.Scope{})
	if len(cps) < 8 {
		t.Fatalf("checkpoints %d", len(cps))
	}
	index := map[string]int{}
	for i, o := range order {
		index[o.Ref.ID] = i
	}
	for _, c := range cps {
		cur, _ := parseCursor(c)
		var again []connector.Object
		err := s.Discover(context.Background(), connector.Scope{}, c, func(o connector.Object) error { again = append(again, o); return nil }, func(string) error { return nil })
		if err != nil {
			t.Fatalf("resume %s: %v", c, err)
		}
		got := map[string]bool{}
		for _, o := range again {
			got[o.Ref.ID] = true
		}
		if cur.Done {
			if len(again) != 0 {
				t.Fatalf("resume after a finished root re-listed %d entries", len(again))
			}
			continue
		}
		pos := -1
		for i, o := range order {
			if o.Ref.Path == cur.Path && o.Ref.Path != "" {
				pos = i
			}
		}
		if pos < 0 {
			t.Fatalf("cursor %s names no object", c)
		}
		for _, o := range order[pos+1:] {
			if !got[o.Ref.ID] {
				t.Fatalf("cursor %s: %s was missed", c, o.Ref.Path)
			}
		}
		if len(again) > len(order)-pos+8 { // only the ancestors of the cursor may repeat
			t.Fatalf("cursor %s re-listed %d entries, expected about %d", c, len(again), len(order)-pos-1)
		}
	}
	_ = full
	if err := s.Discover(context.Background(), connector.Scope{}, "nonsense", func(connector.Object) error { return nil }, func(string) error { return nil }); err == nil {
		t.Error("bad cursor accepted")
	}
	if err := s.Discover(context.Background(), connector.Scope{}, cursor{Root: "/gone"}.String(), func(connector.Object) error { return nil }, func(string) error { return nil }); err == nil {
		t.Error("cursor for an unknown root accepted")
	}
}

func TestLargeDirectoryReadInChunksStaysSorted(t *testing.T) {
	root := realRoot(t)
	for i := range 1500 {
		write(t, filepath.Join(root, "big", fmt.Sprintf("n%05d", (i*7919)%100000)), "", 0o644)
	}
	s := open(t, []string{root}, map[string]string{"directory_chunk": "100"}, connector.Budget{})
	_, order, _ := run(t, s, connector.Scope{})
	var names []string
	for _, o := range order {
		if o.Kind == "file" {
			names = append(names, o.Name)
		}
	}
	if len(names) != 1500 || !sort.StringsAreSorted(names) {
		t.Fatalf("%d names, sorted=%v", len(names), sort.StringsAreSorted(names))
	}
}

func TestHundredThousandSparseFiles(t *testing.T) {
	if testing.Short() {
		t.Skip("creating 100,000 files takes a minute on a loaded machine; the full run does it")
	}
	root := realRoot(t)
	const dirs, per = 100, 1000
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for d := range dirs {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			dir := filepath.Join(root, fmt.Sprintf("d%03d", d))
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Error(err)
				return
			}
			for i := range per {
				fd, err := unix.Open(filepath.Join(dir, fmt.Sprintf("f%04d.dat", i)), unix.O_CREAT|unix.O_WRONLY|unix.O_EXCL, 0o644)
				if err != nil {
					t.Error(err)
					return
				}
				if i%100 == 0 {
					_ = unix.Ftruncate(fd, 8<<30) // sparse: no blocks are allocated
				}
				_ = unix.Close(fd)
			}
		}()
	}
	wg.Wait()
	// Extended attributes and ACLs are off: this test is about the walk.
	s := open(t, []string{root}, map[string]string{"read_xattrs": "false", "read_acls": "false"}, connector.Budget{RequestsPerSecond: 1e9})
	runtime.GC()
	var base, peakStat runtime.MemStats
	runtime.ReadMemStats(&base)
	count, sparse, last := 0, 0, ""
	ordered := true
	cps := 0
	peak := uint64(0)
	err := s.Discover(context.Background(), connector.Scope{}, "", func(o connector.Object) error {
		if o.Kind != "file" {
			return nil
		}
		count++
		if o.Size == 8<<30 {
			sparse++
		}
		if o.Ref.Path <= last {
			ordered = false
		}
		last = o.Ref.Path
		if count%10000 == 0 {
			runtime.ReadMemStats(&peakStat)
			peak = max(peak, peakStat.HeapAlloc)
		}
		return nil
	}, func(string) error { cps++; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if count != dirs*per || sparse != dirs*10 || !ordered || cps < 100 {
		t.Fatalf("count=%d sparse=%d ordered=%v checkpoints=%d", count, sparse, ordered, cps)
	}
	if growth := int64(peak) - int64(base.HeapAlloc); growth > 64<<20 {
		t.Fatalf("heap grew by %d MiB over 100,000 files", growth>>20)
	}
}

func TestSymlinkSwappedInDuringWalkIsNotFollowed(t *testing.T) {
	root := realRoot(t)
	outside := realRoot(t)
	write(t, filepath.Join(outside, "secret.txt"), "TOP-SECRET-OUTSIDE", 0o644)
	write(t, filepath.Join(root, "victim/inner.txt"), "inner", 0o644)
	write(t, filepath.Join(root, "other/ok.txt"), "ok", 0o644)
	swapped := false
	raceHook = func(stage, p string) {
		if stage == "before-open-dir" && strings.HasSuffix(p, "/victim") && !swapped {
			swapped = true
			if err := os.RemoveAll(p); err != nil {
				t.Error(err)
			}
			if err := os.Symlink(outside, p); err != nil {
				t.Error(err)
			}
		}
	}
	t.Cleanup(func() { raceHook = nil })
	s := open(t, []string{root}, nil, connector.Budget{})
	by, order, _ := run(t, s, connector.Scope{})
	if !swapped {
		t.Fatal("the race did not happen")
	}
	for _, o := range order {
		if strings.Contains(o.Ref.Path, "secret.txt") {
			t.Fatalf("followed the swapped link: %+v", o)
		}
	}
	if o := by["victim"]; o.State != connector.StateExcluded || !strings.Contains(o.StateNote, "symbolic link or a file") {
		t.Errorf("victim %+v", o)
	}
	if _, ok := by["other/ok.txt"]; !ok {
		t.Error("the walk stopped after the race")
	}

	// A directory replaced by a different directory is also detected.
	write(t, filepath.Join(root, "victim2/x.txt"), "x", 0o644)
	write(t, filepath.Join(root, "decoy/y.txt"), "y", 0o644)
	swapped2 := false
	raceHook = func(stage, p string) {
		if stage == "before-open-dir" && strings.HasSuffix(p, "/victim2") && !swapped2 {
			swapped2 = true
			_ = os.RemoveAll(p)
			_ = os.Rename(filepath.Join(root, "decoy"), p)
		}
	}
	by2, _, _ := run(t, s, connector.Scope{})
	if o := by2["victim2"]; o.State != connector.StateExcluded || !strings.Contains(o.StateNote, "replaced by another directory") {
		t.Errorf("victim2 %+v", o)
	}
	if _, ok := by2["victim2/y.txt"]; ok {
		t.Error("walked into a directory that was not the one listed")
	}
}

func TestOpenObjectRefusesSwappedFileAndParent(t *testing.T) {
	root := realRoot(t)
	outside := realRoot(t)
	write(t, filepath.Join(outside, "secret.txt"), "TOP-SECRET-OUTSIDE", 0o644)
	write(t, filepath.Join(root, "d/f.txt"), "legit content", 0o644)
	s := open(t, []string{root}, nil, connector.Budget{})
	by, _, _ := run(t, s, connector.Scope{})
	ref := by["d/f.txt"].Ref

	rc, ver, err := s.OpenObject(context.Background(), ref, connector.ReadPlan{MaxBytes: 5})
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(rc)
	_ = rc.Close()
	if string(b) != "legit" || err != nil || ver.Size != 13 || ver.Revision != ref.Revision {
		t.Fatalf("read %q err %v ver %+v", b, err, ver)
	}

	// The file is replaced by a link to a file outside the root.
	raceHook = func(stage, p string) {
		if stage == "before-open-file" {
			_ = os.Remove(filepath.Join(root, "d/f.txt"))
			_ = os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(root, "d/f.txt"))
		}
	}
	t.Cleanup(func() { raceHook = nil })
	rc, _, err = s.OpenObject(context.Background(), ref, connector.ReadPlan{MaxBytes: 100})
	if !errors.Is(err, ErrChanged) || rc != nil {
		t.Fatalf("swapped file: rc=%v err=%v", rc, err)
	}

	// The parent directory is replaced by a link to the outside directory.
	write(t, filepath.Join(outside, "f.txt"), "TOP-SECRET-OUTSIDE", 0o644)
	_ = os.Remove(filepath.Join(root, "d/f.txt"))
	write(t, filepath.Join(root, "d/f.txt"), "legit content", 0o644)
	raceHook = func(stage, p string) {
		if stage == "before-open-parent" && strings.HasSuffix(p, "/d") {
			_ = os.RemoveAll(filepath.Join(root, "d"))
			_ = os.Symlink(outside, filepath.Join(root, "d"))
		}
	}
	rc, _, err = s.OpenObject(context.Background(), ref, connector.ReadPlan{MaxBytes: 100})
	if !errors.Is(err, ErrChanged) || rc != nil {
		t.Fatalf("swapped parent: rc=%v err=%v", rc, err)
	}
	raceHook = nil
	for _, bad := range []string{"../x", "/etc/passwd", "a//b", "a/./b", ""} {
		if _, _, err := s.OpenObject(context.Background(), connector.Ref{Namespace: root, Path: bad}, connector.ReadPlan{}); err == nil {
			t.Errorf("path %q accepted", bad)
		}
	}
	if _, _, err := s.OpenObject(context.Background(), connector.Ref{Namespace: outside, Path: "secret.txt"}, connector.ReadPlan{}); err == nil {
		t.Error("a path outside the configured roots was opened")
	}
}

func TestOpenObjectDetectsChangeWhileReading(t *testing.T) {
	root := realRoot(t)
	p := filepath.Join(root, "growing.log")
	write(t, p, strings.Repeat("a", 4096), 0o644)
	s := open(t, []string{root}, nil, connector.Budget{})
	by, _, _ := run(t, s, connector.Scope{})
	rc, _, err := s.OpenObject(context.Background(), by["growing.log"].Ref, connector.ReadPlan{})
	if err != nil {
		t.Fatal(err)
	}
	first := make([]byte, 100)
	if _, err := io.ReadFull(rc, first); err != nil {
		t.Fatal(err)
	}
	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	_, _ = f.WriteString("more")
	_ = f.Close()
	_, err = io.ReadAll(rc)
	_ = rc.Close()
	if !errors.Is(err, ErrChanged) {
		t.Fatalf("err = %v", err)
	}
	// A stale listing is refused up front.
	if _, _, err := s.OpenObject(context.Background(), by["growing.log"].Ref, connector.ReadPlan{MaxBytes: 10}); !errors.Is(err, ErrChanged) {
		t.Fatalf("stale revision: %v", err)
	}
	// A path that now holds another file is not the listed object.
	other := by["growing.log"].Ref
	other.Revision = ""
	other.ID = "files:1:2"
	if _, _, err := s.OpenObject(context.Background(), other, connector.ReadPlan{}); !errors.Is(err, connector.ErrNotFound) {
		t.Fatalf("other identity: %v", err)
	}
	if _, _, err := s.OpenObject(context.Background(), connector.Ref{Namespace: root, Path: "missing"}, connector.ReadPlan{}); !errors.Is(err, connector.ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
}

func TestOpenObjectBytesPerSecond(t *testing.T) {
	root := realRoot(t)
	write(t, filepath.Join(root, "f"), strings.Repeat("x", 4096), 0o644)
	s := open(t, []string{root}, nil, connector.Budget{BytesPerSecond: 16384})
	by, _, _ := run(t, s, connector.Scope{})
	start := time.Now()
	rc, _, err := s.OpenObject(context.Background(), by["f"].Ref, connector.ReadPlan{})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(rc)
	_ = rc.Close()
	if d := time.Since(start); d < 150*time.Millisecond {
		t.Fatalf("4096 bytes at 16384 B/s took %v", d)
	}
}

func TestMountPointsAreNotEntered(t *testing.T) {
	rd, err := statPath("/")
	if err != nil {
		t.Fatal(err)
	}
	dev, err := statPath("/dev")
	if err != nil {
		t.Fatal(err)
	}
	if rd.dev == dev.dev {
		t.Skipf("/dev is on the same file system as / here (device %d); no mount point to test with", rd.dev)
	}
	s := open(t, []string{"/"}, map[string]string{}, connector.Budget{})
	by, _, _ := run(t, s, connector.Scope{Include: []string{"dev"}})
	o, ok := by["dev"]
	if !ok || o.State != connector.StateExcluded || !strings.Contains(o.StateNote, "mount point") {
		t.Fatalf("/dev: %+v", o)
	}
}

func TestExtendedAttributesAndQuarantine(t *testing.T) {
	root := realRoot(t)
	p := filepath.Join(root, "download.pdf")
	write(t, p, "x", 0o644)
	attr, val := "com.apple.quarantine", "0083;5f3e1a2b;TestBrowser;"
	if runtime.GOOS != "darwin" {
		attr = "user.sensitivity.label"
		val = "Confidential"
	}
	if err := unix.Setxattr(p, attr, []byte(val), 0); err != nil {
		t.Fatalf("this test needs a file system with extended attributes: %v", err)
	}
	s := open(t, []string{root}, nil, connector.Budget{})
	by, _, _ := run(t, s, connector.Scope{})
	o := by["download.pdf"]
	if !strings.Contains(o.Attributes["xattrs"], attr) {
		t.Fatalf("attributes %v", o.Attributes)
	}
	if runtime.GOOS == "darwin" && o.Attributes["quarantine"] != "flags=0083 agent=TestBrowser" {
		t.Errorf("quarantine %q", o.Attributes["quarantine"])
	}
	if runtime.GOOS != "darwin" && o.Attributes["label."+attr] != "Confidential" {
		t.Errorf("label %v", o.Attributes)
	}
}

func TestCheckReportsIdentityWriteAccessAndMissingRoots(t *testing.T) {
	root := realRoot(t)
	write(t, filepath.Join(root, "f"), "x", 0o644)
	s := open(t, []string{root, filepath.Join(realRoot(t), "gone")}, nil, connector.Budget{})
	rep, err := s.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rep.Identity, "uid=") || rep.Reachable {
		t.Fatalf("report %+v", rep)
	}
	if len(rep.Missing) != 1 || !strings.Contains(rep.Missing[0], "gone") {
		t.Fatalf("missing %v", rep.Missing)
	}
	if os.Geteuid() != 0 && (len(rep.Excess) != 1 || !strings.Contains(rep.Excess[0], root)) {
		t.Fatalf("excess %v", rep.Excess)
	}
	if !strings.Contains(rep.Properties["root."+root], "listable") || rep.Properties["transport_security"] == "" {
		t.Fatalf("props %v", rep.Properties)
	}
}

func TestUnreadableDirectoryIsReportedNotSkipped(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: permission bits do not apply, so there is no unreadable directory to test")
	}
	root := realRoot(t)
	write(t, filepath.Join(root, "locked/secret.txt"), "x", 0o644)
	write(t, filepath.Join(root, "open/ok.txt"), "x", 0o644)
	if err := os.Chmod(filepath.Join(root, "locked"), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(root, "locked"), 0o755) })
	s := open(t, []string{root}, nil, connector.Budget{})
	by, _, _ := run(t, s, connector.Scope{})
	if o := by["locked"]; o.State != connector.StateDenied {
		t.Fatalf("locked %+v", o)
	}
	if _, ok := by["open/ok.txt"]; !ok {
		t.Fatal("walk stopped")
	}
}

// helperCommand runs this test binary as another process.
func helperCommand(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestHelperProcess$", "--"}, args...)...)
	cmd.Env = append(os.Environ(), "DATACTL_FILES_HELPER=1")
	return cmd
}

// TestHelperProcess is the child of the permission matrix tests. For each path
// on its input it reports what the kernel really allows this process.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("DATACTL_FILES_HELPER") != "1" {
		return
	}
	data, _ := io.ReadAll(os.Stdin)
	for _, p := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if os.Getenv("DATACTL_FILES_HELPER_TRACE") != "" {
			fmt.Fprintln(os.Stderr, "helper:", p)
		}
		st, err := os.Lstat(p)
		var res []string
		if err != nil {
			fmt.Printf("%s\t-\n", p)
			continue
		}
		if st.IsDir() {
			if _, err := os.ReadDir(p); err == nil {
				res = append(res, "list")
			}
			// Entries can be added when the kernel grants write and search.
			if unix.Access(p, unix.W_OK) == nil && unix.Access(p, unix.X_OK) == nil {
				res = append(res, "write")
			}
		} else {
			if f, err := os.OpenFile(p, os.O_RDONLY, 0); err == nil {
				_ = f.Close()
				res = append(res, "read")
			}
			// Opening system files for writing can stall on some hosts
			// (endpoint security agents), so ask the kernel instead.
			if unix.Access(p, unix.W_OK) == nil {
				res = append(res, "write")
			}
		}
		fmt.Printf("%s\t%s\n", p, strings.Join(res, ","))
	}
	os.Exit(0)
}

// observed asks another process what it can really do with each path.
func observed(t *testing.T, paths []string) map[string]string {
	t.Helper()
	cmd := helperCommand(t)
	cmd.Stdin = strings.NewReader(strings.Join(paths, "\n"))
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("helper process: %v", err)
	}
	res := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if p, v, ok := strings.Cut(line, "\t"); ok {
			res[p] = v
		}
	}
	if len(res) != len(paths) {
		t.Fatalf("helper answered %d of %d paths: %s", len(res), len(paths), out)
	}
	return res
}

// processIdent is the identity of the running process as the model sees it.
func processIdent() ident {
	gids := []uint32{uint32(os.Getegid())}
	if gs, err := os.Getgroups(); err == nil {
		for _, g := range gs {
			gids = append(gids, uint32(g))
		}
	}
	return ident{uid: int64(os.Geteuid()), gids: gids, groupsKnown: true}
}

func grantsFor(t *testing.T, s *session, who ident) map[string]string {
	t.Helper()
	out := map[string]string{}
	byPrincipal := map[string]map[string][]string{}
	var objs = map[string]string{}
	_, order, _ := run(t, s, connector.Scope{})
	for _, o := range order {
		objs[o.Ref.ID] = filepath.Join(o.Ref.Namespace, o.Ref.Path)
	}
	err := s.ReadAccess(context.Background(), connector.Scope{}, func(f connector.AccessFact) error {
		if g := f.Grant; g != nil {
			if byPrincipal[g.Principal] == nil {
				byPrincipal[g.Principal] = map[string][]string{}
			}
			byPrincipal[g.Principal][objs[g.Resource]] = append(byPrincipal[g.Principal][objs[g.Resource]], g.Actions...)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// The process may be several principals at once: the owner class when it
	// owns the file, otherwise the group class when it is a member, otherwise
	// everyone. The test builds the union the kernel would apply.
	for path, acts := range byPrincipal[uidID(uint32(who.uid))] {
		out[path] = strings.Join(acts, ",")
	}
	return out
}

func TestPermissionMatrixAgainstARealProcess(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: the kernel ignores permission bits for root, so the matrix has nothing to compare with")
	}
	root := realRoot(t)
	var paths []string
	for mode := 0; mode <= 0o777; mode++ {
		if mode&0o070 != 0 && mode%7 != 0 {
			continue // keep the matrix to the owner bits crossed with a spread of group and other bits
		}
		write(t, filepath.Join(root, "files", fmt.Sprintf("f%03o", mode)), "x", 0o600)
		if err := os.Chmod(filepath.Join(root, "files", fmt.Sprintf("f%03o", mode)), os.FileMode(mode)); err != nil {
			t.Fatal(err)
		}
		d := filepath.Join(root, "dirs", fmt.Sprintf("d%03o", mode))
		write(t, filepath.Join(d, "inner.txt"), "x", 0o644)
		if err := os.Chmod(d, os.FileMode(mode)); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, filepath.Join(root, "files", fmt.Sprintf("f%03o", mode)), d)
	}
	t.Cleanup(func() {
		filepath.WalkDir(filepath.Join(root, "dirs"), func(p string, d os.DirEntry, err error) error { _ = os.Chmod(p, 0o755); return nil })
	})
	s := open(t, []string{root}, nil, connector.Budget{})
	got := grantsFor(t, s, processIdent())
	real := observed(t, paths)
	checked := 0
	for _, p := range paths {
		want := map[string]bool{}
		for a := range strings.SplitSeq(real[p], ",") {
			if a != "" {
				want[a] = true
			}
		}
		have := map[string]bool{}
		for a := range strings.SplitSeq(got[p], ",") {
			if a == "read" || a == "write" || a == "list" {
				have[a] = true
			}
		}
		for _, a := range []string{"read", "write", "list"} {
			if want[a] != have[a] {
				t.Errorf("%s: process can %s=%v, connector says %v (actions %q, real %q)", strings.TrimPrefix(p, root), a, want[a], have[a], got[p], real[p])
			}
		}
		checked++
	}
	if checked < 70 {
		t.Fatalf("only %d paths compared", checked)
	}
}

func TestTraverseBlocksAccessBelowAnUnsearchableDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: the kernel ignores permission bits for root")
	}
	root := realRoot(t)
	var files []string
	// Directories without the read bit cannot be listed, so the walk never
	// sees what is below them; those modes are covered by the matrix test.
	for _, mid := range []os.FileMode{0o755, 0o644, 0o600, 0o555, 0o444} {
		p := filepath.Join(root, "t", fmt.Sprintf("m%03o", mid), "deep", "file.txt")
		write(t, p, "x", 0o644)
		if err := os.Chmod(filepath.Join(root, "t", fmt.Sprintf("m%03o", mid)), mid); err != nil {
			t.Fatal(err)
		}
		files = append(files, p)
	}
	t.Cleanup(func() {
		filepath.WalkDir(filepath.Join(root, "t"), func(p string, d os.DirEntry, err error) error { _ = os.Chmod(p, 0o755); return nil })
	})
	s := open(t, []string{root}, nil, connector.Budget{})
	got := grantsFor(t, s, processIdent())
	real := observed(t, files)
	for _, p := range files {
		wantRead := strings.Contains(real[p], "read")
		haveRead := strings.Contains(got[p], "read")
		// A directory without search permission hides everything below it.
		// The walk itself may not even see below it; the connector must not
		// claim access it cannot have.
		if wantRead != haveRead {
			t.Errorf("%s: process read=%v, connector read=%v", strings.TrimPrefix(p, root), wantRead, haveRead)
		}
	}
}

func TestPermissionModelOnSystemFiles(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: the kernel ignores permission bits for root")
	}
	candidates := []string{"/etc/hosts", "/etc/passwd", "/etc/master.passwd", "/etc/shadow", "/etc/sudoers", "/etc/ssh", "/private/var/root", "/root", "/usr/bin", "/usr/bin/true", "/bin/sh", "/etc/sudoers.d", "/var/log/system.log", "/private/etc/sudoers"}
	var paths []string
	for _, c := range candidates {
		if r, err := filepath.EvalSymlinks(c); err == nil {
			if st, err := os.Lstat(r); err == nil && (st.IsDir() || st.Mode().IsRegular()) {
				paths = append(paths, r)
			}
		}
	}
	paths = slices.Compact(slices.Sorted(slices.Values(paths)))
	real := observed(t, paths)
	id := processIdent()
	s := open(t, []string{"/etc"}, nil, connector.Budget{})
	rootChain := func(p string) []permNode {
		var chain []permNode
		cur := ""
		for _, part := range strings.Split(strings.Trim(filepath.Dir(p), "/"), "/") {
			if part == "" {
				continue
			}
			chain = append(chain, s.statNode(cur+"/"))
			cur += "/" + part
		}
		if len(chain) == 0 {
			chain = append(chain, s.statNode("/"))
		}
		return chain
	}
	compared := 0
	for _, p := range paths {
		st, err := statPath(p)
		if err != nil {
			continue
		}
		pn := permNode{st: st}
		dirNode := s.statNode(filepath.Dir(p))
		allowed, _ := effective(pn, &dirNode, id)
		chain := rootChain(p)
		chain = append(chain, dirNode)
		trav, _ := traverse(chain[:len(chain)-1], id)
		for _, a := range []string{"read", "write", "list"} {
			if (a == "list") != st.isDir() && a != "write" {
				continue
			}
			have := contains(allowed, a) && trav == yes
			if a == "write" && st.isDir() {
				have = contains(allowed, "write") && trav == yes
			}
			want := strings.Contains(real[p], a)
			if want != have {
				t.Errorf("%s: process %s=%v, model %v (mode %04o uid %d gid %d)", p, a, want, have, st.perm(), st.uid, st.gid)
			}
		}
		compared++
	}
	if compared < 3 {
		t.Fatalf("only %d system paths could be compared", compared)
	}
}

func TestMacOSACLDenyIsHonoured(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS ACLs only exist on macOS; the POSIX ACL parser is tested separately")
	}
	if os.Geteuid() == 0 {
		t.Skip("running as root")
	}
	root := realRoot(t)
	denied := filepath.Join(root, "denied.txt")
	plain := filepath.Join(root, "plain.txt")
	write(t, denied, "x", 0o644)
	write(t, plain, "x", 0o644)
	if out, err := exec.Command("/bin/chmod", "+a", "everyone deny read", denied).CombinedOutput(); err != nil {
		t.Fatalf("chmod +a: %v %s", err, out)
	}
	if out, err := exec.Command("/bin/chmod", "+a", "everyone allow write", plain).CombinedOutput(); err != nil {
		t.Fatalf("chmod +a: %v %s", err, out)
	}
	s := open(t, []string{root}, nil, connector.Budget{})
	by, _, _ := run(t, s, connector.Scope{})
	if a := by["denied.txt"].Protection["acl"]; !strings.HasPrefix(a, "macos: 0: everyone deny read") {
		t.Fatalf("acl text %q", a)
	}
	got := grantsFor(t, s, processIdent())
	real := observed(t, []string{denied, plain})
	for _, p := range []string{denied, plain} {
		if strings.Contains(real[p], "read") != strings.Contains(got[p], "read") || strings.Contains(real[p], "write") != strings.Contains(got[p], "write") {
			t.Errorf("%s: process %q, connector %q", filepath.Base(p), real[p], got[p])
		}
	}
	if strings.Contains(got[denied], "read") {
		t.Error("an explicit deny ACL entry was ignored")
	}
}

func TestReadAccessEmitsPrincipalsMembershipsAndEveryone(t *testing.T) {
	// A private temporary directory hides everything below it from other
	// users, which is itself correct; use a world-searchable location.
	root, err := os.MkdirTemp("/tmp", "datactl-files-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	if root, err = filepath.EvalSymlinks(root); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(root, "d/world.txt"), "x", 0o666)
	if err := os.Chmod(filepath.Join(root, "d/world.txt"), 0o666); err != nil {
		t.Fatal(err)
	}
	s := open(t, []string{root}, nil, connector.Budget{})
	var principals = map[string]connector.Principal{}
	var members []connector.Membership
	var grants []connector.Grant
	err = s.ReadAccess(context.Background(), connector.Scope{}, func(f connector.AccessFact) error {
		switch {
		case f.Principal != nil:
			principals[f.Principal.Ref.ID] = *f.Principal
		case f.Membership != nil:
			members = append(members, *f.Membership)
		case f.Grant != nil:
			grants = append(grants, *f.Grant)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if principals[everyoneID].Kind != "everyone" {
		t.Fatalf("principals %v", principals)
	}
	ownerP := principals[uidID(uint32(os.Getuid()))]
	if ownerP.Kind != "user" || ownerP.Name == "" {
		t.Fatalf("owner principal %+v", ownerP)
	}
	var world *connector.Grant
	for i, g := range grants {
		if g.Principal == everyoneID && strings.Contains(g.Native, "-rw-rw-rw-") {
			world = &grants[i]
		}
	}
	if world == nil || strings.Join(world.Actions, ",") != "read,write" || world.Attributes["traverse"] != "ok" {
		t.Fatalf("world grant %+v", world)
	}
	for _, g := range grants {
		if _, ok := principals[g.Principal]; !ok {
			t.Errorf("grant principal %s not emitted", g.Principal)
		}
	}
	for _, m := range members {
		if _, ok := principals[m.Group]; !ok {
			t.Errorf("membership group %s not emitted", m.Group)
		}
	}
}

func TestMembershipFromGroupDatabase(t *testing.T) {
	root := realRoot(t)
	gf := filepath.Join(root, "group")
	cur, err := user.Current()
	if err != nil {
		t.Skip("no current user information")
	}
	gid := uint32(os.Getgid())
	if err := os.WriteFile(gf, []byte(fmt.Sprintf("# comment\nfinance:x:%d:%s,nosuchuser\n", gid, cur.Username)), 0o644); err != nil {
		t.Fatal(err)
	}
	pf := filepath.Join(root, "passwd")
	if err := os.WriteFile(pf, []byte(fmt.Sprintf("# comment\nbea:x:501:%d:Bea:/home/bea:/bin/sh\nrolf:x:502:77:Rolf:/home/rolf:/bin/sh\n%s:x:503:%d::/:/bin/sh\n", gid, cur.Username, gid)), 0o644); err != nil {
		t.Fatal(err)
	}
	oldGroup, oldPasswd := groupFile, passwdFile
	groupFile, passwdFile = gf, pf
	t.Cleanup(func() { groupFile, passwdFile = oldGroup, oldPasswd })
	// Bea is in the group because it is her primary one.
	members, complete := membersOf(gid)
	if !slices.Equal(members, []string{cur.Username, "nosuchuser", "bea"}) || complete != (runtime.GOOS == "linux") {
		t.Fatalf("members %v, complete %v", members, complete)
	}
	if members, complete := membersOf(999999); complete || len(members) != 0 {
		t.Fatalf("a group of a directory service: %v, complete %v", members, complete)
	}
}

func TestPosixACLParsing(t *testing.T) {
	le := func(vals ...uint32) []byte {
		var b []byte
		for _, v := range vals {
			b = append(b, byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
		}
		return b
	}
	entry := func(tag, perm, id uint32) []byte { return le(tag|perm<<16, id) }
	b := le(2)
	b = append(b, entry(aclUserObj, 6, 0xffffffff)...)
	b = append(b, entry(aclUser, 4, 1001)...)
	b = append(b, entry(aclGroupObj, 4, 0xffffffff)...)
	b = append(b, entry(aclGroup, 6, 2002)...)
	b = append(b, entry(aclMask, 6, 0xffffffff)...)
	b = append(b, entry(aclOther, 0, 0xffffffff)...)
	ents, text, err := parsePosixACL(b)
	if err != nil || len(ents) != 6 || ents[1].id != 1001 || ents[3].kind != "group" || !strings.Contains(text, "group:2002:rw-") {
		t.Fatalf("%v %q %v", ents, text, err)
	}
	for _, bad := range [][]byte{nil, le(3), append(le(2), 1, 2, 3), append(le(2), entry(0x99, 1, 0)...)} {
		if _, _, err := parsePosixACL(bad); err == nil {
			t.Errorf("bad ACL %x accepted", bad)
		}
	}
	// The group named in the ACL is judged with the mask.
	node := permNode{st: statInfo{mode: sIFREG | 0o640, uid: 1, gid: 2}, acl: &aclInfo{flavor: "posix", entries: ents}}
	if r := node.rights(ident{uid: 1001, groupsKnown: true}); r != [3]tri{yes, no, no} {
		t.Errorf("named user rights %v", r)
	}
	if r := node.rights(ident{uid: -1, gids: []uint32{2002}, groupsKnown: true}); r != [3]tri{yes, yes, no} {
		t.Errorf("named group rights %v", r)
	}
	if r := node.rights(ident{uid: 5, groupsKnown: true}); r != [3]tri{no, no, no} {
		t.Errorf("other rights %v", r)
	}
	if r := node.rights(ident{uid: 5, groupsKnown: false}); r[0] != unknown {
		t.Errorf("unknown membership must stay unknown: %v", r)
	}
}

func TestPermissionModelClasses(t *testing.T) {
	n := permNode{st: statInfo{mode: sIFREG | 0o470, uid: 10, gid: 20}}
	cases := []struct {
		name string
		id   ident
		want [3]tri
	}{
		{"owner is judged by owner bits only", ident{uid: 10, gids: []uint32{20}, groupsKnown: true}, [3]tri{yes, no, no}},
		{"group member", ident{uid: 11, gids: []uint32{20}, groupsKnown: true}, [3]tri{yes, yes, yes}},
		{"other", ident{uid: 12, groupsKnown: true}, [3]tri{no, no, no}},
		{"unknown membership with differing bits", ident{uid: 12}, [3]tri{unknown, unknown, unknown}},
	}
	for _, c := range cases {
		if got := n.rights(c.id); got != c.want {
			t.Errorf("%s: %v want %v", c.name, got, c.want)
		}
	}
	// Sticky directory: only owners may delete.
	dir := permNode{st: statInfo{mode: sIFDIR | sISVTX | 0o777, uid: 0, gid: 0}}
	file := permNode{st: statInfo{mode: sIFREG | 0o666, uid: 10, gid: 20}}
	if a, _ := effective(file, &dir, ident{uid: 11, groupsKnown: true}); contains(a, "delete") {
		t.Error("a stranger may delete in a sticky directory")
	}
	if a, _ := effective(file, &dir, ident{uid: 10, groupsKnown: true}); !contains(a, "delete") {
		t.Error("the file owner may not delete in a sticky directory")
	}
}

func TestFileTypesOfTheStandardLibraryMatchOurs(t *testing.T) {
	if sIFMT != syscall.S_IFMT || sIFDIR != syscall.S_IFDIR || sIFREG != syscall.S_IFREG || sIFLNK != syscall.S_IFLNK {
		t.Fatal("file type constants differ from the system's")
	}
}

// TestDatactlLeavesItselfOut walks and reads a folder that holds the data of
// datactl, under its own name, under another case, and through a hard link.
func TestDatactlLeavesItselfOut(t *testing.T) {
	root := realRoot(t)
	write(t, filepath.Join(root, "shared", "a.txt"), "x", 0o600)
	write(t, filepath.Join(root, "datactl", "postgres", "base", "1"), "rows", 0o600)
	write(t, filepath.Join(root, "datactl", "root.key"), "key", 0o600)
	write(t, filepath.Join(root, "tls", "server.key"), "key", 0o600)
	write(t, filepath.Join(root, "tls", "server.crt"), "certificate", 0o600)
	if err := os.Link(filepath.Join(root, "tls", "server.key"), filepath.Join(root, "shared", "innocent.txt")); err != nil {
		t.Fatal(err)
	}
	own := []string{filepath.Join(root, "datactl"), filepath.Join(root, "tls", "server.key"), filepath.Join(root, "does", "not", "exist")}
	with := func(roots ...string) *session {
		sess, err := New().Open(context.Background(), connector.Config{SourceID: "src_files", Settings: map[string]string{"roots": strings.Join(roots, "\n")}, Own: own})
		if err != nil {
			t.Fatal(err)
		}
		return sess.(*session)
	}
	states := func(s *session) map[string]connector.Object {
		out := map[string]connector.Object{}
		if err := s.Discover(context.Background(), connector.Scope{}, "", func(o connector.Object) error { out[o.Ref.Path] = o; return nil }, func(string) error { return nil }); err != nil {
			t.Fatal(err)
		}
		return out
	}
	s := with(root)
	got := states(s)
	// A file with two names is listed under the first one only.
	for _, p := range []string{"datactl", "shared/innocent.txt"} {
		if o := got[p]; o.State != connector.StateExcluded || !strings.Contains(o.StateNote, "datactl itself") {
			t.Errorf("%s: %s %q", p, o.State, o.StateNote)
		}
	}
	for p := range got {
		if strings.HasPrefix(p, "datactl/") || p == "tls/server.key" {
			t.Errorf("listed %s", p)
		}
	}
	if got["shared/a.txt"].State != connector.StatePresent || got["tls/server.crt"].State != connector.StatePresent {
		t.Errorf("other files: %+v", got)
	}
	// Somebody who knows a path gets no content either.
	for _, p := range []string{"datactl/root.key", "datactl/postgres/base/1", "tls/server.key", "shared/innocent.txt"} {
		if r, _, err := s.OpenObject(context.Background(), connector.Ref{Namespace: root, Path: p}, connector.ReadPlan{}); !errors.Is(err, connector.ErrDenied) {
			t.Errorf("%s was opened: %v", p, err)
			if r != nil {
				_ = r.Close()
			}
		}
	}
	inside := with(filepath.Join(root, "datactl"))
	for p, o := range states(inside) {
		if o.State == connector.StatePresent {
			t.Errorf("as a root: %q is %s", p, o.State)
		}
	}
	if rep, err := inside.Check(context.Background()); err != nil || !strings.Contains(strings.Join(rep.Missing, " "), "datactl itself") {
		t.Errorf("the check says %v %v", rep.Missing, err)
	}
}

// TestViewsOfTheRunningSystemAreNoFiles: the environment of processes is among
// them, with the credentials that some hold.
func TestViewsOfTheRunningSystemAreNoFiles(t *testing.T) {
	root := map[string]string{"linux": "/proc/self", "darwin": "/dev"}[runtime.GOOS]
	if root == "" {
		t.Skip("no such view is known for " + runtime.GOOS)
	}
	s := open(t, []string{root}, nil, connector.Budget{})
	n := 0
	if err := s.Discover(context.Background(), connector.Scope{}, "", func(o connector.Object) error {
		n++
		if o.State == connector.StatePresent || !strings.Contains(o.StateNote, "running system") {
			t.Errorf("%s: %s %q", o.Ref.Path, o.State, o.StateNote)
		}
		return nil
	}, func(string) error { return nil }); err != nil || n != 1 {
		t.Errorf("%d objects, %v", n, err)
	}
	if _, _, err := s.OpenObject(context.Background(), connector.Ref{Namespace: root, Path: "environ"}, connector.ReadPlan{}); !errors.Is(err, connector.ErrDenied) {
		t.Errorf("a read: %v", err)
	}
}
