package packaging

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/md5" //nolint:gosec // checks the md5sums file of the Debian format
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

var epoch = time.Unix(1_700_000_000, 0).UTC()

func TestSetupInstructionsUsePrivateChannels(t *testing.T) {
	for _, file := range []string{
		"../.github/workflows/kind-chart.yml", "../.github/workflows/release-rehearsal.yml",
		"../deploy/helm/datactl/templates/NOTES.txt", "../deploy/compose/README.txt",
		"files/scripts/deb/postinst", "files/scripts/rpm/post", "files/systemd/datactl.service",
		"tests/rehearse-host.sh",
	} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		body := string(b)
		if strings.Contains(body, "Setup code:") || strings.Contains(body, "grep -A2 \"Set up datactl\"") || !strings.Contains(body, "setup-code") {
			t.Errorf("%s must retrieve the setup code privately", file)
		}
	}
}

const testCommit = "0123456789abcdef0123456789abcdef01234567"

var (
	stubMu    sync.Mutex
	stubCache = map[Target][]byte{}
)

// stubCompiler stands in for the product build. Every command becomes a copy
// of the small standard-library-only verifier, so that the build information
// that the SBOM reads exists, and the test does not compile the whole product.
func stubCompiler(t *testing.T) Compiler {
	t.Helper()
	return func(ctx context.Context, tg Target, pkg, out string) error {
		stubMu.Lock()
		defer stubMu.Unlock()
		b, ok := stubCache[tg]
		if !ok {
			real := filepath.Join(t.TempDir(), "verify")
			cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-buildvcs=false", "-ldflags", "-s -w -buildid=", "-o", real, "../cmd/datactl-verify-release")
			cmd.Env = append(os.Environ(), "GOOS="+tg.OS, "GOARCH="+tg.Arch, "CGO_ENABLED=0")
			if out, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("%w: %s", err, out)
			}
			var err error
			if b, err = os.ReadFile(real); err != nil {
				return err
			}
			stubCache[tg] = b
		}
		return os.WriteFile(out, b, 0o755)
	}
}

func stubPostgres(_ context.Context, tg Target) (string, []byte, error) {
	return "postgres-" + tg.OS + "-" + tg.Arch + ".txz", []byte("not a database " + tg.String()), nil
}

func hostTarget() Target { return Target{runtime.GOOS, runtime.GOARCH} }

func buildRelease(t *testing.T, out string, targets []Target, version string) (*Result, Options) {
	t.Helper()
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "rehearsal.key")
	key, err := GenerateRehearsalKey(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	o := Options{Root: root, Out: out, Work: t.TempDir(), Cache: t.TempDir(), Release: Release{Version: version, Commit: testCommit, Epoch: epoch},
		Key: key, TrustRoot: TrustRootRehearsal, Targets: targets, Compile: stubCompiler(t), Postgres: stubPostgres}
	res, err := Build(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	return res, o
}

// TestARealDirectoryIsNeverReplaced: --out names a directory that the build
// empties, so it has to be one that a build made.
func TestARealDirectoryIsNeverReplaced(t *testing.T) {
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	key, err := GenerateRehearsalKey(filepath.Join(t.TempDir(), "k"))
	if err != nil {
		t.Fatal(err)
	}
	build := func(out string) error {
		_, err := Build(context.Background(), Options{Root: root, Out: out, Work: t.TempDir(), Cache: t.TempDir(), Release: Release{Version: "1.0.0", Commit: testCommit, Epoch: epoch},
			Key: key, TrustRoot: TrustRootRehearsal, Targets: linuxTargets()[:1], Compile: stubCompiler(t), Postgres: stubPostgres})
		return err
	}
	out := t.TempDir()
	letter := filepath.Join(out, "letter.txt")
	if err := os.WriteFile(letter, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := build(out); err == nil || !strings.Contains(err.Error(), "no release build made") {
		t.Errorf("a directory with somebody's files was taken: %v", err)
	}
	if b, err := os.ReadFile(letter); err != nil || string(b) != "mine" {
		t.Fatalf("the file is gone: %v", err)
	}
	// What a build left, finished or not, is replaced.
	if err := os.Rename(letter, filepath.Join(out, unfinished)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := build(out); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(out, unfinished)); !os.IsNotExist(err) {
		t.Errorf("a finished release still carries the mark of an unfinished one: %v", err)
	}
}

func linuxTargets() []Target { return []Target{{"linux", "amd64"}, {"linux", "arm64"}} }

func readTarGz(t *testing.T, b []byte) map[string]*tar.Header {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	return readTar(t, zr, nil)
}

func readTar(t *testing.T, r io.Reader, content map[string][]byte) map[string]*tar.Header {
	t.Helper()
	out := map[string]*tar.Header{}
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		out[h.Name] = h
		if content != nil && h.Typeflag == tar.TypeReg {
			content[h.Name], _ = io.ReadAll(tr)
		}
	}
}

// TestReleaseContents checks what the packages hold, their modes and owners,
// and that nothing from the lab or the signing key got in.
func TestReleaseContents(t *testing.T) {
	out := t.TempDir()
	res, o := buildRelease(t, out, append(linuxTargets(), Target{"darwin", "arm64"}), "1.2.3-rehearsal.4")
	r := o.Release
	byName := map[string]Artifact{}
	for _, a := range res.Artifacts {
		byName[a.Name] = a
	}
	for _, n := range []string{ArchiveName(r, Target{"linux", "amd64"}), ArchiveName(r, Target{"darwin", "arm64"}), DebName(r, "arm64"), RPMName(r, "amd64"),
		ImageName(r, nil), ChartName(r), ComposeName(r), "install.sh", fmt.Sprintf("datactl_%s_sbom.cdx.json", r.Version), VerifierName(r, Target{"linux", "arm64"})} {
		if _, ok := byName[n]; !ok {
			t.Errorf("the release does not list %s", n)
		}
	}

	t.Run("archive", func(t *testing.T) {
		b, _ := os.ReadFile(filepath.Join(out, ArchiveName(r, Target{"linux", "amd64"})))
		files := readTarGz(t, b)
		top := "datactl_1.2.3-rehearsal.4_linux_amd64/"
		for _, n := range []string{"bin/datactl", "bin/datactl-verify", "bin/datactl-verify-release"} {
			h := files[top+n]
			if h == nil || h.Mode != 0o755 {
				t.Errorf("%s: %+v", n, h)
			}
		}
		for n, h := range files {
			if strings.Contains(n, "datactl-lab") || strings.Contains(n, "datactl-qual") || strings.HasSuffix(n, ".key") || strings.HasSuffix(n, ".pem") {
				t.Errorf("the archive holds %s, which does not belong in a product package", n)
			}
			if h.Uid != 0 || h.Gid != 0 || !h.ModTime.Equal(epoch) {
				t.Errorf("%s has owner %d:%d and time %s; want root and the fixed time", n, h.Uid, h.Gid, h.ModTime)
			}
		}
		if files[top+"share/datactl/postgres-linux-amd64.txz"] == nil || files[top+"share/doc/datactl/legal/licensing.md"] == nil {
			t.Error("the archive lacks the bundled PostgreSQL archive or the licence terms")
		}
		if files[top+"LICENSE"] != nil {
			t.Error("the packager must not write a LICENSE: the terms are not approved")
		}
	})

	t.Run("deb", func(t *testing.T) {
		b, _ := os.ReadFile(filepath.Join(out, DebName(r, "amd64")))
		parts := readAr(t, b)
		if string(parts["debian-binary"]) != "2.0\n" {
			t.Fatalf("debian-binary %q", parts["debian-binary"])
		}
		ctl := map[string][]byte{}
		cf := readTar(t, mustGzip(t, parts["control.tar.gz"]), ctl)
		for _, s := range []string{"./preinst", "./postinst", "./prerm", "./postrm"} {
			if cf[s] == nil || cf[s].Mode != 0o755 {
				t.Errorf("maintainer script %s: %+v", s, cf[s])
			}
		}
		control := string(ctl["./control"])
		for _, want := range []string{"Package: datactl\n", "Version: 1.2.3~rehearsal.4-1\n", "Architecture: amd64\n"} {
			if !strings.Contains(control, want) {
				t.Errorf("control lacks %q:\n%s", want, control)
			}
		}
		content := map[string][]byte{}
		data := readTar(t, mustGzip(t, parts["data.tar.gz"]), content)
		want := map[string]struct {
			mode        int64
			uname       string
			gname       string
			typeflag    byte
			description string
		}{
			"./usr/bin/datactl/":                            {},
			"./var/lib/datactl/":                            {0o750, "datactl", "datactl", tar.TypeDir, "data directory"},
			"./etc/datactl/":                                {0o750, "root", "datactl", tar.TypeDir, "settings directory"},
			"./etc/datactl/datactl.env":                     {0o640, "root", "datactl", tar.TypeReg, "settings"},
			"./usr/lib/systemd/system/datactl.service":      {0o644, "root", "root", tar.TypeReg, "unit"},
			"./usr/lib/systemd/system/datactl-backup.timer": {0o644, "root", "root", tar.TypeReg, "timer"},
		}
		for n, w := range want {
			if w.description == "" {
				continue
			}
			h := data[n]
			if h == nil {
				t.Errorf("%s (%s) is missing", n, w.description)
				continue
			}
			if h.Mode != w.mode || h.Uname != w.uname || h.Gname != w.gname {
				t.Errorf("%s: mode %o owner %s:%s, want %o %s:%s", n, h.Mode, h.Uname, h.Gname, w.mode, w.uname, w.gname)
			}
		}
		if h := data["./usr/bin/datactl"]; h == nil || h.Mode != 0o755 || h.Uname != "root" {
			t.Errorf("program: %+v", h)
		}
		// md5sums covers every regular file, and conffiles lists the settings.
		for _, l := range strings.Split(strings.TrimSpace(string(ctl["./md5sums"])), "\n") {
			sum, name, _ := strings.Cut(l, "  ")
			s := md5.Sum(content["./"+name]) //nolint:gosec // see import
			if hex.EncodeToString(s[:]) != sum {
				t.Errorf("md5sums is wrong for %s", name)
			}
		}
		if !strings.Contains(string(ctl["./conffiles"]), "/etc/datactl/datactl.env\n") {
			t.Errorf("conffiles: %q", ctl["./conffiles"])
		}
		for n := range data {
			if strings.Contains(n, "datactl-lab") || strings.HasSuffix(n, ".key") {
				t.Errorf("the package holds %s", n)
			}
		}
		// The unit that runs everything is hardened, and the backup timer is installed but never enabled.
		unit := string(content["./usr/lib/systemd/system/datactl.service"])
		for _, need := range []string{"User=datactl", "NoNewPrivileges=true", "ProtectSystem=strict", "CapabilityBoundingSet=", "ReadWritePaths=/var/lib/datactl"} {
			if !strings.Contains(unit, need) {
				t.Errorf("datactl.service lacks %s", need)
			}
		}
		for _, s := range []string{"postinst", "postrm", "prerm"} {
			if regexp.MustCompile(`(?m)^\s*systemctl (enable|start|restart)\b`).MatchString(string(ctl["./"+s])) {
				t.Errorf("%s turns something on; a package must not start services by itself", s)
			}
		}
		if !strings.Contains(string(ctl["./postrm"]), "Purging datactl. Deleting:") {
			t.Error("purge does not say what it deletes")
		}
	})

	t.Run("rpm", func(t *testing.T) {
		b, _ := os.ReadFile(filepath.Join(out, RPMName(r, "arm64")))
		if len(b) < 96 || !bytes.HasPrefix(b, []byte{0xed, 0xab, 0xee, 0xdb}) {
			t.Fatal("not an rpm: wrong lead magic")
		}
		if !bytes.Contains(b[:300], []byte("datactl-1.2.3-0.rehearsal.4")) {
			t.Errorf("the rpm lead does not carry the name: %q", b[:100])
		}
	})

	t.Run("image", func(t *testing.T) {
		b, _ := os.ReadFile(filepath.Join(out, ImageName(r, nil)))
		content := map[string][]byte{}
		files := readTar(t, bytes.NewReader(b), content)
		if files["oci-layout"] == nil || files["index.json"] == nil {
			t.Fatal("not an OCI layout")
		}
		var idx struct {
			Manifests []struct {
				Digest      string
				Annotations map[string]string
			}
		}
		if err := json.Unmarshal(content["index.json"], &idx); err != nil || len(idx.Manifests) != 1 {
			t.Fatalf("index.json: %v %s", err, content["index.json"])
		}
		var multi struct {
			Manifests []struct{ Platform struct{ Architecture string } }
		}
		if err := json.Unmarshal(content["blobs/sha256/"+idx.Manifests[0].Digest[7:]], &multi); err != nil || len(multi.Manifests) != 2 {
			t.Fatalf("the multi-architecture index lists %d images (%v)", len(multi.Manifests), err)
		}
		if idx.Manifests[0].Annotations["io.containerd.image.name"] != "docker.io/library/datactl:1.2.3-rehearsal.4" {
			t.Errorf("image name: %v", idx.Manifests[0].Annotations)
		}
		// No shell, no package manager.
		for n, data := range content {
			if !strings.HasPrefix(n, "blobs/sha256/") || len(data) < 2 || data[0] != 0x1f {
				continue
			}
			layer := readTarGz(t, data)
			for ln, h := range layer {
				for _, banned := range []string{"/bin/sh", "/bin/bash", "/usr/bin/apt", "/sbin/apk", "/usr/bin/dpkg", "/usr/bin/rpm"} {
					if "/"+strings.TrimSuffix(ln, "/") == banned {
						t.Errorf("the image contains %s", banned)
					}
				}
				if ln == "config/" && (h.Uid != ImageUID || h.Mode != 0o700) {
					t.Errorf("/config is owned by %d with mode %o", h.Uid, h.Mode)
				}
			}
		}
		var cfgFound bool
		for n, data := range content {
			if strings.HasPrefix(n, "blobs/") && bytes.Contains(data, []byte(`"architecture"`)) && bytes.Contains(data, []byte(`"rootfs"`)) {
				cfgFound = true
				var c struct {
					Config struct {
						User   string
						Labels map[string]string
					}
				}
				if err := json.Unmarshal(data, &c); err != nil {
					t.Fatal(err)
				}
				if c.Config.User != "65532:65532" {
					t.Errorf("the image runs as %q", c.Config.User)
				}
				if c.Config.Labels["org.opencontainers.image.version"] != "1.2.3-rehearsal.4" || c.Config.Labels["org.opencontainers.image.revision"] != testCommit {
					t.Errorf("labels: %v", c.Config.Labels)
				}
			}
		}
		if !cfgFound {
			t.Error("no image config")
		}
	})

	t.Run("no secret in any artifact", func(t *testing.T) {
		seed := base64Seed(t, o)
		ents, _ := os.ReadDir(out)
		for _, e := range ents {
			b, _ := os.ReadFile(filepath.Join(out, e.Name()))
			if bytes.Contains(b, []byte(seed)) {
				t.Errorf("%s contains the private signing seed", e.Name())
			}
		}
	})
}

func base64Seed(t *testing.T, o Options) string {
	t.Helper()
	return base64Std(o.Key.Seed())
}

func readAr(t *testing.T, b []byte) map[string][]byte {
	t.Helper()
	if !bytes.HasPrefix(b, []byte("!<arch>\n")) {
		t.Fatal("not an ar archive")
	}
	out := map[string][]byte{}
	b = b[8:]
	for len(b) > 0 {
		var name string
		var mtime, uid, gid, mode, size int
		if _, err := fmt.Sscanf(string(b[:60]), "%s %d %d %d %o %d", &name, &mtime, &uid, &gid, &mode, &size); err != nil {
			t.Fatalf("ar header %q: %v", b[:60], err)
		}
		if uid != 0 || gid != 0 || int64(mtime) != epoch.Unix() {
			t.Errorf("ar member %s has owner %d:%d time %d", name, uid, gid, mtime)
		}
		b = b[60:]
		out[strings.TrimSuffix(name, "/")] = b[:size]
		b = b[size:]
		if size%2 == 1 {
			b = b[1:]
		}
	}
	return out
}

func mustGzip(t *testing.T, b []byte) io.Reader {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	return zr
}

// TestBuildIsReproducible builds twice into different places and compares every byte.
func TestBuildIsReproducible(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	targets := append(linuxTargets(), Target{"darwin", "amd64"})
	buildRelease(t, a, targets, "1.0.0-rehearsal.1")
	buildRelease(t, b, targets, "1.0.0-rehearsal.1")
	ea, _ := os.ReadDir(a)
	eb, _ := os.ReadDir(b)
	if len(ea) != len(eb) || len(ea) < 10 {
		t.Fatalf("%d and %d files", len(ea), len(eb))
	}
	for i := range ea {
		x, _ := os.ReadFile(filepath.Join(a, ea[i].Name()))
		y, _ := os.ReadFile(filepath.Join(b, eb[i].Name()))
		if ea[i].Name() != eb[i].Name() {
			t.Fatalf("file lists differ: %s and %s", ea[i].Name(), eb[i].Name())
		}
		// Each build makes its own throwaway key, so the signature, key, manifest-derived and
		// installer files differ on purpose; every other file must be identical.
		switch {
		case strings.HasSuffix(ea[i].Name(), ".sig"), strings.HasSuffix(ea[i].Name(), ".pub"), strings.HasSuffix(ea[i].Name(), "manifest.txt"),
			ea[i].Name() == "install.sh", strings.HasSuffix(ea[i].Name(), "_SHA256SUMS"), strings.HasSuffix(ea[i].Name(), "_offline.tar"):
			continue
		}
		if !bytes.Equal(x, y) {
			t.Errorf("%s differs between two builds", ea[i].Name())
		}
	}
}

// TestSameKeySameBytes proves the signed files too: with one key, two builds are identical.
func TestSameKeySameBytes(t *testing.T) {
	root, _ := filepath.Abs("..")
	key, err := GenerateRehearsalKey(filepath.Join(t.TempDir(), "k"))
	if err != nil {
		t.Fatal(err)
	}
	var sums [2]map[string]string
	for i := range sums {
		out := t.TempDir()
		_, err := Build(context.Background(), Options{Root: root, Out: out, Work: t.TempDir(), Cache: t.TempDir(),
			Release: Release{Version: "1.0.0", Commit: testCommit, Epoch: epoch}, Key: key, TrustRoot: TrustRootRehearsal,
			Targets: linuxTargets(), Compile: stubCompiler(t), Postgres: stubPostgres})
		if err != nil {
			t.Fatal(err)
		}
		sums[i] = map[string]string{}
		ents, _ := os.ReadDir(out)
		for _, e := range ents {
			a, _ := FileArtifact(out, e.Name(), "", Target{})
			sums[i][e.Name()] = a.SHA256
		}
	}
	for n, s := range sums[0] {
		if sums[1][n] != s {
			t.Errorf("%s differs between two builds with the same key", n)
		}
	}
}

// TestSBOMMatchesTheBinary compares the bill of materials with "go version -m"
// of a real binary that links a dozen modules (the container helper: it is the
// smallest shipped program with dependencies, so that the test stays fast; the
// release workflow builds the full product).
func TestSBOMMatchesTheBinary(t *testing.T) {
	root, _ := filepath.Abs("..")
	dir := t.TempDir()
	bin := filepath.Join(dir, "datactl")
	if err := GoCompiler(root, Release{Version: "0.0.0-test", Commit: testCommit}, 4)(context.Background(), hostTarget(), "./packaging/cmd/datactl-init", bin); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "version", "-m", bin)
	raw, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for l := range strings.Lines(string(raw)) {
		f := strings.Fields(l)
		if len(f) >= 3 && f[0] == "dep" {
			want = append(want, "pkg:golang/"+f[1]+"@"+f[2])
		}
		if len(f) >= 5 && f[0] == "=>" {
			t.Logf("replacement ignored by the comparison: %s", l)
		}
	}
	if len(want) < 5 {
		t.Fatalf("go version -m listed only %d modules", len(want))
	}
	doc, err := BuildSBOM(root, Release{Version: "0.0.0-test", Commit: testCommit, Epoch: epoch}, []Binaries{{Target: hostTarget(), Dir: dir}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var sbom struct {
		BOMFormat   string
		SpecVersion string
		Components  []struct {
			BOMRef   string `json:"bom-ref"`
			Licenses []struct{ License struct{ ID, Name string } }
		}
	}
	if err := json.Unmarshal(doc, &sbom); err != nil {
		t.Fatal(err)
	}
	if sbom.BOMFormat != "CycloneDX" || sbom.SpecVersion != "1.5" {
		t.Errorf("format %s %s", sbom.BOMFormat, sbom.SpecVersion)
	}
	var got []string
	unknown := 0
	for _, c := range sbom.Components {
		if strings.HasPrefix(c.BOMRef, "pkg:golang/") {
			got = append(got, c.BOMRef)
			for _, l := range c.Licenses {
				if l.License.Name == "NOASSERTION" {
					unknown++
				}
			}
		}
	}
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(want, got) {
		t.Errorf("the SBOM and go version -m disagree\nonly in go version -m: %v\nonly in the SBOM: %v", diff(want, got), diff(got, want))
	}
	if unknown > 0 {
		t.Errorf("%d modules have no recognised licence in the SBOM", unknown)
	}
}

func diff(a, b []string) []string {
	var out []string
	for _, x := range a {
		if !slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	return out
}

// TestPostgresPinsMatchTheProduct fails when the packager ships an archive
// under another name than the one the binary looks for.
func TestPostgresPinsMatchTheProduct(t *testing.T) {
	for _, tg := range Targets {
		if _, ok := pinned(tg); !ok {
			t.Errorf("no pinned PostgreSQL archive for %s", tg)
		}
	}
}

func TestVersionMapping(t *testing.T) {
	cases := []struct{ in, deb, rpmVer, rpmRel string }{
		{"1.2.3", "1.2.3-1", "1.2.3", "1"},
		{"1.2.3-rehearsal.4", "1.2.3~rehearsal.4-1", "1.2.3", "0.rehearsal.4"},
		{"0.0.0-rehearsal.abc123", "0.0.0~rehearsal.abc123-1", "0.0.0", "0.rehearsal.abc123"},
	}
	for _, c := range cases {
		r := Release{Version: c.in}
		v, rel := r.RPMVersion()
		if r.DebVersion() != c.deb || v != c.rpmVer || rel != c.rpmRel {
			t.Errorf("%s: %s %s %s", c.in, r.DebVersion(), v, rel)
		}
	}
}
