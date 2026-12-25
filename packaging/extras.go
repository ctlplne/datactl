package packaging

import (
	"archive/tar"
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/crypto"
)

// readTree reads every regular file below dir, keyed by slash path.
func readTree(dir string) (map[string][]byte, error) {
	out := map[string][]byte{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p) //nolint:gosec // a build from a checkout that nobody else changes
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		out[filepath.ToSlash(rel)] = b
		return nil
	})
	return out, err
}

func treeEntries(base string, files map[string][]byte, sub func(string, []byte) []byte) []Entry {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []Entry
	for _, n := range names {
		data := files[n]
		if sub != nil {
			data = sub(n, data)
		}
		out = append(out, Entry{Path: base + "/" + n, Mode: 0o644, Data: data})
	}
	have := map[string]bool{base: true}
	dirs := append([]Entry{{Path: base, Dir: true, Mode: 0o755}}, parents(out, have, nil)...)
	return append(dirs, out...)
}

// ComposeBundle packs deploy/compose with the release version filled in.
func ComposeBundle(root string, r Release) ([]byte, error) {
	files, err := readTree(filepath.Join(root, "deploy", "compose"))
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("deploy/compose is empty")
	}
	var buf bytes.Buffer
	entries := treeEntries(fmt.Sprintf("datactl_%s_compose", r.Version), files, func(_ string, b []byte) []byte {
		return bytes.ReplaceAll(b, []byte("@VERSION@"), []byte(r.Version))
	})
	if err := TarGz(&buf, entries, r.Epoch, ""); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

var placeholder = regexp.MustCompile(`@[A-Z_0-9a-z]+@`)

var chartLine = regexp.MustCompile(`(?m)^(version|appVersion):.*$`)

// ChartArchive packs deploy/helm/datactl as a chart archive whose version and
// appVersion are the release version. It does not need the helm program, so
// that the bytes are the same wherever it runs.
func ChartArchive(root string, r Release) ([]byte, error) {
	files, err := readTree(filepath.Join(root, "deploy", "helm", "datactl"))
	if err != nil {
		return nil, err
	}
	if _, ok := files["Chart.yaml"]; !ok {
		return nil, fmt.Errorf("deploy/helm/datactl has no Chart.yaml")
	}
	var buf bytes.Buffer
	entries := treeEntries("datactl", files, func(name string, b []byte) []byte {
		if name == "Chart.yaml" {
			return chartLine.ReplaceAllFunc(b, func(m []byte) []byte {
				k, _, _ := strings.Cut(string(m), ":")
				return []byte(fmt.Sprintf("%s: %q", k, r.Version))
			})
		}
		return bytes.ReplaceAll(b, []byte("@VERSION@"), []byte(r.Version))
	})
	if err := TarGz(&buf, entries, r.Epoch, ""); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Installer fills in the installer template: the pinned key, its fingerprint
// and the hashes of the signature checkers.
func Installer(r Release, trustRoot string, pub crypto.PublicKey, defaultURL string, verifierSHA func(Target) string) ([]byte, error) {
	s := string(File("install/install.sh"))
	rep := map[string]string{
		"@VERSION@": r.Version, "@TRUST_ROOT@": trustRoot, "@PINNED_KEY@": pub.Text(), "@KEY_FINGERPRINT@": pub.ID(), "@DEFAULT_URL@": defaultURL,
	}
	for _, t := range Targets {
		rep["@VERIFIER_SHA256_"+t.OS+"_"+t.Arch+"@"] = verifierSHA(t)
	}
	for k, v := range rep {
		s = strings.ReplaceAll(s, k, v)
	}
	if m := placeholder.FindString(s); m != "" {
		return nil, fmt.Errorf("install.sh still has a placeholder: %s", m)
	}
	return []byte(s), nil
}

// OfflineBundle writes one tar with everything for both routes, and a second
// signed manifest that covers the tar itself. The tar holds the first signed
// manifest, so a copy that was carried on a disk can be checked in two steps:
// the tar against its own manifest, then the files inside against theirs.
func OfflineBundle(o Options, res *Result) ([]Artifact, error) {
	r := o.Release
	top := fmt.Sprintf("datactl_%s_offline", r.Version)
	name := OfflineName(r)
	f, err := os.Create(filepath.Join(o.Out, name))
	if err != nil {
		return nil, err
	}
	tw := tar.NewWriter(f)
	hdr := func(n string, size int64, mode int64, dir bool) *tar.Header {
		h := &tar.Header{Name: n, Mode: mode, ModTime: r.Epoch.UTC().Truncate(time.Second), Uname: "root", Gname: "root", Format: tar.FormatPAX}
		if dir {
			h.Typeflag, h.Name = tar.TypeDir, n+"/"
		} else {
			h.Typeflag, h.Size = tar.TypeReg, size
		}
		return h
	}
	put := func(n string, data []byte, mode int64) error {
		if err := tw.WriteHeader(hdr(top+"/"+n, int64(len(data)), mode, false)); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}
	copyFile := func(src, n string, mode int64) error {
		in, err := os.Open(src)
		if err != nil {
			return err
		}
		defer func() { _ = in.Close() }()
		st, err := in.Stat()
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(hdr(top+"/"+n, st.Size(), mode, false)); err != nil {
			return err
		}
		_, err = io.Copy(tw, in)
		return err
	}
	if err := tw.WriteHeader(hdr(top, 0, 0o755, true)); err != nil {
		return nil, err
	}
	var names []string
	for _, a := range res.Artifacts {
		names = append(names, a.Name)
	}
	names = append(names, ManifestName(r), ManifestName(r)+".sig")
	sort.Strings(names)
	for _, n := range names {
		mode := int64(0o644)
		if n == "install.sh" || strings.HasPrefix(n, "datactl-verify-release_") {
			mode = 0o755
		}
		if err := copyFile(filepath.Join(o.Out, n), n, mode); err != nil {
			return nil, err
		}
	}
	for _, x := range o.ExtraOffline {
		if err := copyFile(x, filepath.Base(x), 0o644); err != nil {
			return nil, err
		}
	}
	docs, err := DocFiles(o.Root)
	if err != nil {
		return nil, err
	}
	dn := make([]string, 0, len(docs))
	for n := range docs {
		dn = append(dn, n)
	}
	sort.Strings(dn)
	for _, n := range dn {
		if err := put("docs/"+n, docs[n], 0o644); err != nil {
			return nil, err
		}
	}
	if err := put("README-OFFLINE.txt", offlineReadme(r, o.TrustRoot, o.ExtraOffline), 0o644); err != nil {
		return nil, err
	}
	if err := errJoin(tw.Close(), f.Close()); err != nil {
		return nil, err
	}
	a, err := FileArtifact(o.Out, name, "offline", Target{})
	if err != nil {
		return nil, err
	}
	man := Manifest(r, o.TrustRoot, o.Key.Public().ID(), []Artifact{a})
	mn := fmt.Sprintf("datactl_%s_offline_manifest.txt", r.Version)
	if err := os.WriteFile(filepath.Join(o.Out, mn), man, 0o644); err != nil { //nolint:gosec // a release is public
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(o.Out, mn+".sig"), SignManifest(o.Key, man), 0o644); err != nil { //nolint:gosec // a release is public
		return nil, err
	}
	out := []Artifact{a}
	for _, n := range []string{mn, mn + ".sig"} {
		x, err := FileArtifact(o.Out, n, "offline-manifest", Target{})
		if err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, nil
}

func errJoin(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

func offlineReadme(r Release, trustRoot string, extra []string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "datactl %s, offline bundle (trust root: %s)\n\n", r.Version, trustRoot)
	if trustRoot == TrustRootRehearsal {
		b.WriteString("REHEARSAL BUILD: signed with a throwaway key. It is not a release.\n\n")
	}
	b.WriteString(`This directory has everything to install datactl without a network:

  install.sh                          installs the archive for this computer (--from .)
  datactl_*_<os>_<arch>.tar.gz        programs, bundled PostgreSQL archive, documents
  datactl_*.deb, datactl-*.rpm        Linux packages
  datactl_*_image_*.tar               container image, for docker load or podman load
  datactl_*_compose.tar.gz            docker compose file
  datactl-*.tgz                       Helm chart
  datactl_*_manifest.txt (+ .sig)    signed list of every file with its SHA-256
  datactl_*_release-key.pub          public key (a convenience; trust only the key you were given)
  docs/                               operator documentation

Check the files first, with a key you received over a different path:

  ./datactl-verify-release_*_<os>_<arch> --key <key> --manifest datactl_*_manifest.txt

Then follow docs/operators/install-offline.md.
`)
	if len(extra) > 0 {
		b.WriteString("\nAlso here (not built by datactl, covered only by the checksum of this bundle):\n")
		for _, x := range extra {
			b.WriteString("  " + filepath.Base(x) + "\n")
		}
	}
	return []byte(b.String())
}
