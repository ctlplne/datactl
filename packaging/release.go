package packaging

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/internal/evalpg"
)

// Options drive Build.
type Options struct {
	Root      string // repository root
	Out       string // release directory; an earlier release in it is replaced
	Work      string // scratch directory for compiled programs
	Cache     string // downloaded PostgreSQL archives
	Release   Release
	Key       crypto.SigningKey
	TrustRoot string
	Targets   []Target
	Compile   Compiler
	// Postgres returns the bundled PostgreSQL archive of a platform; nil uses
	// the pinned download.
	Postgres func(ctx context.Context, t Target) (string, []byte, error)
	// DefaultURL is the address the installer uses when it is not given one.
	// Empty while nothing is published.
	DefaultURL string
	// ExtraOffline are files that go into the offline bundle only, for example
	// the PostgreSQL container image. Their names must be plain file names.
	ExtraOffline []string
	Log          func(format string, args ...any)
}

// Result lists what was built.
type Result struct {
	Artifacts []Artifact // everything that the signed manifest covers
	Offline   []Artifact // the offline bundle and its own manifest
}

var versionShape = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$`)

// Name helpers keep file names in one place.
func ArchiveName(r Release, t Target) string {
	return fmt.Sprintf("datactl_%s_%s_%s.tar.gz", r.Version, t.OS, t.Arch)
}
func DebName(r Release, arch string) string {
	return fmt.Sprintf("datactl_%s_%s.deb", r.DebVersion(), DebArch(arch))
}
func RPMName(r Release, arch string) string {
	v, rel := r.RPMVersion()
	return fmt.Sprintf("datactl-%s-%s.%s.rpm", v, rel, RPMArch(arch))
}
func ImageName(r Release, t *Target) string {
	if t == nil {
		return fmt.Sprintf("datactl_%s_image_oci.tar", r.Version)
	}
	return fmt.Sprintf("datactl_%s_image_%s_%s.tar", r.Version, t.OS, t.Arch)
}
func VerifierName(r Release, t Target) string {
	return fmt.Sprintf("datactl-verify-release_%s_%s_%s", r.Version, t.OS, t.Arch)
}
func ManifestName(r Release) string { return fmt.Sprintf("datactl_%s_manifest.txt", r.Version) }
func ComposeName(r Release) string  { return fmt.Sprintf("datactl_%s_compose.tar.gz", r.Version) }
func ChartName(r Release) string    { return fmt.Sprintf("datactl-%s.tgz", r.Version) }
func OfflineName(r Release) string  { return fmt.Sprintf("datactl_%s_offline.tar", r.Version) }

// unfinished marks a release directory while it is being filled.
const unfinished = ".datactl-release-unfinished"

// clearRelease makes room for a release. It deletes only what an earlier build
// left, so that a mistyped --out never costs anybody a directory.
func clearRelease(dir string) error {
	ents, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	ours := slices.ContainsFunc(ents, func(e os.DirEntry) bool {
		manifest, _ := filepath.Match("datactl_*_manifest.txt", e.Name())
		return manifest || e.Name() == unfinished
	})
	if len(ents) > 0 && !ours {
		return fmt.Errorf("%s holds files that no release build made; name a new or an empty directory", dir)
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // a release is public
		return err
	}
	return os.WriteFile(filepath.Join(dir, unfinished), nil, 0o600)
}

// Build produces the release directory. It writes nothing outside Out, Work
// and Cache and contacts only the PostgreSQL download address, and only when
// the archive is not cached.
func Build(ctx context.Context, o Options) (*Result, error) {
	if !versionShape.MatchString(o.Release.Version) {
		return nil, fmt.Errorf("version %q is not like 1.2.3 or 1.2.3-rehearsal.1", o.Release.Version)
	}
	logf := o.Log
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if o.Postgres == nil {
		o.Postgres = func(ctx context.Context, t Target) (string, []byte, error) { return PostgresArchive(ctx, o.Cache, t) }
	}
	if len(o.Targets) == 0 {
		o.Targets = Targets
	}
	r := o.Release
	if err := clearRelease(o.Out); err != nil {
		return nil, err
	}
	docs, err := DocFiles(o.Root)
	if err != nil {
		return nil, err
	}

	var bins []Binaries
	for _, t := range o.Targets {
		logf("compiling %s", t)
		b, err := CompileAll(ctx, o.Compile, o.Work, t)
		if err != nil {
			return nil, err
		}
		bins = append(bins, b)
	}
	pgs := map[Target]Component{}
	payloads := map[Target]Payload{}
	var extra []Component
	for _, b := range bins {
		name, data, err := o.Postgres(ctx, b.Target)
		if err != nil {
			return nil, err
		}
		var p Payload
		p.Bin, p.Docs = b, docs
		p.Postgres.Name, p.Postgres.Data = name, data
		payloads[b.Target] = p
		pgs[b.Target] = Component{Name: "postgresql-bundled-archive (" + name + ")", Version: evalpg.Version, Licence: "PostgreSQL", SHA256: strings.TrimPrefix(crypto.Digest(data), "sha256:"),
			Note: "Zonky embedded PostgreSQL binaries for " + b.Target.String() + ", shipped next to datactl for the single-host layout"}
	}
	var ts []Target
	for t := range pgs {
		ts = append(ts, t)
	}
	sort.Slice(ts, func(i, j int) bool { return ts[i].String() < ts[j].String() })
	seenPG := map[string]bool{}
	for _, t := range ts {
		c := pgs[t]
		if !seenPG[c.SHA256+c.Name] {
			seenPG[c.SHA256+c.Name] = true
			extra = append(extra, c)
		}
	}
	// The whole release has one SBOM; each platform's files carry the SBOM of that platform alone,
	// so that a file does not change when another platform is built or left out.
	sbom, err := BuildSBOM(o.Root, r, bins, extra)
	if err != nil {
		return nil, err
	}
	for t, p := range payloads {
		var mine []Binaries
		for _, b := range bins {
			if b.Target == t {
				mine = append(mine, b)
			}
		}
		if p.SBOM, err = BuildSBOM(o.Root, r, mine, []Component{pgs[t]}); err != nil {
			return nil, err
		}
		payloads[t] = p
	}
	var kinds []Artifact // name and kind are recorded now, hashes after writing
	add := func(name, kind string, t Target) {
		kinds = append(kinds, Artifact{Name: name, Kind: kind, OS: t.OS, Arch: t.Arch})
	}
	write := func(name string, data []byte) error {
		return os.WriteFile(filepath.Join(o.Out, name), data, 0o644) //nolint:gosec // a release is public
	}

	for _, b := range bins {
		t := b.Target
		p := payloads[t]
		logf("archive %s", t)
		entries, err := p.ArchiveEntries(r)
		if err != nil {
			return nil, err
		}
		var buf bytes.Buffer
		top := fmt.Sprintf("datactl_%s_%s_%s/", r.Version, t.OS, t.Arch)
		dirs := []Entry{{Path: strings.TrimSuffix(top, "/"), Dir: true, Mode: 0o755}}
		have := map[string]bool{strings.TrimSuffix(top, "/"): true}
		pe := make([]Entry, len(entries))
		for i, e := range entries {
			e.Path = top + e.Path
			pe[i] = e
		}
		dirs = append(dirs, parents(pe, have, nil)...)
		if err := TarGz(&buf, append(dirs, pe...), r.Epoch, ""); err != nil {
			return nil, err
		}
		if err := write(ArchiveName(r, t), buf.Bytes()); err != nil {
			return nil, err
		}
		add(ArchiveName(r, t), "archive", t)
		vb, err := b.Read("datactl-verify-release")
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(o.Out, VerifierName(r, t)), vb, 0o755); err != nil { //nolint:gosec // a public program
			return nil, err
		}
		add(VerifierName(r, t), "verifier", t)

		if t.OS != "linux" {
			continue
		}
		sys, err := p.SystemEntries(r)
		if err != nil {
			return nil, err
		}
		logf("deb and rpm %s", t)
		var deb, rpm bytes.Buffer
		if err := BuildDeb(&deb, r, t.Arch, sys); err != nil {
			return nil, err
		}
		if err := BuildRPM(&rpm, r, t.Arch, sys); err != nil {
			return nil, err
		}
		if err := write(DebName(r, t.Arch), deb.Bytes()); err != nil {
			return nil, err
		}
		if err := write(RPMName(r, t.Arch), rpm.Bytes()); err != nil {
			return nil, err
		}
		add(DebName(r, t.Arch), "deb", t)
		add(RPMName(r, t.Arch), "rpm", t)
	}

	var specs []ImageSpec
	for _, b := range bins {
		if b.Target.OS != "linux" {
			continue
		}
		ie, err := payloads[b.Target].ImageEntries(r)
		if err != nil {
			return nil, err
		}
		specs = append(specs, ImageSpec{Target: b.Target, Entries: ie})
	}
	if len(specs) > 0 {
		logf("images")
		for i := range specs {
			var buf bytes.Buffer
			if err := WriteImageArchive(&buf, r, "datactl:"+r.Version, specs[i:i+1]); err != nil {
				return nil, err
			}
			t := specs[i].Target
			if err := write(ImageName(r, &t), buf.Bytes()); err != nil {
				return nil, err
			}
			add(ImageName(r, &t), "image", t)
		}
		if len(specs) > 1 {
			var buf bytes.Buffer
			if err := WriteImageArchive(&buf, r, "datactl:"+r.Version, specs); err != nil {
				return nil, err
			}
			if err := write(ImageName(r, nil), buf.Bytes()); err != nil {
				return nil, err
			}
			add(ImageName(r, nil), "image", Target{})
		}
	}

	logf("compose bundle, chart, sbom, installer")
	compose, err := ComposeBundle(o.Root, r)
	if err != nil {
		return nil, err
	}
	if err := write(ComposeName(r), compose); err != nil {
		return nil, err
	}
	add(ComposeName(r), "compose", Target{})
	chart, err := ChartArchive(o.Root, r)
	if err != nil {
		return nil, err
	}
	if err := write(ChartName(r), chart); err != nil {
		return nil, err
	}
	add(ChartName(r), "chart", Target{})
	sbomName := fmt.Sprintf("datactl_%s_sbom.cdx.json", r.Version)
	if err := write(sbomName, sbom); err != nil {
		return nil, err
	}
	add(sbomName, "sbom", Target{})
	pub := o.Key.Public()
	keyName := fmt.Sprintf("datactl_%s_release-key.pub", r.Version)
	if err := write(keyName, PublicKeyFile(pub, o.TrustRoot)); err != nil {
		return nil, err
	}
	add(keyName, "key", Target{})

	inst, err := Installer(r, o.TrustRoot, pub, o.DefaultURL, func(t Target) string {
		for _, b := range bins {
			if b.Target == t {
				a, err := FileArtifact(o.Out, VerifierName(r, t), "verifier", t)
				if err == nil {
					return a.SHA256
				}
			}
		}
		return "unavailable-for-this-build"
	})
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(o.Out, "install.sh"), inst, 0o755); err != nil { //nolint:gosec // a public script
		return nil, err
	}
	add("install.sh", "installer", Target{})

	res := &Result{}
	for _, k := range kinds {
		a, err := FileArtifact(o.Out, k.Name, k.Kind, Target{OS: k.OS, Arch: k.Arch})
		if err != nil {
			return nil, err
		}
		res.Artifacts = append(res.Artifacts, a)
	}
	sums := SHA256Sums(res.Artifacts)
	sumsName := fmt.Sprintf("datactl_%s_SHA256SUMS", r.Version)
	if err := write(sumsName, sums); err != nil {
		return nil, err
	}
	sa, err := FileArtifact(o.Out, sumsName, "checksums", Target{})
	if err != nil {
		return nil, err
	}
	res.Artifacts = append(res.Artifacts, sa)
	man := Manifest(r, o.TrustRoot, pub.ID(), res.Artifacts)
	if err := write(ManifestName(r), man); err != nil {
		return nil, err
	}
	if err := write(ManifestName(r)+".sig", SignManifest(o.Key, man)); err != nil {
		return nil, err
	}

	logf("offline bundle")
	off, err := OfflineBundle(o, res)
	if err != nil {
		return nil, err
	}
	res.Offline = off
	return res, os.Remove(filepath.Join(o.Out, unfinished))
}
