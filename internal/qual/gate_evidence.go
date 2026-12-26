package qual

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/ctlplne/datactl/internal/crypto"
	"github.com/ctlplne/datactl/packaging"
)

// Only out-of-band trust can identify the reviewer and release key. Neither
// a key bundled with an artifact nor an alias in a verdict establishes trust.
type gateTrust struct {
	Version    int               `yaml:"version"`
	ReleaseKey string            `yaml:"release_key"`
	Ledgers    map[string]string `yaml:"ledgers"`
	Signers    []gateSigner      `yaml:"signers"`
}

type gateSigner struct {
	ID   string `yaml:"id"`
	Role string `yaml:"role"`
	Key  string `yaml:"key"`
}

const gatePurpose crypto.Purpose = "qualification-report"

type gateReport struct {
	Version      int               `yaml:"version"`
	Signer       string            `yaml:"signer"`
	Candidate    Candidate         `yaml:"candidate"`
	Ledgers      map[string]string `yaml:"ledgers"`
	Run          *Run              `yaml:"run,omitempty"`
	Verdict      *Verdict          `yaml:"verdict,omitempty"`
	Observations map[string]string `yaml:"observations"`
	Method       string            `yaml:"method"`
	Result       string            `yaml:"result"`
}

func (c Candidate) release() packaging.Release {
	return packaging.Release{Version: c.Version, Commit: c.Commit, Epoch: time.Unix(c.Epoch, 0).UTC()}
}

// Derive the inventory from the packager's supported targets. Both signed
// manifests, the offline bundle and every native artifact must be present.
func releaseFiles(r packaging.Release) []string {
	names := []string{"install.sh", packaging.ComposeName(r), packaging.ChartName(r), packaging.ImageName(r, nil),
		"datactl_" + r.Version + "_release-key.pub", "datactl_" + r.Version + "_sbom.cdx.json", "datactl_" + r.Version + "_SHA256SUMS"}
	for _, t := range packaging.Targets {
		names = append(names, packaging.ArchiveName(r, t), packaging.VerifierName(r, t))
		if t.OS == "linux" {
			names = append(names, packaging.DebName(r, t.Arch), packaging.RPMName(r, t.Arch), packaging.ImageName(r, &t))
		}
	}
	return names
}

func (c Candidate) checkPackages() error {
	r := c.release()
	names := append(releaseFiles(r), packaging.OfflineName(r))
	for _, name := range []string{packaging.ManifestName(r), "datactl_" + c.Version + "_offline_manifest.txt"} {
		names = append(names, name, name+".sig")
	}
	if len(names) != len(c.Packages) {
		return errors.New("the package inventory does not cover exactly the full release")
	}
	for _, name := range names {
		if !gateFile.MatchString(name) || !gateDigest.MatchString(c.Packages[name]) {
			return fmt.Errorf("missing or malformed package digest for %s", name)
		}
	}
	return nil
}

func readRegular(root *os.Root, name string, limit int64) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > limit {
		return nil, fmt.Errorf("missing, empty, linked or oversized file %s", name)
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) != info.Size() {
		return nil, fmt.Errorf("incomplete file %s", name)
	}
	return data, nil
}

func signature(root *os.Root, name string, key crypto.PublicKey, body []byte) error {
	data, err := readRegular(root, name+".sig", 1024)
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(data)))
	if err != nil || !key.Verify(body, sig) {
		return fmt.Errorf("invalid signature for %s", name)
	}
	return nil
}

func (c Candidate) verifyPackages(root *os.Root, key crypto.PublicKey) error {
	r := c.release()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil || len(entries) != len(c.Packages) {
		return errors.New("missing or unexpected release files")
	}
	var main, offline []packaging.Artifact
	files := releaseFiles(r)
	for _, entry := range entries {
		name := entry.Name()
		if _, ok := c.Packages[name]; !ok || !entry.Type().IsRegular() {
			return errors.New("unexpected or linked package")
		}
		f, err := root.Open(name)
		if err != nil {
			return err
		}
		h := crypto.NewDigest()
		const limit = 32 << 30
		n, err := io.Copy(h, io.LimitReader(f, limit+1))
		_ = f.Close()
		digest := crypto.FormatDigest(h.Sum(nil))
		if err != nil || n == 0 || n > limit || digest != c.Packages[name] {
			return fmt.Errorf("package size or digest mismatch for %s", name)
		}
		artifact := packaging.Artifact{Name: name, SHA256: strings.TrimPrefix(digest, "sha256:"), Size: n}
		if slices.Contains(files, name) {
			main = append(main, artifact)
		}
		if name == packaging.OfflineName(r) {
			offline = append(offline, artifact)
		}
	}
	verify := func(name string, artifacts []packaging.Artifact) error {
		body, err := readRegular(root, name, 1<<20)
		if err != nil {
			return err
		}
		if !bytes.Equal(body, packaging.Manifest(r, c.TrustRoot, key.ID(), artifacts)) {
			return fmt.Errorf("%s does not describe these candidate bytes", name)
		}
		return signature(root, name, key, body)
	}
	if err := verify(packaging.ManifestName(r), main); err != nil {
		return err
	}
	return verify("datactl_"+c.Version+"_offline_manifest.txt", offline)
}

func checkNames(l ledgers, run string) []string {
	var names []string
	for _, x := range l.caps.Capabilities {
		for _, p := range x.Proof {
			if p.Run == run {
				names = append(names, strings.TrimSpace(strings.Join([]string{x.ID, p.Kind, p.Test + p.Spec + p.Trial + p.Step, p.Title}, " ")))
			}
		}
	}
	for _, f := range l.findings.Findings {
		if f.LastReplay == run {
			for _, ref := range f.Regression {
				names = append(names, f.ID+" "+ref)
			}
		}
	}
	slices.Sort(names)
	return names
}

func gateKeys(t gateTrust, g Gates) (crypto.PublicKey, map[string]crypto.PublicKey, error) {
	release, err := crypto.ParsePublicKey(t.ReleaseKey)
	if err != nil || release.Purpose != crypto.PurposeRelease || release.Text() != t.ReleaseKey {
		return crypto.PublicKey{}, nil, errors.New("invalid release key")
	}
	keys := map[string]crypto.PublicKey{}
	used := map[string]bool{strings.TrimPrefix(t.ReleaseKey, "ed25519:"+string(release.Purpose)+":"): true}
	roles := map[string]bool{"runner": true}
	for _, gate := range g.Gates {
		for _, n := range gate.Needs {
			if n.Verdict != "" {
				roles[n.Verdict] = true
			}
		}
	}
	for _, s := range t.Signers {
		pub, err := crypto.ParsePublicKey(s.Key)
		raw := strings.TrimPrefix(s.Key, "ed25519:"+string(gatePurpose)+":")
		_, duplicate := keys[s.ID]
		if err != nil || pub.Purpose != gatePurpose || s.Key != pub.Text() || used[raw] || duplicate || !gateAlias.MatchString(s.ID) || !roles[s.Role] {
			return release, nil, errors.New("invalid signer or role, duplicate identity or reused signing key")
		}
		if s.Role != "owner" && slices.Contains(g.Implementers, s.ID) {
			return release, nil, errors.New("an implementer cannot supply independent evidence")
		}
		used[raw] = true
		keys[s.ID] = pub
	}
	return release, keys, nil
}

func subRoot(root *os.Root, name string) (*os.Root, error) {
	info, err := root.Lstat(name)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("%s must be a directory, without links", name)
	}
	return root.OpenRoot(name)
}

func verifyEvidence(dir, trustFile string, g Gates, v Verdicts, l ledgers) error {
	if trustFile == "" {
		return errors.New("a frozen candidate needs an independent --trust file")
	}
	absolute := func(name string) (string, error) {
		p, err := filepath.Abs(name)
		if err != nil {
			return "", err
		}
		return filepath.EvalSymlinks(p)
	}
	checkout, err := absolute(filepath.Dir(filepath.Clean(dir)))
	if err != nil {
		return err
	}
	path, err := absolute(trustFile)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(checkout, path)
	if err != nil || filepath.IsLocal(rel) {
		return errors.New("the trust file must come from outside the checkout")
	}
	var t gateTrust
	if err := load(path, &t); err != nil {
		return fmt.Errorf("trust file: %w", err)
	}
	if t.Version != 1 || len(t.Signers) == 0 || len(t.Signers) > 256 {
		return errors.New("expected version one and a nonempty, bounded signer roster")
	}
	release, keys, err := gateKeys(t, g)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	files := []string{"gates.yaml", "verdicts.yaml", "capabilities.yaml", "runs.yaml", "findings.yaml"}
	if len(t.Ledgers) != len(files) {
		return errors.New("the trust file must pin exactly five ledgers")
	}
	checked := []any{g, v, l.caps, l.runs, l.findings}
	for i, name := range files {
		data, err := readRegular(root, name, 16<<20)
		if err != nil || crypto.Digest(data) != t.Ledgers[name] {
			return fmt.Errorf("trust pin mismatch for %s", name)
		}
		pinned := reflect.New(reflect.TypeOf(checked[i]))
		if err := decodeLedger(data, pinned.Interface()); err != nil || !reflect.DeepEqual(checked[i], pinned.Elem().Interface()) {
			return fmt.Errorf("%s changed during verification", name)
		}
	}
	private, err := subRoot(root, "private")
	if err != nil {
		return err
	}
	defer func() { _ = private.Close() }()
	packages, err := subRoot(private, "candidate")
	if err != nil {
		return err
	}
	defer func() { _ = packages.Close() }()
	if err := g.Candidate.verifyPackages(packages, release); err != nil {
		return err
	}
	reports, err := subRoot(private, "reports")
	if err != nil {
		return err
	}
	defer func() { _ = reports.Close() }()
	count := 0
	verify := func(name, role, id string, run *Run, x *Verdict, checks []string) error {
		body, err := readRegular(reports, name, 4<<20)
		if err != nil {
			return err
		}
		var report gateReport
		if err := decodeLedger(body, &report); err != nil {
			return fmt.Errorf("invalid report schema for %s", name)
		}
		key, ok := keys[report.Signer]
		if !ok || id != "" && id != report.Signer || !slices.ContainsFunc(t.Signers, func(s gateSigner) bool { return s.Role == role && s.ID == report.Signer }) {
			return fmt.Errorf("%s was not signed by an authorized %s", name, role)
		}
		if err := signature(reports, name, key, body); err != nil {
			return err
		}
		if report.Version != 1 || !reflect.DeepEqual(report.Candidate, g.Candidate) || !maps.Equal(report.Ledgers, t.Ledgers) ||
			!reflect.DeepEqual(run, report.Run) || !reflect.DeepEqual(x, report.Verdict) || strings.TrimSpace(report.Method) == "" || strings.TrimSpace(report.Result) == "" {
			return fmt.Errorf("%s does not match the candidate or ledger entry, or lacks an observation", name)
		}
		if !slices.Equal(checks, slices.Sorted(maps.Keys(report.Observations))) {
			return fmt.Errorf("%s must cover every named check exactly once", name)
		}
		for _, what := range report.Observations {
			if strings.TrimSpace(what) == "" {
				return fmt.Errorf("%s contains an empty observation", name)
			}
		}
		count += 2
		return nil
	}
	for _, r := range l.runs.Runs {
		if r.Commit == g.Candidate.Commit {
			if err := verify(r.Report, "runner", "", &r, nil, checkNames(l, r.ID)); err != nil {
				return err
			}
		}
	}
	for _, x := range v.Verdicts {
		if err := verify(x.Evidence, x.Role, x.Reviewer, nil, &x, []string{x.Need}); err != nil {
			return err
		}
	}
	entries, err := fs.ReadDir(reports.FS(), ".")
	if err != nil || len(entries) != count {
		return errors.New("missing or orphaned evidence reports")
	}
	return nil
}
