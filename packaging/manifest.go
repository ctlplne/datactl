package packaging

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ctlplne/datactl/internal/crypto"
)

// TrustRootRehearsal labels releases that are signed with a throwaway key.
const TrustRootRehearsal = "rehearsal"

// Manifest renders the signed manifest. It is line oriented on purpose: a
// shell script can read it, and a person can check it with standard tools.
func Manifest(r Release, trustRoot, keyID string, arts []Artifact) []byte {
	sorted := append([]Artifact(nil), arts...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	var b bytes.Buffer
	fmt.Fprintf(&b, "datactl-release-manifest 1\nversion: %s\ncommit: %s\nsource-date-epoch: %d\ntrust-root: %s\nkey-id: %s\n", r.Version, r.Commit, r.Epoch.Unix(), trustRoot, keyID)
	if trustRoot == TrustRootRehearsal {
		b.WriteString("notice: REHEARSAL. Signed with a throwaway key. Not a release.\n")
	}
	for _, a := range sorted {
		fmt.Fprintf(&b, "artifact: %s %d %s\n", a.SHA256, a.Size, a.Name)
	}
	return b.Bytes()
}

// SHA256Sums renders the checksums in the format of sha256sum -c.
func SHA256Sums(arts []Artifact) []byte {
	sorted := append([]Artifact(nil), arts...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	var b bytes.Buffer
	for _, a := range sorted {
		fmt.Fprintf(&b, "%s  %s\n", a.SHA256, a.Name)
	}
	return b.Bytes()
}

// SignManifest signs the exact bytes of a manifest and returns the signature
// as base64 with a newline. The signed message is the one that internal/crypto
// builds for the release purpose; datactl-verify-release and the OpenSSL
// recipe in the documentation rebuild it independently.
func SignManifest(key crypto.SigningKey, manifest []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(key.Sign(manifest)) + "\n")
}

// PublicKeyFile is the file that ships next to the release for convenience.
// It proves nothing by itself; the key that counts is the one pinned in
// install.sh or given to the verifier by the operator.
func PublicKeyFile(pub crypto.PublicKey, trustRoot string) []byte {
	note := "production release key"
	if trustRoot == TrustRootRehearsal {
		note = "THROWAWAY REHEARSAL KEY. Exists only to practise the release steps. Never trust it."
	}
	return []byte("# datactl release public key, trust root: " + trustRoot + "\n# " + note + "\n# key id: " + pub.ID() + "\n" + pub.Text() + "\n")
}

// FileArtifact hashes a file in the release directory.
func FileArtifact(dir, name, kind string, t Target) (Artifact, error) {
	f, err := os.Open(filepath.Join(dir, name))
	if err != nil {
		return Artifact{}, err
	}
	defer func() { _ = f.Close() }()
	h := crypto.NewDigest()
	n, err := io.Copy(h, f)
	if err != nil {
		return Artifact{}, err
	}
	if strings.ContainsAny(name, " \t\n") {
		return Artifact{}, fmt.Errorf("artifact name %q has white space", name)
	}
	return Artifact{Name: name, Kind: kind, OS: t.OS, Arch: t.Arch, Size: n, SHA256: fmt.Sprintf("%x", h.Sum(nil))}, nil
}

// GenerateRehearsalKey creates a throwaway signing key and stores its seed
// with mode 0600. The file name says what it is.
func GenerateRehearsalKey(path string) (crypto.SigningKey, error) {
	k := crypto.NewSigningKey(crypto.PurposeRelease)
	text := "# THROWAWAY REHEARSAL signing key (private seed). Never use for a real release.\n" + base64.StdEncoding.EncodeToString(k.Seed()) + "\n"
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return k, err
	}
	return k, os.WriteFile(path, []byte(text), 0o600)
}

// LoadKey reads a seed file written by GenerateRehearsalKey.
func LoadKey(path string) (crypto.SigningKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return crypto.SigningKey{}, err
	}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		seed, err := base64.StdEncoding.DecodeString(l)
		if err != nil {
			return crypto.SigningKey{}, fmt.Errorf("%s: %w", path, err)
		}
		return crypto.SigningKeyFromSeed(crypto.PurposeRelease, seed)
	}
	return crypto.SigningKey{}, fmt.Errorf("%s holds no key", path)
}
