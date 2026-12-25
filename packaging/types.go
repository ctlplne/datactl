package packaging

import (
	"io/fs"
	"strings"
	"time"
)

// Target is a platform the release is built for.
type Target struct{ OS, Arch string }

func (t Target) String() string { return t.OS + "/" + t.Arch }

// Targets are the platforms of a release.
var Targets = []Target{{"linux", "amd64"}, {"linux", "arm64"}, {"darwin", "amd64"}, {"darwin", "arm64"}}

// Entry is one path of an archive or package.
type Entry struct {
	Path  string // relative in archives, absolute in packages
	Mode  fs.FileMode
	Owner string // user name; empty means root
	Group string
	Data  []byte
	Dir   bool
	Link  string // symbolic link target
	Conf  bool   // configuration file the operator may edit; kept on upgrade and removal
	UID   int    // numeric owner, for images that have no passwd file; zero means root
	GID   int
}

func (e Entry) owner() string {
	if e.Owner == "" {
		return "root"
	}
	return e.Owner
}

func (e Entry) group() string {
	if e.Group == "" {
		return "root"
	}
	return e.Group
}

// Release describes what is being built.
type Release struct {
	Version string    // for example 1.2.3 or 0.0.0-rehearsal.1
	Commit  string    // full commit hash
	Epoch   time.Time // SOURCE_DATE_EPOCH
}

// DebVersion maps a release version to Debian syntax: a pre-release sorts
// before the release it leads to.
func (r Release) DebVersion() string {
	core, pre, _ := strings.Cut(r.Version, "-")
	if pre != "" {
		return core + "~" + strings.ReplaceAll(pre, "-", ".") + "-1"
	}
	return core + "-1"
}

// RPMVersion returns the version and release fields of an rpm. A pre-release
// gets a release that starts with 0, so that it sorts before the final one.
func (r Release) RPMVersion() (version, release string) {
	core, pre, _ := strings.Cut(r.Version, "-")
	if pre != "" {
		return core, "0." + strings.ReplaceAll(pre, "-", ".")
	}
	return core, "1"
}

// Artifact is one file of the release directory.
type Artifact struct {
	Name   string
	Kind   string // archive, deb, rpm, image, compose, chart, verifier, sbom, installer, checksums, offline
	OS     string
	Arch   string
	Size   int64
	SHA256 string // hex
}
