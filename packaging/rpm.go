package packaging

import (
	"io"
	"sort"
	"strings"

	"github.com/google/rpmpack"
)

// RPMArch maps a Go architecture to the rpm name.
func RPMArch(goarch string) string {
	switch goarch {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	}
	return goarch
}

// BuildRPM writes an rpm without rpmbuild, using rpmpack.
func BuildRPM(w io.Writer, r Release, arch string, entries []Entry) error {
	ver, rel := r.RPMVersion()
	p, err := rpmpack.NewRPM(rpmpack.RPMMetaData{
		Name: "datactl", Version: ver, Release: rel, Arch: RPMArch(arch), OS: "linux",
		Summary: "Self-hosted data security platform",
		Description: "datactl finds sensitive data, explains who and what can reach it, and enforces policy where data is used,\n" +
			"including by AI agents. One program runs every role. This package installs the program, a system user,\n" +
			"systemd units and the settings directory. Nothing is started or sent anywhere until the operator turns it on.",
		Licence: "see /usr/share/doc/datactl/legal/licensing.md", Packager: "datactl packaging", Vendor: "ctlplne studio",
		Group: "Applications/System", BuildTime: r.Epoch, BuildHost: "localhost", Compressor: "gzip:9",
		Requires: rpmpack.Relations{}, // shadow-utils comes with every supported system; getent and useradd are used in %pre
	})
	if err != nil {
		return err
	}
	sorted := append([]Entry(nil), entries...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })
	for _, e := range sorted {
		f := rpmpack.RPMFile{Name: e.Path, Mode: uint(e.Mode.Perm()), Owner: e.owner(), Group: e.group(), MTime: uint32(r.Epoch.Unix())}
		switch {
		case e.Dir:
			f.Mode |= 0o40000
		case e.Link != "":
			f.Mode, f.Body = 0o120777, []byte(e.Link)
		default:
			f.Mode |= 0o100000
			f.Body = e.Data
			if e.Conf {
				f.Type = rpmpack.ConfigFile | rpmpack.NoReplaceFile
			} else if strings.HasPrefix(e.Path, "/usr/share/doc/") {
				f.Type = rpmpack.DocFile
			}
		}
		p.AddFile(f)
	}
	p.AddPrein(string(File("scripts/rpm/pre")))
	p.AddPostin(string(File("scripts/rpm/post")))
	p.AddPreun(string(File("scripts/rpm/preun")))
	p.AddPostun(string(File("scripts/rpm/postun")))
	return p.Write(w)
}
