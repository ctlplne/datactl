package packaging

import (
	"bytes"
	"crypto/md5" //nolint:gosec // md5sums is a Debian package format file; it is a checklist, not a security boundary
	"encoding/hex"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

// DebArch maps a Go architecture to Debian's.
func DebArch(goarch string) string { return goarch }

// BuildDeb writes a Debian package. It has no dependency on dpkg: a .deb is an
// ar archive of "debian-binary", control.tar.gz and data.tar.gz.
func BuildDeb(w io.Writer, r Release, arch string, entries []Entry) error {
	have := map[string]bool{}
	for _, e := range entries {
		if e.Dir {
			have[strings.TrimSuffix(e.Path, "/")] = true
		}
	}
	all := append(append([]Entry(nil), entries...), parents(entries, have, nil)...)

	var conffiles, md5s strings.Builder
	var size int64
	sorted := append([]Entry(nil), all...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })
	for _, e := range sorted {
		if e.Dir || e.Link != "" {
			continue
		}
		size += int64(len(e.Data))
		sum := md5.Sum(e.Data) //nolint:gosec // see import
		fmt.Fprintf(&md5s, "%s  %s\n", hex.EncodeToString(sum[:]), strings.TrimPrefix(e.Path, "/"))
		if e.Conf {
			fmt.Fprintf(&conffiles, "%s\n", e.Path)
		}
	}
	control := fmt.Sprintf(`Package: datactl
Version: %s
Architecture: %s
Maintainer: datactl packaging <packaging@datactl.invalid>
Installed-Size: %d
Section: admin
Priority: optional
Recommends: postgresql
Description: self-hosted data security platform
 datactl finds sensitive data, explains who and what can reach it, and
 enforces policy where data is used, including by AI agents. One program runs
 every role. This package installs the program, a system user, systemd units
 and the settings directory. Nothing is started or sent anywhere until the
 operator turns it on.
`, r.DebVersion(), DebArch(arch), (size+1023)/1024)

	ctl := []Entry{
		{Path: "control", Mode: 0o644, Data: []byte(control)},
		{Path: "md5sums", Mode: 0o644, Data: []byte(md5s.String())},
		{Path: "conffiles", Mode: 0o644, Data: []byte(conffiles.String())},
	}
	for _, s := range []string{"preinst", "postinst", "prerm", "postrm"} {
		ctl = append(ctl, Entry{Path: s, Mode: 0o755, Data: File("scripts/deb/" + s)})
	}
	var controlTar, dataTar bytes.Buffer
	if err := TarGz(&controlTar, ctl, r.Epoch, "./"); err != nil {
		return err
	}
	root := Entry{Path: "/", Dir: true, Mode: 0o755}
	if err := TarGz(&dataTar, append([]Entry{root}, all...), r.Epoch, "./"); err != nil {
		return err
	}
	return writeAr(w, r.Epoch, []arFile{
		{"debian-binary", []byte("2.0\n")},
		{"control.tar.gz", controlTar.Bytes()},
		{"data.tar.gz", dataTar.Bytes()},
	})
}

type arFile struct {
	name string
	data []byte
}

// writeAr writes the common ar format with fixed owners and times.
func writeAr(w io.Writer, t time.Time, files []arFile) error {
	if _, err := io.WriteString(w, "!<arch>\n"); err != nil {
		return err
	}
	for _, f := range files {
		if _, err := fmt.Fprintf(w, "%-16s%-12d%-6d%-6d%-8o%-10d`\n", f.name+"/", t.Unix(), 0, 0, 0o100644, len(f.data)); err != nil {
			return err
		}
		if _, err := w.Write(f.data); err != nil {
			return err
		}
		if len(f.data)%2 == 1 {
			if _, err := io.WriteString(w, "\n"); err != nil {
				return err
			}
		}
	}
	return nil
}
