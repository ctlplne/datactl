package packaging

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// DocFiles reads the operator and legal documents that every package carries,
// keyed by their path below share/doc/datactl. The licence terms are copied as
// they are in the repository; the packager never writes licence text.
func DocFiles(root string) (map[string][]byte, error) {
	out := map[string][]byte{}
	add := func(from, to string) error {
		b, err := os.ReadFile(filepath.Join(root, from))
		if err != nil {
			return err
		}
		out[to] = b
		return nil
	}
	for _, f := range []struct{ from, to string }{
		{"README.md", "README.md"},
		{"docs/legal/licensing.md", "legal/licensing.md"},
		{"docs/architecture/dependencies.md", "architecture/dependencies.md"},
	} {
		if err := add(f.from, f.to); err != nil {
			return nil, err
		}
	}
	err := filepath.WalkDir(filepath.Join(root, "docs", "operators"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".md") {
			return err
		}
		rel, _ := filepath.Rel(filepath.Join(root, "docs"), p)
		return add(filepath.Join("docs", rel), filepath.ToSlash(rel))
	})
	return out, err
}

func docEntries(base string, docs map[string][]byte) []Entry {
	var out []Entry
	names := make([]string, 0, len(docs))
	for n := range docs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		out = append(out, Entry{Path: path.Join(base, n), Mode: 0o644, Data: docs[n]})
	}
	return out
}

// Payload is everything that varies by platform and goes into archives and
// packages.
type Payload struct {
	Bin      Binaries
	Postgres struct {
		Name string
		Data []byte
	}
	Docs map[string][]byte
	SBOM []byte
}

func (p Payload) binEntries(dir string) ([]Entry, error) {
	var out []Entry
	for _, c := range Commands {
		b, err := p.Bin.Read(c.Name)
		if err != nil {
			return nil, err
		}
		out = append(out, Entry{Path: path.Join(dir, c.Name), Mode: 0o755, Data: b})
	}
	return out, nil
}

// ArchiveEntries is the content of a platform archive. The directory layout
// is a prefix: bin, share/datactl and share/doc/datactl can be copied into any
// prefix and the program finds its PostgreSQL archive in ../share/datactl.
func (p Payload) ArchiveEntries(r Release) ([]Entry, error) {
	out, err := p.binEntries("bin")
	if err != nil {
		return nil, err
	}
	out = append(out,
		Entry{Path: "share/datactl/" + p.Postgres.Name, Mode: 0o644, Data: p.Postgres.Data},
		Entry{Path: "share/datactl/sbom.cdx.json", Mode: 0o644, Data: p.SBOM},
		Entry{Path: "share/datactl/VERSION", Mode: 0o644, Data: []byte("version " + r.Version + "\ncommit " + r.Commit + "\n")},
	)
	if p.Bin.Target.OS == "linux" {
		for _, n := range Names("systemd") {
			out = append(out, Entry{Path: "share/datactl/systemd/" + n, Mode: 0o644, Data: File("systemd/" + n)})
		}
		for _, n := range Names("etc") {
			out = append(out, Entry{Path: "share/datactl/etc/" + n, Mode: 0o644, Data: File("etc/" + n)})
		}
	}
	out = append(out, docEntries("share/doc/datactl", p.Docs)...)
	return out, nil
}

// SystemEntries is the content of a deb or rpm. Directories that belong to the
// operating system are not included; the ones that datactl owns are.
func (p Payload) SystemEntries(r Release) ([]Entry, error) {
	out, err := p.binEntries("/usr/bin")
	if err != nil {
		return nil, err
	}
	out = append(out,
		Entry{Path: "/usr/share/datactl", Dir: true, Mode: 0o755},
		Entry{Path: "/usr/share/datactl/" + p.Postgres.Name, Mode: 0o644, Data: p.Postgres.Data},
		Entry{Path: "/usr/share/datactl/sbom.cdx.json", Mode: 0o644, Data: p.SBOM},
		Entry{Path: "/usr/share/datactl/VERSION", Mode: 0o644, Data: []byte("version " + r.Version + "\ncommit " + r.Commit + "\n")},
		Entry{Path: "/usr/share/doc/datactl", Dir: true, Mode: 0o755},
		Entry{Path: "/etc/datactl", Dir: true, Mode: 0o750, Group: "datactl"},
		Entry{Path: "/etc/datactl/secrets", Dir: true, Mode: 0o750, Group: "datactl"},
		Entry{Path: "/etc/datactl/backup", Dir: true, Mode: 0o750, Group: "datactl-backup"},
		Entry{Path: "/var/lib/datactl", Dir: true, Mode: 0o750, Owner: "datactl", Group: "datactl"},
		Entry{Path: "/var/lib/datactl-backup", Dir: true, Mode: 0o700, Owner: "datactl-backup", Group: "datactl-backup"},
	)
	for _, n := range Names("systemd") {
		out = append(out, Entry{Path: "/usr/lib/systemd/system/" + n, Mode: 0o644, Data: File("systemd/" + n)})
	}
	for _, n := range Names("etc") {
		e := Entry{Path: "/etc/datactl/" + n, Mode: 0o640, Group: "datactl", Data: File("etc/" + n), Conf: true}
		if n == "backup.env.example" {
			e.Group = "datactl-backup"
		}
		out = append(out, e)
	}
	out = append(out, docEntries("/usr/share/doc/datactl", p.Docs)...)
	return out, nil
}
