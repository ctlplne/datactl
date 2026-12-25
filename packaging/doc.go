// Package packaging builds the datactl release: archives, deb and rpm
// packages, container images, a signed manifest and an offline bundle.
//
// It is a build tool. No product binary imports it, and nothing here publishes
// anything: the output is a directory that the operator copies where it
// belongs. Every output is reproducible from the same commit, toolchain and
// SOURCE_DATE_EPOCH: files are sorted, times are fixed, owners are numeric or
// root, and compression has no timestamps.
package packaging

import (
	"embed"
	"io/fs"
)

//go:embed all:files
var embedded embed.FS

// File returns an embedded file by its path below files/.
func File(name string) []byte {
	b, err := fs.ReadFile(embedded, "files/"+name)
	if err != nil {
		panic("packaging: missing embedded file " + name)
	}
	return b
}

// Names lists embedded files below a directory of files/.
func Names(dir string) []string {
	ents, err := fs.ReadDir(embedded, "files/"+dir)
	if err != nil {
		panic("packaging: missing embedded directory " + dir)
	}
	var out []string
	for _, e := range ents {
		if !e.IsDir() {
			out = append(out, e.Name())
		}
	}
	return out
}
