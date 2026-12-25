package evalpg

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
)

func fromJAR(jar []byte, name string) ([]byte, error) {
	z, err := zip.NewReader(bytes.NewReader(jar), int64(len(jar)))
	if err != nil {
		return nil, err
	}
	for _, f := range z.File {
		if f.Name != name {
			continue
		}
		r, err := f.Open()
		if err != nil {
			return nil, err
		}
		defer r.Close()
		return io.ReadAll(io.LimitReader(r, 200<<20))
	}
	return nil, errors.New("the archive does not contain " + name)
}

// Pinned describes the PostgreSQL archive that the product pins for a
// platform, so that a packager can ship exactly the bytes the binary accepts.
type Pinned struct {
	File    string // TXZ file name, as the binary looks for it next to itself
	JarURL  string // Maven Central address of the JAR that contains File
	JarName string // file name of the JAR
	Digest  string // "sha256:" digest of File
}

// PinnedFor returns the pinned archive for a GOOS/GOARCH pair.
func PinnedFor(goos, goarch string) (Pinned, bool) {
	a, ok := archives[goos+"/"+goarch]
	if !ok {
		return Pinned{}, false
	}
	name := "embedded-postgres-binaries-" + a.artifact
	jar := name + "-" + Version + ".jar"
	return Pinned{File: a.name, JarName: jar, Digest: a.txzDigest,
		JarURL: "https://repo1.maven.org/maven2/io/zonky/test/postgres/" + name + "/" + Version + "/" + jar}, true
}

// FromJAR returns the named member of a JAR.
func FromJAR(jar []byte, name string) ([]byte, error) { return fromJAR(jar, name) }
