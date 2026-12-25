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
