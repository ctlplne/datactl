//go:build !unix

package server

import "os"

func keyFileAllowed(st os.FileInfo) bool { return st.Mode().Perm()&0o077 == 0 }
