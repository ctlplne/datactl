//go:build !unix

package cli

// lock has no portable equivalent here; the database refuses a second server
// on the same data directory.
func lock(string) (func(), error) { return func() {}, nil }
