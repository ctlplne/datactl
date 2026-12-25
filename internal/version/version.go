// Package version identifies the running build.
package version

import "runtime"

// Version and Commit are set by the linker for release and CI builds.
var (
	Version = "dev"
	Commit  = "unknown"
)

// Info describes the build for health endpoints, evidence and support bundles.
type Info struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Go      string `json:"go"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
}

// Get returns the build information.
func Get() Info {
	return Info{Version: Version, Commit: Commit, Go: runtime.Version(), OS: runtime.GOOS, Arch: runtime.GOARCH}
}
