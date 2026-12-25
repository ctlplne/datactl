//go:build !darwin && !linux

package files

import "errors"

// errUnsupportedPlatform is returned on systems without the openat family.
var errUnsupportedPlatform = errors.New("files: this platform is not supported; use Linux or macOS")

func openRootDir(string) (int, error)        { return -1, errUnsupportedPlatform }
func openDirAt(int, string) (int, error)     { return -1, errUnsupportedPlatform }
func openFileAt(int, string) (int, error)    { return -1, errUnsupportedPlatform }
func closeFD(int)                            {}
func readlinkAt(int, string) (string, error) { return "", errUnsupportedPlatform }
func statAt(int, string) (statInfo, error)   { return statInfo{}, errUnsupportedPlatform }
func statFd(int) (statInfo, error)           { return statInfo{}, errUnsupportedPlatform }
func statPath(string) (statInfo, error)      { return statInfo{}, errUnsupportedPlatform }
func fsTypeOf(int) (string, bool, error)     { return "", false, errUnsupportedPlatform }
func isNotExist(error) bool                  { return false }
func isPermission(error) bool                { return false }
func isNotDir(error) bool                    { return false }
func isLoop(error) bool                      { return false }
func writable(string) bool                   { return false }
func listXattrs(int, string) ([]string, func(string, int) ([]byte, error), error) {
	return nil, nil, errors.New("unsupported")
}
func readPlatformACL(int, string, statInfo) (*aclInfo, error) { return nil, errUnsupportedPlatform }
func rootACL(string) (*aclInfo, error)                        { return nil, errUnsupportedPlatform }

func isUnsupported(error) bool { return true }
