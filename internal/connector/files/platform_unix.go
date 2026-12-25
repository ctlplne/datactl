//go:build darwin || linux

package files

import (
	"errors"

	"golang.org/x/sys/unix"
)

func openRootDir(path string) (int, error) {
	return retryEINTR(func() (int, error) { return unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0) })
}

func openDirAt(dirfd int, name string) (int, error) {
	return retryEINTR(func() (int, error) {
		return unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	})
}

// openFileAt never follows a symbolic link in the last component and never
// blocks on a FIFO. The caller must check that the result is a regular file.
func openFileAt(dirfd int, name string) (int, error) {
	return retryEINTR(func() (int, error) {
		return unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	})
}

func closeFD(fd int) { _ = unix.Close(fd) }

func retryEINTR(f func() (int, error)) (int, error) {
	for {
		n, err := f()
		if !errors.Is(err, unix.EINTR) {
			return n, err
		}
	}
}

func readlinkAt(dirfd int, name string) (string, error) {
	buf := make([]byte, 4096)
	n, err := unix.Readlinkat(dirfd, name, buf)
	if err != nil {
		return "", err
	}
	return string(buf[:n]), nil
}

func isNotExist(err error) bool { return errors.Is(err, unix.ENOENT) }

// isNotDir is what O_DIRECTORY|O_NOFOLLOW returns on macOS for a symbolic link.
func isNotDir(err error) bool { return errors.Is(err, unix.ENOTDIR) }
func isPermission(err error) bool {
	return errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM)
}

// isLoop reports the error that O_NOFOLLOW returns for a symbolic link.
func isLoop(err error) bool { return errors.Is(err, unix.ELOOP) || errors.Is(err, unix.EMLINK) }

// writable asks the kernel whether this process could write to a path,
// without writing.
func writable(path string) bool { return unix.Access(path, unix.W_OK) == nil }

func isUnsupported(err error) bool {
	return errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL)
}
