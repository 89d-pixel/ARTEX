//go:build unix

package server

import (
	"fmt"
	"os"
	"syscall"
)

// revlabOpenRegularNoFollow opens path without following a trailing symlink
// and verifies via fstat on the opened file descriptor that it is a regular
// file (preventing TOCTOU symlink swaps or FIFO hangs).
func revlabOpenRegularNoFollow(p string) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%q is not a regular file", p)
	}
	return f, info, nil
}
