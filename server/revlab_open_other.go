//go:build !unix

package server

import (
	"fmt"
	"os"
)

func revlabOpenRegularNoFollow(p string) (*os.File, os.FileInfo, error) {
	linfo, err := os.Lstat(p)
	if err != nil {
		return nil, nil, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("%q must not be a symlink", p)
	}
	if !linfo.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%q is not a regular file", p)
	}
	f, err := os.Open(p)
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
