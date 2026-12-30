//go:build linux || darwin

package signingclient

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// fileInfoFunc is the stat-like call the marker check makes. Tests inject one to simulate a permission error,
// which needs a parent directory this process cannot search and cannot be made without root.
type fileInfoFunc func(name string) (fs.FileInfo, error)

// MarkerPresent reports whether the machine is managed: any path in paths is present. It returns the
// first path that marks it. Only ENOENT and ENOTDIR mean a path is absent; any other error counts as
// managed, so that a path that cannot be checked blocks rather than falls back. The content of a
// marker is never read.
//
// A permission error on the marker is managed only when its parent directory can be stat'ed and exists,
// which shows the error is about the marker. When the parent cannot be stat'ed, the marker is treated as
// absent. The marker directory must therefore stay searchable by all users on managed machines.
func MarkerPresent(paths []string) (string, bool) {
	return markerPresent(paths, os.Lstat, os.Stat)
}

func markerPresent(paths []string, lstat, stat fileInfoFunc) (string, bool) {
	for _, path := range paths {
		_, err := lstat(path)
		switch {
		case err == nil:
			return path, true
		case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
			continue
		case errors.Is(err, fs.ErrPermission):
			if parentExists(path, stat) {
				return path, true
			}
			continue
		default:
			return path, true
		}
	}
	return "", false
}

// parentExists reports whether the directory holding path can be stat'ed and is a directory.
func parentExists(path string, stat fileInfoFunc) bool {
	info, err := stat(filepath.Dir(path))
	return err == nil && info.IsDir()
}
