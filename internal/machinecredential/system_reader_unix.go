//go:build !windows

package machinecredential

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

type platformReaderConfig struct{}

// readTrustedFile reads path only if ownerUID owns it and every directory up to trustRoot, and none of them is
// writable by group or others. A symlink is rejected at path and at any directory within baseDir. A symlink above
// baseDir is followed: the parent of baseDir is resolved, and every directory from the resolved path up to trustRoot
// is checked.
func readTrustedFile(path, baseDir string, ownerUID uint32, trustRoot string) ([]byte, error) {
	if err := checkDirectories(filepath.Dir(path), baseDir, ownerUID, trustRoot); err != nil {
		return nil, err
	}
	// O_NONBLOCK keeps a FIFO from hanging the open; every check below runs on the open handle.
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		return nil, fmt.Errorf("%s is a symbolic link", path)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if err = checkOwnerAndMode(path, info, ownerUID); err != nil {
		return nil, err
	}
	content, err := io.ReadAll(io.LimitReader(file, maxSystemFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(content) > maxSystemFileSize {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxSystemFileSize)
	}
	return content, nil
}

func checkDirectories(dir, baseDir string, ownerUID uint32, trustRoot string) error {
	for {
		if err := checkDirectory(dir, ownerUID); err != nil {
			return err
		}
		if dir == baseDir || filepath.Dir(dir) == dir {
			break
		}
		dir = filepath.Dir(dir)
	}
	return checkParentDirectories(baseDir, ownerUID, trustRoot)
}

// checkParentDirectories resolves the parent of baseDir and checks every directory from it up to trustRoot.
func checkParentDirectories(baseDir string, ownerUID uint32, trustRoot string) error {
	dir, err := filepath.EvalSymlinks(filepath.Dir(baseDir))
	if err != nil {
		return err
	}
	if resolved, resolveErr := filepath.EvalSymlinks(trustRoot); resolveErr == nil {
		trustRoot = resolved
	}
	for {
		if err = checkDirectory(dir, ownerUID); err != nil {
			return err
		}
		parent := filepath.Dir(dir)
		if dir == trustRoot || parent == dir {
			return nil
		}
		dir = parent
	}
}

func checkDirectory(dir string, ownerUID uint32) error {
	info, err := os.Lstat(dir)
	switch {
	case err != nil:
		return err
	case info.Mode()&fs.ModeSymlink != 0:
		return fmt.Errorf("%s is a symbolic link", dir)
	case !info.IsDir():
		return fmt.Errorf("%s is not a directory", dir)
	}
	return checkOwnerAndMode(dir, info, ownerUID)
}

func checkOwnerAndMode(path string, info fs.FileInfo, ownerUID uint32) error {
	if err := checkOwner(path, info, ownerUID); err != nil {
		return err
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is writable by group or others", path)
	}
	return nil
}

func checkOwner(path string, info fs.FileInfo, ownerUID uint32) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("the owner of %s cannot be determined", path)
	}
	if stat.Uid != ownerUID {
		return fmt.Errorf("%s is owned by uid %d, not %d", path, stat.Uid, ownerUID)
	}
	return nil
}
