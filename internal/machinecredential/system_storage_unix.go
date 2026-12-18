//go:build !windows

package machinecredential

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
)

func checkSystemWritePlatform(ownerUID uint32) error {
	euid := os.Geteuid()
	if euid < 0 || uint64(euid) > math.MaxUint32 {
		return fmt.Errorf("the effective user id %d is out of range", euid)
	}
	if uint32(euid) != ownerUID {
		if ownerUID == 0 {
			return errors.New("system-scope enrollment requires root privileges")
		}
		return fmt.Errorf("system-scope enrollment requires uid %d, got %d", ownerUID, euid)
	}
	return nil
}

func checkSystemPathOwnership(path string, info fs.FileInfo, ownerUID uint32) error {
	return checkOwnerAndMode(path, info, ownerUID)
}

// checkSystemAncestors verifies every existing ancestor directory above baseDir up to trustRoot
// matches the same owner and non-writable-by-others trust policy enforced by readTrustedFile.
func checkSystemAncestors(baseDir string, ownerUID uint32, trustRoot string) error {
	ancestor := filepath.Dir(baseDir)
	for {
		_, err := os.Lstat(ancestor)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("system configuration ancestor %q cannot be checked: %w", ancestor, err)
		}
		parent := filepath.Dir(ancestor)
		if parent == ancestor {
			return fmt.Errorf("system configuration ancestor %q cannot be checked: %w", ancestor, err)
		}
		ancestor = parent
	}
	dir, err := filepath.EvalSymlinks(ancestor)
	if err != nil {
		return fmt.Errorf("system configuration ancestor %q cannot be resolved: %w", ancestor, err)
	}
	if resolved, resolveErr := filepath.EvalSymlinks(trustRoot); resolveErr == nil {
		trustRoot = resolved
	}
	for {
		if err = checkDirectory(dir, ownerUID); err != nil {
			return fmt.Errorf("system configuration ancestor %q is not trusted: %w", dir, err)
		}
		parent := filepath.Dir(dir)
		if dir == trustRoot || parent == dir {
			return nil
		}
		dir = parent
	}
}

func defaultSystemFileGroup() int {
	return os.Getegid()
}
