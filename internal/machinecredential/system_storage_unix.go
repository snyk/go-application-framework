//go:build !windows

package machinecredential

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"

	"github.com/snyk/go-application-framework/internal/fileperms"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

func (platformReaderConfig) checkWritePlatform(trust *systemReader) error {
	euid := os.Geteuid()
	if euid < 0 || uint64(euid) > math.MaxUint32 {
		return fmt.Errorf("the effective user id %d is out of range", euid)
	}
	if uint32(euid) != trust.ownerUID {
		if trust.ownerUID == 0 {
			return errors.New("system-scope enrollment requires root privileges")
		}
		return fmt.Errorf("system-scope enrollment requires uid %d, got %d", trust.ownerUID, euid)
	}
	return nil
}

// checkSystemWriteDirs runs before any directory is created. The parent of baseDir must exist; dirs, from baseDir
// down, may be missing, and each one that exists must pass the same checks.
func checkSystemWriteDirs(baseDir string, dirs []string, trust *systemReader) error {
	if err := checkUnresolvedParents(baseDir, trust.ownerUID, trust.trustRoot); err != nil {
		return err
	}
	if err := checkParentDirectories(baseDir, trust.ownerUID, trust.trustRoot); err != nil {
		return err
	}
	for _, dir := range dirs {
		err := checkDirectory(dir, trust.ownerUID)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// checkUnresolvedParents checks the parents of baseDir as written, up to trustRoot, because the resolved walk never
// sees the directory that holds a symlink. A symlink passes when ownerUID owns it; the resolved walk checks its target.
func checkUnresolvedParents(baseDir string, ownerUID uint32, trustRoot string) error {
	trustRoot = filepath.Clean(trustRoot)
	for dir := filepath.Dir(baseDir); ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			err = checkOwner(dir, info, ownerUID)
		} else {
			err = checkOwnerAndMode(dir, info, ownerUID)
		}
		if err != nil {
			return err
		}
		if dir == trustRoot || filepath.Dir(dir) == dir {
			return nil
		}
	}
}

// createSystemDir creates dir and sets 0755 so a restrictive root umask does not block local users
// from traversing it.
func createSystemDir(dir string, _ *systemReader) error {
	if err := os.Mkdir(dir, fileperms.FILEPERM_755); err != nil {
		return err
	}
	if err := os.Chmod(dir, fileperms.FILEPERM_755); err != nil {
		_ = os.Remove(dir)
		return err
	}
	return nil
}

func checkExistingSystemDir(dir string, trust *systemReader) error {
	return checkDirectory(dir, trust.ownerUID)
}

// checkSystemWriteTarget runs once the directories exist. While every directory up to trustRoot is
// owned by ownerUID and not writable by group or others, no other user can replace an entry in them.
func checkSystemWriteTarget(path, baseDir string, trust *systemReader) error {
	if err := checkDirectories(filepath.Dir(path), baseDir, trust.ownerUID, trust.trustRoot); err != nil {
		return err
	}
	for _, file := range []string{path, path + ".lock"} {
		info, err := os.Lstat(file)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", file)
		}
		if err = checkOwnerAndMode(file, info, trust.ownerUID); err != nil {
			return err
		}
	}
	return nil
}

func verifyProbeFileSecurity(*os.File, *systemReader) error {
	return nil
}

func ensureSystemLockFile(string, *systemReader) error {
	return nil
}

func setSystemCredential(_ context.Context, file *configuration.JsonStorage, value string) error {
	return file.Set(CONFIG_KEY_MACHINE_IDENTITY_STORAGE, value)
}

func hardenWrittenSystemFile(string, *systemReader) error {
	return nil
}

func verifyWrittenSystemFile(string, *systemReader) error {
	return nil
}

func defaultSystemFileGroup() int {
	return os.Getegid()
}
