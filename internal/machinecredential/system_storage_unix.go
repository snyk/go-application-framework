//go:build !windows

package machinecredential

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"

	"github.com/snyk/go-application-framework/internal/fileperms"
)

type platformWriteConfig struct {
	ownerUID  uint32
	trustRoot string
}

func defaultPlatformWriteConfig() platformWriteConfig {
	return platformWriteConfig{trustRoot: "/"}
}

func (p *platformWriteConfig) setTrustedOwner(uid uint32) {
	p.ownerUID = uid
}

func (p *platformWriteConfig) setTrustRoot(dir string) {
	p.trustRoot = dir
}

func checkSystemWritePlatform(trust systemWriteConfig) error {
	euid := os.Geteuid()
	if euid < 0 || uint64(euid) > math.MaxUint32 {
		return fmt.Errorf("the effective user id %d is out of range", euid)
	}
	if uint32(euid) != trust.platform.ownerUID {
		if trust.platform.ownerUID == 0 {
			return errors.New("system-scope enrollment requires root privileges")
		}
		return fmt.Errorf("system-scope enrollment requires uid %d, got %d", trust.platform.ownerUID, euid)
	}
	return nil
}

func checkSystemDir(dir string, trust systemWriteConfig) error {
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("system configuration directory %q cannot be checked: %w", dir, err)
	}
	if info.Mode()&fs.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("system configuration directory %q is not a directory", dir)
	}
	if err = checkOwnerAndMode(dir, info, trust.platform.ownerUID); err != nil {
		return fmt.Errorf("system configuration directory %q is not trusted: %w", dir, err)
	}
	return nil
}

func checkSystemFile(file string, trust systemWriteConfig) error {
	info, err := os.Lstat(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("system configuration file %q cannot be checked: %w", file, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("system configuration file %q is not a regular file", file)
	}
	if err = checkOwnerAndMode(file, info, trust.platform.ownerUID); err != nil {
		return fmt.Errorf("system configuration file %q is not trusted: %w", file, err)
	}
	return nil
}

func createSystemDir(dir string, _ systemWriteConfig) error {
	if err := os.Mkdir(dir, fileperms.FILEPERM_755); err != nil {
		return err
	}
	// Apply 0755 explicitly so a restrictive root umask does not block local users from traversing dir.
	if err := os.Chmod(dir, fileperms.FILEPERM_755); err != nil {
		_ = os.Remove(dir)
		return err
	}
	return nil
}

func verifyProbeFileSecurity(*os.File, systemWriteConfig) error {
	return nil
}

func ensureTrustedFileOwner(string, systemWriteConfig) error {
	return nil
}

func ensureSystemLockFile(string, systemWriteConfig) error {
	return nil
}

// checkSystemAncestors verifies every existing ancestor directory above baseDir up to trustRoot
// matches the same owner and non-writable-by-others trust policy enforced by readTrustedFile.
func checkSystemAncestors(baseDir string, trust systemWriteConfig) error {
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
	trustRoot := trust.platform.trustRoot
	if resolved, resolveErr := filepath.EvalSymlinks(trustRoot); resolveErr == nil {
		trustRoot = resolved
	}
	for {
		if err = checkDirectory(dir, trust.platform.ownerUID); err != nil {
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
