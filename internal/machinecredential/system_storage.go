package machinecredential

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	"github.com/snyk/go-application-framework/internal/fileperms"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

const systemStorageLockRetryWait = 100 * time.Millisecond

// OpenSystemConfig opens the pinned system-scope configuration for profileName under baseDir
// and probes directory creation, write/permission/group access, and storage locking without
// creating or modifying the target credential file.
func OpenSystemConfig(ctx context.Context, baseDir, profileName, group string) (configuration.Configuration, error) {
	path, err := SystemFilePath(baseDir, profileName)
	if err != nil {
		return nil, err
	}
	baseDir = filepath.Clean(baseDir)
	targetDir := filepath.Dir(path)
	dirs := []string{baseDir}
	if targetDir != baseDir {
		dirs = append(dirs, targetDir)
	}
	if err = checkSystemPath(dirs, path); err != nil {
		return nil, err
	}

	mode, gid := fileperms.FILEPERM_644, -1
	opts := []configuration.Opts{configuration.WithPinnedFile(path)}
	if group != "" {
		gid, err = lookupGroupID(group)
		if err != nil {
			return nil, err
		}
		mode = fileperms.FILEPERM_640
		opts = append(opts, configuration.WithPinnedFileGroup(gid))
	}
	opts = append(opts, configuration.WithPinnedFileMode(mode))

	target, err := configuration.NewWithError(opts...)
	if err != nil {
		return nil, fmt.Errorf("system configuration file cannot be used: %w", err)
	}
	if err = ensureSystemDirs(baseDir, dirs); err != nil {
		return nil, fmt.Errorf("system configuration directory cannot be created: %w", err)
	}
	// Probe with a temp file and lock check instead of CheckStorage so preflight never leaves an
	// empty snyk.json or widens an existing 0640 file's permissions if enrolment fails.
	if err = probeSystemWrite(targetDir, mode, gid); err != nil {
		return nil, err
	}
	if err = probeSystemLock(ctx, target.GetStorage()); err != nil {
		return nil, err
	}
	return target, nil
}

func lookupGroupID(group string) (int, error) {
	if runtime.GOOS == "windows" {
		return 0, errors.New("group restriction is only supported on Unix systems")
	}
	found, err := user.LookupGroup(group)
	var unknown user.UnknownGroupError
	if errors.As(err, &unknown) {
		if id, parseErr := strconv.Atoi(group); parseErr == nil && id >= 0 && strconv.Itoa(id) == group {
			found, err = user.LookupGroupId(group)
		}
	}
	if err != nil {
		return 0, fmt.Errorf("cannot resolve group %q: %w", group, err)
	}
	gid, err := strconv.Atoi(found.Gid)
	if err != nil || gid < 0 {
		return 0, fmt.Errorf("cannot parse group id for group %q", group)
	}
	return gid, nil
}

func checkSystemPath(dirs []string, path string) error {
	for _, dir := range dirs {
		if info, err := os.Lstat(dir); err == nil && !info.IsDir() {
			return fmt.Errorf("system configuration directory %q is not a directory", dir)
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("system configuration directory %q cannot be checked: %w", dir, err)
		}
	}
	for _, file := range []string{path, path + ".lock"} {
		if info, err := os.Lstat(file); err == nil && !info.Mode().IsRegular() {
			return fmt.Errorf("system configuration file %q is not a regular file", file)
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("system configuration file %q cannot be checked: %w", file, err)
		}
	}
	return nil
}

// ensureSystemDirs creates missing system directories and sets 0755 on newly created ones
// so a restrictive root umask does not block local users from traversing them.
func ensureSystemDirs(baseDir string, dirs []string) error {
	if err := os.MkdirAll(filepath.Dir(baseDir), fileperms.FILEPERM_755); err != nil {
		return err
	}
	for _, dir := range dirs {
		err := os.Mkdir(dir, fileperms.FILEPERM_755)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return err
		}
		if runtime.GOOS != "windows" {
			if err = os.Chmod(dir, fileperms.FILEPERM_755); err != nil {
				return err
			}
		}
	}
	return nil
}

func probeSystemWrite(dir string, mode fs.FileMode, gid int) error {
	tmp, err := os.CreateTemp(dir, ".snyk-enroll-check-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}()
	if gid >= 0 {
		if err = tmp.Chown(-1, gid); err != nil {
			return err
		}
	}
	if err = tmp.Chmod(mode); err != nil {
		return err
	}
	return tmp.Close()
}

func probeSystemLock(ctx context.Context, storage configuration.Storage) error {
	if err := storage.Lock(ctx, systemStorageLockRetryWait); err != nil {
		const msg = "the configuration storage cannot be locked"
		if errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("%s: %v", msg, err) //nolint:errorlint // a host maps a wrapped context.DeadlineExceeded to its own exit code
		}
		return fmt.Errorf("%s: %w", msg, err)
	}
	return storage.Unlock()
}
