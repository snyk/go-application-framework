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

const (
	systemStorageLockRetryWait = 100 * time.Millisecond
	systemStorageLockTimeout   = 10 * time.Second
)

// Enrollment writes the system scope file under SystemEnrollBaseDir and checks it with SystemEnrollTrust. Tests
// replace both so they run unprivileged against a temporary directory.
var (
	SystemEnrollBaseDir = SystemBaseDir
	SystemEnrollTrust   []SystemReaderOption
)

// OpenSystemConfig opens the pinned system-scope configuration for profileName under baseDir
// and probes directory creation, write/permission/group access, and storage locking without
// creating or modifying the target credential file.
// The trust options are the reader's, so the file is written under the rules it is read under.
func OpenSystemConfig(ctx context.Context, baseDir, profileName, group string, trustOpts ...SystemReaderOption) (configuration.Configuration, error) {
	trust := newSystemReader(nil, trustOpts...)
	if err := checkSystemWritePlatform(trust.ownerUID); err != nil {
		return nil, err
	}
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

	mode := fileperms.FILEPERM_644
	gid := defaultSystemFileGroup()
	if group != "" {
		gid, err = lookupGroupID(group)
		if err != nil {
			return nil, err
		}
		mode = fileperms.FILEPERM_640
	}
	opts := []configuration.Opts{
		configuration.WithPinnedFile(path),
		configuration.WithPinnedFileMode(mode),
	}
	if gid >= 0 {
		opts = append(opts, configuration.WithPinnedFileGroup(gid))
	}

	created, err := ensureSystemDirs(baseDir, dirs)
	if err != nil {
		return nil, fmt.Errorf("system configuration directory cannot be created: %w", err)
	}
	rollback := true
	defer func() {
		if rollback {
			rollbackSystemDirs(created)
		}
	}()

	if err = checkSystemWriteTarget(path, baseDir, trust.ownerUID, trust.trustRoot); err != nil {
		return nil, fmt.Errorf("system configuration path is not trusted: %w", err)
	}
	// Probe with a temp file and lock check instead of CheckStorage so preflight never leaves an
	// empty snyk.json or widens an existing 0640 file's permissions if enrolment fails.
	if err = probeSystemWrite(targetDir, mode, gid, group); err != nil {
		return nil, err
	}

	// Open and parse path while holding the storage lock so preflight validates both lock
	// acquisition (bounded to 10s like CheckStorage) and file contents without racing a writer.
	target, err := openLockedSystemConfig(ctx, configuration.NewJsonStorage(path), opts)
	if err != nil {
		return nil, err
	}
	rollback = false
	return target, nil
}

func openLockedSystemConfig(ctx context.Context, probeStorage configuration.Storage, opts []configuration.Opts) (configuration.Configuration, error) {
	lockCtx, cancel := context.WithTimeout(ctx, systemStorageLockTimeout)
	defer cancel()
	if err := probeStorage.Lock(lockCtx, systemStorageLockRetryWait); err != nil {
		const msg = "the configuration storage cannot be locked"
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, fmt.Errorf("%s: %v", msg, err) //nolint:errorlint // a host maps a wrapped context.DeadlineExceeded to its own exit code
		}
		return nil, fmt.Errorf("%s: %w", msg, err)
	}
	target, openErr := configuration.NewWithError(opts...)
	unlockErr := probeStorage.Unlock()
	if openErr != nil {
		return nil, fmt.Errorf("system configuration file cannot be used: %w", openErr)
	}
	if unlockErr != nil {
		return nil, unlockErr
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

// ensureSystemDirs creates missing system directories and sets 0755 on newly created ones
// so a restrictive root umask does not block local users from traversing them.
func ensureSystemDirs(baseDir string, dirs []string) ([]string, error) {
	if err := os.MkdirAll(filepath.Dir(baseDir), fileperms.FILEPERM_755); err != nil {
		return nil, err
	}
	var created []string
	for _, dir := range dirs {
		err := os.Mkdir(dir, fileperms.FILEPERM_755)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			rollbackSystemDirs(created)
			return nil, err
		}
		created = append(created, dir)
		if runtime.GOOS != "windows" {
			if err = os.Chmod(dir, fileperms.FILEPERM_755); err != nil {
				rollbackSystemDirs(created)
				return nil, err
			}
		}
	}
	return created, nil
}

// rollbackSystemDirs removes empty directories created during a failed preflight. It never unlinks
// path+".lock" so it cannot detach an inode held by a concurrent flock holder.
func rollbackSystemDirs(created []string) {
	for i := len(created) - 1; i >= 0; i-- {
		_ = os.Remove(created[i])
	}
}

func probeSystemWrite(dir string, mode fs.FileMode, gid int, group string) error {
	tmp, err := os.CreateTemp(dir, ".snyk-enroll-check-*")
	if err != nil {
		return fmt.Errorf("cannot write to system configuration directory %q: %w", dir, err)
	}
	tmpPath := tmp.Name()
	closed := false
	removed := false
	defer func() {
		if !closed {
			_ = tmp.Close()
		}
		if !removed {
			_ = os.Remove(tmpPath)
		}
	}()
	if gid >= 0 {
		if err = tmp.Chown(-1, gid); err != nil {
			if group != "" {
				return fmt.Errorf("cannot set group %q (gid %d) in %q: %w", group, gid, dir, err)
			}
			return fmt.Errorf("cannot set group gid %d in %q: %w", gid, dir, err)
		}
	}
	if err = tmp.Chmod(mode); err != nil {
		return fmt.Errorf("cannot set permissions %#o in %q: %w", mode, dir, err)
	}
	if err = tmp.Close(); err != nil {
		return fmt.Errorf("cannot close probe file in %q: %w", dir, err)
	}
	closed = true
	if err = os.Remove(tmpPath); err != nil {
		return fmt.Errorf("cannot clean up probe file in %q: %w", dir, err)
	}
	removed = true
	return nil
}
