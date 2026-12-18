package machinecredential

import (
	"bytes"
	"context"
	"encoding/json"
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

// PrepareSystemStorage checks that enrolment can write the system scope file of profileName under baseDir and returns
// the write-enabled storage of that file. It probes directory creation, permissions, the group, the lock and the
// existing file's content without creating or modifying the file. The trust options are the reader's, so the file is
// written under the rules it is read under. Reads through the storage keep the reader's trust check.
func PrepareSystemStorage(ctx context.Context, baseDir, profileName, group string, trustOpts ...SystemReaderOption) (configuration.ScopedStorage, error) {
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
	fileOpts := []configuration.JsonOption{configuration.WithFileMode(mode)}
	if gid >= 0 {
		fileOpts = append(fileOpts, configuration.WithFileGroup(gid))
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

	file := configuration.NewJsonStorage(path, fileOpts...)
	if err = checkLockedSystemFile(ctx, file, path); err != nil {
		return nil, err
	}
	rollback = false
	return &systemWriteStorage{read: newSystemStorage(trust, baseDir, profileName), file: file}, nil
}

// checkLockedSystemFile parses path while holding the storage lock so preflight validates both lock
// acquisition and file contents without racing a writer.
func checkLockedSystemFile(ctx context.Context, file configuration.Storage, path string) error {
	lockCtx, cancel := context.WithTimeout(ctx, systemStorageLockTimeout)
	defer cancel()
	if err := file.Lock(lockCtx, systemStorageLockRetryWait); err != nil {
		const msg = "the configuration storage cannot be locked"
		if errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("%s: %v", msg, err) //nolint:errorlint // a host maps a wrapped context.DeadlineExceeded to its own exit code
		}
		return fmt.Errorf("%s: %w", msg, err)
	}
	checkErr := checkSystemFileJSON(path)
	unlockErr := file.Unlock()
	if checkErr != nil {
		return fmt.Errorf("system configuration file cannot be used: %w", checkErr)
	}
	return unlockErr
}

// checkSystemFileJSON accepts a missing or blank file and a JSON object, the files the storage can write to.
func checkSystemFileJSON(path string) error {
	content, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(content)) == 0 {
		return nil
	}
	var doc map[string]any
	if err = json.Unmarshal(content, &doc); err != nil {
		return fmt.Errorf("%s is not valid JSON: %w", path, err)
	}
	return nil
}

// systemWriteStorage is the write-enabled storage of one system scope file. It reads like the read-only storage and
// writes CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE, and nothing else, to the file under the file's lock.
type systemWriteStorage struct {
	read *systemStorage
	file *configuration.JsonStorage
}

func (s *systemWriteStorage) Get(config configuration.Configuration, key string) (any, error) {
	return s.read.Get(config, key)
}

func (s *systemWriteStorage) Set(key string, value any) error {
	if err := checkSystemKey(key); err != nil {
		return err
	}
	if err := truncateBlankFile(s.read.path); err != nil {
		return err
	}
	return s.file.Set(key, value)
}

// truncateBlankFile empties a whitespace-only file, which the reader treats as no credential but JsonStorage cannot
// parse.
func truncateBlankFile(path string) error {
	content, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(content) == 0 || len(bytes.TrimSpace(content)) > 0 {
		return nil
	}
	return os.Truncate(path, 0)
}

func (s *systemWriteStorage) Refresh(configuration.Configuration, string) error {
	return nil
}

func (s *systemWriteStorage) Lock(ctx context.Context, retryDelay time.Duration) error {
	return s.file.Lock(ctx, retryDelay)
}

func (s *systemWriteStorage) Unlock() error {
	return s.file.Unlock()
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
