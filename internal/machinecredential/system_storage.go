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
	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

const (
	systemStorageLockRetryWait = 100 * time.Millisecond
	systemStorageLockTimeout   = 10 * time.Second
)

type systemWriteConfig struct {
	ownerUID  uint32
	trustRoot string
}

// SystemWriteOption changes what the trust check of OpenSystemConfig expects.
type SystemWriteOption func(*systemWriteConfig)

// WithWriteTrustedOwner expects uid, instead of root, to run enrollment and own the system file
// and its directories. It exists for tests, which cannot create files owned by root.
func WithWriteTrustedOwner(uid uint32) SystemWriteOption {
	return func(c *systemWriteConfig) { c.ownerUID = uid }
}

// WithWriteTrustRoot stops the ancestor directory check at dir instead of "/". It exists for
// tests, whose temporary directory sits below directories they do not own.
func WithWriteTrustRoot(dir string) SystemWriteOption {
	return func(c *systemWriteConfig) { c.trustRoot = dir }
}

func newSystemWriteConfig(opts ...SystemWriteOption) systemWriteConfig {
	cfg := systemWriteConfig{trustRoot: "/"}
	for _, opt := range opts {
		opt(&cfg)
	}
	return cfg
}

type systemStorage struct {
	configuration.Storage
	baseDir string
	dirs    []string
	path    string
	trust   systemWriteConfig
}

func (s *systemStorage) Lock(ctx context.Context, retryDelay time.Duration) error {
	if err := checkSystemPath(s.baseDir, s.dirs, s.path, s.trust); err != nil {
		return err
	}
	if err := s.Storage.Lock(ctx, retryDelay); err != nil {
		return err
	}
	if err := checkSystemPath(s.baseDir, s.dirs, s.path, s.trust); err != nil {
		return errors.Join(err, s.Storage.Unlock())
	}
	return nil
}

// OpenSystemConfig opens the pinned system-scope configuration for profileName under baseDir
// and probes directory creation, write/permission/group access, and storage locking without
// creating or modifying the target credential file.
func OpenSystemConfig(ctx context.Context, baseDir, profileName, group string, writeOpts ...SystemWriteOption) (configuration.Configuration, error) {
	trust := newSystemWriteConfig(writeOpts...)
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
	if err = checkSystemPath(baseDir, dirs, path, trust); err != nil {
		return nil, err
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

	if err = checkSystemPath(baseDir, dirs, path, trust); err != nil {
		return nil, err
	}
	// Probe with a temp file and lock check instead of CheckStorage so preflight never leaves an
	// empty snyk.json or widens an existing 0640 file's permissions if enrolment fails.
	if err = probeSystemWrite(targetDir, mode, gid, group); err != nil {
		return nil, err
	}

	// Open and parse path while holding the storage lock so preflight validates both lock
	// acquisition (bounded to 10s like CheckStorage) and file contents without racing a writer.
	probeStorage := &systemStorage{
		Storage: configuration.NewJsonStorage(path),
		baseDir: baseDir,
		dirs:    dirs,
		path:    path,
		trust:   trust,
	}
	target, err := openLockedSystemConfig(ctx, probeStorage, opts)
	if err != nil {
		return nil, err
	}
	target.SetStorage(&systemStorage{
		Storage: target.GetStorage(),
		baseDir: baseDir,
		dirs:    dirs,
		path:    path,
		trust:   trust,
	})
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

// ReadPreviousSystemIdentity reads the existing system-scope credential from config's pinned file
// under its storage lock without calling JsonStorage.Refresh (which would chmod the file before
// the replacement write). A missing or blank file returns ErrNotEnrolled.
func ReadPreviousSystemIdentity(ctx context.Context, config configuration.Configuration) (Identity, error) {
	path := configuration.PinnedFile(config)
	if path == "" {
		return Identity{}, ErrNotEnrolled
	}
	content, err := readLockedFile(ctx, config.GetStorage(), path)
	if err != nil {
		return Identity{}, err
	}
	return parseStoredSystemIdentity(path, content)
}

func readLockedFile(ctx context.Context, storage configuration.Storage, path string) ([]byte, error) {
	if storage != nil {
		lockCtx, cancel := context.WithTimeout(ctx, systemStorageLockTimeout)
		defer cancel()
		if err := storage.Lock(lockCtx, systemStorageLockRetryWait); err != nil {
			return nil, err
		}
	}
	content, readErr := os.ReadFile(path)
	var unlockErr error
	if storage != nil {
		unlockErr = storage.Unlock()
	}
	if errors.Is(readErr, fs.ErrNotExist) {
		if unlockErr != nil {
			return nil, unlockErr
		}
		return nil, ErrNotEnrolled
	}
	if readErr != nil {
		return nil, readErr
	}
	if unlockErr != nil {
		return nil, unlockErr
	}
	return content, nil
}

func parseStoredSystemIdentity(path string, content []byte) (Identity, error) {
	if len(bytes.TrimSpace(content)) == 0 {
		return Identity{}, ErrNotEnrolled
	}
	var doc map[string]any
	if err := json.Unmarshal(content, &doc); err != nil {
		return Identity{}, fmt.Errorf("the system scope machine credential in %s cannot be used: it is not valid JSON", path)
	}
	raw, exists := doc[CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE]
	if !exists || raw == nil {
		return Identity{}, ErrNotEnrolled
	}
	value, ok := raw.(string)
	if !ok {
		return Identity{}, fmt.Errorf("the system scope machine credential in %s cannot be used: it is not valid JSON", path)
	}
	if value == "" {
		return Identity{}, ErrNotEnrolled
	}
	identity, err := decodeStoredSystemIdentity(value)
	if err != nil {
		return Identity{}, fmt.Errorf("the system scope machine credential in %s cannot be used: %w", path, err)
	}
	return identity, nil
}

func decodeStoredSystemIdentity(value string) (Identity, error) {
	var stored storedCredential
	if json.Unmarshal([]byte(value), &stored) != nil {
		return Identity{}, errors.New("it is not valid JSON")
	}
	switch {
	case stored.ClientID == "":
		return Identity{}, errors.New("it has no client id")
	case stored.PrivateKeyPEM == "":
		return Identity{}, errors.New("it has no private key")
	case stored.Origin == "":
		return Identity{}, errors.New("it has no origin")
	}
	origin, err := CanonicalOrigin(stored.Origin)
	if err != nil {
		return Identity{}, fmt.Errorf("its origin is invalid: %w", err)
	}
	key, err := machineenrollment.ParseKeyPEM([]byte(stored.PrivateKeyPEM))
	if err != nil {
		return Identity{}, err
	}
	return Credential{ClientID: stored.ClientID, Key: key, Origin: origin}.Identity(), nil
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

func checkSystemPath(baseDir string, dirs []string, path string, trust systemWriteConfig) error {
	if err := checkSystemAncestors(baseDir, trust.ownerUID, trust.trustRoot); err != nil {
		return err
	}
	for _, dir := range dirs {
		info, err := os.Lstat(dir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("system configuration directory %q cannot be checked: %w", dir, err)
		}
		if info.Mode()&fs.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("system configuration directory %q is not a directory", dir)
		}
		if err = checkSystemPathOwnership(dir, info, trust.ownerUID); err != nil {
			return fmt.Errorf("system configuration directory %q is not trusted: %w", dir, err)
		}
	}
	for _, file := range []string{path, path + ".lock"} {
		info, err := os.Lstat(file)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("system configuration file %q cannot be checked: %w", file, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("system configuration file %q is not a regular file", file)
		}
		if err = checkSystemPathOwnership(file, info, trust.ownerUID); err != nil {
			return fmt.Errorf("system configuration file %q is not trusted: %w", file, err)
		}
	}
	return nil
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
