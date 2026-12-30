// Package systemscope stores one configuration value in a root-owned file under the system configuration directory.
package systemscope

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/profile"
)

// CONFIG_KEY_GROUP is the Unix group name or GID allowed to read the system scope file.
const CONFIG_KEY_GROUP = "group"

var (
	errSystemWriteUnlocked = errors.New("the system scope value is written only by SetWithError or UnsetWithError")

	// ErrUnusableBaseDir is returned when EnrollBaseDir gives no local absolute directory.
	ErrUnusableBaseDir = errors.New("the system configuration directory cannot be used")
)

// Router is the storage of a configuration. It writes its key for a configuration on which isSystemWrite is true to
// the system scope file of its profile under EnrollBaseDir, and only while Lock holds that file's lock. While it holds
// that lock, the configuration's own file storage is neither locked, read nor written. Every other write goes to the
// configuration's own file storage. Without a file storage, Lock and Refresh do nothing for it and Set returns
// configuration.ErrNoStorage.
// Storage.Set cannot tell callers apart, so a plain Set of the key that runs while another call on the same
// configuration holds the lock reaches the system scope file.
type Router struct {
	config        configuration.Configuration
	inner         configuration.Storage
	key           string
	isSystemWrite func(configuration.Configuration) bool
	system        *systemFiles
	locked        atomic.Pointer[systemFile]
}

var _ configuration.BoundStorage = (*Router)(nil)

// NewRouter returns a router around inner, the configuration's file storage, which may be nil. It routes key to the
// system scope file for a configuration on which isSystemWrite is true.
func NewRouter(inner configuration.Storage, key string, isSystemWrite func(configuration.Configuration) bool) *Router {
	return &Router{inner: inner, key: key, isSystemWrite: isSystemWrite, system: &systemFiles{byKey: map[systemFileKey]*systemFile{}}}
}

// Bind implements configuration.BoundStorage. The copy shares the system files and their locks.
func (r *Router) Bind(config configuration.Configuration, inner configuration.Storage) configuration.Storage {
	if inner == nil {
		inner = r.inner
	}
	return &Router{config: config, inner: inner, key: r.key, isSystemWrite: r.isSystemWrite, system: r.system}
}

// Inner implements configuration.BoundStorage.
func (r *Router) Inner() configuration.Storage {
	return r.inner
}

// Lock locks the system scope file for a system scope write, and the configuration's file storage otherwise.
func (r *Router) Lock(ctx context.Context, retryDelay time.Duration) error {
	if !r.boundSystemWrite() {
		if hasStorage(r.inner) {
			return r.inner.Lock(ctx, retryDelay)
		}
		return nil
	}
	file, err := r.lockSystemFile(ctx, retryDelay)
	if err != nil {
		return err
	}
	r.locked.Store(file)
	return nil
}

// Unlock releases the lock that Lock took.
func (r *Router) Unlock() error {
	if file := r.locked.Swap(nil); file != nil {
		return file.Unlock()
	}
	if hasStorage(r.inner) {
		return r.inner.Unlock()
	}
	return nil
}

// Set writes the key to the system scope file while Lock holds its lock, and refuses it for a system scope write
// without the lock. Other values are dropped while the system scope file is locked, and go to the configuration's file
// storage otherwise.
func (r *Router) Set(key string, value any) error {
	if file := r.locked.Load(); file != nil {
		if key != r.key {
			return nil
		}
		return file.Set(key, value)
	}
	if key == r.key && r.boundSystemWrite() {
		return errSystemWriteUnlocked
	}
	if hasStorage(r.inner) {
		return r.inner.Set(key, value)
	}
	return configuration.ErrNoStorage
}

// Refresh loads key from the configuration's file storage, except while the system scope file is locked: the user's
// value would shadow the system scope one.
func (r *Router) Refresh(config configuration.Configuration, key string) error {
	if r.locked.Load() != nil || !hasStorage(r.inner) {
		return nil
	}
	return r.inner.Refresh(config, key)
}

// SystemValue returns the value of the key in the system scope file of the profile of config as a string, nil without
// one or where the system scope is unsupported, and the path of that file. An untrusted or unreadable file, or one
// that is not a JSON object, is an error naming the file. The value is not validated.
func (r *Router) SystemValue(config configuration.Configuration) (value any, path string, err error) {
	path, baseDir, trust, err := systemTarget(config, r.isSystemWrite(config))
	if err != nil {
		return nil, "", err
	}
	if err = checkTrustedFile(path, baseDir, trust.ownerUID, trust.trustRoot); err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, errSystemScopeUnsupported) {
			return nil, path, nil
		}
		// the directory checks run first, so an untrusted directory without the file must not fail every request
		if _, statErr := os.Lstat(path); errors.Is(statErr, fs.ErrNotExist) {
			return nil, path, nil
		}
		return nil, path, fmt.Errorf("reading %s: %w", path, err)
	}
	raw, err := r.system.get(defaultSystemFileKey(path)).Get(r.key)
	if err != nil {
		return nil, path, fmt.Errorf("reading %s: %w", path, err)
	}
	switch raw := raw.(type) {
	case nil:
		return nil, path, nil
	case string:
		return raw, path, nil
	default:
		encoded, _ := json.Marshal(raw) //nolint:errcheck // a decoded JSON value always encodes
		return string(encoded), path, nil
	}
}

func (r *Router) boundSystemWrite() bool {
	return r.config != nil && r.isSystemWrite(r.config)
}

// lockSystemFile checks that the system scope file of the bound configuration can be written under the rules it is read
// under, creates its missing directories and locks it.
func (r *Router) lockSystemFile(ctx context.Context, retryDelay time.Duration) (*systemFile, error) {
	path, baseDir, trust, err := systemTarget(r.config, true)
	if platformErr := checkSystemWritePlatform(trust.ownerUID); platformErr != nil {
		return nil, platformErr
	}
	if err != nil {
		return nil, err
	}
	key, err := systemFileKeyOf(path, r.config.GetString(CONFIG_KEY_GROUP))
	if err != nil {
		return nil, err
	}

	dirs := []string{baseDir}
	if targetDir := filepath.Dir(path); targetDir != baseDir {
		dirs = append(dirs, targetDir)
	}
	if err = checkSystemWriteDirs(baseDir, dirs, trust.ownerUID, trust.trustRoot); err != nil {
		return nil, fmt.Errorf("system configuration path is not trusted: %w", err)
	}
	if err = ensureDirs(dirs); err != nil {
		return nil, fmt.Errorf("system configuration directory cannot be created: %w", err)
	}
	if err = checkSystemWriteTarget(path, baseDir, trust.ownerUID, trust.trustRoot); err != nil {
		return nil, fmt.Errorf("system configuration path is not trusted: %w", err)
	}

	file := r.system.get(key)
	if err = file.Lock(ctx, retryDelay); err != nil {
		return nil, lockError(err)
	}
	if err = checkFileJSON(path); err != nil {
		_ = file.Unlock() //nolint:errcheck // the check error is the one to report
		return nil, fmt.Errorf("system configuration file cannot be used: %w", err)
	}
	return file, nil
}

// systemTarget returns the system scope file of the profile of config, the cleaned base directory it sits under and the
// trust its checks expect. The trust is returned with an error too.
func systemTarget(config configuration.Configuration, systemWrite bool) (path, baseDir string, trust systemTrust, err error) {
	trust = newSystemTrust(EnrollTrust...)
	baseDir, err = EnrollBaseDir()
	if err == nil {
		_, err = FilePath(baseDir, "")
	}
	if err != nil {
		return "", "", trust, fmt.Errorf("%w: %w", ErrUnusableBaseDir, err)
	}
	profileName, err := ProfileName(config, systemWrite)
	if err != nil {
		return "", "", trust, err
	}
	path, err = FilePath(baseDir, profileName)
	if err != nil {
		return "", "", trust, err
	}
	return path, filepath.Clean(baseDir), trust, nil
}

// ProfileName returns the name of the profile whose system scope file a write on config targets, "" for the default
// profile. A system write falls back to profile.ConfigKey for a host that names the profile on a configuration it
// invokes with, which skips the engine's profile selection.
func ProfileName(config configuration.Configuration, systemWrite bool) (string, error) {
	profileName := profile.Name(config)
	if profileName != "" || !systemWrite {
		return profileName, nil
	}
	raw, err := config.GetWithError(profile.ConfigKey)
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", profile.ConfigKey, err)
	}
	if raw == nil {
		return "", nil
	}
	profileName, err = config.GetStringWithError(profile.ConfigKey)
	if err != nil {
		return "", fmt.Errorf("invalid %s: %w", profile.ConfigKey, err)
	}
	return profileName, nil
}

func lockError(err error) error {
	const msg = "the system configuration file cannot be locked"
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%s: %v", msg, err) //nolint:errorlint // a host maps a wrapped context.DeadlineExceeded to its own exit code
	}
	return fmt.Errorf("%s: %w", msg, err)
}

func hasStorage(storage configuration.Storage) bool {
	_, empty := storage.(*configuration.EmptyStorage)
	return storage != nil && !empty
}
