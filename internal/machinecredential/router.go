package machinecredential

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/snyk/go-application-framework/internal/fileperms"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/profile"
)

const (
	// CONFIG_KEY_SCOPE selects where the machine credential is written: ScopeSystem, while SystemScopeEnabled is true,
	// for the system scope file of the profile, anything else for the configuration's storage.
	CONFIG_KEY_SCOPE = "scope"
	// CONFIG_KEY_GROUP is the Unix group name or GID allowed to read the system scope file.
	CONFIG_KEY_GROUP = "group"

	ScopeUser   = "user"
	ScopeSystem = "system"
)

var (
	errSystemWriteUnlocked  = errors.New("the system scope credential is written only by SetWithError or UnsetWithError")
	errSystemScopeNotRouted = errors.New("the system scope needs the storage of the application")
	errUnusableBaseDir      = errors.New("the system configuration directory cannot be used")
)

// Router is the storage of a configuration. It writes the machine credential of a configuration with CONFIG_KEY_SCOPE
// set to ScopeSystem, while SystemScopeEnabled is true, to the system scope file of its profile under
// SystemEnrollBaseDir, and only while Lock holds that file's lock. Every other write goes to the configuration's own
// file storage. Without a file storage, Lock and Refresh do nothing for it and Set returns configuration.ErrNoStorage.
// Storage.Set cannot tell callers apart, so a plain Set of the machine credential that runs while another call on the
// same configuration holds the lock reaches the system scope file.
type Router struct {
	config configuration.Configuration
	inner  configuration.Storage
	system *systemFiles
	locked atomic.Pointer[systemFile]
}

var _ configuration.BoundStorage = (*Router)(nil)

// NewRouter returns a router around inner, the configuration's file storage, which may be nil.
func NewRouter(inner configuration.Storage) *Router {
	return &Router{inner: inner, system: &systemFiles{byKey: map[systemFileKey]*systemFile{}}}
}

// Bind implements configuration.BoundStorage. The copy shares the system files and their locks.
func (r *Router) Bind(config configuration.Configuration, inner configuration.Storage) configuration.Storage {
	if inner == nil {
		inner = r.inner
	}
	return &Router{config: config, inner: inner, system: r.system}
}

// Inner implements configuration.BoundStorage.
func (r *Router) Inner() configuration.Storage {
	return r.inner
}

// Lock locks the configuration's file storage, then, for a system scope write, the system scope file.
func (r *Router) Lock(ctx context.Context, retryDelay time.Duration) error {
	if hasStorage(r.inner) {
		if err := r.inner.Lock(ctx, retryDelay); err != nil {
			return err
		}
	}
	if !r.isSystemWrite() {
		return nil
	}
	file, err := r.lockSystemFile(ctx, retryDelay)
	if err != nil {
		if hasStorage(r.inner) {
			_ = r.inner.Unlock() //nolint:errcheck // the lock error is the one to report
		}
		return err
	}
	r.locked.Store(file)
	return nil
}

// Unlock releases the locks that Lock took.
func (r *Router) Unlock() error {
	var err error
	if file := r.locked.Swap(nil); file != nil {
		err = file.Unlock()
	}
	if hasStorage(r.inner) {
		err = errors.Join(err, r.inner.Unlock())
	}
	return err
}

// Set writes the machine credential to the system scope file while Lock holds its lock, and refuses it for a system
// scope write without the lock. Every other value goes to the configuration's file storage.
func (r *Router) Set(key string, value any) error {
	file := r.locked.Load()
	if key == CONFIG_KEY_MACHINE_IDENTITY_STORAGE {
		if file != nil {
			if err := checkSystemValue(value); err != nil {
				return err
			}
			return file.Set(key, value)
		}
		if r.isSystemWrite() {
			return errSystemWriteUnlocked
		}
	}
	if hasStorage(r.inner) {
		return r.inner.Set(key, value)
	}
	if file != nil {
		// a system scope write needs no file storage for the other keys
		return nil
	}
	return configuration.ErrNoStorage
}

// Refresh loads key from the configuration's file storage. While the system scope file is locked, the machine
// credential is not loaded: the user's credential would shadow the system scope one.
func (r *Router) Refresh(config configuration.Configuration, key string) error {
	if key == CONFIG_KEY_MACHINE_IDENTITY_STORAGE && r.locked.Load() != nil {
		return nil
	}
	if !hasStorage(r.inner) {
		return nil
	}
	return r.inner.Refresh(config, key)
}

// SystemValue returns the machine credential in the system scope file of the profile of config, nil without one or
// where the system scope is unsupported. An untrusted or unreadable file, or one that is not a JSON object, is an error
// naming the file. A credential that cannot be used, or has no origin, is returned with its error, so that its key can
// still be redacted.
func (r *Router) SystemValue(config configuration.Configuration) (any, error) {
	path, baseDir, trust, err := systemTarget(config)
	if err != nil {
		return nil, err
	}
	if err = checkTrustedFile(path, baseDir, trust.ownerUID, trust.trustRoot); err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, errSystemScopeUnsupported) {
			return nil, nil //nolint:nilnil // no file is no value
		}
		// the directory checks run first, so an untrusted directory without the file must not fail every request
		if _, statErr := os.Lstat(path); errors.Is(statErr, fs.ErrNotExist) {
			return nil, nil //nolint:nilnil // no file is no value
		}
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	raw, err := r.system.get(defaultSystemFileKey(path)).Get(CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	var value string
	switch raw := raw.(type) {
	case nil:
		return nil, nil //nolint:nilnil // no key is no value
	case string:
		value = raw
	default:
		encoded, _ := json.Marshal(raw) //nolint:errcheck // a decoded JSON value always encodes
		value = string(encoded)
	}
	if _, err = decode(value, true); err != nil {
		return value, fmt.Errorf("reading %s: %w", path, err)
	}
	return value, nil
}

func (r *Router) isSystemWrite() bool {
	return r.config != nil && isSystemWrite(r.config)
}

// lockSystemFile checks that the system scope file of the bound configuration can be written under the rules it is read
// under, creates its missing directories and locks it.
func (r *Router) lockSystemFile(ctx context.Context, retryDelay time.Duration) (*systemFile, error) {
	path, baseDir, trust, err := systemTarget(r.config)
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
	if err = ensureSystemDirs(dirs); err != nil {
		return nil, fmt.Errorf("system configuration directory cannot be created: %w", err)
	}
	if err = checkSystemWriteTarget(path, baseDir, trust.ownerUID, trust.trustRoot); err != nil {
		return nil, fmt.Errorf("system configuration path is not trusted: %w", err)
	}

	file := r.system.get(key)
	if err = file.Lock(ctx, retryDelay); err != nil {
		return nil, lockError(err)
	}
	if err = checkSystemFileJSON(path); err != nil {
		_ = file.Unlock() //nolint:errcheck // the check error is the one to report
		return nil, fmt.Errorf("system configuration file cannot be used: %w", err)
	}
	return file, nil
}

// systemTarget returns the system scope file of the profile of config, the cleaned base directory it sits under and the
// trust its checks expect. The trust is returned with an error too.
func systemTarget(config configuration.Configuration) (path, baseDir string, trust systemTrust, err error) {
	trust = newSystemTrust(SystemEnrollTrust...)
	baseDir, err = SystemEnrollBaseDir()
	if err == nil {
		_, err = SystemFilePath(baseDir, "")
	}
	if err != nil {
		return "", "", trust, fmt.Errorf("%w: %w", errUnusableBaseDir, err)
	}
	profileName, err := ProfileName(config)
	if err != nil {
		return "", "", trust, err
	}
	path, err = SystemFilePath(baseDir, profileName)
	if err != nil {
		return "", "", trust, err
	}
	return path, filepath.Clean(baseDir), trust, nil
}

func lockError(err error) error {
	const msg = "the system configuration file cannot be locked"
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%s: %v", msg, err) //nolint:errorlint // a host maps a wrapped context.DeadlineExceeded to its own exit code
	}
	return fmt.Errorf("%s: %w", msg, err)
}

// checkSystemValue accepts the deleted marker and a credential with an origin, because a system scope credential is
// bound to it.
func checkSystemValue(value any) error {
	if configuration.IsKeyDeleted(value) {
		return nil
	}
	encoded, isString := value.(string)
	if !isString {
		return errors.New("machine credential is not a string")
	}
	_, err := decode(encoded, true)
	return err
}

func hasStorage(storage configuration.Storage) bool {
	_, empty := storage.(*configuration.EmptyStorage)
	return storage != nil && !empty
}

// systemFile is the JsonStorage of one system scope file.
type systemFile struct {
	*configuration.JsonStorage
	path string
}

// Get returns the value of key in the file: nil for a missing or blank file or a missing key, an error for a file
// that is not a JSON object. It neither changes the file mode nor creates the lock file.
func (f *systemFile) Get(key string) (any, error) {
	content, err := os.ReadFile(f.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil //nolint:nilnil // no file is no value
	}
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(content)) == 0 {
		return nil, nil //nolint:nilnil // a blank file is no value
	}
	var doc map[string]any
	if json.Unmarshal(content, &doc) != nil || doc == nil {
		return nil, errSystemFileNotJSON
	}
	return doc[key], nil
}

// systemFileKey names a system scope file and the access a write gives it. A JsonStorage keeps its options for its
// lifetime, so each access has its own; the file lock still excludes them from each other.
type systemFileKey struct {
	path  string
	mode  fs.FileMode
	group int
}

// systemFileKeyOf returns the key of path written with group: mode 0640 and group when it is set, otherwise mode 0644
// and the effective group.
func systemFileKeyOf(path, group string) (systemFileKey, error) {
	if group == "" {
		return defaultSystemFileKey(path), nil
	}
	gid, err := lookupGroupID(group)
	if err != nil {
		return systemFileKey{}, err
	}
	return systemFileKey{path: path, mode: fileperms.FILEPERM_640, group: gid}, nil
}

func defaultSystemFileKey(path string) systemFileKey {
	return systemFileKey{path: path, mode: fileperms.FILEPERM_644, group: defaultSystemFileGroup()}
}

// systemFiles is shared by every copy of a router, so that the copies serialize on one in-process lock per file.
type systemFiles struct {
	mu    sync.Mutex
	byKey map[systemFileKey]*systemFile
}

func (s *systemFiles) get(key systemFileKey) *systemFile {
	s.mu.Lock()
	defer s.mu.Unlock()
	file, ok := s.byKey[key]
	if !ok {
		opts := []configuration.JsonOption{configuration.WithFileMode(key.mode)}
		if key.group >= 0 {
			opts = append(opts, configuration.WithFileGroup(key.group))
		}
		file = &systemFile{JsonStorage: configuration.NewJsonStorage(key.path, opts...), path: key.path}
		s.byKey[key] = file
	}
	return file
}

// isSystemWrite reports whether a write of the machine credential on config goes to the system scope file. A scope
// that a host resolves from an environment variable must not reach the system file while the system scope is off.
func isSystemWrite(config configuration.Configuration) bool {
	return config.GetString(CONFIG_KEY_SCOPE) == ScopeSystem && SystemScopeEnabled(config)
}

// ProfileName returns the name of the profile whose credential a write of the machine credential on config replaces,
// "" for the default profile. A system scope write falls back to profile.ConfigKey for a host that names the profile on
// a configuration it invokes with, which skips the engine's profile selection.
func ProfileName(config configuration.Configuration) (string, error) {
	profileName := profile.Name(config)
	if profileName != "" || !isSystemWrite(config) {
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

// withoutSystemCredential returns a clone of config whose machine credential comes from every source except the system
// scope file.
func withoutSystemCredential(config configuration.Configuration) configuration.Configuration {
	clone := config.Clone()
	clone.AddDefaultValue(CONFIG_KEY_MACHINE_IDENTITY_STORAGE, func(_ configuration.Configuration, existing any) (any, error) {
		return existing, nil
	})
	// the cache is copied from config and may hold a credential read from the system scope file
	clone.ClearCache()
	return clone
}

// ReplacedIdentity returns the identity of the credential that a write of the machine credential on config replaces:
// the one in the system scope file that the write targets, or the configuration's own value. It returns ErrNotEnrolled
// when there is none.
func ReplacedIdentity(config configuration.Configuration) (Identity, error) {
	if !isSystemWrite(config) {
		return LoadIdentity(withoutSystemCredential(config))
	}
	router, routed := config.GetStorage().(*Router)
	if !routed {
		return Identity{}, errSystemScopeNotRouted
	}
	value, err := router.SystemValue(config)
	if err != nil {
		return Identity{}, err
	}
	encoded, _ := value.(string) //nolint:errcheck // no value is not enrolled
	credential, err := decode(encoded, true)
	if err != nil {
		return Identity{}, err
	}
	return credential.Identity(), nil
}
