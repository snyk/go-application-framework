package machinecredential

import (
	"context"
	"errors"
	"fmt"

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

// RegisterCredentialWrite adds the write function of CONFIG_KEY_MACHINE_IDENTITY_STORAGE to config. A write on a
// configuration with CONFIG_KEY_SCOPE set to ScopeSystem, while SystemScopeEnabled is true, goes to the system scope
// file of its profile under SystemEnrollBaseDir, and never to the configuration's storage. Any other write goes to the
// configuration's storage.
func RegisterCredentialWrite(config configuration.Configuration) error {
	return configuration.AddWriteFunction(config, CONFIG_KEY_MACHINE_IDENTITY_STORAGE, writeCredential)
}

func writeCredential(ctx context.Context, config configuration.Configuration, key string, value any) error {
	if isSystemWrite(config) {
		return writeSystemCredential(ctx, config, value)
	}
	storage := config.GetStorage()
	if _, empty := storage.(*configuration.EmptyStorage); storage == nil || empty {
		return configuration.ErrNoStorage
	}
	if err := storage.Lock(ctx, systemStorageLockRetryWait); err != nil {
		return fmt.Errorf("failed locking the configuration storage: %w", err)
	}
	defer func() { _ = storage.Unlock() }() //nolint:errcheck // nothing to do about a failed unlock
	return storage.Set(key, value)
}

func writeSystemCredential(ctx context.Context, config configuration.Configuration, value any) error {
	baseDir, err := SystemEnrollBaseDir()
	if err != nil {
		return fmt.Errorf("the system credential directory cannot be determined: %w", err)
	}
	profileName, err := ProfileName(config)
	if err != nil {
		return err
	}
	deleted := configuration.IsKeyDeleted(value)
	var credential Credential
	if !deleted {
		encoded, isString := value.(string)
		if !isString {
			return errors.New("machine credential is not a string")
		}
		if credential, err = decode(encoded, true); err != nil {
			return err
		}
	}
	storage, err := OpenSystemWriteStorage(ctx, baseDir, profileName, config.GetString(CONFIG_KEY_GROUP), SystemEnrollTrust...)
	if err != nil {
		return err
	}
	if deleted {
		return storage.write(ctx, value)
	}
	return SaveSystem(ctx, storage, credential)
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
	baseDir, err := SystemEnrollBaseDir()
	if err != nil {
		return Identity{}, err
	}
	profileName, err := ProfileName(config)
	if err != nil {
		return Identity{}, err
	}
	path, err := SystemFilePath(baseDir, profileName)
	if err != nil {
		return Identity{}, err
	}
	value, err := readSystemCredential(newSystemReader(nil, SystemEnrollTrust...), path, baseDir)
	if err != nil {
		return Identity{}, err
	}
	credential, err := decode(value, true)
	if err != nil {
		return Identity{}, err
	}
	return credential.Identity(), nil
}
