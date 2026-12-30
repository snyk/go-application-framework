package machinecredential

import (
	"errors"
	"fmt"
	"sync"

	"github.com/rs/zerolog"

	"github.com/snyk/go-application-framework/internal/systemscope"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

const (
	// CONFIG_KEY_SCOPE selects where the machine credential is written: ScopeSystem, while SystemScopeEnabled is true,
	// for the system scope file of the profile, anything else for the configuration's storage.
	CONFIG_KEY_SCOPE = "scope"

	ScopeUser   = "user"
	ScopeSystem = "system"
)

// SystemScopeEnabled reports whether system-scope enrollment and system-scope credential reading
// are enabled on config via configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED (defaults to false).
// Callers that cache decisions derived from SystemScopeEnabled (such as active credential
// selection) should register a dependency on that key.
func SystemScopeEnabled(config configuration.Configuration) bool {
	if config == nil {
		return false
	}
	return config.GetBool(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED)
}

// IsSystemWrite reports whether a write of the machine credential on config goes to the system scope file. A scope
// that a host resolves from an environment variable must not reach the system file while the system scope is off.
func IsSystemWrite(config configuration.Configuration) bool {
	return config.GetString(CONFIG_KEY_SCOPE) == ScopeSystem && SystemScopeEnabled(config)
}

var errSystemScopeNotRouted = errors.New("the system scope needs the storage of the application")

// RegisterSystemCredential adds the default function of CONFIG_KEY_MACHINE_IDENTITY_STORAGE to config. A value from
// any source wins; without one, while SystemScopeEnabled is true and the storage of the configuration it is called on
// is a systemscope.Router, it returns the value in the system scope file. A value there that cannot be used, or has no
// origin, is returned with its error, so that its key can still be redacted. An unusable system base directory gives
// no value and is logged once.
func RegisterSystemCredential(config configuration.Configuration, logger *zerolog.Logger) {
	if logger == nil {
		nop := zerolog.Nop()
		logger = &nop
	}
	var reportUnusableBaseDir sync.Once
	config.AddDefaultValue(CONFIG_KEY_MACHINE_IDENTITY_STORAGE, func(c configuration.Configuration, existing any) (any, error) {
		if (existing != nil && existing != "" && !configuration.IsKeyDeleted(existing)) || !SystemScopeEnabled(c) {
			return existing, nil
		}
		router, routed := c.GetStorage().(*systemscope.Router)
		if !routed {
			return existing, nil
		}
		value, path, err := router.SystemValue(c)
		if errors.Is(err, systemscope.ErrUnusableBaseDir) {
			reportUnusableBaseDir.Do(func() { logger.Warn().Err(err).Msg("ignoring the system scope machine credential") })
			return existing, nil
		}
		if err != nil {
			return nil, err
		}
		if value == nil {
			return existing, nil
		}
		_, err = decodeSystemValue(value, path)
		return value, err
	})
	if err := config.AddKeyDependency(CONFIG_KEY_MACHINE_IDENTITY_STORAGE, configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED); err != nil {
		logger.Warn().Err(err).Msg("failed to add a dependency for the system scope machine credential")
	}
}

// decodeSystemValue decodes a value read from the system scope file at path. A system scope credential is bound to
// its origin, so it must have one.
func decodeSystemValue(value any, path string) (Credential, error) {
	encoded, _ := value.(string) //nolint:errcheck // a value that is not a string does not decode
	credential, err := decode(encoded, true)
	if err != nil {
		return Credential{}, fmt.Errorf("reading %s: %w", path, err)
	}
	return credential, nil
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
	if !IsSystemWrite(config) {
		return LoadIdentity(withoutSystemCredential(config))
	}
	router, routed := config.GetStorage().(*systemscope.Router)
	if !routed {
		return Identity{}, errSystemScopeNotRouted
	}
	value, path, err := router.SystemValue(config)
	if err != nil {
		return Identity{}, err
	}
	if value == nil {
		return Identity{}, ErrNotEnrolled
	}
	credential, err := decodeSystemValue(value, path)
	if err != nil {
		return Identity{}, err
	}
	return credential.Identity(), nil
}
