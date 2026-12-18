package machinecredential

import (
	"sync"

	"github.com/rs/zerolog"

	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/profile"
)

// RegisterSystemCredential makes the system scope file of the configuration's profile under baseDir the only source
// of CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE. The value from the environment, flags, the user file or Set is always
// ignored. The file is read whenever the key is resolved, so how long a value is kept follows the configuration cache.
// While SystemScopeEnabled is false the key is empty and the file is never opened. An unusable baseDir leaves the key
// empty and is reported once. A nil logger discards the warnings.
func RegisterSystemCredential(config configuration.Configuration, baseDir string, logger *zerolog.Logger, opts ...SystemReaderOption) {
	reader := newSystemReader(logger, opts...)
	_, baseDirErr := SystemFilePath(baseDir, "")
	baseDirUsable := baseDirErr == nil
	reportBaseDir := sync.OnceFunc(func() {
		reader.logger.Warn().Err(baseDirErr).Msg("ignoring the system scope machine credential")
	})
	config.AddDefaultValue(CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE, func(c configuration.Configuration, _ any) (any, error) {
		if !SystemScopeEnabled(c) {
			return "", nil
		}
		if !baseDirUsable {
			reportBaseDir()
			return "", nil
		}
		path, err := SystemFilePath(baseDir, profile.Name(c))
		if err != nil {
			reader.logger.Warn().Err(err).Msg("ignoring the system scope machine credential")
			return "", nil
		}
		return reader.read(path, baseDir), nil
	})
	if err := config.AddKeyDependency(CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE, configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED); err != nil {
		reader.logger.Warn().Err(err).Msg("failed to add a dependency for the system scope machine credential")
	}
}
