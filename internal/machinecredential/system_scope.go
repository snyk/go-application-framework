package machinecredential

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/rs/zerolog"

	"github.com/snyk/go-application-framework/internal/machineenrollment"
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

// systemFileOf names the file a system scope credential of config comes from, for error messages.
func systemFileOf(config configuration.Configuration) string {
	baseDir, err := SystemBaseDir()
	if err != nil {
		return "the system scope file"
	}
	path, err := SystemFilePath(baseDir, profile.Name(config))
	if err != nil {
		return "the system scope file"
	}
	return path
}

// LoadSystemIdentity reads the system scope credential, or returns ErrNotEnrolled when there is none. Unlike a user
// scope credential it must name its origin. An error names the file and never repeats its content.
func LoadSystemIdentity(config configuration.Configuration) (Identity, error) {
	value := config.GetString(CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE)
	if value == "" {
		return Identity{}, ErrNotEnrolled
	}
	identity, err := decodeSystemIdentity(value)
	if err != nil {
		return Identity{}, fmt.Errorf("the system scope machine credential in %s cannot be used: %w", systemFileOf(config), err)
	}
	return identity, nil
}

func decodeSystemIdentity(value string) (Identity, error) {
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

// systemOrigin returns the canonical origin of the system scope credential, or "" when there is none or it cannot be
// read. It does not parse the key.
func systemOrigin(config configuration.Configuration) string {
	var stored storedCredential
	if json.Unmarshal([]byte(config.GetString(CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE)), &stored) != nil {
		return ""
	}
	origin, err := CanonicalOrigin(stored.Origin)
	if err != nil {
		return ""
	}
	return origin
}

// BoundOrigin returns the origin that requests must go to while the system scope machine credential is active, or ""
// while requests are not bound to an endpoint. machineActive tells whether a machine credential is the active one.
func BoundOrigin(config configuration.Configuration, machineActive bool) string {
	if !machineActive || config.GetString(CONFIG_KEY_MACHINE_IDENTITY_STORAGE) != "" {
		return ""
	}
	return systemOrigin(config)
}

var base64Run = regexp.MustCompile(`[A-Za-z0-9+/=]{16,}`)

// systemSecretTerms returns the key lines of the system scope value without decoding it as JSON, so that a
// half-written file is redacted too.
func systemSecretTerms(value string) []string {
	if !strings.Contains(value, "PRIVATE KEY") {
		return nil
	}
	var terms []string
	for _, line := range strings.Split(strings.ReplaceAll(value, `\n`, "\n"), "\n") {
		terms = append(terms, base64Run.FindAllString(line, -1)...)
	}
	return terms
}
