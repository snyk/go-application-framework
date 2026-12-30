package machinecredential

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/rs/zerolog"

	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/profile"
)

// RegisterSystemCredential adds the default function of CONFIG_KEY_MACHINE_IDENTITY_STORAGE to config. A value from
// any source wins; without one, and while SystemScopeEnabled is true, it reads the system scope file of the profile of
// the configuration it is called on, under baseDir. A missing file and an unusable baseDir give no value. An unreadable
// or untrusted file, or a credential in it that cannot be used, is an error.
func RegisterSystemCredential(config configuration.Configuration, baseDir string, logger *zerolog.Logger, opts ...SystemReaderOption) {
	reader := newSystemReader(logger, opts...)
	_, baseDirErr := SystemFilePath(baseDir, "")
	reportUnusableBaseDir := sync.OnceFunc(func() {
		reader.logger.Warn().Err(baseDirErr).Msg("ignoring the system scope machine credential")
	})
	config.AddDefaultValue(CONFIG_KEY_MACHINE_IDENTITY_STORAGE, func(c configuration.Configuration, existing any) (any, error) {
		if (existing != nil && existing != "" && !configuration.IsKeyDeleted(existing)) || !SystemScopeEnabled(c) {
			return existing, nil
		}
		if baseDirErr != nil {
			reportUnusableBaseDir()
			return existing, nil //nolint:nilerr // an unusable base directory leaves the key empty, as a missing file does
		}
		path, err := SystemFilePath(baseDir, profile.Name(c))
		if err != nil {
			return existing, err
		}
		value, err := readSystemCredential(reader, path, baseDir)
		if err != nil {
			return value, fmt.Errorf("the machine credential in %s cannot be used: %w", path, err)
		}
		if value == "" {
			return existing, nil
		}
		return value, nil
	})
	if err := config.AddKeyDependency(CONFIG_KEY_MACHINE_IDENTITY_STORAGE, configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED); err != nil {
		reader.logger.Warn().Err(err).Msg("failed to add a dependency for the system scope machine credential")
	}
}

// readSystemCredential returns the credential value of the system scope file at path, checked as a system scope
// credential must be. A value that cannot be used is returned with its error, so that its key can still be redacted.
func readSystemCredential(reader *systemReader, path, baseDir string) (string, error) {
	doc, err := reader.read(path, baseDir)
	if err != nil {
		return "", err
	}
	var value string
	switch raw := doc[CONFIG_KEY_MACHINE_IDENTITY_STORAGE].(type) {
	case nil:
		return "", nil
	case string:
		value = raw
	default:
		encoded, _ := json.Marshal(raw) //nolint:errcheck // a decoded JSON value always encodes
		value = string(encoded)
	}
	if _, err = decode(value, true); err != nil {
		return value, err
	}
	return value, nil
}

// BoundOrigin returns the canonical origin of the stored credential, whatever its scope, without parsing its key. It
// returns "" for none, for one without an origin, and for one whose origin cannot be read. A credential that cannot be
// used still binds to its origin.
func BoundOrigin(config configuration.Configuration) string {
	//nolint:errcheck // a value that cannot be used is still returned with its error
	raw, _ := config.GetWithError(CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
	value, isString := raw.(string)
	if !isString || value == "" {
		return ""
	}
	var stored storedCredential
	if json.Unmarshal([]byte(value), &stored) != nil {
		return ""
	}
	origin, err := CanonicalOrigin(stored.Origin)
	if err != nil {
		return ""
	}
	return origin
}

var base64Run = regexp.MustCompile(`[A-Za-z0-9+/=]{16,}`)

// keyLineTerms returns the key lines of a stored value without decoding it as JSON, so that a half-written value is
// redacted too.
func keyLineTerms(value string) []string {
	if !strings.Contains(value, "PRIVATE KEY") {
		return nil
	}
	var terms []string
	for _, line := range strings.Split(strings.ReplaceAll(value, `\n`, "\n"), "\n") {
		terms = append(terms, base64Run.FindAllString(line, -1)...)
	}
	return terms
}
