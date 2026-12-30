package machinecredential

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"sync"

	"github.com/rs/zerolog"

	"github.com/snyk/go-application-framework/internal/api"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

// RegisterSystemCredential adds the default function of CONFIG_KEY_MACHINE_IDENTITY_STORAGE to config. A value from
// any source wins; without one, while SystemScopeEnabled is true and the storage of the configuration it is called on
// is a Router, it returns Router.SystemValue. An unusable system base directory gives no value and is logged once.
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
		router, routed := c.GetStorage().(*Router)
		if !routed {
			return existing, nil
		}
		value, err := router.SystemValue(c)
		if errors.Is(err, errUnusableBaseDir) {
			reportUnusableBaseDir.Do(func() { logger.Warn().Err(err).Msg("ignoring the system scope machine credential") })
			return existing, nil
		}
		if err != nil {
			return value, err
		}
		if value == nil {
			return existing, nil
		}
		return value, nil
	})
	if err := config.AddKeyDependency(CONFIG_KEY_MACHINE_IDENTITY_STORAGE, configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED); err != nil {
		logger.Warn().Err(err).Msg("failed to add a dependency for the system scope machine credential")
	}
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
	origin, err := api.GetCanonicalApiOrigin(stored.Origin)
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
