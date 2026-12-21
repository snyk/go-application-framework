package auth

import (
	"errors"

	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

// CONFIG_KEY_ACTIVE_CREDENTIAL returns the CredentialKind requests are authenticated with. On a configuration
// registered with RegisterActiveCredential it is always computed and outside values are ignored. On an
// unregistered configuration CreateAuthenticator honors an outside value that names a known CredentialKind,
// and computes the credential itself for any other value.
const CONFIG_KEY_ACTIVE_CREDENTIAL = "internal_active_credential"

// CredentialKind names the source of the credential requests are authenticated with.
type CredentialKind string

const (
	CredentialKindUser    CredentialKind = "user"
	CredentialKindMachine CredentialKind = "machine"
	CredentialKindNone    CredentialKind = "none"
)

var userTokenKeys = []string{configuration.AUTHENTICATION_BEARER_TOKEN, configuration.AUTHENTICATION_TOKEN, CONFIG_KEY_OAUTH_TOKEN}

// RegisterActiveCredential adds the default value function of CONFIG_KEY_ACTIVE_CREDENTIAL to config, so the
// key can be read and, with caching enabled, is cached until one of its inputs changes.
func RegisterActiveCredential(config configuration.Configuration) error {
	var errs []error
	for _, key := range append([]string{machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, configuration.FF_OAUTH_AUTH_FLOW_ENABLED}, userTokenKeys...) {
		errs = append(errs, config.AddKeyDependency(CONFIG_KEY_ACTIVE_CREDENTIAL, key))
	}
	config.AddDefaultValue(CONFIG_KEY_ACTIVE_CREDENTIAL, func(c configuration.Configuration, _ any) (any, error) {
		kind, _ := activeCredential(c)
		return string(kind), nil
	})
	return errors.Join(errs...)
}

// activeCredential decides by presence only, so a broken or expired credential fails instead of handing over. Kind and
// scope come from one read of the machine credential.
func activeCredential(config configuration.Configuration) (CredentialKind, CredentialScope) {
	// the CLI turns the flag off for SNYK_TOKEN and SNYK_OAUTH_TOKEN, so an env token wins over the machine.
	// the machine wins a tie with a user token. Login and enrolment replace each other, so both are stored only
	// during a login, after a cleanup that failed, or in a hand-edited file.
	oauthEnabled := config.GetBool(configuration.FF_OAUTH_AUTH_FLOW_ENABLED)
	value, machineLayer, err := configuration.GetWithLayer(config, machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
	stored, isString := value.(string)
	present := err == nil && isString && stored != ""
	if oauthEnabled && present && machineLayer != machinecredential.SystemLayer {
		return CredentialKindMachine, CredentialScopeUser
	}
	for _, key := range userTokenKeys {
		// with the OAuth flow off the stored OAuth token is never sent
		if key == CONFIG_KEY_OAUTH_TOKEN && !oauthEnabled {
			continue
		}
		if config.GetString(key) != "" {
			return CredentialKindUser, CredentialScopeUser
		}
	}
	// the system scope credential comes last, so a user can sign in with another account and a logout returns to it.
	// A system file that cannot be read still counts, so that requests fail instead of going out unauthenticated.
	if oauthEnabled && machineLayer == machinecredential.SystemLayer && (present || err != nil) {
		return CredentialKindMachine, CredentialScopeSystem
	}
	return CredentialKindNone, CredentialScopeUser
}

// CredentialScope names where the active credential is stored. Only a machine credential can come from the system
// scope.
type CredentialScope string

const (
	CredentialScopeUser   CredentialScope = "user"
	CredentialScopeSystem CredentialScope = "system"
)

// CurrentCredentialScope returns CredentialScopeSystem while the system scope machine credential is active, and
// CredentialScopeUser otherwise.
func CurrentCredentialScope(config configuration.Configuration) CredentialScope {
	// CurrentCredential honors a CredentialKind set over the computed one, such as during a login
	if CurrentCredential(config) != CredentialKindMachine {
		return CredentialScopeUser
	}
	if kind, scope := activeCredential(config); kind == CredentialKindMachine {
		return scope
	}
	return CredentialScopeUser
}

// ActiveOAuthTokenKey returns the key that holds the OAuth token of the active credential: CONFIG_KEY_MACHINE_TOKEN
// for a machine, CONFIG_KEY_OAUTH_TOKEN for a user or when no credential is active.
func ActiveOAuthTokenKey(config configuration.Configuration) string {
	if CurrentCredential(config) == CredentialKindMachine {
		return CONFIG_KEY_MACHINE_TOKEN
	}
	return CONFIG_KEY_OAUTH_TOKEN
}
