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
	for _, key := range append([]string{machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, configuration.FF_OAUTH_AUTH_FLOW_ENABLED}, userTokenKeys...) {
		errs = append(errs, config.AddKeyDependency(CONFIG_KEY_ACTIVE_CREDENTIAL, key))
	}
	config.AddDefaultValue(CONFIG_KEY_ACTIVE_CREDENTIAL, func(c configuration.Configuration, _ any) (any, error) {
		return string(activeCredential(c)), nil
	})
	return errors.Join(errs...)
}

// activeCredential decides by presence only, so a broken or expired credential fails instead of handing over.
func activeCredential(config configuration.Configuration) CredentialKind {
	// the CLI turns the flag off for SNYK_TOKEN and SNYK_OAUTH_TOKEN, so an env token wins over the machine.
	// the machine wins a tie with a user token: its cached token is stored under CONFIG_KEY_OAUTH_TOKEN
	oauthEnabled := config.GetBool(configuration.FF_OAUTH_AUTH_FLOW_ENABLED)
	if oauthEnabled && config.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE) != "" {
		return CredentialKindMachine
	}
	for _, key := range userTokenKeys {
		// with the OAuth flow off the stored OAuth token is never sent
		if key == CONFIG_KEY_OAUTH_TOKEN && !oauthEnabled {
			continue
		}
		if config.GetString(key) != "" {
			return CredentialKindUser
		}
	}
	return CredentialKindNone
}

// UseUserCredential makes config authenticate with its user token, whatever else is stored. It applies to config
// and its clones only, because Clone copies default value functions into the clone's own map.
//
// CALLERS MUST CLEAR CONFIG_KEY_OAUTH_TOKEN FIRST: AN ENROLLED MACHINE CACHES ITS ACCESS TOKEN THERE, AND THE OAUTH
// AUTHENTICATOR WOULD SEND IT INSTEAD OF THE USER TOKEN.
// REMOVE THIS PRECONDITION WITH EE-4225, WHICH CACHES THE MACHINE TOKEN UNDER ITS OWN KEY.
func UseUserCredential(config configuration.Configuration) {
	config.AddDefaultValue(CONFIG_KEY_ACTIVE_CREDENTIAL, func(configuration.Configuration, any) (any, error) {
		return string(CredentialKindUser), nil
	})
	config.ClearCache()
}
