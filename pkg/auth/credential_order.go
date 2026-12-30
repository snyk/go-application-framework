package auth

import (
	"encoding/json"
	"errors"

	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"golang.org/x/oauth2"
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
		return string(activeCredential(c)), nil
	})
	return errors.Join(errs...)
}

// activeCredential decides by presence only, so a broken or expired credential fails instead of handing over.
func activeCredential(config configuration.Configuration) CredentialKind {
	// the CLI turns the flag off for SNYK_TOKEN and SNYK_OAUTH_TOKEN, so an env token wins over the machine.
	oauthEnabled := config.GetBool(configuration.FF_OAUTH_AUTH_FLOW_ENABLED)
	for _, key := range userTokenKeys {
		// with the OAuth flow off the stored OAuth token is never sent
		if key == CONFIG_KEY_OAUTH_TOKEN && !oauthEnabled {
			continue
		}
		value := config.GetString(key)
		if value == "" || key == CONFIG_KEY_OAUTH_TOKEN && isStoredMachineToken(config, value) {
			continue
		}
		return CredentialKindUser
	}
	// a credential that cannot be read still counts, so that requests fail instead of going out unauthenticated
	value, err := config.GetWithError(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
	if stored, isString := value.(string); oauthEnabled && (err != nil || (isString && stored != "")) {
		return CredentialKindMachine
	}
	return CredentialKindNone
}

// isStoredMachineToken reports whether oauthToken was issued to the stored machine client. An earlier release cached
// machine tokens under the OAuth token key, and such a token cannot be refreshed.
func isStoredMachineToken(config configuration.Configuration, oauthToken string) bool {
	clientID := machinecredential.StoredClientID(config.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE))
	if clientID == "" {
		return false
	}
	var token oauth2.Token
	if json.Unmarshal([]byte(oauthToken), &token) != nil {
		return false
	}
	payload, err := decodeTokenPayload(token.AccessToken)
	return err == nil && authorizedParty(payload) == clientID
}
