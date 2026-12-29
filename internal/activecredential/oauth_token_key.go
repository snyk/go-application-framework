// Package activecredential holds helpers that follow the active credential of a configuration.
package activecredential

import (
	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

// OAuthTokenKey returns the key that holds the OAuth token of the active credential: CONFIG_KEY_MACHINE_TOKEN for a
// machine, CONFIG_KEY_OAUTH_TOKEN for a user or when no credential is active.
func OAuthTokenKey(config configuration.Configuration) string {
	if auth.CurrentCredential(config) == auth.CredentialKindMachine {
		return auth.CONFIG_KEY_MACHINE_TOKEN
	}
	return auth.CONFIG_KEY_OAUTH_TOKEN
}
