package auth

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

// The user scope key wins over the system scope key in activeMachineKey and in machinecredential.BoundOrigin, which
// cannot import this package. The two must agree on which machine credential is active.
func Test_ActiveMachineKey_AgreesWithBoundOrigin(t *testing.T) {
	system := `{"client_id":"system","private_key_pem":"pem","origin":"https://api.eu.snyk.io"}`
	for name, tc := range map[string]struct {
		userScope  string
		wantKey    string
		wantOrigin string
	}{
		"system scope only": {
			wantKey:    machinecredential.CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE,
			wantOrigin: "https://api.eu.snyk.io",
		},
		"user scope and system scope": {
			userScope: `{"client_id":"user","private_key_pem":"pem"}`,
			wantKey:   machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE,
		},
	} {
		t.Run(name, func(t *testing.T) {
			config := configuration.NewWithOpts()
			require.NoError(t, RegisterActiveCredential(config))
			config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, true)
			config.Set(machinecredential.CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE, system)
			config.Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, tc.userScope)

			assert.Equal(t, tc.wantKey, activeMachineKey(config))
			assert.Equal(t, tc.wantOrigin, machinecredential.BoundOrigin(config, CurrentCredential(config) == CredentialKindMachine))
		})
	}
}
