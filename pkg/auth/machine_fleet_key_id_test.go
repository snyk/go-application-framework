package auth_test

import (
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/fakeapi"
	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

func withMachineFleetKeyID(t *testing.T, config configuration.Configuration) configuration.Configuration {
	t.Helper()
	require.NoError(t, auth.RegisterMachineFleetKeyID(config))
	return config
}

func fleetKeyCredentialValue(t *testing.T, clientID, origin, fleetKeyID string) string {
	t.Helper()
	key, err := machineenrollment.GenerateKey()
	require.NoError(t, err)
	scratch := configuration.NewWithOpts()
	require.NoError(t, machinecredential.Publish(scratch, machinecredential.Credential{ClientID: clientID, Key: key, Origin: origin, FleetKeyID: fleetKeyID}))
	return scratch.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
}

func Test_MachineFleetKeyID_FollowsAChangeOfTheStoredCredentialWithCachingOn(t *testing.T) {
	config := withMachineFleetKeyID(t, configuration.NewWithOpts(configuration.WithCachingEnabled(time.Hour)))
	require.Empty(t, config.GetString(auth.CONFIG_KEY_MACHINE_FLEET_KEY_ID))

	config.Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, fleetKeyCredentialValue(t, "client-1", "", "fleet-key-1"))
	assert.Equal(t, "fleet-key-1", config.GetString(auth.CONFIG_KEY_MACHINE_FLEET_KEY_ID))

	config.Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, fleetKeyCredentialValue(t, "client-2", "", "fleet-key-2"))
	assert.Equal(t, "fleet-key-2", config.GetString(auth.CONFIG_KEY_MACHINE_FLEET_KEY_ID))

	config.Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, fleetKeyCredentialValue(t, "client-3", "", ""))
	assert.Empty(t, config.GetString(auth.CONFIG_KEY_MACHINE_FLEET_KEY_ID))
}

func Test_MachineFleetKeyID_IgnoresAValueSetFromOutside(t *testing.T) {
	config := withMachineFleetKeyID(t, configuration.NewWithOpts())
	config.Set(auth.CONFIG_KEY_MACHINE_FLEET_KEY_ID, "forged")
	require.Empty(t, config.GetString(auth.CONFIG_KEY_MACHINE_FLEET_KEY_ID), "no credential is stored")

	config.Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, fleetKeyCredentialValue(t, "client-1", "", "fleet-key-1"))

	assert.Equal(t, "fleet-key-1", config.GetString(auth.CONFIG_KEY_MACHINE_FLEET_KEY_ID))
}

func Test_MachineFleetKeyID_ACredentialStoredWithoutTheFieldHasNoneAndStillAuthenticates(t *testing.T) {
	server := fakeapi.NewServer(t)
	key, err := machineenrollment.GenerateKey()
	require.NoError(t, err)
	server.RegisterClient("client-1", &key.PublicKey)
	keyPEM, err := machineenrollment.EncodeKeyPEM(key)
	require.NoError(t, err)
	legacy, err := json.Marshal(map[string]string{"client_id": "client-1", "private_key_pem": string(keyPEM)})
	require.NoError(t, err)
	config := withMachineFleetKeyID(t, withActiveCredential(t, configuration.NewWithOpts()))
	config.Set(configuration.API_URL, server.URL)
	config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, true)
	config.Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, string(legacy))

	assert.Empty(t, config.GetString(auth.CONFIG_KEY_MACHINE_FLEET_KEY_ID))
	req, err := http.NewRequest(http.MethodGet, server.URL+"/rest/whoami", http.NoBody)
	require.NoError(t, err)
	sendsMachineToken(t, server, req, auth.CreateAuthenticator(config, server.Client()).AddAuthenticationHeader(req))
}

func Test_MachineFleetKeyID_ACredentialWithADamagedKeyStillHasItsFleetKeyID(t *testing.T) {
	damaged, err := json.Marshal(map[string]string{"client_id": "client-1", "private_key_pem": "not a key", "fleet_key_id": "fleet-key-1"})
	require.NoError(t, err)
	config := withMachineFleetKeyID(t, configuration.NewWithOpts())
	config.Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, string(damaged))

	assert.Equal(t, "fleet-key-1", config.GetString(auth.CONFIG_KEY_MACHINE_FLEET_KEY_ID))
}

func Test_MachineFleetKeyID_IsTheFleetKeyIDOfTheCredentialAuthenticationUses(t *testing.T) {
	cases := []struct {
		name        string
		userScope   bool
		wantFleetID string
	}{
		{name: "system scope only", wantFleetID: "system-fleet-key"},
		{name: "user scope over system scope", userScope: true, wantFleetID: "user-fleet-key"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := fakeapi.NewServer(t)
			config := withMachineFleetKeyID(t, withActiveCredential(t, configuration.NewWithOpts()))
			config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, true)
			attachSystemFile(t, config, &systemFile{content: systemDocument(t, fleetKeyCredentialValue(t, "system-client", server.URL, "system-fleet-key"))})
			if tc.userScope {
				config.Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, fleetKeyCredentialValue(t, "user-client", "", "user-fleet-key"))
			}

			identity, err := machinecredential.LoadIdentity(config)
			require.NoError(t, err)
			require.Equal(t, !tc.userScope, identity.System)
			assert.Equal(t, tc.wantFleetID, config.GetString(auth.CONFIG_KEY_MACHINE_FLEET_KEY_ID))
		})
	}
}

func Test_MachineFleetKeyID_IsEmptyOnAConfigurationWithoutTheKey(t *testing.T) {
	config := configuration.NewWithOpts()
	config.Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, fleetKeyCredentialValue(t, "client-1", "", "fleet-key-1"))

	assert.Empty(t, config.GetString(auth.CONFIG_KEY_MACHINE_FLEET_KEY_ID))
}

func Test_MachineFleetKeyID_GivenASystemScopeFileThatCannotBeRead_WhenItIsRepaired_ThenTheNextReadHasTheFleetKeyIDWithCachingOn(t *testing.T) {
	server := fakeapi.NewServer(t)
	config := withMachineFleetKeyID(t, configuration.NewWithOpts(configuration.WithCachingEnabled(time.Hour)))
	path := attachSystemFile(t, config, &systemFile{content: `{"half":`})
	require.Empty(t, config.GetString(auth.CONFIG_KEY_MACHINE_FLEET_KEY_ID))

	require.NoError(t, os.WriteFile(path, []byte(systemDocument(t, fleetKeyCredentialValue(t, "system-client", server.URL, "system-fleet-key"))), 0o644))

	assert.Equal(t, "system-fleet-key", config.GetString(auth.CONFIG_KEY_MACHINE_FLEET_KEY_ID))
}
