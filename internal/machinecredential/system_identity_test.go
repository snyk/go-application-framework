package machinecredential_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

func systemValue(t *testing.T, fields map[string]string) string {
	t.Helper()
	value, err := json.Marshal(fields)
	require.NoError(t, err)
	return string(value)
}

func validKeyPEM(t *testing.T) string {
	t.Helper()
	pemBytes, err := machineenrollment.EncodeKeyPEM(newCredential(t).Key)
	require.NoError(t, err)
	return string(pemBytes)
}

func TestHasSystemCredential(t *testing.T) {
	config := configuration.NewWithOpts()
	assert.False(t, machinecredential.HasSystemCredential(config))

	config.Set(machinecredential.CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE, "not even JSON")
	assert.True(t, machinecredential.HasSystemCredential(config), "an unusable credential is still a credential")
}

func TestSystemOrigin(t *testing.T) {
	config := configuration.NewWithOpts()
	assert.Empty(t, machinecredential.SystemOrigin(config))

	config.Set(machinecredential.CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE, systemValue(t, map[string]string{
		"client_id": "machine-client", "private_key_pem": "not parsed", "origin": "HTTPS://API.EU.SNYK.IO:443/path",
	}))
	assert.Equal(t, "https://api.eu.snyk.io", machinecredential.SystemOrigin(config))

	for name, value := range map[string]string{
		"not JSON":   `{"origin":"https://api.snyk.io"`,
		"no origin":  systemValue(t, map[string]string{"client_id": "c"}),
		"bad origin": systemValue(t, map[string]string{"client_id": "c", "origin": "ftp://x"}),
	} {
		t.Run(name, func(t *testing.T) {
			config.Set(machinecredential.CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE, value)
			assert.Empty(t, machinecredential.SystemOrigin(config))
		})
	}
}

func TestLoadSystemIdentity(t *testing.T) {
	keyPEM := validKeyPEM(t)
	config := configuration.NewWithOpts()

	_, err := machinecredential.LoadSystemIdentity(config)
	assert.ErrorIs(t, err, machinecredential.ErrNotEnrolled)

	config.Set(machinecredential.CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE, systemValue(t, map[string]string{
		"client_id": "machine-client", "private_key_pem": keyPEM, "origin": "HTTPS://API.EU.SNYK.IO:443/path",
	}))
	identity, err := machinecredential.LoadSystemIdentity(config)
	require.NoError(t, err)
	assert.Equal(t, "machine-client", identity.ClientID)
	assert.Equal(t, "https://api.eu.snyk.io", identity.Origin)
	assert.NotNil(t, identity.Signer)
	assert.Equal(t, "https://api.eu.snyk.io", machinecredential.BoundOrigin(config, true))

	for name, value := range map[string]string{
		"not JSON":     `{"client_id":"machine-client","private_key_pem":"` + strings.ReplaceAll(keyPEM, "\n", `\n`),
		"no client id": systemValue(t, map[string]string{"private_key_pem": keyPEM, "origin": "https://api.snyk.io"}),
		"no key":       systemValue(t, map[string]string{"client_id": "c", "origin": "https://api.snyk.io"}),
		"no origin":    systemValue(t, map[string]string{"client_id": "c", "private_key_pem": keyPEM}),
		"bad origin":   systemValue(t, map[string]string{"client_id": "c", "private_key_pem": keyPEM, "origin": "ftp://x"}),
		"bad key":      systemValue(t, map[string]string{"client_id": "c", "private_key_pem": "secret-material", "origin": "https://api.snyk.io"}),
	} {
		t.Run(name, func(t *testing.T) {
			config.Set(machinecredential.CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE, value)
			_, err := machinecredential.LoadSystemIdentity(config)
			require.Error(t, err)
			assert.NotErrorIs(t, err, machinecredential.ErrNotEnrolled)
			assert.Contains(t, err.Error(), "snyk.json")
			assert.NotContains(t, err.Error(), "secret-material")
			for _, line := range strings.Split(keyPEM, "\n") {
				if len(line) > 16 && !strings.HasPrefix(line, "-----") {
					assert.NotContains(t, err.Error(), line)
				}
			}
		})
	}
}

func TestSecretTerms_CoverAnUndecodableSystemValue(t *testing.T) {
	keyPEM := validKeyPEM(t)
	config := configuration.NewWithOpts()
	config.Set(machinecredential.CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE, `{"client_id":"machine-client","private_key_pem":"`+strings.ReplaceAll(keyPEM, "\n", `\n`))

	terms := machinecredential.SecretTerms(config)

	for _, line := range strings.Split(keyPEM, "\n") {
		if len(line) >= 16 && !strings.HasPrefix(line, "-----") {
			assert.Contains(t, terms, line)
		}
	}
	assert.NotContains(t, terms, "machine-client")
}

func TestBoundOrigin(t *testing.T) {
	config := configuration.NewWithOpts()
	config.Set(machinecredential.CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE, systemValue(t, map[string]string{
		"client_id": "machine-client", "private_key_pem": validKeyPEM(t), "origin": "https://api.eu.snyk.io",
	}))

	assert.Equal(t, "https://api.eu.snyk.io", machinecredential.BoundOrigin(config, true))
	assert.Empty(t, machinecredential.BoundOrigin(config, false), "no machine credential is active")

	config.Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, "user scope credential")
	assert.Empty(t, machinecredential.BoundOrigin(config, true), "the user scope credential is the active one")
}
