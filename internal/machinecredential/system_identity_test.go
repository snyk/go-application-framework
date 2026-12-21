package machinecredential

import (
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

func encodeFields(t *testing.T, fields map[string]string) string {
	t.Helper()
	value, err := json.Marshal(fields)
	require.NoError(t, err)
	return string(value)
}

func validKeyPEM(t *testing.T) string {
	t.Helper()
	key, err := machineenrollment.GenerateKey()
	require.NoError(t, err)
	pemBytes, err := machineenrollment.EncodeKeyPEM(key)
	require.NoError(t, err)
	return string(pemBytes)
}

func systemConfigWith(t *testing.T, value string) configuration.Configuration {
	t.Helper()
	baseDir := t.TempDir()
	writeSystemFile(t, baseDir, "", value)
	var reads atomic.Int32
	return newSystemScopeConfig(t, baseDir, &reads)
}

func TestLoadIdentity_ACredentialFromTheSystemLayerIsSystemAndBound(t *testing.T) {
	config := systemConfigWith(t, encodeFields(t, map[string]string{
		"client_id": "machine-client", "private_key_pem": validKeyPEM(t), "origin": "HTTPS://API.EU.SNYK.IO:443/path",
	}))

	identity, err := LoadIdentity(config)

	require.NoError(t, err)
	assert.True(t, identity.System)
	assert.Equal(t, "machine-client", identity.ClientID)
	assert.Equal(t, "https://api.eu.snyk.io", identity.Origin)
	assert.NotNil(t, identity.Signer)
	assert.Equal(t, "https://api.eu.snyk.io", BoundOrigin(config))
}

func TestLoadIdentity_NoCredentialIsNotEnrolled(t *testing.T) {
	_, err := LoadIdentity(systemConfigWith(t, ""))

	assert.ErrorIs(t, err, ErrNotEnrolled)
}

func TestLoadIdentity_ABrokenSystemCredentialNamesTheFileWithoutItsContent(t *testing.T) {
	keyPEM := validKeyPEM(t)
	for name, value := range map[string]string{
		"not JSON":     `{"client_id":"machine-client","private_key_pem":"` + strings.ReplaceAll(keyPEM, "\n", `\n`),
		"no client id": encodeFields(t, map[string]string{"private_key_pem": keyPEM, "origin": "https://api.snyk.io"}),
		"no key":       encodeFields(t, map[string]string{"client_id": "c", "origin": "https://api.snyk.io"}),
		"no origin":    encodeFields(t, map[string]string{"client_id": "c", "private_key_pem": keyPEM}),
		"bad origin":   encodeFields(t, map[string]string{"client_id": "c", "private_key_pem": keyPEM, "origin": "ftp://x"}),
		"bad key":      encodeFields(t, map[string]string{"client_id": "c", "private_key_pem": "secret-material", "origin": "https://api.snyk.io"}),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := LoadIdentity(systemConfigWith(t, value))

			require.Error(t, err)
			assert.NotErrorIs(t, err, ErrNotEnrolled)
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

func TestBoundOrigin_ReadsOnlyTheOrigin(t *testing.T) {
	for name, tc := range map[string]struct{ value, want string }{
		"unparsed key": {value: encodeFields(t, map[string]string{"client_id": "c", "private_key_pem": "not parsed", "origin": "https://api.snyk.io"}), want: "https://api.snyk.io"},
		"not JSON":     {value: `{"origin":"https://api.snyk.io"`},
		"no origin":    {value: encodeFields(t, map[string]string{"client_id": "c"})},
		"bad origin":   {value: encodeFields(t, map[string]string{"client_id": "c", "origin": "ftp://x"})},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, BoundOrigin(systemConfigWith(t, tc.value)))
		})
	}
}

func TestSecretTerms_CoverAnUndecodableSystemValue(t *testing.T) {
	keyPEM := validKeyPEM(t)
	config := systemConfigWith(t, `{"client_id":"machine-client","private_key_pem":"`+strings.ReplaceAll(keyPEM, "\n", `\n`))

	terms := SecretTerms(config)

	for _, line := range strings.Split(keyPEM, "\n") {
		if len(line) >= 16 && !strings.HasPrefix(line, "-----") {
			assert.Contains(t, terms, line)
		}
	}
	assert.NotContains(t, terms, "machine-client")
}
