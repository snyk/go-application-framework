package machinecredential_test

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/internal/machineenrollment"
)

// The JSON names are the stored format and the key file format. Both read them through StoredFields,
// so a rename here would break every stored credential and every key file.
func TestStoredFields_KeepTheStoredJSONNames(t *testing.T) {
	data, err := json.Marshal(machinecredential.StoredFields{ClientID: "client-1", PrivateKeyPEM: "pem"})
	require.NoError(t, err)

	assert.JSONEq(t, `{"client_id":"client-1","private_key_pem":"pem"}`, string(data))
}

func TestStoredFields_ParseKeyReadsTheEncodedKey(t *testing.T) {
	key, err := machineenrollment.GenerateKey()
	require.NoError(t, err)
	keyPEM, err := machineenrollment.EncodeKeyPEM(key)
	require.NoError(t, err)

	parsed, err := machinecredential.StoredFields{ClientID: "client-1", PrivateKeyPEM: string(keyPEM)}.ParseKey()

	require.NoError(t, err)
	assert.Equal(t, key.Public(), parsed.Public())
}

func TestStoredFields_ParseKeyRefusesANonPEMValue(t *testing.T) {
	_, err := machinecredential.StoredFields{ClientID: "client-1", PrivateKeyPEM: "not a key"}.ParseKey()

	assert.Error(t, err)
}
