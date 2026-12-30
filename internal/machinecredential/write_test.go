package machinecredential_test

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

// useSystemEnrollDir makes system scope writes and replacement reads use baseDir.
func useSystemEnrollDir(t *testing.T, baseDir func() (string, error), trust ...machinecredential.SystemReaderOption) {
	t.Helper()
	prevDir, prevTrust := machinecredential.SystemEnrollBaseDir, machinecredential.SystemEnrollTrust
	machinecredential.SystemEnrollBaseDir, machinecredential.SystemEnrollTrust = baseDir, trust
	t.Cleanup(func() {
		machinecredential.SystemEnrollBaseDir, machinecredential.SystemEnrollTrust = prevDir, prevTrust
	})
}

func encodedCredential(t *testing.T, clientID string) string {
	t.Helper()
	credential := newCredential(t)
	credential.ClientID = clientID
	credential.Origin = "https://api.snyk.io"
	scratch := configuration.NewWithOpts()
	require.NoError(t, machinecredential.Publish(scratch, credential))
	return scratch.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
}

func TestCredentialWrite_GivenSystemScopeOff_WhenTheScopeSaysSystem_ThenTheUserStorageIsWritten(t *testing.T) {
	open := fileBackedConfig(t)
	baseDir := filepath.Join(t.TempDir(), "snyk-system")
	useSystemEnrollDir(t, func() (string, error) { return baseDir, nil })
	config := open()
	require.NoError(t, machinecredential.RegisterCredentialWrite(config))
	config.Set(machinecredential.CONFIG_KEY_SCOPE, machinecredential.ScopeSystem)

	require.NoError(t, config.SetWithError(t.Context(), machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, encodedCredential(t, "user-client")))

	assert.Equal(t, "user-client", machinecredential.StoredClientID(open().GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)))
	assert.NoDirExists(t, baseDir, "the system scope file is never written while the system scope is off")

	require.NoError(t, config.UnsetWithError(t.Context(), machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE))

	assert.Empty(t, open().GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE))
	assert.NoDirExists(t, baseDir)
}
