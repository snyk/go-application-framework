package machinecredential_test

import (
	"errors"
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

func TestCredentialWrite_GivenNoStorage_WhenSetWithError_ThenItReportsErrNoStorage(t *testing.T) {
	for name, storage := range map[string]configuration.Storage{"nil": nil, "empty": &configuration.EmptyStorage{}} {
		t.Run(name, func(t *testing.T) {
			config := configuration.NewWithOpts()
			config.SetStorage(storage)
			require.NoError(t, machinecredential.RegisterCredentialWrite(config))

			err := config.SetWithError(t.Context(), machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, encodedCredential(t, "client"))

			require.ErrorIs(t, err, configuration.ErrNoStorage)
			assert.Empty(t, config.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE))
		})
	}
}

func systemWriter(t *testing.T) configuration.Configuration {
	t.Helper()
	config := configuration.NewWithOpts()
	require.NoError(t, machinecredential.RegisterCredentialWrite(config))
	config.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)
	config.Set(machinecredential.CONFIG_KEY_SCOPE, machinecredential.ScopeSystem)
	return config
}

func TestCredentialWrite_GivenSystemScope_WhenTheValueIsNotAString_ThenNothingIsWritten(t *testing.T) {
	baseDir := filepath.Join(t.TempDir(), "snyk-system")
	useSystemEnrollDir(t, func() (string, error) { return baseDir, nil })
	config := systemWriter(t)

	err := config.SetWithError(t.Context(), machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, 42)

	require.ErrorContains(t, err, "not a string")
	assert.NoDirExists(t, baseDir)
}

func TestReplacedIdentity_GivenSystemScope_WhenTheBaseDirectoryIsUnusable_ThenItReportsAnError(t *testing.T) {
	for name, baseDir := range map[string]func() (string, error){
		"unknown":  func() (string, error) { return "", errors.New("no system directory") },
		"relative": func() (string, error) { return "relative/snyk", nil },
	} {
		t.Run(name, func(t *testing.T) {
			useSystemEnrollDir(t, baseDir)

			_, err := machinecredential.ReplacedIdentity(systemWriter(t))

			require.Error(t, err)
			assert.NotErrorIs(t, err, machinecredential.ErrNotEnrolled)
		})
	}
}
