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

// routed installs a router on config, as the application does, and persists the machine credential, as Save does.
func routed(config configuration.Configuration) configuration.Configuration {
	config.SetStorage(machinecredential.NewRouter(config.GetStorage()))
	config.PersistInStorage(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
	return config
}

// systemWriter is a routed configuration without a user file that writes the machine credential in system scope.
func systemWriter(t *testing.T) configuration.Configuration {
	t.Helper()
	config := routed(configuration.NewWithOpts())
	config.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)
	config.Set(machinecredential.CONFIG_KEY_SCOPE, machinecredential.ScopeSystem)
	return config
}

func TestRouter_GivenAScopeThatIsNotASystemWrite_WhenSetAndUnsetWithError_ThenTheUserFileIsWritten(t *testing.T) {
	for name, configure := range map[string]func(configuration.Configuration){
		"system scope off": func(c configuration.Configuration) {
			c.Set(machinecredential.CONFIG_KEY_SCOPE, machinecredential.ScopeSystem)
		},
		"user scope": func(c configuration.Configuration) {
			c.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)
			c.Set(machinecredential.CONFIG_KEY_SCOPE, machinecredential.ScopeUser)
		},
	} {
		t.Run(name, func(t *testing.T) {
			open := fileBackedConfig(t)
			baseDir := filepath.Join(t.TempDir(), "snyk-system")
			useSystemEnrollDir(t, func() (string, error) { return baseDir, nil })
			config := routed(open())
			configure(config)

			require.NoError(t, config.SetWithError(t.Context(), machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, encodedCredential(t, "user-client")))

			assert.Equal(t, "user-client", machinecredential.StoredClientID(open().GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)))
			assert.NoDirExists(t, baseDir, "the system scope file is never written")

			require.NoError(t, config.UnsetWithError(t.Context(), machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE))

			assert.Empty(t, open().GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE))
			assert.NoDirExists(t, baseDir)
		})
	}
}

func TestRouter_GivenSystemScope_WhenSet_ThenNeitherFileIsWritten(t *testing.T) {
	open := fileBackedConfig(t)
	baseDir := filepath.Join(t.TempDir(), "snyk-system")
	useSystemEnrollDir(t, func() (string, error) { return baseDir, nil })
	config := routed(open())
	config.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)
	config.Set(machinecredential.CONFIG_KEY_SCOPE, machinecredential.ScopeSystem)

	config.Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, encodedCredential(t, "memory-client"))

	assert.Equal(t, "memory-client", machinecredential.StoredClientID(config.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)))
	assert.Empty(t, open().GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE))
	assert.NoDirExists(t, baseDir)
}

func TestRouter_GivenNoHomeDirectory_WhenTheStorageIsChecked_ThenTheReasonIsReported(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	t.Chdir(t.TempDir())
	config := routed(configuration.NewWithOpts(configuration.WithFiles("snyk")))

	require.ErrorIs(t, machinecredential.CheckStorage(t.Context(), config), configuration.ErrNoHomeDirectory)
	assert.ErrorIs(t, config.SetWithError(t.Context(), machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, encodedCredential(t, "client")), configuration.ErrNoStorage)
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
