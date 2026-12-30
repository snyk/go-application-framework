//go:build !windows

package app

import (
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/fakeapi"
	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/profile"
	localworkflows "github.com/snyk/go-application-framework/pkg/local_workflows"
	"github.com/snyk/go-application-framework/pkg/workflow"
)

func machineCredentialValue(t *testing.T, clientID string) string {
	t.Helper()
	key, err := machineenrollment.GenerateKey()
	require.NoError(t, err)
	scratch := configuration.NewWithOpts()
	require.NoError(t, machinecredential.Publish(scratch, machinecredential.Credential{ClientID: clientID, Key: key, Origin: "https://api.example.com"}))
	return scratch.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
}

func userFileConfig() configuration.Configuration {
	return configuration.NewWithOpts(configuration.WithFiles("snyk"))
}

func currentGroupName(t *testing.T) string {
	t.Helper()
	u, err := user.Current()
	require.NoError(t, err)
	g, err := user.LookupGroupId(u.Gid)
	require.NoError(t, err)
	return g.Name
}

func Test_MachineCredentialWrite_GivenSystemScope_WhenSetAndUnsetWithError_ThenOnlyTheProfileSystemFileChanges(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	scope := newSystemScope(t)
	scope.writable(t)
	config := userFileConfig()
	engine := CreateAppEngineWithOptions(WithConfiguration(config))
	require.NoError(t, engine.Init())
	writer := config.Clone()
	writer.PersistInStorage(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
	profile.SetMarker(writer, "work")
	writer.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)
	writer.Set(machinecredential.CONFIG_KEY_SCOPE, machinecredential.ScopeSystem)
	writer.Set(machinecredential.CONFIG_KEY_GROUP, currentGroupName(t))
	value := machineCredentialValue(t, "system-client")

	require.NoError(t, writer.SetWithError(t.Context(), machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, value))

	path := filepath.Join(scope.baseDir, "snyk_profiles", "work.json")
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, fs.FileMode(0o640), info.Mode().Perm())
	assert.Equal(t, "system-client", machinecredential.StoredClientID(configuration.NewWithOpts(configuration.WithPinnedFile(path)).GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)))
	assert.NoFileExists(t, filepath.Join(scope.baseDir, "snyk.json"), "another profile's system file is not written")
	assert.Empty(t, userFileConfig().GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE), "the user file is not written")

	require.NoError(t, writer.UnsetWithError(t.Context(), machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE))

	assert.Empty(t, configuration.NewWithOpts(configuration.WithPinnedFile(path)).GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE))
}

func Test_MachineCredentialWrite_GivenNoScope_WhenSetWithError_ThenTheUserFileIsWritten(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	scope := newSystemScope(t)
	scope.writable(t)
	config := userFileConfig()
	engine := CreateAppEngineWithOptions(WithConfiguration(config))
	require.NoError(t, engine.Init())
	value := machineCredentialValue(t, "user-client")

	writer := config.Clone()
	writer.PersistInStorage(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)

	require.NoError(t, writer.SetWithError(t.Context(), machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, value))

	assert.Equal(t, "user-client", machinecredential.StoredClientID(userFileConfig().GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)))
	assert.NoFileExists(t, filepath.Join(scope.baseDir, "snyk.json"))
}

func Test_Enrolment_GivenAHostInvokingWithANamedProfileConfiguration_WhenEnrolled_ThenTheProfileConfigurationSeesTheCredential(t *testing.T) {
	for _, scopeName := range []string{machinecredential.ScopeUser, machinecredential.ScopeSystem} {
		t.Run(scopeName, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			server := fakeapi.NewServer(t)
			scope := newSystemScope(t)
			scope.writable(t)
			t.Setenv(strings.ToUpper(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED), "true")
			config := configuration.NewWithOpts(configuration.WithFiles("snyk"), configuration.WithSupportedEnvVarPrefixes("internal_"), configuration.WithCachingEnabled(time.Hour))
			engine := CreateAppEngineWithOptions(WithConfiguration(config))
			machinecredential.RegisterSystemCredential(engine.GetConfiguration(), scope.baseDir, nil, scope.trust()...)
			require.NoError(t, engine.Init())
			registry, err := workflow.GetProfileRegistry(engine)
			require.NoError(t, err)
			work, err := registry.Profile("work")
			require.NoError(t, err)
			kept := work.Configuration()
			require.Equal(t, string(auth.CredentialKindNone), kept.GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL))

			invoke := kept.Clone()
			invoke.Set(configuration.API_URL, server.URL)
			invoke.Set(machinecredential.CONFIG_KEY_DEVICE_TOKEN, server.IssueDeviceToken(server.RegisterMachine("SERIAL-work")))
			invoke.Set(machinecredential.CONFIG_KEY_SCOPE, scopeName)
			_, err = engine.InvokeWithConfig(localworkflows.WORKFLOWID_MACHINE_ENROLL, invoke)
			require.NoError(t, err)

			assert.Equal(t, string(auth.CredentialKindMachine), kept.GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL))
			assert.NotEmpty(t, machinecredential.StoredClientID(kept.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)))
			assert.Equal(t, string(auth.CredentialKindNone), engine.GetConfiguration().GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL), "the default profile is not enrolled")
		})
	}
}

func Test_Enrolment_GivenAHostNamingTheProfileOnAnEngineClone_WhenEnrolledInSystemScope_ThenTheProfileConfigurationSeesTheCredential(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	server := fakeapi.NewServer(t)
	scope := newSystemScope(t)
	scope.writable(t)
	t.Setenv(strings.ToUpper(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED), "true")
	config := configuration.NewWithOpts(configuration.WithFiles("snyk"), configuration.WithSupportedEnvVarPrefixes("internal_"), configuration.WithCachingEnabled(time.Hour))
	engine := CreateAppEngineWithOptions(WithConfiguration(config))
	machinecredential.RegisterSystemCredential(engine.GetConfiguration(), scope.baseDir, nil, scope.trust()...)
	require.NoError(t, engine.Init())
	registry, err := workflow.GetProfileRegistry(engine)
	require.NoError(t, err)
	work, err := registry.Profile("work")
	require.NoError(t, err)
	profileConfig := work.Configuration()
	require.Equal(t, string(auth.CredentialKindNone), profileConfig.GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL))

	invoke := engine.GetConfiguration().Clone()
	invoke.Set(profile.ConfigKey, "work")
	invoke.Set(configuration.API_URL, server.URL)
	invoke.Set(machinecredential.CONFIG_KEY_DEVICE_TOKEN, server.IssueDeviceToken(server.RegisterMachine("SERIAL-work")))
	invoke.Set(machinecredential.CONFIG_KEY_SCOPE, machinecredential.ScopeSystem)
	_, err = engine.InvokeWithConfig(localworkflows.WORKFLOWID_MACHINE_ENROLL, invoke)
	require.NoError(t, err)

	assert.FileExists(t, filepath.Join(scope.baseDir, "snyk_profiles", "work.json"))
	assert.Equal(t, string(auth.CredentialKindMachine), profileConfig.GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL))
}
