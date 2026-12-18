//go:build !windows

package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/fakeapi"
	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/profile"
	localworkflows "github.com/snyk/go-application-framework/pkg/local_workflows"
	"github.com/snyk/go-application-framework/pkg/workflow"
)

// systemScope is a system scope directory that the test user owns, standing in for one owned by root.
type systemScope struct {
	root    string
	baseDir string
}

func newSystemScope(t *testing.T) systemScope {
	t.Helper()
	root := t.TempDir()
	require.NoError(t, os.Chmod(root, 0o755))
	baseDir := filepath.Join(root, "snyk")
	require.NoError(t, os.MkdirAll(filepath.Join(baseDir, "snyk_profiles"), 0o755))
	return systemScope{root: root, baseDir: baseDir}
}

func (s systemScope) trust() []machinecredential.SystemReaderOption {
	return []machinecredential.SystemReaderOption{
		machinecredential.WithTrustedOwner(uint32(os.Getuid())), //nolint:gosec // a uid fits in uint32
		machinecredential.WithTrustRoot(s.root),
	}
}

// enroll runs machine.enroll --scope=system against server for profileName, as an administrator would.
func (s systemScope) enroll(t *testing.T, server *fakeapi.Server, profileName string) {
	t.Helper()
	prevBaseDir, prevTrust := machinecredential.SystemEnrollBaseDir, machinecredential.SystemEnrollTrust
	machinecredential.SystemEnrollBaseDir = func() (string, error) { return s.baseDir, nil }
	machinecredential.SystemEnrollTrust = s.trust()
	t.Cleanup(func() {
		machinecredential.SystemEnrollBaseDir, machinecredential.SystemEnrollTrust = prevBaseDir, prevTrust
	})

	config := configuration.NewWithOpts()
	config.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)
	engine := CreateAppEngineWithOptions(WithConfiguration(config))
	require.NoError(t, engine.Init())
	invoke := config.Clone()
	invoke.Set(configuration.API_URL, server.URL)
	invoke.Set(machinecredential.CONFIG_KEY_DEVICE_TOKEN, server.IssueDeviceToken(server.RegisterMachine("SERIAL-"+profileName)))
	invoke.Set("scope", string(auth.CredentialScopeSystem))
	if profileName != "" {
		invoke.Set(profile.ConfigKey, profileName)
	}
	_, err := engine.InvokeWithConfig(localworkflows.WORKFLOWID_MACHINE_ENROLL, invoke)
	require.NoError(t, err)
}

// start starts an engine over the user's file, as a command does.
func (s systemScope) start(t *testing.T, before func(configuration.Configuration)) workflow.Engine {
	t.Helper()
	t.Setenv("INTERNAL_MANAGED_MODE_SYSTEM_SCOPE_ENABLED", "true")
	config := configuration.NewWithOpts(configuration.WithFiles("snyk"), configuration.WithSupportedEnvVarPrefixes("internal_"))
	config.Set(configuration.MACHINE_ID, "supplied-machine-id")
	if before != nil {
		before(config)
	}
	engine := CreateAppEngineWithOptions(WithConfiguration(config))
	machinecredential.RegisterSystemCredential(engine.GetConfiguration(), s.baseDir, nil, s.trust()...)
	require.NoError(t, engine.Init())
	return engine
}

func get(t *testing.T, engine workflow.Engine, url string) (*http.Response, error) {
	t.Helper()
	res, err := engine.GetNetworkAccess().GetHttpClient().Get(url)
	if res != nil {
		t.Cleanup(func() { _ = res.Body.Close() })
	}
	return res, err
}

func Test_SystemScope_AnyUserAuthenticatesAsTheMachineAtTheOrigin(t *testing.T) {
	server, _ := newPrivateKeyLoginServer(t)
	server.SetTenantID("machine-tenant")
	scope := newSystemScope(t)
	scope.enroll(t, server, "")

	engine := scope.start(t, nil)
	config := engine.GetConfiguration()

	assert.Equal(t, server.URL, config.GetString(configuration.API_URL), "the API URL defaults to the origin")
	res, err := get(t, engine, server.URL+"/rest/whoami")
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.Equal(t, "machine-tenant", config.GetString(configuration.TENANT))
	assert.Positive(t, server.MachineSelfRequests(), "the tenant is looked up at the origin")
}

func Test_SystemScope_AnotherEndpointSettingSendsNothingThere(t *testing.T) {
	server, _ := newPrivateKeyLoginServer(t)
	other := fakeapi.NewServer(t)
	scope := newSystemScope(t)
	scope.enroll(t, server, "")

	engine := scope.start(t, func(c configuration.Configuration) {
		c.Set(configuration.API_URL, other.URL)
		c.Set(configuration.AUTHENTICATION_ADDITIONAL_URLS, []string{other.URL})
	})

	res, err := get(t, engine, other.URL+"/rest/whoami")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Authentication error")
	if res != nil {
		assert.Equal(t, http.StatusUnauthorized, res.StatusCode)
	}
	assert.Empty(t, other.CredentialHeaders(), "the other endpoint receives no credential")
	assert.Zero(t, other.TokenAttempts(), "no token is requested from the other endpoint")
	assert.Zero(t, server.TokenAttempts(), "no token is minted while the endpoint is wrong")
}

func Test_SystemScope_ALoginWinsAndALogoutGivesTheMachineBack(t *testing.T) {
	server, _ := newPrivateKeyLoginServer(t)
	scope := newSystemScope(t)
	scope.enroll(t, server, "")

	login := scope.start(t, nil)
	login.GetConfiguration().PersistInStorage(configuration.AUTHENTICATION_TOKEN)
	login.GetConfiguration().Set(configuration.AUTHENTICATION_TOKEN, "api-token")

	loggedIn := scope.start(t, nil)
	assert.Equal(t, string(auth.CredentialKindUser), loggedIn.GetConfiguration().GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL))
	loggedIn.GetConfiguration().Unset(configuration.AUTHENTICATION_TOKEN)

	loggedOut := scope.start(t, nil)
	assert.Equal(t, string(auth.CredentialKindMachine), loggedOut.GetConfiguration().GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL))
	res, err := get(t, loggedOut, server.URL+"/rest/whoami")
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
}

func Test_SystemScope_EachProfileReadsOnlyItsOwnFile(t *testing.T) {
	server, _ := newPrivateKeyLoginServer(t)
	scope := newSystemScope(t)
	scope.enroll(t, server, "work")

	engine := scope.start(t, func(c configuration.Configuration) { c.Set(profile.ConfigKey, "work") })

	assert.Equal(t, string(auth.CredentialKindNone), engine.GetConfiguration().GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL),
		"the default profile has no system scope credential")
	registry, err := workflow.GetProfileRegistry(engine)
	require.NoError(t, err)
	work, err := registry.Profile("work")
	require.NoError(t, err)
	assert.Equal(t, string(auth.CredentialKindMachine), work.Configuration().GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL))
}

func Test_SystemScope_TheFlagOffIgnoresAnEnrolledMachine(t *testing.T) {
	server, _ := newPrivateKeyLoginServer(t)
	scope := newSystemScope(t)
	scope.enroll(t, server, "")

	engine := scope.start(t, nil)
	engine.GetConfiguration().Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, false)

	assert.Equal(t, string(auth.CredentialKindNone), engine.GetConfiguration().GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL))
}

func Test_SystemScope_ABrokenFileLeavesRequestsWithoutAuthenticationWorking(t *testing.T) {
	scope := newSystemScope(t)
	require.NoError(t, os.WriteFile(filepath.Join(scope.baseDir, "snyk.json"), []byte(`{"half":`), 0o644))
	var authHeaders []string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeaders = append(authHeaders, r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(other.Close)

	engine := scope.start(t, nil)

	assert.Equal(t, string(auth.CredentialKindMachine), engine.GetConfiguration().GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL))
	res, err := get(t, engine, other.URL+"/download")
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.Equal(t, []string{""}, authHeaders, "no credential goes to a host that needs none")
}

func Test_SystemScope_ANamedProfileNeverReadsTheDefaultFile(t *testing.T) {
	server, _ := newPrivateKeyLoginServer(t)
	scope := newSystemScope(t)
	scope.enroll(t, server, "")

	engine := scope.start(t, func(c configuration.Configuration) { c.Set(profile.ConfigKey, "work") })

	assert.Equal(t, string(auth.CredentialKindMachine), engine.GetConfiguration().GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL))
	registry, err := workflow.GetProfileRegistry(engine)
	require.NoError(t, err)
	work, err := registry.Profile("work")
	require.NoError(t, err)
	assert.Empty(t, work.Configuration().GetString(machinecredential.CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE))
	assert.Equal(t, string(auth.CredentialKindNone), work.Configuration().GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL))
}

func Test_SystemScope_EnrolmentWithAProfileWritesItsOwnFile(t *testing.T) {
	server, _ := newPrivateKeyLoginServer(t)
	scope := newSystemScope(t)

	scope.enroll(t, server, "work")

	assert.FileExists(t, filepath.Join(scope.baseDir, "snyk_profiles", "work.json"))
	assert.NoFileExists(t, filepath.Join(scope.baseDir, "snyk.json"))
}

// enrolledValue returns the stored system scope value of an enrolment and removes the file, so that nothing but the
// source under test can supply it.
func (s systemScope) enrolledValue(t *testing.T, server *fakeapi.Server) string {
	t.Helper()
	s.enroll(t, server, "")
	path := filepath.Join(s.baseDir, "snyk.json")
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	var doc map[string]string
	require.NoError(t, json.Unmarshal(content, &doc))
	require.NoError(t, os.Remove(path))
	value := doc[machinecredential.CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE]
	require.NotEmpty(t, value)
	return value
}

func Test_SystemScope_NoOtherSourceSuppliesTheSystemCredential(t *testing.T) {
	const key = machinecredential.CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE
	for _, tc := range []struct {
		name   string
		plant  func(t *testing.T, value string)
		before func(t *testing.T, value string) func(configuration.Configuration)
		after  func(engine workflow.Engine, value string)
	}{
		{name: "env_var", plant: func(t *testing.T, value string) { t.Helper(); t.Setenv(key, value) }},
		{name: "user_file", before: func(t *testing.T, value string) func(configuration.Configuration) {
			t.Helper()
			return func(c configuration.Configuration) {
				c.PersistInStorage(key)
				c.Set(key, value)
				require.Equal(t, value, c.GetString(key), "the value is planted before the engine registers its storage")
			}
		}},
		{name: "set", after: func(engine workflow.Engine, value string) { engine.GetConfiguration().Set(key, value) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, _ := newPrivateKeyLoginServer(t)
			scope := newSystemScope(t)
			value := scope.enrolledValue(t, server)
			if tc.plant != nil {
				tc.plant(t, value)
			}
			var before func(configuration.Configuration)
			if tc.before != nil {
				before = tc.before(t, value)
			}

			engine := scope.start(t, before)
			if tc.after != nil {
				tc.after(engine, value)
			}

			assert.Empty(t, engine.GetConfiguration().GetString(key))
			assert.Equal(t, string(auth.CredentialKindNone), engine.GetConfiguration().GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL))
		})
	}
}

func Test_SystemScope_TheEngineCannotWriteTheSystemCredential(t *testing.T) {
	server, _ := newPrivateKeyLoginServer(t)
	scope := newSystemScope(t)
	scope.enroll(t, server, "")
	path := filepath.Join(scope.baseDir, "snyk.json")
	enrolled, err := os.ReadFile(path)
	require.NoError(t, err)

	engine := scope.start(t, nil)
	config := engine.GetConfiguration()

	require.Error(t, config.SetWithError(t.Context(), machinecredential.CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE, "planted"))
	require.Error(t, config.UnsetWithError(t.Context(), machinecredential.CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE))
	config.Unset(machinecredential.CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE)
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, enrolled, content)
	assert.Equal(t, string(auth.CredentialKindMachine), config.GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL))
}
