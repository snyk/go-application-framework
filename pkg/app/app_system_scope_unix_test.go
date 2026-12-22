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
	"github.com/snyk/go-application-framework/internal/machineenrollment"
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
	invoke.Set("scope", "system")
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

func Test_SystemScope_AnotherEndpointSettingIsIgnored(t *testing.T) {
	server, _ := newPrivateKeyLoginServer(t)
	other := fakeapi.NewServer(t)
	scope := newSystemScope(t)
	scope.enroll(t, server, "")
	pointElsewhere := func(c configuration.Configuration) {
		c.Set(configuration.API_URL, other.URL)
		c.Set(configuration.AUTHENTICATION_ADDITIONAL_URLS, []string{other.URL})
	}

	for _, run := range []string{"without a cached token", "with a cached token"} {
		engine := scope.start(t, pointElsewhere)

		assert.Equal(t, server.URL, engine.GetConfiguration().GetString(configuration.API_URL), run)
		res, err := get(t, engine, other.URL+"/rest/whoami")
		require.NoError(t, err, run)
		assert.Equal(t, http.StatusUnauthorized, res.StatusCode, run)
		res, err = get(t, engine, server.URL+"/rest/whoami")
		require.NoError(t, err, run)
		assert.Equal(t, http.StatusOK, res.StatusCode, run)
	}
	assert.Empty(t, other.CredentialHeaders(), "the other endpoint receives no credential")
	assert.Zero(t, other.TokenAttempts(), "no token is requested from the other endpoint")
	assert.Equal(t, 1, server.TokenAttempts(), "the second run reuses the cached token")
}

func Test_SystemScope_AnUnsetEndpointSettingDefaultsToTheOrigin(t *testing.T) {
	server, _ := newPrivateKeyLoginServer(t)
	scope := newSystemScope(t)
	scope.enroll(t, server, "")

	engine := scope.start(t, func(c configuration.Configuration) { c.Unset(configuration.API_URL) })

	assert.Equal(t, server.URL, engine.GetConfiguration().GetString(configuration.API_URL))
}

func Test_SystemScope_APrivateKeyLoginMintsAtTheConfiguredAPIURL(t *testing.T) {
	other, keyPEM := newPrivateKeyLoginServer(t)
	server := fakeapi.NewServer(t)
	scope := newSystemScope(t)
	scope.enroll(t, server, "")

	engine := scope.start(t, func(c configuration.Configuration) { c.Set(configuration.API_URL, other.URL) })

	require.NoError(t, loginWithPrivateKey(engine, keyPEM))
	assert.Equal(t, 1, other.TokenRequests, "the login mints its token at the configured API URL")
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
	defaultFile, workFile := "snyk.json", filepath.Join("snyk_profiles", "work.json")
	for enrolled, files := range map[string][2]string{"": {defaultFile, workFile}, "work": {workFile, defaultFile}} {
		t.Run("enrolled "+files[0], func(t *testing.T) {
			server, _ := newPrivateKeyLoginServer(t)
			scope := newSystemScope(t)
			scope.enroll(t, server, enrolled)
			assert.FileExists(t, filepath.Join(scope.baseDir, files[0]))
			assert.NoFileExists(t, filepath.Join(scope.baseDir, files[1]))

			engine := scope.start(t, func(c configuration.Configuration) { c.Set(profile.ConfigKey, "work") })
			registry, err := workflow.GetProfileRegistry(engine)
			require.NoError(t, err)
			work, err := registry.Profile("work")
			require.NoError(t, err)

			kind := map[bool]auth.CredentialKind{true: auth.CredentialKindMachine, false: auth.CredentialKindNone}
			assert.Equal(t, string(kind[enrolled == ""]), engine.GetConfiguration().GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL))
			assert.Equal(t, string(kind[enrolled == "work"]), work.Configuration().GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL))
		})
	}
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

func Test_SystemScope_APlantedCredentialIsAUserScopeCredentialAndIsNotBound(t *testing.T) {
	for name, tc := range map[string]struct {
		plant func(t *testing.T, scope systemScope, value string)
		set   bool
	}{
		"environment": {plant: func(t *testing.T, _ systemScope, value string) {
			t.Helper()
			t.Setenv(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, value)
		}},
		"user file": {plant: func(t *testing.T, scope systemScope, value string) {
			t.Helper()
			writer := scope.start(t, nil)
			require.NoError(t, writer.GetConfiguration().GetStorage().Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, value))
		}},
		"Set": {set: true},
	} {
		t.Run(name, func(t *testing.T) {
			server, _ := newPrivateKeyLoginServer(t)
			planted := fakeapi.NewServer(t)
			api := fakeapi.NewServer(t)
			scope := newSystemScope(t)
			scope.enroll(t, server, "")
			key, err := machineenrollment.GenerateKey()
			require.NoError(t, err)
			api.RegisterClient("planted-client", &key.PublicKey)
			planted.RegisterClient("planted-client", &key.PublicKey)
			scratch := configuration.NewWithOpts()
			require.NoError(t, machinecredential.Publish(scratch, machinecredential.Credential{ClientID: "planted-client", Key: key, Origin: planted.URL}))

			value := scratch.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
			var before func(configuration.Configuration)
			if tc.set {
				before = func(c configuration.Configuration) {
					c.Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, value)
				}
			} else {
				tc.plant(t, scope, value)
			}
			engine := scope.start(t, before)
			config := engine.GetConfiguration()

			assert.Equal(t, string(auth.CredentialKindMachine), config.GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL))
			assert.Empty(t, auth.ActiveBoundOrigin(config))
			assert.NotEqual(t, planted.URL, config.GetString(configuration.API_URL), "the API URL does not default to the planted origin")

			config.Set(configuration.API_URL, api.URL)
			res, err := get(t, engine, api.URL+"/rest/whoami")
			require.NoError(t, err)
			assert.Equal(t, http.StatusOK, res.StatusCode)
			assert.Positive(t, api.TokenAttempts(), "the planted client gets its token from the API URL")
			assert.Zero(t, planted.TokenAttempts(), "the planted origin is not used as the token endpoint")
			assert.Zero(t, server.TokenAttempts(), "the system scope client mints nothing")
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

	require.NoError(t, config.SetWithError(t.Context(), machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, "planted"))
	value, layer, err := configuration.GetWithLayer(config, machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
	require.NoError(t, err)
	assert.Equal(t, "planted", value)
	assert.Empty(t, layer, "the write lands in the user's file")
	require.NoError(t, config.UnsetWithError(t.Context(), machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE))
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, enrolled, content)
	_, layer, err = configuration.GetWithLayer(config, machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
	require.NoError(t, err)
	assert.Equal(t, machinecredential.SystemLayer, layer)
	assert.Equal(t, string(auth.CredentialKindMachine), config.GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL))
}

func Test_SystemScope_AUserScopeEnrolmentTargetsTheConfiguredAPIURL(t *testing.T) {
	server, _ := newPrivateKeyLoginServer(t)
	other := fakeapi.NewServer(t)
	scope := newSystemScope(t)
	scope.enroll(t, server, "")
	systemEnrolments := server.EnrollmentRequests()

	engine := scope.start(t, func(c configuration.Configuration) { c.Set(configuration.API_URL, other.URL) })
	invoke := engine.GetConfiguration().Clone()
	invoke.Set(machinecredential.CONFIG_KEY_DEVICE_TOKEN, other.IssueDeviceToken(other.RegisterMachine("SERIAL-user")))
	invoke.Set("scope", "user")
	_, err := engine.InvokeWithConfig(localworkflows.WORKFLOWID_MACHINE_ENROLL, invoke)

	require.NoError(t, err)
	assert.Equal(t, 1, other.EnrollmentRequests(), "the user scope enrolment goes to the configured API URL")
	assert.Equal(t, systemEnrolments, server.EnrollmentRequests(), "the bound origin receives no enrolment")
}

func Test_SystemScope_EachProfileReportsTheFleetKeyIDOfItsOwnCredential(t *testing.T) {
	server := fakeapi.NewServer(t)
	scope := newSystemScope(t)
	for file, fleetKeyID := range map[string]string{"snyk.json": "default-fleet-key", filepath.Join("snyk_profiles", "work.json"): "work-fleet-key"} {
		key, err := machineenrollment.GenerateKey()
		require.NoError(t, err)
		scratch := configuration.NewWithOpts()
		require.NoError(t, machinecredential.Publish(scratch, machinecredential.Credential{ClientID: "client-" + fleetKeyID, Key: key, Origin: server.URL, FleetKeyID: fleetKeyID}))
		doc, err := json.Marshal(map[string]string{machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: scratch.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)})
		require.NoError(t, err)
		path := filepath.Join(scope.baseDir, file)
		require.NoError(t, os.WriteFile(path, doc, 0o644))
		require.NoError(t, os.Chmod(path, 0o644))
	}

	engine := scope.start(t, func(c configuration.Configuration) { c.Set(profile.ConfigKey, "work") })
	registry, err := workflow.GetProfileRegistry(engine)
	require.NoError(t, err)
	work, err := registry.Profile("work")
	require.NoError(t, err)

	assert.Equal(t, "default-fleet-key", engine.GetConfiguration().GetString(auth.CONFIG_KEY_MACHINE_FLEET_KEY_ID))
	assert.Equal(t, "work-fleet-key", work.Configuration().GetString(auth.CONFIG_KEY_MACHINE_FLEET_KEY_ID))
}
