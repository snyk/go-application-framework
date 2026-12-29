package app

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/fakeapi"
	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configtest"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/workflow"
)

// userScopeCredential returns a user scope credential of a client registered at server, carrying origin.
func userScopeCredential(t *testing.T, server *fakeapi.Server, origin string) string {
	t.Helper()
	key, err := machineenrollment.GenerateKey()
	require.NoError(t, err)
	server.RegisterClient("user-client", &key.PublicKey)
	scratch := configuration.NewWithOpts()
	require.NoError(t, machinecredential.Publish(scratch, machinecredential.Credential{ClientID: "user-client", Key: key, Origin: origin}))
	return scratch.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
}

func startWith(t *testing.T, values map[string]any) workflow.Engine {
	t.Helper()
	configtest.IsolateEnvironmentForTest(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	config := configuration.NewWithOpts()
	config.Set(configuration.MACHINE_ID, "supplied-machine-id")
	for key, value := range values {
		config.Set(key, value)
	}
	engine := CreateAppEngineWithOptions(WithConfiguration(config))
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

// headerRecorder is a server that records the Authorization header of every request it receives.
type headerRecorder struct {
	*httptest.Server
	mu      sync.Mutex
	headers []string
}

func newHeaderRecorder(t *testing.T) *headerRecorder {
	t.Helper()
	r := &headerRecorder{}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.headers = append(r.headers, req.Header.Get("Authorization"))
		r.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *headerRecorder) received() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.headers...)
}

func Test_EndpointBinding_AUserScopeCredentialWithAnOriginSendsRequestsToItsOrigin(t *testing.T) {
	origin := fakeapi.NewServer(t)
	other := newHeaderRecorder(t)
	engine := startWith(t, map[string]any{
		machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: userScopeCredential(t, origin, origin.URL),
		configuration.API_URL: other.URL,
	})

	assert.Equal(t, origin.URL, engine.GetConfiguration().GetString(configuration.API_URL), "the API URL setting is ignored")
	res, err := get(t, engine, origin.URL+"/rest/whoami")
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode, "the origin accepts the machine token it minted")
	assert.Len(t, origin.BearerTokens(), 1)
	_, err = get(t, engine, other.URL+"/rest/whoami")
	require.NoError(t, err)
	assert.Equal(t, []string{""}, other.received(), "the configured endpoint receives no credential")
}

func Test_EndpointBinding_ASignedInUserGetsTheConfiguredAPIURLAndSendsTheUserToken(t *testing.T) {
	origin := fakeapi.NewServer(t)
	other := newHeaderRecorder(t)
	engine := startWith(t, map[string]any{
		machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: userScopeCredential(t, origin, origin.URL),
		configuration.AUTHENTICATION_TOKEN:                    "api-token",
		configuration.API_URL:                                 other.URL,
	})

	assert.Equal(t, other.URL, engine.GetConfiguration().GetString(configuration.API_URL))
	_, err := get(t, engine, other.URL+"/rest/whoami")
	require.NoError(t, err)
	assert.Equal(t, []string{"token api-token"}, other.received())
	assert.Zero(t, origin.TokenAttempts(), "no machine token is minted")
}

func Test_EndpointBinding_ALoginOverrideOfTheActiveCredentialIsNotBound(t *testing.T) {
	origin := fakeapi.NewServer(t)
	other := fakeapi.NewServer(t)
	engine := startWith(t, map[string]any{
		machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: userScopeCredential(t, origin, origin.URL),
		configuration.API_URL: other.URL,
	})
	config := engine.GetConfiguration()
	require.Equal(t, origin.URL, config.GetString(configuration.API_URL))

	config.AddDefaultValue(auth.CONFIG_KEY_ACTIVE_CREDENTIAL, func(configuration.Configuration, any) (any, error) {
		return string(auth.CredentialKindUser), nil
	})
	config.ClearCache()

	assert.Equal(t, other.URL, config.GetString(configuration.API_URL))
}

func Test_EndpointBinding_AUserScopeCredentialWithoutAnOriginIsNotBound(t *testing.T) {
	api := fakeapi.NewServer(t)
	engine := startWith(t, map[string]any{
		machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: userScopeCredential(t, api, ""),
		configuration.API_URL: api.URL,
	})

	assert.Equal(t, api.URL, engine.GetConfiguration().GetString(configuration.API_URL))
	res, err := get(t, engine, api.URL+"/rest/whoami")
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.Positive(t, api.TokenAttempts(), "the machine token is minted at the configured API URL")
}

func Test_EndpointBinding_AdditionalURLsAreIgnoredWhileBound(t *testing.T) {
	origin := fakeapi.NewServer(t)
	additional := newHeaderRecorder(t)
	engine := startWith(t, map[string]any{
		machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: userScopeCredential(t, origin, origin.URL),
		configuration.AUTHENTICATION_ADDITIONAL_URLS:          []string{additional.URL},
	})
	config := engine.GetConfiguration()

	assert.Empty(t, config.GetStringSlice(configuration.AUTHENTICATION_ADDITIONAL_URLS))
	_, err := get(t, engine, additional.URL+"/upload")
	require.NoError(t, err)
	assert.Equal(t, []string{""}, additional.received(), "the machine token is not sent to an additional URL")

	config.Set(configuration.AUTHENTICATION_TOKEN, "api-token")
	assert.Equal(t, []string{additional.URL}, config.GetStringSlice(configuration.AUTHENTICATION_ADDITIONAL_URLS), "a signed-in user keeps the additional URLs")
}
