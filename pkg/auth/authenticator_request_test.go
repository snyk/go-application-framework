package auth

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

func newActiveCredentialConfig(t *testing.T) configuration.Configuration {
	t.Helper()
	config := configuration.NewWithOpts()
	require.NoError(t, RegisterActiveCredential(config))
	return config
}

func newRequestForHeaders(t *testing.T) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://localhost/some/path", http.NoBody)
	require.NoError(t, err)
	return req
}

func Test_CreateAuthenticator_ExpiredOAuthTokenWithRefreshToken_RefreshesThroughTokenEndpointAndPersists(t *testing.T) {
	var refreshCalls atomic.Int32
	var gotForm url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		refreshCalls.Add(1)
		assert.Equal(t, "/oauth2/token", r.URL.Path)
		assert.NoError(t, r.ParseForm())
		gotForm = r.Form

		w.Header().Set("Content-Type", "application/json;charset=UTF-8")
		assert.NoError(t, json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "refreshed-access-token",
			"token_type":    "bearer",
			"refresh_token": "rotated-refresh-token",
			"expires_in":    3600,
		}))
	}))
	t.Cleanup(srv.Close)

	expired, err := json.Marshal(&oauth2.Token{
		AccessToken:  "expired-access-token",
		TokenType:    "bearer",
		RefreshToken: "original-refresh-token",
		Expiry:       time.Now().Add(-time.Minute).UTC(),
	})
	require.NoError(t, err)

	config := newActiveCredentialConfig(t)
	config.Set(configuration.API_URL, srv.URL)
	config.Set(CONFIG_KEY_OAUTH_TOKEN, string(expired))
	config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, true)

	authenticator := CreateAuthenticator(config, srv.Client())
	req := newRequestForHeaders(t)
	require.NoError(t, authenticator.AddAuthenticationHeader(req))

	assert.Equal(t, int32(1), refreshCalls.Load())
	assert.Equal(t, "refresh_token", gotForm.Get("grant_type"))
	assert.Equal(t, "original-refresh-token", gotForm.Get("refresh_token"))
	assert.Equal(t, "Bearer refreshed-access-token", req.Header.Get("Authorization"))
	assert.Equal(t, "Bearer refreshed-access-token", req.Header.Get("Session-Token"))

	persisted, err := GetOAuthToken(config)
	require.NoError(t, err)
	require.NotNil(t, persisted)
	assert.Equal(t, "refreshed-access-token", persisted.AccessToken)
	assert.Equal(t, "rotated-refresh-token", persisted.RefreshToken)
	assert.True(t, persisted.Valid())
}

func storeMachineCredential(t *testing.T, config configuration.Configuration) *rsa.PrivateKey {
	t.Helper()
	key, err := machineenrollment.GenerateKey()
	require.NoError(t, err)
	require.NoError(t, machinecredential.Publish(config, machinecredential.Credential{ClientID: "client-1", Key: key}))
	return key
}

func Test_CreateAuthenticator_StoredMachineCredentialAndValidCachedToken_UsesCachedTokenWithoutCallingTokenEndpoint(t *testing.T) {
	var tokenCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { tokenCalls.Add(1) }))
	t.Cleanup(srv.Close)
	cachedAccessToken := "e30." + base64.RawURLEncoding.EncodeToString([]byte(`{"azp":"client-1"}`)) + "."
	cached, err := json.Marshal(&oauth2.Token{AccessToken: cachedAccessToken, TokenType: "bearer", Expiry: time.Now().Add(20 * time.Minute).UTC()})
	require.NoError(t, err)

	config := newActiveCredentialConfig(t)
	config.Set(configuration.API_URL, srv.URL)
	config.Set(CONFIG_KEY_MACHINE_TOKEN, string(cached))
	config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, true)
	storeMachineCredential(t, config)

	req := newRequestForHeaders(t)
	require.NoError(t, CreateAuthenticator(config, srv.Client()).AddAuthenticationHeader(req))

	assert.Equal(t, "Bearer "+cachedAccessToken, req.Header.Get("Authorization"))
	assert.Zero(t, tokenCalls.Load())
}

func Test_CreateAuthenticator_StoredMachineCredentialAndOAuthFlagOff_SendsTokenScheme(t *testing.T) {
	config := newActiveCredentialConfig(t)
	config.Set(configuration.AUTHENTICATION_TOKEN, "legacy-api-token")
	config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, false)
	storeMachineCredential(t, config)

	req := newRequestForHeaders(t)
	require.NoError(t, CreateAuthenticator(config, http.DefaultClient).AddAuthenticationHeader(req))

	assert.Equal(t, "token legacy-api-token", req.Header.Get("Authorization"))
}

func Test_CreateAuthenticator_CorruptStoredMachineCredential_IsAMachineAuthenticationError(t *testing.T) {
	config := newActiveCredentialConfig(t)
	config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, true)
	config.Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, "{not json")

	err := CreateAuthenticator(config, http.DefaultClient).AddAuthenticationHeader(newRequestForHeaders(t))

	var machineErr *machinecredential.AuthenticationError
	assert.ErrorAs(t, err, &machineErr)
}

func Test_CreateAuthenticator_UnregisteredConfigWithAnUnknownActiveCredential_SendsTheApiToken(t *testing.T) {
	config := configuration.NewWithOpts()
	config.Set(CONFIG_KEY_ACTIVE_CREDENTIAL, "foo")
	config.Set(configuration.AUTHENTICATION_TOKEN, "api-token")

	req := newRequestForHeaders(t)
	require.NoError(t, CreateAuthenticator(config, http.DefaultClient).AddAuthenticationHeader(req))

	assert.Equal(t, "token api-token", req.Header.Get("Authorization"))
}

func Test_StoredClientCredential_ReturnsTheClientIDAndTheKeyAsPEM(t *testing.T) {
	key, err := machineenrollment.GenerateKey()
	require.NoError(t, err)
	config := configuration.NewWithOpts()
	require.NoError(t, machinecredential.Publish(config, machinecredential.Credential{ClientID: "client-1", Key: key}))

	clientID, keyPEM, err := StoredClientCredential(config)

	require.NoError(t, err)
	assert.Equal(t, "client-1", clientID)
	parsed, err := machineenrollment.ParseKeyPEM([]byte(keyPEM))
	require.NoError(t, err)
	assert.True(t, key.Equal(parsed))
}

func Test_StoredClientCredential_NoneStored_ReturnsErrNoStoredClientCredential(t *testing.T) {
	_, _, err := StoredClientCredential(configuration.NewWithOpts())

	assert.ErrorIs(t, err, ErrNoStoredClientCredential)
}

func newSystemScopeConfigWithFile(t *testing.T, content string) configuration.Configuration {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the system scope file is read only on Unix")
	}
	root := t.TempDir()
	require.NoError(t, os.Chmod(root, 0o755))
	baseDir := filepath.Join(root, "snyk")
	path, err := machinecredential.SystemFilePath(baseDir, "")
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
	require.NoError(t, os.Chmod(path, 0o644))
	prevDir, prevTrust := machinecredential.SystemEnrollBaseDir, machinecredential.SystemEnrollTrust
	machinecredential.SystemEnrollBaseDir = func() (string, error) { return baseDir, nil }
	machinecredential.SystemEnrollTrust = []machinecredential.SystemReaderOption{
		machinecredential.WithTrustedOwner(uint32(os.Getuid())), //nolint:gosec // a uid fits in uint32
		machinecredential.WithTrustRoot(root),
	}
	t.Cleanup(func() {
		machinecredential.SystemEnrollBaseDir, machinecredential.SystemEnrollTrust = prevDir, prevTrust
	})
	config := configuration.NewWithOpts()
	machinecredential.RegisterSystemCredential(config, nil)
	config.SetStorage(machinecredential.NewRouter(config.GetStorage()))
	config.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)
	return config
}

func Test_StoredClientCredential_GivenASystemScopeFileThatIsNotJSON_WhenRead_ThenItReturnsAnErrorThatIsNotErrNoStoredClientCredential(t *testing.T) {
	config := newSystemScopeConfigWithFile(t, "secret-material")

	_, _, err := StoredClientCredential(config)

	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrNoStoredClientCredential)
	assert.NotContains(t, err.Error(), "secret-material")
}

func Test_StoredClientCredential_GivenAnEmptySystemScopeFile_WhenRead_ThenItReturnsErrNoStoredClientCredential(t *testing.T) {
	config := newSystemScopeConfigWithFile(t, "")

	_, _, err := StoredClientCredential(config)

	assert.ErrorIs(t, err, ErrNoStoredClientCredential)
}
