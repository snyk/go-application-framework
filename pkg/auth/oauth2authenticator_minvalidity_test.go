package auth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/snyk/go-application-framework/pkg/configuration"
)

type tokenServer struct {
	*httptest.Server
	calls    atomic.Int32
	mu       sync.Mutex
	lastForm url.Values
}

func newTokenServer(t *testing.T) *tokenServer {
	t.Helper()
	ts := &tokenServer{}
	ts.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ts.calls.Add(1)
		assert.NoError(t, r.ParseForm())
		ts.mu.Lock()
		ts.lastForm = r.Form
		ts.mu.Unlock()
		data, err := json.Marshal(&oauth2.Token{
			AccessToken: "fresh",
			TokenType:   "bearer",
			Expiry:      time.Now().Add(time.Hour).UTC(),
		})
		assert.NoError(t, err)
		w.Header().Set("Content-Type", "application/json;charset=UTF-8")
		_, err = w.Write(data)
		assert.NoError(t, err)
	}))
	t.Cleanup(ts.Close)
	return ts
}

func (ts *tokenServer) form() url.Values {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return ts.lastForm
}

func newFileBackedRefreshTokenAuthenticator(t *testing.T, apiURL string, token *oauth2.Token) (*oAuth2Authenticator, configuration.Configuration, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "snyk.json")
	config := configuration.NewWithOpts()
	config.SetStorage(configuration.NewJsonStorage(path, configuration.WithConfiguration(config)))
	config.Set(configuration.API_URL, apiURL)

	authenticator, ok := NewOAuth2AuthenticatorWithOpts(config, WithHttpClient(http.DefaultClient)).(*oAuth2Authenticator)
	require.True(t, ok)
	require.NoError(t, authenticator.persistToken(token))
	return authenticator, config, path
}

func addHeader(t *testing.T, authenticator *oAuth2Authenticator) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "https://example.com", nil)
	require.NoError(t, err)
	require.NoError(t, authenticator.AddAuthenticationHeader(req))
	return req.Header.Get("Authorization")
}

func storedFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(data)
}

func Test_AddAuthenticationHeader_MachineTokenMinValidity(t *testing.T) {
	tests := []struct {
		name        string
		minValidity any
		expiresIn   time.Duration
		wantRefresh bool
	}{
		{name: "unset keeps a token with 2m left", expiresIn: 2 * time.Minute},
		{name: "5m mints a token with 2m left again", minValidity: 5 * time.Minute, expiresIn: 2 * time.Minute, wantRefresh: true},
		{name: "5m as string mints a token with 2m left again", minValidity: "5m", expiresIn: 2 * time.Minute, wantRefresh: true},
		{name: "5m keeps a token with 10m left", minValidity: 5 * time.Minute, expiresIn: 10 * time.Minute},
		{name: "5m keeps a token without expiry", minValidity: 5 * time.Minute},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newTokenServer(t)
			provider := &fakeAssertionProvider{}
			authenticator, path := newFileBackedAssertionAuthenticator(t, srv.URL, provider)
			token := &oauth2.Token{AccessToken: "stale", TokenType: "bearer"}
			if tt.expiresIn != 0 {
				token.Expiry = time.Now().Add(tt.expiresIn)
			}
			require.NoError(t, authenticator.persistToken(token))
			if tt.minValidity != nil {
				authenticator.config.Set(CONFIG_KEY_MACHINE_TOKEN_MIN_VALIDITY, tt.minValidity)
			}

			header := addHeader(t, authenticator)

			if !tt.wantRefresh {
				assert.Equal(t, "Bearer stale", header)
				assert.Zero(t, srv.calls.Load())
				return
			}
			assert.Equal(t, "Bearer fresh", header)
			assert.Equal(t, 1, provider.calls)
			assert.Equal(t, "client_credentials", srv.form().Get("grant_type"))
			assert.Contains(t, authenticator.config.GetString(CONFIG_KEY_MACHINE_TOKEN), "fresh")
			assert.Contains(t, storedFile(t, path), "fresh")
		})
	}
}

func Test_AddAuthenticationHeader_MachineTokenMinValidity_IgnoredForUserToken(t *testing.T) {
	srv := newTokenServer(t)
	token := &oauth2.Token{AccessToken: "stale", TokenType: "bearer", RefreshToken: "refresh-1", Expiry: time.Now().Add(2 * time.Minute)}
	authenticator, config, _ := newFileBackedRefreshTokenAuthenticator(t, srv.URL, token)
	config.Set(CONFIG_KEY_MACHINE_TOKEN_MIN_VALIDITY, 5*time.Minute)

	assert.Equal(t, "Bearer stale", addHeader(t, authenticator))
	assert.Zero(t, srv.calls.Load())
}

func Test_AddAuthenticationHeader_MachineTokenMinValidity_Concurrent(t *testing.T) {
	srv := newTokenServer(t)
	provider := &fakeAssertionProvider{}
	authenticator, _ := newFileBackedAssertionAuthenticator(t, srv.URL, provider)
	require.NoError(t, authenticator.persistToken(&oauth2.Token{AccessToken: "stale", TokenType: "bearer", Expiry: time.Now().Add(2 * time.Minute)}))
	authenticator.config.Set(CONFIG_KEY_MACHINE_TOKEN_MIN_VALIDITY, 5*time.Minute)

	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			req, err := http.NewRequest(http.MethodGet, "https://example.com", nil)
			if !assert.NoError(t, err) {
				return
			}
			assert.NoError(t, authenticator.AddAuthenticationHeader(req))
			assert.Equal(t, "Bearer fresh", req.Header.Get("Authorization"))
		})
	}
	wg.Wait()

	assert.EqualValues(t, 1, srv.calls.Load())
}
