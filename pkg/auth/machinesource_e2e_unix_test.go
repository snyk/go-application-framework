//go:build linux || darwin

// These end-to-end tests run the real GAF authentication path (CreateAuthenticator and
// AddAuthenticationHeader) against an in-process signing daemon and a TLS fake token server. They are
// white-box so that export_test.go can inject the marker path and the socket path. The trusted peer is the
// marker's owner, which these tests make the test user by creating the marker themselves.
//
// Most cases force the FF_OAUTH_AUTH_FLOW_ENABLED flag on to isolate the machine path. The PAT cases set it off,
// as the real default does when SNYK_TOKEN is set (cliv2 defaultOAuthFF); the demo covers that default end to end.
//
// They do not prove process or privilege separation, kernel file permissions, SO_PEERCRED against a
// different real uid, the production socket and marker paths, or that the key is absent from client
// memory. The daemon runs in this process, so the test cannot show that separation.
package auth

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/json"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/internal/machinesourcetest"
	"github.com/snyk/go-application-framework/internal/signingd"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

const (
	e2eClientID    = "test-client"
	e2eAccessToken = "issued-access-token"
	// e2ePAT is shaped like a PAT so that the request would use it if no machine credential applied.
	e2ePAT = "snyk_uat.1a2b3c4d.mySuperSecret_Token-Value.aChecksum_123-Value"
)

// e2eDirectory returns a short directory for a Unix socket. Socket paths are limited to about 108
// bytes, so the test temp directory, which can be long, is not used.
func e2eDirectory(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "sd")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// writeKeyFile writes the daemon's key file for key, readable by its owner only.
func writeKeyFile(t *testing.T, path, tokenURL string, key *rsa.PrivateKey) {
	t.Helper()
	keyPEM, err := machineenrollment.EncodeKeyPEM(key)
	require.NoError(t, err)
	data, err := json.Marshal(map[string]any{
		"version":         1,
		"client_id":       e2eClientID,
		"token_urls":      []string{tokenURL},
		"private_key_pem": string(keyPEM),
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, data, 0o600))
}

// startDaemon serves the signing daemon on socketPath from a listener the test owns and returns the
// recording wrapper around it. Teardown cancels the context and waits for Serve to return.
func startDaemon(t *testing.T, socketPath string, store signingd.KeyStore) *machinesourcetest.RecordingListener {
	t.Helper()
	listener, err := net.Listen("unix", socketPath)
	require.NoError(t, err)
	recorder := machinesourcetest.NewRecordingListener(listener)

	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- signingd.Serve(ctx, recorder, store, io.Discard) }()
	t.Cleanup(func() {
		cancel()
		assert.NoError(t, <-served)
	})
	return recorder
}

// newE2EConfig returns a fresh configuration that talks to apiURL and consults source for machine
// credentials.
func newE2EConfig(apiURL string, source MachineClientAssertionSource) configuration.Configuration {
	config := configuration.NewWithOpts()
	config.Set(configuration.API_URL, apiURL)
	config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, true)
	SetMachineClientAssertionSource(config, source)
	return config
}

// The daemon's files must not be writable by anyone but its owner. Each case makes one of them writable by
// others; the machine is then untrusted and, with no other credential configured, the request is blocked.
func TestMachineSourceE2E_WritableMarkerOrSocketDirectoryBlocksWithoutCredential(t *testing.T) {
	cases := map[string]struct {
		mutate func(t *testing.T, socketDir, markerPath string)
		reason string
	}{
		"marker is group writable": {
			mutate: func(t *testing.T, _, markerPath string) { require.NoError(t, os.Chmod(markerPath, 0o660)) },
			reason: "marker is group or world writable",
		},
		"socket directory is world writable": {
			mutate: func(t *testing.T, socketDir, _ string) { require.NoError(t, os.Chmod(socketDir, 0o777)) },
			reason: "socket directory is group or world writable",
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			uid := uint32(os.Geteuid())
			key := machinesourcetest.NewKey(t)
			tokens := machinesourcetest.NewTokenServer(t, e2eAccessToken)
			tokenURL := tokens.URL + "/oauth2/token"

			// The socket has its own directory, so that a writable socket directory is the only failure.
			dir := e2eDirectory(t)
			socketDir := filepath.Join(dir, "run")
			require.NoError(t, os.Mkdir(socketDir, 0o700))
			socketPath := filepath.Join(socketDir, "signing.sock")
			markerPath := filepath.Join(dir, "managed")
			require.NoError(t, os.WriteFile(markerPath, nil, 0o600))
			keyPath := filepath.Join(dir, "key.json")
			writeKeyFile(t, keyPath, tokenURL, key)
			startDaemon(t, socketPath, signingd.NewFileStore(keyPath, uid))
			tc.mutate(t, socketDir, markerPath)

			system := newSystemSourceForTest([]string{markerPath}, socketPath)
			require.True(t, system.Managed)
			config := newE2EConfig(tokens.URL, system.Source)
			authenticator := CreateAuthenticator(config, tokens.Client())

			request, err := http.NewRequest(http.MethodGet, tokens.URL+"/rest/self", nil)
			require.NoError(t, err)
			err = authenticator.AddAuthenticationHeader(request)

			require.ErrorIs(t, err, ErrMachineSourceUnavailable)
			assert.Contains(t, err.Error(), tc.reason)
			assert.Empty(t, request.Header.Values("Authorization"), "no other credential is sent")
			assert.Empty(t, tokens.RequestsTo("/oauth2/token"), "no token request reaches the token server")
		})
	}
}

func assertNoKeyTerm(t *testing.T, where string, data []byte, terms [][]byte) {
	t.Helper()
	for _, term := range terms {
		assert.Falsef(t, bytes.Contains(data, term), "%s contains a key term", where)
	}
}

func TestMachineSourceE2E_HappyPath(t *testing.T) {
	uid := uint32(os.Geteuid())
	key := machinesourcetest.NewKey(t)
	tokens := machinesourcetest.NewTokenServer(t, e2eAccessToken)
	tokenURL := tokens.URL + "/oauth2/token"

	dir := e2eDirectory(t)
	socketPath := filepath.Join(dir, "signing.sock")
	require.Less(t, len(socketPath), 100)
	markerPath := filepath.Join(dir, "managed")
	require.NoError(t, os.WriteFile(markerPath, nil, 0o600))
	keyPath := filepath.Join(dir, "key.json")
	writeKeyFile(t, keyPath, tokenURL, key)

	recorder := startDaemon(t, socketPath, signingd.NewFileStore(keyPath, uid))

	system := newSystemSourceForTest([]string{markerPath}, socketPath)
	require.True(t, system.Managed, "the marker is present, so the machine is managed")

	config := newE2EConfig(tokens.URL, system.Source)
	authenticator := CreateAuthenticator(config, tokens.Client())
	require.True(t, authenticator.IsSupported())

	apiRequest, err := http.NewRequest(http.MethodGet, tokens.URL+"/rest/self", nil)
	require.NoError(t, err)
	require.NoError(t, authenticator.AddAuthenticationHeader(apiRequest))
	response, err := tokens.Client().Do(apiRequest)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	assert.Equal(t, http.StatusOK, response.StatusCode, "the API accepts the issued token")

	// The token endpoint sees one client_credentials request, authenticated by an assertion that
	// verifies against the public key.
	tokenRequests := tokens.RequestsTo("/oauth2/token")
	require.Len(t, tokenRequests, 1)
	form := tokenRequests[0].Form
	assert.Equal(t, "client_credentials", form.Get("grant_type"))
	assert.Equal(t, e2eClientID, form.Get("client_id"))
	assert.Equal(t, machineenrollment.ClientAssertionType, form.Get("client_assertion_type"))
	assert.Empty(t, form.Get("client_secret"))

	_, claims, err := machinesourcetest.VerifyClientAssertion(form.Get("client_assertion"), &key.PublicKey)
	require.NoError(t, err)
	assert.Equal(t, e2eClientID, claims["iss"])
	assert.Equal(t, e2eClientID, claims["sub"])
	assert.Equal(t, tokenURL, claims["aud"])
	assert.NotEmpty(t, claims["jti"])

	assert.Equal(t, "Bearer "+e2eAccessToken, apiRequest.Header.Get("Authorization"))

	// No key term may appear on the wire, in a configuration value, or in an error. The token server
	// receives the assertion by design, so its bodies are checked for key terms only.
	terms := machinesourcetest.KeyTerms(t, key)
	assertNoKeyTerm(t, "the recorded socket bytes", recorder.Recorded(), terms)
	for _, received := range tokens.Requests() {
		assertNoKeyTerm(t, "a request body", received.Body, terms)
	}
	for _, token := range config.AllKeys() {
		assertNoKeyTerm(t, "configuration value "+token, []byte(config.GetString(token)), terms)
	}
}

// unreachableDaemonSetup returns a managed machine whose daemon socket is absent. Closing a Unix listener unlinks
// its socket, so the daemon is unreachable with ENOENT.
func unreachableDaemonSetup(t *testing.T) (tokens *machinesourcetest.TokenServer, system SystemMachineSource) {
	t.Helper()
	tokens = machinesourcetest.NewTokenServer(t, e2eAccessToken)

	dir := e2eDirectory(t)
	socketPath := filepath.Join(dir, "signing.sock")
	require.Less(t, len(socketPath), 100)
	markerPath := filepath.Join(dir, "managed")
	require.NoError(t, os.WriteFile(markerPath, nil, 0o600))

	listener, err := net.Listen("unix", socketPath)
	require.NoError(t, err)
	require.NoError(t, listener.Close())
	_, err = os.Lstat(socketPath)
	require.ErrorIs(t, err, fs.ErrNotExist)

	system = newSystemSourceForTest([]string{markerPath}, socketPath)
	require.True(t, system.Managed)
	return tokens, system
}

// With no credential configured, a daemon that is down blocks the request with the remediation text. Nothing is
// sent, and there is no prompt or fallback.
func TestMachineSourceE2E_DaemonUnreachableWithNoCredentialBlocksWithRemedy(t *testing.T) {
	tokens, system := unreachableDaemonSetup(t)
	config := newE2EConfig(tokens.URL, system.Source)
	authenticator := CreateAuthenticator(config, tokens.Client())

	request, err := http.NewRequest(http.MethodGet, tokens.URL+"/rest/self", nil)
	require.NoError(t, err)
	err = authenticator.AddAuthenticationHeader(request)

	require.ErrorIs(t, err, ErrMachineSourceUnavailable)
	assert.Contains(t, err.Error(), "contact your administrator")
	assert.Contains(t, err.Error(), "set a personal access token or run `snyk auth`")
	assert.Empty(t, request.Header.Values("Authorization"), "no other credential is sent")
	assert.Empty(t, tokens.RequestsTo("/oauth2/token"), "no token request reaches the token server")
}

// The real default with SNYK_TOKEN set: the OAuth flow is off, so the daemon is not needed. A daemon that is down
// does not affect a PAT user; the request carries the PAT and no error is returned.
func TestMachineSourceE2E_DaemonUnreachableDoesNotAffectAPATUser(t *testing.T) {
	tokens, system := unreachableDaemonSetup(t)
	config := newE2EConfig(tokens.URL, system.Source)
	config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, false)
	config.Set(configuration.AUTHENTICATION_TOKEN, e2ePAT)
	authenticator := CreateAuthenticator(config, tokens.Client())

	request, err := http.NewRequest(http.MethodGet, tokens.URL+"/rest/self", nil)
	require.NoError(t, err)
	require.NoError(t, authenticator.AddAuthenticationHeader(request))

	assert.Equal(t, "token "+e2ePAT, request.Header.Get("Authorization"))
	assert.Empty(t, tokens.RequestsTo("/oauth2/token"), "no token request reaches the token server")
}

// SNYK_TOKEN set on a managed machine with the flag off: the daemon is never asked, even when it is hung. The
// request carries the PAT on every attempt.
func TestMachineSourceE2E_PATWithFlagOffNeverAsksAHungDaemon(t *testing.T) {
	tokens := machinesourcetest.NewTokenServer(t, e2eAccessToken)

	dir := e2eDirectory(t)
	socketPath := filepath.Join(dir, "signing.sock")
	markerPath := filepath.Join(dir, "managed")
	require.NoError(t, os.WriteFile(markerPath, nil, 0o600))
	accepted := startHungDaemon(t, socketPath)

	system := newSystemSourceForTest([]string{markerPath}, socketPath)
	require.True(t, system.Managed)
	config := newE2EConfig(tokens.URL, system.Source)
	config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, false)
	config.Set(configuration.AUTHENTICATION_TOKEN, e2ePAT)

	for i := 0; i < 3; i++ {
		authenticator := CreateAuthenticator(config, tokens.Client())
		request, err := http.NewRequest(http.MethodGet, tokens.URL+"/rest/self", nil)
		require.NoError(t, err)
		require.NoError(t, authenticator.AddAuthenticationHeader(request))
		assert.Equal(t, "token "+e2ePAT, request.Header.Get("Authorization"))
	}
	assert.Zero(t, accepted.Load(), "the daemon is never contacted")
	assert.Empty(t, tokens.RequestsTo("/oauth2/token"), "no token request reaches the token server")
}

// startHungDaemon listens on socketPath, accepts every connection and never answers. It returns the number of
// connections accepted.
func startHungDaemon(t *testing.T, socketPath string) *atomic.Int32 {
	t.Helper()
	listener, err := net.Listen("unix", socketPath)
	require.NoError(t, err)

	var accepted atomic.Int32
	var mu sync.Mutex
	var held []net.Conn
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			mu.Lock()
			held = append(held, conn)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-stopped
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range held {
			_ = conn.Close()
		}
	})
	return &accepted
}

// A hung daemon costs one wait, not one per request: the failure is cached on the configuration, so five
// authenticated requests, each built from a new authenticator, reach the daemon once and fail the same way.
func TestMachineSourceE2E_HungDaemonIsAskedOnceAcrossRequests(t *testing.T) {
	tokens := machinesourcetest.NewTokenServer(t, e2eAccessToken)

	dir := e2eDirectory(t)
	socketPath := filepath.Join(dir, "signing.sock")
	markerPath := filepath.Join(dir, "managed")
	require.NoError(t, os.WriteFile(markerPath, nil, 0o600))
	accepted := startHungDaemon(t, socketPath)

	system := newSystemSourceForTest([]string{markerPath}, socketPath)
	require.True(t, system.Managed)
	config := newE2EConfig(tokens.URL, system.Source)

	var first error
	for i := 0; i < 5; i++ {
		authenticator := CreateAuthenticator(config, tokens.Client())
		request, err := http.NewRequest(http.MethodGet, tokens.URL+"/rest/self", nil)
		require.NoError(t, err)
		err = authenticator.AddAuthenticationHeader(request)

		require.ErrorIs(t, err, ErrMachineSourceUnavailable)
		assert.Empty(t, request.Header.Values("Authorization"), "no other credential is sent")
		if first == nil {
			first = err
		}
		assert.Equal(t, first.Error(), err.Error(), "the same remediation text on every request")
	}
	assert.Equal(t, int32(1), accepted.Load(), "the hung daemon sees exactly one connection")
	assert.Empty(t, tokens.RequestsTo("/oauth2/token"), "no token request reaches the token server")
}
