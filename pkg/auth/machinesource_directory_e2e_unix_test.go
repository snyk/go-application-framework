//go:build linux || darwin

package auth

import (
	"crypto/rsa"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/internal/machinesourcetest"
	"github.com/snyk/go-application-framework/internal/signingd"
	"github.com/snyk/go-application-framework/internal/signingwire"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

// A managed machine laid out under one service directory, with the daemon's owner and modes: the marker, the
// key directory and key file, and the socket directory. Nothing is written outside the directory.
func newServiceDirectoryMachine(t *testing.T, tokenURL string) (string, signingwire.Locations, *rsa.PrivateKey) {
	t.Helper()
	dir := machinesourcetest.ShortDir(t)
	locations, err := signingwire.Resolve(dir)
	require.NoError(t, err)
	require.NoError(t, os.Mkdir(filepath.Dir(locations.Key), 0o700))
	require.NoError(t, os.Mkdir(filepath.Dir(locations.Socket), 0o700))
	require.NoError(t, os.WriteFile(locations.Marker, nil, 0o600))
	key := machinesourcetest.NewKey(t)
	writeKeyFile(t, locations.Key, tokenURL, key)
	return dir, locations, key
}

// The whole exchange runs under a service directory, with the key set on the configuration and the source
// detected from it: the daemon serves the socket under the directory, and the client's token request carries an
// assertion that verifies against the key in the directory.
func TestMachineSourceE2E_ServiceDirectoryHappyPath(t *testing.T) {
	tokens := machinesourcetest.NewTokenServer(t, e2eAccessToken)
	dir, locations, key := newServiceDirectoryMachine(t, tokens.URL+"/oauth2/token")
	recorder := startDaemon(t, locations.Socket, signingd.NewFileStore(locations.Key, uint32(os.Geteuid())))

	config := configuration.NewWithOpts()
	config.Set(configuration.API_URL, tokens.URL)
	config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, true)
	config.Set(signingwire.ServiceDirConfigKey, dir)
	system := DetectSystemMachineSource(config)
	require.True(t, system.Managed)
	SetMachineClientAssertionSource(config, system.Source)

	authenticator := CreateAuthenticator(config, tokens.Client())
	request, err := http.NewRequest(http.MethodGet, tokens.URL+"/rest/self", nil)
	require.NoError(t, err)
	require.NoError(t, authenticator.AddAuthenticationHeader(request))
	response, err := tokens.Client().Do(request)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	assert.Equal(t, http.StatusOK, response.StatusCode)

	tokenRequests := tokens.RequestsTo("/oauth2/token")
	require.Len(t, tokenRequests, 1)
	form := tokenRequests[0].Form
	assert.Equal(t, e2eClientID, form.Get("client_id"))
	assert.Equal(t, machineenrollment.ClientAssertionType, form.Get("client_assertion_type"))
	_, claims, err := machinesourcetest.VerifyClientAssertion(form.Get("client_assertion"), &key.PublicKey)
	require.NoError(t, err)
	assert.Equal(t, tokens.URL+"/oauth2/token", claims["aud"])

	terms := machinesourcetest.KeyTerms(t, key)
	assertNoKeyTerm(t, "the recorded socket bytes", recorder.Recorded(), terms)
	for _, token := range config.AllKeys() {
		assertNoKeyTerm(t, "configuration value "+token, []byte(config.GetString(token)), terms)
	}
}
