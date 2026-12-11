package localworkflows

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/fakeapi"
	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/logging"
	"github.com/snyk/go-application-framework/pkg/workflow"
)

func payloadBytes(t *testing.T, data workflow.Data) []byte {
	t.Helper()
	payload, ok := data.GetPayload().([]byte)
	require.True(t, ok)
	return payload
}

func (e *enrollEnv) enrollOIDC(flags map[string]string) ([]workflow.Data, error) {
	invokeConfig := e.config.Clone()
	for name, value := range flags {
		invokeConfig.Set(name, value)
	}
	return e.engine.InvokeWithConfig(WORKFLOWID_AUTH_ENROLL_OIDC, invokeConfig)
}

// clearCIEnv makes the test independent of the CI system it runs in.
func clearCIEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{"SNYK_OIDC_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN"} {
		t.Setenv(name, "")
	}
}

func Test_authEnrollOIDC_isRegisteredAsAnExperimentalAuthEnrollOIDCCommand(t *testing.T) {
	env := newEnrollEnv(t)

	entry, ok := env.engine.GetWorkflow(WORKFLOWID_AUTH_ENROLL_OIDC)

	require.True(t, ok)
	assert.Equal(t, "auth enroll oidc", workflow.GetCommandFromWorkflowIdentifier(WORKFLOWID_AUTH_ENROLL_OIDC))
	flags := workflow.FlagsetFromConfigurationOptions(entry.GetConfigurationOptions())
	for _, name := range []string{flagOIDCToken, flagOIDCAudience, jsonFlag} {
		assert.NotNil(t, flags.Lookup(name), name)
	}
}

func Test_authEnrollOIDC_enrollsWithAnExplicitToken(t *testing.T) {
	clearCIEnv(t)
	env := newEnrollEnv(t)
	token := fakeapi.OIDCToken(env.server.EnrollmentURL(), nil)

	data, err := env.enrollOIDC(map[string]string{flagOIDCToken: token})

	require.NoError(t, err)
	require.Len(t, data, 1)
	assert.Contains(t, string(payloadBytes(t, data[0])), "Enrolled machine")
	credential, err := machinecredential.Load(openFileBackedConfig())
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, requestToken(t, env.server, credential).StatusCode)
	assert.Empty(t, env.server.CredentialHeaders(), "no Snyk credentials go to the enrollment service")
}

func Test_authEnrollOIDC_readsTheTokenFromTheEnvironmentAndPrintsJSON(t *testing.T) {
	clearCIEnv(t)
	env := newEnrollEnv(t)
	t.Setenv("SNYK_OIDC_TOKEN", fakeapi.OIDCToken(env.server.EnrollmentURL(), nil))

	data, err := env.enrollOIDC(map[string]string{jsonFlag: "true"})

	require.NoError(t, err)
	require.Len(t, data, 1)
	var out map[string]string
	require.NoError(t, json.Unmarshal(payloadBytes(t, data[0]), &out))
	assert.ElementsMatch(t, []string{"client_id", "enrolled_machine_id", "key_id"}, slices.Collect(maps.Keys(out)))
}

func fakeGitHub(t *testing.T, tokenFor func(audience string) string) (requests *atomic.Int32, lastAuthorization *atomic.Value) {
	t.Helper()
	requests, lastAuthorization = &atomic.Int32{}, &atomic.Value{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		lastAuthorization.Store(r.Header.Get("Authorization"))
		body, err := json.Marshal(map[string]string{"value": tokenFor(r.URL.Query().Get("audience"))})
		assert.NoError(t, err)
		_, _ = w.Write(body) //nolint:errcheck // test server
	}))
	t.Cleanup(ts.Close)
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", ts.URL+"/idtoken?api-version=2.0")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "github-request-secret-0123")
	return requests, lastAuthorization
}

func Test_authEnrollOIDC_requestsTheTokenFromGitHubActionsForTheEnrollmentURL(t *testing.T) {
	clearCIEnv(t)
	env := newEnrollEnv(t)
	requests, authorization := fakeGitHub(t, func(audience string) string { return fakeapi.OIDCToken(audience, nil) })
	env.config.Set(configuration.AUTHENTICATION_TOKEN, "00000000-0000-0000-0000-000000000000")

	_, err := env.enrollOIDC(nil)

	require.NoError(t, err, "the audience GitHub got was the enrollment URL, or the fake service would have refused the token")
	assert.EqualValues(t, 1, requests.Load())
	assert.Equal(t, "Bearer github-request-secret-0123", authorization.Load(), "GitHub gets its request token, not the Snyk token")
	assert.Empty(t, env.server.CredentialHeaders())
}

func Test_authEnrollOIDC_audienceFlagOverridesTheRequestedAudience(t *testing.T) {
	clearCIEnv(t)
	env := newEnrollEnv(t)
	var audience atomic.Value
	fakeGitHub(t, func(a string) string {
		audience.Store(a)
		return fakeapi.OIDCToken(env.server.EnrollmentURL(), nil)
	})

	_, err := env.enrollOIDC(map[string]string{flagOIDCAudience: "https://custom.example.com/aud"})

	require.NoError(t, err)
	assert.Equal(t, "https://custom.example.com/aud", audience.Load())
}

func Test_authEnrollOIDC_audienceCannotChangeAGivenToken(t *testing.T) {
	clearCIEnv(t)
	env := newEnrollEnv(t)

	_, err := env.enrollOIDC(map[string]string{flagOIDCToken: "a.b.c", flagOIDCAudience: "x"})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "--audience")
	assertNothingStored(t, env.home)
}

func Test_authEnrollOIDC_withoutATokenOrCIEnvironmentExplainsWhatToDo(t *testing.T) {
	clearCIEnv(t)
	env := newEnrollEnv(t)

	_, err := env.enrollOIDC(nil)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "--token")
	assert.Contains(t, err.Error(), "id-token: write")
	assertNothingStored(t, env.home)
}

func Test_authEnrollOIDC_rejectionsSurfaceAsEnrollmentErrorsAndStoreNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		code   string
		is     error
	}{
		"not trusted":   {http.StatusForbidden, machineenrollment.CodeOIDCNotTrusted, machineenrollment.ErrOIDCNotTrusted},
		"deprovisioned": {http.StatusForbidden, machineenrollment.CodeMachineDeprovisioned, machineenrollment.ErrMachineDeprovisioned},
		"invalid token": {http.StatusUnauthorized, "", nil},
		"key enrolled":  {http.StatusConflict, "", nil},
	} {
		t.Run(name, func(t *testing.T) {
			clearCIEnv(t)
			env := newEnrollEnv(t)
			env.server.FailOIDC(tc.status, tc.code)

			_, err := env.enrollOIDC(map[string]string{flagOIDCToken: fakeapi.OIDCToken(env.server.EnrollmentURL(), nil)})

			var enrollmentErr *machineenrollment.EnrollmentError
			require.ErrorAs(t, err, &enrollmentErr)
			assert.Equal(t, tc.status, enrollmentErr.Status)
			if tc.is != nil {
				assert.ErrorIs(t, err, tc.is)
			}
			assertNothingStored(t, env.home)
		})
	}
}

func Test_authEnrollOIDC_removesTheStoredUserToken(t *testing.T) {
	clearCIEnv(t)
	env := newEnrollEnv(t)
	env.storeUserToken(t)

	_, err := env.enrollOIDC(map[string]string{flagOIDCToken: fakeapi.OIDCToken(env.server.EnrollmentURL(), nil)})

	require.NoError(t, err)
	assert.NotContains(t, env.storedValues(t), "INTERNAL_OAUTH_TOKEN_STORAGE")
}

func Test_authEnrollOIDC_withoutStorageFailsBeforeUsingTheToken(t *testing.T) {
	clearCIEnv(t)
	env := newEnrollEnv(t)
	env.engine.GetConfiguration().SetStorage(&configuration.EmptyStorage{})
	config := env.config.Clone()
	config.SetStorage(&configuration.EmptyStorage{})
	config.Set(flagOIDCToken, fakeapi.OIDCToken(env.server.EnrollmentURL(), nil))

	_, err := env.engine.InvokeWithConfig(WORKFLOWID_AUTH_ENROLL_OIDC, config)

	require.Error(t, err)
	assert.Empty(t, env.server.OIDCClaims())
}

func Test_authEnrollOIDC_tokensAreScrubbedFromLogs(t *testing.T) {
	clearCIEnv(t)
	token := "header-0123456789abcdef.claims-0123456789abcdef.signature-0123456789"
	requestSecret := "github-request-secret-0123"
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", requestSecret)
	t.Setenv("SNYK_OIDC_TOKEN", "env-token-0123456789abcdef")
	config := configuration.NewWithOpts()
	config.Set(machinecredential.CONFIG_KEY_OIDC_TOKEN, token)

	scrubbed := string(logging.Scrub([]byte("enrolling with "+token+" "+requestSecret+" env-token-0123456789abcdef"), logging.GetScrubDictFromConfig(config)))

	assert.NotContains(t, scrubbed, token)
	assert.NotContains(t, scrubbed, requestSecret)
	assert.NotContains(t, scrubbed, "env-token-0123456789abcdef")
	assert.Contains(t, scrubbed, "enrolling with")
}
