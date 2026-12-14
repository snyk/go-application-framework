//go:build linux || darwin

package signingd

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/internal/machinesourcetest"
	"github.com/snyk/go-application-framework/internal/signingwire"
)

const allowedAudience = "https://api.example.test/oauth2/token"

type fixedStore struct {
	credential machinecredential.Credential
	audiences  []string
	err        error
}

func (s fixedStore) Load(context.Context) (machinecredential.Credential, []string, error) {
	return s.credential, s.audiences, s.err
}

func requestPayload(t *testing.T, version int, op, audience string) []byte {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"v":    version,
		"op":   op,
		"args": map[string]any{"audience": audience},
	})
	require.NoError(t, err)
	return data
}

func answerFor(t *testing.T, store KeyStore, payload []byte) signingwire.Response {
	t.Helper()
	return answer(context.Background(), store, payload)
}

func errorCode(t *testing.T, response signingwire.Response) string {
	t.Helper()
	require.False(t, response.OK)
	require.NotNil(t, response.Error)
	return response.Error.Code
}

// The audience must match an allowlist entry byte for byte. Each variant below names a way a token URL
// could be rewritten; none of them may receive an assertion.
func TestAnswer_AudienceMustMatchAnEntryExactly(t *testing.T) {
	store := fixedStore{credential: machinecredential.Credential{ClientID: "client-1", Key: machinesourcetest.NewKey(t)}, audiences: []string{allowedAudience}}

	response := answerFor(t, store, requestPayload(t, signingwire.Version, signingwire.OpSignClientAssertion, allowedAudience))
	require.True(t, response.OK)
	assert.Equal(t, machineenrollment.ClientAssertionType, response.Result.AssertionType)
	assert.Equal(t, "client-1", response.Result.ClientID)

	for name, audience := range map[string]string{
		"trailing slash":      allowedAudience + "/",
		"uppercase host":      "https://API.example.test/oauth2/token",
		"query":               allowedAudience + "?x=1",
		"fragment":            allowedAudience + "#f",
		"userinfo":            "https://user@api.example.test/oauth2/token",
		"percent encoding":    "https://api.example.test/oauth2/%74oken",
		"dot segments":        "https://api.example.test/oauth2/../oauth2/token",
		"trailing dot host":   "https://api.example.test./oauth2/token",
		"prefix of the entry": "https://api.example.test/oauth2",
		"different scheme":    "http://api.example.test/oauth2/token",
	} {
		t.Run(name, func(t *testing.T) {
			response := answerFor(t, store, requestPayload(t, signingwire.Version, signingwire.OpSignClientAssertion, audience))
			assert.Equal(t, signingwire.CodeAudienceNotAllowed, errorCode(t, response))
			assert.Nil(t, response.Result)
		})
	}
}

func TestAnswer_EmptyAllowlistDeniesEverything(t *testing.T) {
	store := fixedStore{credential: machinecredential.Credential{ClientID: "client-1", Key: machinesourcetest.NewKey(t)}}

	response := answerFor(t, store, requestPayload(t, signingwire.Version, signingwire.OpSignClientAssertion, allowedAudience))

	assert.Equal(t, signingwire.CodeAudienceNotAllowed, errorCode(t, response))
}

func TestAnswer_RequestErrorsAreBadRequestOrUnsupportedOp(t *testing.T) {
	store := fixedStore{credential: machinecredential.Credential{ClientID: "client-1", Key: machinesourcetest.NewKey(t)}, audiences: []string{allowedAudience}}

	assert.Equal(t, signingwire.CodeBadRequest, errorCode(t, answerFor(t, store, []byte("{not json"))))
	assert.Equal(t, signingwire.CodeBadRequest, errorCode(t, answerFor(t, store, requestPayload(t, 2, signingwire.OpSignClientAssertion, allowedAudience))))
	assert.Equal(t, signingwire.CodeBadRequest, errorCode(t, answerFor(t, store, requestPayload(t, signingwire.Version, signingwire.OpSignClientAssertion, ""))))
	assert.Equal(t, signingwire.CodeUnsupportedOp, errorCode(t, answerFor(t, store, requestPayload(t, signingwire.Version, "sign_something_else", allowedAudience))))
}

func TestAnswer_StoreOutcomesMapToCodes(t *testing.T) {
	payload := requestPayload(t, signingwire.Version, signingwire.OpSignClientAssertion, allowedAudience)

	notEnrolled := answerFor(t, fixedStore{err: ErrNotEnrolled}, payload)
	assert.Equal(t, signingwire.CodeNotEnrolled, errorCode(t, notEnrolled))

	internal := answerFor(t, fixedStore{err: errors.New("disk on fire")}, payload)
	assert.Equal(t, signingwire.CodeInternal, errorCode(t, internal))
	assert.NotContains(t, internal.Error.Message, "disk on fire", "store errors are never echoed to the client")
}
