//go:build linux || darwin

package auth

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/signingwire"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

// countingDaemon counts the asks the system source makes and answers each one as unavailable, as a hung daemon
// would after its exchange deadline.
type countingDaemon struct{ asks atomic.Int32 }

func (d *countingDaemon) SignClientAssertion(context.Context, string) (signingwire.Assertion, error) {
	d.asks.Add(1)
	return signingwire.Assertion{}, &signingwire.UnavailableError{Reason: "daemon did not answer"}
}

// GetAuthenticator builds a new adapter on every call, so the failure cache must live on the registration, which
// is the system source: two authenticators built from one configuration share one daemon attempt.
func Test_SystemSource_UnavailableIsSharedAcrossAuthenticatorsOfOneRegistration(t *testing.T) {
	daemon := &countingDaemon{}
	config := configuration.NewWithOpts()
	config.Set(configuration.API_URL, "https://api.example.invalid")
	config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, true)
	SetMachineClientAssertionSource(config, newSystemSource(daemon, "/run/snyk/test.sock", "/etc/snyk/test", machineSourceFailureTTL))

	var first error
	for i := 0; i < 4; i++ {
		authenticator := CreateAuthenticator(config, http.DefaultClient)
		request, err := http.NewRequest(http.MethodGet, "https://example.com", nil)
		require.NoError(t, err)
		err = authenticator.AddAuthenticationHeader(request)
		require.ErrorIs(t, err, ErrMachineSourceUnavailable)
		assert.Empty(t, request.Header.Values("Authorization"), "no fallback to the PAT")
		if first == nil {
			first = err
		}
		assert.Equal(t, first.Error(), err.Error(), "the same remediation text every time")
	}
	assert.Equal(t, int32(1), daemon.asks.Load(), "the daemon is asked once across the authenticators")
}

// The system source keeps a failure per audience: a daemon that failed for one token URL is still asked for
// another, and the failure is not returned for it.
func Test_SystemSource_FailureIsKeyedByAudience(t *testing.T) {
	daemon := &countingDaemon{}
	source := newSystemSource(daemon, "/run/snyk/test.sock", "/etc/snyk/test", machineSourceFailureTTL)

	_, err := source.ClientAssertion(context.Background(), "https://a.example.test/oauth2/token")
	require.ErrorIs(t, err, ErrMachineSourceUnavailable)
	_, err = source.ClientAssertion(context.Background(), "https://a.example.test/oauth2/token")
	require.ErrorIs(t, err, ErrMachineSourceUnavailable)
	_, err = source.ClientAssertion(context.Background(), "https://b.example.test/oauth2/token")
	require.ErrorIs(t, err, ErrMachineSourceUnavailable)

	assert.Equal(t, int32(2), daemon.asks.Load(), "audience A is asked once, audience B once")
}
