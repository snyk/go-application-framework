package auth

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

type fakeMachineSource struct {
	calls int
	err   error
}

func (f *fakeMachineSource) ClientAssertion(_ context.Context, _ string) (MachineAssertion, error) {
	f.calls++
	if f.err != nil {
		return MachineAssertion{}, f.err
	}
	return MachineAssertion{ClientID: "machine-client-1", Assertion: "fake-assertion"}, nil
}

// registeredSource returns the source registered on c, and fails the test when there is none.
func registeredSource(t *testing.T, c configuration.Configuration) MachineClientAssertionSource {
	t.Helper()
	source, registered, ok := machinecredential.Registered[MachineClientAssertionSource](c)
	require.True(t, registered && ok, "a machine source must be registered")
	return source
}

// The registered source must survive Clone and Derive, because the CLI registers it before profiles derive
// their configuration. Caching is covered too, since a cached default is a separate code path.
func Test_MachineClientAssertionSource_SurvivesCloneAndDerive(t *testing.T) {
	for name, newConfig := range map[string]func() configuration.Configuration{
		"without caching": func() configuration.Configuration { return configuration.NewWithOpts() },
		"with caching": func() configuration.Configuration {
			return configuration.NewWithOpts(configuration.WithCachingEnabled(time.Minute))
		},
	} {
		t.Run(name, func(t *testing.T) {
			source := &fakeMachineSource{}
			base := newConfig()
			SetMachineClientAssertionSource(base, source)
			require.Same(t, source, registeredSource(t, base))

			clone := base.Clone()
			assert.Same(t, source, registeredSource(t, clone))

			derived, err := configuration.Derive(base)
			require.NoError(t, err)
			assert.Same(t, source, registeredSource(t, derived))
		})
	}
}

func Test_MachineSourceNotEnrolled_IsDistinctFromStoredCredentialSentinels(t *testing.T) {
	assert.False(t, errors.Is(ErrMachineSourceNotEnrolled, ErrNoStoredClientCredential))
	assert.False(t, errors.Is(ErrMachineSourceNotEnrolled, machinecredential.ErrNotEnrolled))
}

// testPAT is shaped like a PAT. The token authenticator sends it as "token <PAT>".
const testPAT = "snyk_uat.1a2b3c4d.mySuperSecret_Token-Value.aChecksum_123-Value"

// A personal access token is the user's own credential. With the OAuth flow off, which is the default when
// SNYK_TOKEN is set, the token authenticator is used as on an unmanaged machine: the source is not asked, and the
// request carries the PAT. The machine being managed does not change this.
func Test_MachineSource_PATWithFlagOffUsesTheTokenAuthenticator(t *testing.T) {
	source := &fakeMachineSource{}
	config := configuration.NewWithOpts()
	config.Set(configuration.API_URL, "https://api.example.invalid")
	config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, false)
	config.Set(configuration.AUTHENTICATION_TOKEN, testPAT)
	SetMachineClientAssertionSource(config, source)

	authenticator := CreateAuthenticator(config, http.DefaultClient)
	require.IsType(t, &tokenAuthenticator{}, authenticator)

	request, err := http.NewRequest(http.MethodGet, "https://example.com", nil)
	require.NoError(t, err)
	require.NoError(t, authenticator.AddAuthenticationHeader(request))
	assert.Equal(t, "token "+testPAT, request.Header.Get("Authorization"))
	assert.Equal(t, 0, source.calls, "the machine source must not be asked when a PAT is configured and the flow is off")
}

// A registration that is not a machine source is a broken managed machine, not an absent source: the request
// fails with a fixed error whatever the OAuth flag, and the PAT is not sent.
func Test_MachineSource_WrongTypeRegistrationFailsClosed(t *testing.T) {
	for _, flag := range []bool{true, false} {
		config := configuration.NewWithOpts()
		config.Set(configuration.API_URL, "https://api.example.invalid")
		config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, flag)
		config.Set(configuration.AUTHENTICATION_TOKEN, testPAT)
		machinecredential.Register(config, "not a machine source")

		authenticator := CreateAuthenticator(config, http.DefaultClient)

		request, err := http.NewRequest(http.MethodGet, "https://example.com", nil)
		require.NoError(t, err)
		err = authenticator.AddAuthenticationHeader(request)
		require.EqualError(t, err, "machine credential source is misconfigured", "flag %v", flag)
		assert.Empty(t, request.Header.Values("Authorization"), "no fallback to the PAT, flag %v", flag)
	}
}

// With no credential configured, a source that reports no credential blocks the request. Nothing else is
// configured, so there is nothing to fall back to.
func Test_MachineSource_NotEnrolledWithNoCredentialBlocks(t *testing.T) {
	source := &fakeMachineSource{err: ErrMachineSourceNotEnrolled}
	config := configuration.NewWithOpts()
	config.Set(configuration.API_URL, "https://api.example.invalid")
	config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, true)
	SetMachineClientAssertionSource(config, source)
	authenticator := CreateAuthenticator(config, http.DefaultClient)
	require.True(t, authenticator.IsSupported())

	request, err := http.NewRequest(http.MethodGet, "https://example.com", nil)
	require.NoError(t, err)
	err = authenticator.AddAuthenticationHeader(request)

	require.ErrorIs(t, err, ErrMachineSourceNotEnrolled)
	assert.Empty(t, request.Header.Values("Authorization"))
	assert.Equal(t, 1, source.calls)
}
