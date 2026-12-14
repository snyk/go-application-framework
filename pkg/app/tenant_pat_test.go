package app

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/fakeapi"
	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

// countingMachineSource counts the asks. It always fails, so a test that asks it would also see the failure.
type countingMachineSource struct {
	asks atomic.Int32
}

func (s *countingMachineSource) ClientAssertion(context.Context, string) (auth.MachineAssertion, error) {
	s.asks.Add(1)
	return auth.MachineAssertion{}, auth.ErrMachineSourceUnavailable
}

// A PAT user on a managed machine with the OAuth flow off (the default when SNYK_TOKEN is set) gets the tenant of
// their organization, as on an unmanaged machine. The machine source is not asked, so the daemon is not needed.
func Test_TenantID_PATUserOnManagedMachineUsesTheOrgLookupWithoutTheDaemon(t *testing.T) {
	server := fakeapi.NewServer(t)
	server.SetDefaultOrg(testDefaultOrgID)
	server.AddOrg(testDefaultOrgID, testOrgTenantID)
	source := &countingMachineSource{}
	config := configuration.NewWithOpts()
	config.Set(configuration.AUTHENTICATION_TOKEN, testUserToken)
	config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, false)
	auth.SetMachineClientAssertionSource(config, source)
	newTenantTestEngine(t, config, server)

	tenantID, err := config.GetWithError(configuration.TENANT)

	require.NoError(t, err)
	assert.Equal(t, testOrgTenantID, tenantID)
	assert.Equal(t, 1, server.OrgRequests())
	assert.Zero(t, server.MachineSelfRequests(), "a PAT user does not read the machine record")
	assert.Zero(t, source.asks.Load(), "the machine source is not asked")
}
