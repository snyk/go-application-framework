package app

import (
	"context"
	"crypto"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/fakeapi"
	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

// signingKeySource is a machine source that signs with a key in memory, as a daemon would.
type signingKeySource struct {
	clientID string
	key      crypto.Signer
}

func (s signingKeySource) ClientAssertion(ctx context.Context, audience string) (auth.MachineAssertion, error) {
	_, assertion, err := machinecredential.NewSigner(s.key).ClientAssertion(ctx, s.clientID, audience)
	return auth.MachineAssertion{ClientID: s.clientID, Assertion: assertion}, err
}

// A machine with a registered source and no stored credential is enrolled: its tenant comes from the backend,
// as it does for a stored credential.
func Test_TenantID_EnrolledMachineWithOnlyAMachineSourceReadsItsTenantFromTheBackend(t *testing.T) {
	server := fakeapi.NewServer(t)
	server.SetTenantID(testTenantID)
	key, err := machineenrollment.GenerateKey()
	require.NoError(t, err)
	server.RegisterClient("client-1", &key.PublicKey)

	config := configuration.NewWithOpts()
	auth.SetMachineClientAssertionSource(config, signingKeySource{clientID: "client-1", key: key})
	newTenantTestEngine(t, config, server)

	assert.Equal(t, testTenantID, config.GetString(configuration.TENANT))
	assert.Equal(t, 1, server.MachineSelfRequests())
	assert.Zero(t, server.OrgRequests())
}
