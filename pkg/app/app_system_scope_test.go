package app

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

// Endpoint binding trusts that only a source supplies the credential, so its default function never makes one up or
// rewrites it.
func Test_CreateAppEngine_theMachineCredentialDefaultNeverMakesUpOrRewritesAValue(t *testing.T) {
	engine := CreateAppEngineWithOptions(WithConfiguration(configuration.NewWithOpts()))
	config := engine.GetConfiguration()

	value, err := config.GetWithError(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
	require.NoError(t, err)
	assert.Nil(t, value)

	config.Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, "stored as is")
	assert.Equal(t, "stored as is", config.Get(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE))
}
