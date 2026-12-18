package app

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

func Test_CreateAppEngine_theSystemScopeIsOffAndCannotBePlanted(t *testing.T) {
	t.Setenv(machinecredential.CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE, "planted")
	config := configuration.NewWithOpts(configuration.WithAutomaticEnv(), configuration.WithSupportedEnvVarPrefixes("snyk_", "internal_"))
	engine := CreateAppEngineWithOptions(WithConfiguration(config))

	assert.False(t, engine.GetConfiguration().GetBool(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED))
	assert.Empty(t, engine.GetConfiguration().GetString(machinecredential.CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE))
}
