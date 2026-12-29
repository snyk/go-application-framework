package app

import (
	"io"
	"log"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/constants"
	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configtest"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/profile"
	localworkflows "github.com/snyk/go-application-framework/pkg/local_workflows"
	"github.com/snyk/go-application-framework/pkg/workflow"
)

func newConfiguredTestEngine(t *testing.T, create func(...Opts) workflow.Engine) workflow.Engine {
	t.Helper()
	engine := create(WithConfiguration(configuration.NewWithOpts()), WithLogger(log.New(io.Discard, "", 0)))
	require.NotNil(t, engine)
	return engine
}

func Test_CreateConfiguredEngine_registersOnlyTheWorkflowsOfTheCaller(t *testing.T) {
	engine := newConfiguredTestEngine(t, CreateConfiguredEngineWithOptions)
	engine.AddExtensionInitializer(localworkflows.InitMachineEnrollWorkflow)

	require.NoError(t, engine.Init())

	assert.Equal(t, []workflow.Identifier{localworkflows.WORKFLOWID_MACHINE_ENROLL}, engine.GetWorkflows())
}

func Test_CreateConfiguredEngine_registersNoWorkflowByItself(t *testing.T) {
	engine := newConfiguredTestEngine(t, CreateConfiguredEngineWithOptions)

	require.NoError(t, engine.Init())

	assert.Empty(t, engine.GetWorkflows())
	_, err := engine.Invoke(localworkflows.WORKFLOWID_MACHINE_ENROLL)
	assert.Error(t, err)
}

func Test_CreateConfiguredEngine_hasTheConfigurationDefaultsOfTheAppEngine(t *testing.T) {
	configtest.IsolateEnvironmentForTest(t, "SNYK_API", "SNYK_CONFIG_PROFILE_DIR", "INTERNAL_MANAGED_MODE_SYSTEM_SCOPE_ENABLED")
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	configured := newConfiguredTestEngine(t, CreateConfiguredEngineWithOptions)
	require.NoError(t, configured.Init())
	full := newConfiguredTestEngine(t, CreateAppEngineWithOptions)
	require.NoError(t, full.Init())

	config := configured.GetConfiguration()
	assert.Equal(t, constants.SNYK_DEFAULT_API_URL, config.GetString(configuration.API_URL))
	assert.False(t, config.GetBool(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED))
	assert.NotEmpty(t, config.GetString(profile.DirKey))
	for _, key := range []string{
		configuration.API_URL,
		configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED,
		profile.DirKey,
		auth.CONFIG_KEY_ACTIVE_CREDENTIAL,
	} {
		assert.Equal(t, full.GetConfiguration().Get(key), config.Get(key), key)
	}
}
