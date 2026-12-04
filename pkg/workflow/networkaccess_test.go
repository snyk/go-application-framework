package workflow_test

import (
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/mocks"
	"github.com/snyk/go-application-framework/pkg/networking"
	"github.com/snyk/go-application-framework/pkg/workflow"
)

func TestCreateNetworkAccessFromEngine_EngineConfigurationUsesEngineNetworkAccess(t *testing.T) {
	ctrl := gomock.NewController(t)
	config := configuration.NewInMemory()
	engineNetworkAccess := mocks.NewMockNetworkAccess(ctrl)
	engineNetworkAccess.EXPECT().GetConfiguration().Return(config).AnyTimes()
	engine := mocks.NewMockEngine(ctrl)
	engine.EXPECT().GetNetworkAccess().Return(engineNetworkAccess).AnyTimes()

	// no Clone or SetConfiguration is expected, an unexpected call fails the test
	require.Same(t, engineNetworkAccess, workflow.CreateNetworkAccessFromEngine(engine, config))
}

func TestCreateNetworkAccessFromEngine_OtherConfigurationUsesCloneBoundToIt(t *testing.T) {
	ctrl := gomock.NewController(t)
	config := configuration.NewInMemory()
	other := config.Clone()
	engineNetworkAccess := mocks.NewMockNetworkAccess(ctrl)
	clone := mocks.NewMockNetworkAccess(ctrl)
	engineNetworkAccess.EXPECT().GetConfiguration().Return(config).AnyTimes()
	engine := mocks.NewMockEngine(ctrl)
	engine.EXPECT().GetNetworkAccess().Return(engineNetworkAccess).AnyTimes()
	engineNetworkAccess.EXPECT().Clone().Return(clone)
	clone.EXPECT().SetConfiguration(other)

	require.Same(t, clone, workflow.CreateNetworkAccessFromEngine(engine, other))
}

func TestCreateNetworkAccessFromEngine_EngineConfigurationReturnsEngineNetworkAccess(t *testing.T) {
	config := configuration.NewWithOpts()
	engine := workflow.NewWorkFlowEngine(config)
	require.NoError(t, engine.Init())

	require.Same(t, engine.GetNetworkAccess(), workflow.CreateNetworkAccessFromEngine(engine, engine.GetConfiguration()))
}

func TestCreateNetworkAccessFromEngine_ConfigurationSetOnEngineUsesEngineNetworkAccess(t *testing.T) {
	oldConfig := configuration.NewWithOpts()
	engine := workflow.NewWorkFlowEngine(oldConfig)
	require.NoError(t, engine.Init())
	newConfig := oldConfig.Clone()
	newConfig.Set(configuration.API_URL, "https://api.eu.snyk.io")
	engine.SetConfiguration(newConfig)

	require.Same(t, engine.GetNetworkAccess(), workflow.CreateNetworkAccessFromEngine(engine, newConfig))

	previous := workflow.CreateNetworkAccessFromEngine(engine, oldConfig)
	require.NotSame(t, engine.GetNetworkAccess(), previous)
	require.Same(t, oldConfig, previous.GetConfiguration())
}

func TestCreateNetworkAccessFromEngine_CloneKeepsEngineNetworkAccessOnEngineConfiguration(t *testing.T) {
	config := configuration.NewWithOpts()
	engine := workflow.NewWorkFlowEngine(config)
	require.NoError(t, engine.Init())
	other := config.Clone()
	other.Set(configuration.API_URL, "https://api.eu.snyk.io")

	networkAccess := workflow.CreateNetworkAccessFromEngine(engine, other)

	require.NotSame(t, engine.GetNetworkAccess(), networkAccess)
	require.Same(t, other, networkAccess.GetConfiguration())
	require.Same(t, config, engine.GetNetworkAccess().GetConfiguration())
}

func TestCreateNetworkAccess_ReturnsCloneBoundToConfiguration(t *testing.T) {
	config := configuration.NewInMemory()
	base := networking.NewNetworkAccess(config)
	other := configuration.NewInMemory()

	bound := workflow.CreateNetworkAccess(base, other)

	require.NotNil(t, bound)
	require.NotSame(t, base, bound, "must always return a fresh clone")
	require.Same(t, other, bound.GetConfiguration())
	require.Same(t, config, base.GetConfiguration(), "base network access must keep its configuration")
}

func TestCreateNetworkAccess_AlwaysClonesEvenForBaseConfiguration(t *testing.T) {
	config := configuration.NewInMemory()
	base := networking.NewNetworkAccess(config)

	bound := workflow.CreateNetworkAccess(base, config)

	assert.NotSame(t, base, bound)
	assert.Same(t, config, bound.GetConfiguration())
}

// Test_CreateNetworkAccessFromEngine_InvocationWithConfigReturnsBaseOnlyForItsOwnConfiguration checks that, inside a root with
// its own configuration, the network access of the engine is the base stack of the invocation, bound to the configuration of
// the invocation. A request for the engine configuration gets a network access bound to the engine configuration instead.
func Test_CreateNetworkAccessFromEngine_InvocationWithConfigReturnsBaseOnlyForItsOwnConfiguration(t *testing.T) {
	engineConfig := configuration.NewInMemory()
	engine := workflow.NewWorkFlowEngine(engineConfig)
	invocationConfig := configuration.NewInMemory()
	id := workflow.NewWorkflowIdentifier("root")
	_, err := engine.Register(id, workflow.ConfigurationOptionsFromFlagset(pflag.NewFlagSet("root", pflag.ContinueOnError)),
		func(ictx workflow.InvocationContext, _ []workflow.Data) ([]workflow.Data, error) {
			base := ictx.GetEngine().GetNetworkAccess()
			assert.Same(t, invocationConfig, base.GetConfiguration())
			assert.Same(t, base, workflow.CreateNetworkAccessFromEngine(ictx.GetEngine(), invocationConfig))

			own := workflow.CreateNetworkAccessFromEngine(ictx.GetEngine(), engineConfig)
			assert.NotSame(t, base, own)
			assert.Same(t, engineConfig, own.GetConfiguration())
			return nil, nil
		})
	require.NoError(t, err)
	require.NoError(t, engine.Init())

	_, err = engine.Invoke(id, workflow.WithConfig(invocationConfig))

	require.NoError(t, err)
}
