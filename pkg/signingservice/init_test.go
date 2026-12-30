package signingservice

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/signingwire"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/workflow"
)

// Init registers the signing service as a hidden workflow whose command is `signing-service start`.
func TestInit_RegistersHiddenSigningServiceStart(t *testing.T) {
	engine := workflow.NewWorkFlowEngine(configuration.NewWithOpts())
	require.NoError(t, Init(engine))
	require.NoError(t, engine.Init())

	entry, ok := engine.GetWorkflow(WORKFLOWID)
	require.True(t, ok, "Init must register the signing service workflow")
	assert.False(t, entry.IsVisible(), "the signing service must stay hidden from help")
	assert.Equal(t, "signing-service start", workflow.GetCommandFromWorkflowIdentifier(WORKFLOWID))
}

// The identifier is part of the command surface, so it is pinned as a string.
func TestWorkflowIdentifier_IsPinned(t *testing.T) {
	assert.Equal(t, "flw://signing-service.start", WORKFLOWID.String())
}

// An error from Run reaches the caller unchanged, so the CLI's normal error path prints it.
func TestRunUntilSignal_ReturnsTheRunError(t *testing.T) {
	sentinel := errors.New("key file is not usable")

	err := runUntilSignal(context.Background(), func(context.Context) error { return sentinel })

	assert.ErrorIs(t, err, sentinel)
}

// Canceling the invocation context stops the daemon, so Run sees a done context.
func TestRunUntilSignal_PassesTheParentCancellation(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	cancel()

	err := runUntilSignal(parent, func(ctx context.Context) error {
		<-ctx.Done()
		return nil
	})

	assert.NoError(t, err)
}

// The workflow reads the service directory from its configuration and passes it to Run as an option. The
// directory is the only input: the callback reads nothing else.
func TestRunWithConfiguration_PassesTheServiceDirectoryToRun(t *testing.T) {
	config := configuration.NewWithOpts()
	config.Set(signingwire.ServiceDirConfigKey, "/srv/snyk-test")
	sentinel := errors.New("run was called")
	var got options

	err := runWithConfiguration(context.Background(), config, func(_ context.Context, opts ...Option) error {
		got = newOptions(opts...)
		return sentinel
	})

	assert.ErrorIs(t, err, sentinel, "the error from Run is returned unchanged")
	assert.Equal(t, "/srv/snyk-test", got.directory)
}

// Without the key the directory is empty, so Run uses the compiled-in paths.
func TestRunWithConfiguration_UnsetKeyPassesNoDirectory(t *testing.T) {
	var got options

	err := runWithConfiguration(context.Background(), configuration.NewWithOpts(),
		func(_ context.Context, opts ...Option) error {
			got = newOptions(opts...)
			return nil
		})

	require.NoError(t, err)
	assert.Empty(t, got.directory)
}

// The configuration key is read from the environment under the CLI's internal_ prefix, as a user or an
// administrator sets it: INTERNAL_MACHINE_CREDENTIAL_SERVICE_DIR.
func TestServiceDirectory_IsReadFromTheInternalEnvironmentVariable(t *testing.T) {
	t.Setenv("INTERNAL_MACHINE_CREDENTIAL_SERVICE_DIR", "/srv/from-env")
	config := configuration.NewWithOpts(configuration.WithSupportedEnvVarPrefixes("internal_"))

	assert.Equal(t, "/srv/from-env", config.GetString(signingwire.ServiceDirConfigKey))
}
