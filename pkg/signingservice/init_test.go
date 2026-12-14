package signingservice

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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

// Cancelling the invocation context stops the daemon, so Run sees a done context.
func TestRunUntilSignal_PassesTheParentCancellation(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	cancel()

	err := runUntilSignal(parent, func(ctx context.Context) error {
		<-ctx.Done()
		return nil
	})

	assert.NoError(t, err)
}
