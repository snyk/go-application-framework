package workflow

import (
	"context"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/rs/zerolog"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/pkg/analytics"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/runtimeinfo"
)

func Test_EngineWrapper_Invoke(t *testing.T) {
	engine := NewWorkFlowEngine(configuration.NewWithOpts())
	test1Id := NewWorkflowIdentifier("test1")
	noOpWorkflowOptions := ConfigurationOptionsFromFlagset(pflag.NewFlagSet("", pflag.ContinueOnError))
	input := []Data{NewData(NewTypeIdentifier(test1Id, "input"), "random", nil)}
	counter := 0

	wrapper := engineWrapper{
		WrappedEngine:                   engine,
		defaultInstrumentationCollector: analytics.NewInstrumentationCollector(),
	}

	_, err := wrapper.Register(test1Id, noOpWorkflowOptions, func(invocation InvocationContext, input []Data) ([]Data, error) {
		invocation.GetAnalytics().AddExtensionIntegerValue(fmt.Sprintf("%d", counter), counter)
		counter += 1
		return input, nil
	})
	assert.NoError(t, err)

	err = wrapper.Init()
	assert.NoError(t, err)
	// the engine sets the base stack on every wrapper it builds for an invocation, this literal is built by the test
	wrapper.invocationBase = engine.GetNetworkAccess()

	output, err := wrapper.Invoke(test1Id)
	assert.NoError(t, err)
	assert.Empty(t, output)

	output, err = wrapper.InvokeWithInput(test1Id, input)
	assert.NoError(t, err)
	assert.Equal(t, input, output)

	output, err = wrapper.InvokeWithConfig(test1Id, configuration.NewWithOpts())
	assert.NoError(t, err)
	assert.Empty(t, output)

	output, err = wrapper.InvokeWithInputAndConfig(test1Id, input, configuration.NewWithOpts())
	assert.NoError(t, err)
	assert.Equal(t, input, output)

	assert.Equal(t, 4, counter)

	// ensure the provided collector has the expected data
	instrumentationData, err := analytics.GetV2InstrumentationObject(wrapper.defaultInstrumentationCollector)
	assert.NoError(t, err)
	assert.NotNil(t, instrumentationData)

	extension := *instrumentationData.Data.Attributes.Interaction.Extension
	for i := range counter {
		assert.Equal(t, float64(i), extension[fmt.Sprintf("test1::%d", i)])
	}
}

func Test_EngineWrapper_HookRecursionGuard(t *testing.T) {
	engine := NewWorkFlowEngine(configuration.NewWithOpts())

	reportWfId := NewWorkflowIdentifier("report")
	outerWfId := NewWorkflowIdentifier("outer")
	noOpWorkflowOptions := ConfigurationOptionsFromFlagset(pflag.NewFlagSet("", pflag.ContinueOnError))

	reportCallCount := 0
	_, err := engine.Register(reportWfId, noOpWorkflowOptions, func(invocation InvocationContext, input []Data) ([]Data, error) {
		reportCallCount++
		return nil, nil
	})
	assert.NoError(t, err)

	_, err = engine.Register(outerWfId, noOpWorkflowOptions, func(invocation InvocationContext, input []Data) ([]Data, error) {
		return nil, nil
	})
	assert.NoError(t, err)

	hookCallCount := 0
	err = AddPostInvokeHook(engine, func(ctx context.Context, eng Engine, output InvokeOutput) {
		hookCallCount++
		_, invokeErr := eng.Invoke(reportWfId)
		assert.NoError(t, invokeErr)
	})
	assert.NoError(t, err)

	err = engine.Init()
	assert.NoError(t, err)

	_, err = engine.Invoke(outerWfId)
	assert.NoError(t, err)

	assert.Equal(t, 1, hookCallCount, "hook should fire exactly once, not recursively")
	assert.Equal(t, 1, reportCallCount, "report workflow should be invoked once from the hook")
}

func Test_EngineWrapper_Accessors(t *testing.T) {
	test1Id := NewWorkflowIdentifier("test1")
	noOpWorkflowOptions := ConfigurationOptionsFromFlagset(pflag.NewFlagSet("", pflag.ContinueOnError))
	logger := zerolog.Nop()

	engine := NewWorkFlowEngine(configuration.NewWithOpts())
	wrapper := engineWrapper{
		WrappedEngine: engine,
	}

	_, err := wrapper.Register(test1Id, noOpWorkflowOptions, func(invocation InvocationContext, input []Data) ([]Data, error) { return nil, nil })
	assert.NoError(t, err)

	wrapper.SetRuntimeInfo(runtimeinfo.New(runtimeinfo.WithName("myapp")))
	wrapper.SetLogger(&logger)
	wrapper.SetUserInterface(nil)

	assert.Equal(t, engine.GetLogger(), wrapper.GetLogger())
	assert.Equal(t, engine.GetConfiguration(), wrapper.GetConfiguration())
	assert.Equal(t, engine.GetAnalytics(), wrapper.GetAnalytics())
	assert.Equal(t, engine.GetNetworkAccess(), wrapper.GetNetworkAccess())
	assert.Equal(t, engine.GetRuntimeInfo(), wrapper.GetRuntimeInfo())
	assert.Equal(t, engine.GetWorkflows(), wrapper.GetWorkflows())
	assert.Equal(t, engine.GetUserInterface(), wrapper.GetUserInterface())

	a, aOk := wrapper.GetWorkflow(test1Id)
	b, bOk := engine.GetWorkflow(test1Id)
	assert.Equal(t, aOk, bOk)
	assert.Equal(t, a, b)
}

// Test_EngineWrapper_SetConfigurationPanics checks that the wrapper never replaces the configuration of the engine.
func Test_EngineWrapper_SetConfigurationPanics(t *testing.T) {
	engine := NewWorkFlowEngine(configuration.NewWithOpts())
	wrapper := engineWrapper{WrappedEngine: engine}
	before := engine.GetConfiguration()

	assert.PanicsWithValue(t, sandboxConfigPanic, func() {
		wrapper.SetConfiguration(configuration.NewWithOpts())
	})
	assert.Same(t, before, engine.GetConfiguration())
}

// Test_EngineWrapper_SetConfigurationInPostInvokeHookIsLogged checks that a post-invoke hook which calls SetConfiguration on the
// engine it is given does not replace the configuration, and that the engine logs the panic instead of raising it.
func Test_EngineWrapper_SetConfigurationInPostInvokeHookIsLogged(t *testing.T) {
	engine := NewWorkFlowEngine(configuration.NewWithOpts())
	var logs lockedBuffer
	logger := zerolog.New(&logs)
	engine.SetLogger(&logger)
	replacement := configuration.NewInMemory()
	replacement.Set(probeConfigKey, "replacement")
	engineConfig := engine.GetConfiguration()
	rootID := NewWorkflowIdentifier("root")
	noOpWorkflowOptions := ConfigurationOptionsFromFlagset(pflag.NewFlagSet("", pflag.ContinueOnError))
	_, err := engine.Register(rootID, noOpWorkflowOptions, func(InvocationContext, []Data) ([]Data, error) { return nil, nil })
	assert.NoError(t, err)
	assert.NoError(t, AddPostInvokeHook(engine, func(_ context.Context, eng Engine, _ InvokeOutput) {
		eng.SetConfiguration(replacement)
	}))
	assert.NoError(t, engine.Init())

	_, err = engine.Invoke(rootID)

	assert.NoError(t, err)
	assert.Same(t, engineConfig, engine.GetConfiguration())
	assert.Contains(t, logs.String(), sandboxConfigPanic)
}

// Test_EngineWrapper_InvokeWithoutInvocationBasePanics checks that a nested invocation through a wrapper that has no base
// stack fails with a clear panic before it reaches the engine, instead of panicking while the engine lock is held.
func Test_EngineWrapper_InvokeWithoutInvocationBasePanics(t *testing.T) {
	wrapper := engineWrapper{WrappedEngine: NewWorkFlowEngine(configuration.NewWithOpts())}

	assert.PanicsWithValue(t, "nested invocation through an engine wrapper without an invocation base", func() {
		_, err := wrapper.Invoke(NewWorkflowIdentifier("missing"))
		assert.NoError(t, err) // not reached: the invocation panics first
	})
}

func Test_EngineWrapper_NetworkAccessChangesDuringNestedInvokesAreRaceFree(t *testing.T) {
	// every change runs on its own: a lock taken by another change would order it before the concurrent clone
	run := func(t *testing.T, change func(accessor Engine, i int)) (http.Header, *zerolog.Logger) {
		t.Helper()
		engine := NewWorkFlowEngine(configuration.NewWithOpts())
		server, headers := newHeaderRecorder(t)
		var nestedLogger atomic.Pointer[zerolog.Logger]
		noOpWorkflowOptions := ConfigurationOptionsFromFlagset(pflag.NewFlagSet("", pflag.ContinueOnError))
		nestedID := NewWorkflowIdentifier("nested")
		_, err := engine.Register(nestedID, noOpWorkflowOptions, func(ictx InvocationContext, _ []Data) ([]Data, error) {
			nestedLogger.Store(ictx.GetNetworkAccess().GetLogger())
			return nil, probeFetch(ictx, server.URL, "/nested")
		})
		require.NoError(t, err)
		rootID := NewWorkflowIdentifier("root")
		_, err = engine.Register(rootID, noOpWorkflowOptions, func(ictx InvocationContext, _ []Data) ([]Data, error) {
			accessor := ictx.GetEngine()
			invokeErr := make(chan error, 1)
			go func() {
				var nestedErr error
				for range 50 {
					if _, nestedErr = accessor.Invoke(nestedID); nestedErr != nil {
						break
					}
				}
				invokeErr <- nestedErr
			}()
			for i := range 50 {
				change(accessor, i)
			}
			if nestedErr := <-invokeErr; nestedErr != nil {
				return nil, nestedErr
			}
			return accessor.Invoke(nestedID)
		})
		require.NoError(t, err)
		require.NoError(t, engine.Init())

		_, err = engine.Invoke(rootID)

		require.NoError(t, err)
		return headers.must(t, "/nested"), nestedLogger.Load()
	}

	t.Run("header", func(t *testing.T) {
		received, _ := run(t, func(accessor Engine, i int) {
			accessor.GetNetworkAccess().AddHeaderField("X-Race-Free", fmt.Sprintf("v%d", i))
		})
		assert.Contains(t, received.Values("X-Race-Free"), "v49")
	})
	t.Run("middleware", func(t *testing.T) {
		received, _ := run(t, func(accessor Engine, _ int) {
			accessor.GetNetworkAccess().AddMiddleware(func(next http.RoundTripper) http.RoundTripper {
				return probeRoundTripFunc(func(r *http.Request) (*http.Response, error) {
					marked := r.Clone(r.Context())
					marked.Header.Set("X-Middleware", "yes")
					return next.RoundTrip(marked)
				})
			})
		})
		assert.Equal(t, "yes", received.Get("X-Middleware"))
	})
	t.Run("logger", func(t *testing.T) {
		var last *zerolog.Logger
		_, nestedLogger := run(t, func(accessor Engine, _ int) {
			last = &zerolog.Logger{}
			accessor.SetLogger(last)
		})
		assert.Same(t, last, nestedLogger)
	})
}
