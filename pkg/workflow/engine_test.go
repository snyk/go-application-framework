package workflow

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/snyk/error-catalog-golang-public/cli"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/constants"
	"github.com/snyk/go-application-framework/pkg/analytics"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/runtimeinfo"
)

var expectedDataIdentifier []Identifier

func addPostInvokeHook(t *testing.T, e Engine, hook PostInvokeHook) {
	t.Helper()
	err := AddPostInvokeHook(e, hook)
	assert.NoError(t, err)
}

func setupHookTestEngine(t *testing.T, name string, callback Callback) (Engine, Identifier) {
	t.Helper()
	engine := NewWorkFlowEngine(configuration.NewInMemory())
	wfId := NewWorkflowIdentifier(name)
	if callback == nil {
		callback = func(InvocationContext, []Data) ([]Data, error) { return nil, nil }
	}
	_, err := engine.Register(wfId, ConfigurationOptionsFromFlagset(pflag.NewFlagSet("", pflag.ContinueOnError)), callback)
	assert.NoError(t, err)
	return engine, wfId
}

func callback1(invocation InvocationContext, input []Data) ([]Data, error) {
	if len(input) <= 0 {
		return nil, fmt.Errorf("Empty input data!")
	}

	typeId := NewTypeIdentifier(invocation.GetWorkflowIdentifier(), "wfl1data")
	d := NewDataFromInput(input[0], typeId, "application/json", nil)
	expectedDataIdentifier[0] = d.GetIdentifier()
	invocation.GetLogger().Println("callback1", d)
	invocation.GetAnalytics().AddExtensionStringValue("hello", "callback1")
	return []Data{d}, nil
}

// create test workflow 2
func callback2(invocation InvocationContext, input []Data) ([]Data, error) {
	typeId := NewTypeIdentifier(invocation.GetWorkflowIdentifier(), "wfl2data")
	d := NewData(typeId, "application/json", nil)
	expectedDataIdentifier[1] = d.GetIdentifier()
	invocation.GetLogger().Println("callback2", d)
	invocation.GetAnalytics().AddExtensionStringValue("hello", "callback2")
	return []Data{d}, nil
}

func callback3(invocation InvocationContext, input []Data) ([]Data, error) {
	return nil, fmt.Errorf("Something went wrong")
}

func Test_EngineBasics(t *testing.T) {
	config := configuration.New()
	config.Set(configuration.DEBUG, true)
	engine := NewWorkFlowEngine(config)
	expectedWorkflowCount := 0
	expectedDataIdentifier = make([]Identifier, 2)

	workflowId1 := NewWorkflowIdentifier("cmd1")
	workflowId2 := NewWorkflowIdentifier("cmd2")
	workflowId3 := NewWorkflowIdentifier("cmd3")

	// create test workflow 1
	flagset1 := pflag.NewFlagSet("1", pflag.ExitOnError)
	entry1, err := engine.Register(workflowId1, ConfigurationOptionsFromFlagset(flagset1), callback1)
	expectedWorkflowCount++
	assert.Nil(t, err)
	assert.NotNil(t, entry1)

	// create test workflow 2
	flagset2 := pflag.NewFlagSet("2", pflag.ExitOnError)
	entry2, err := engine.Register(workflowId2, ConfigurationOptionsFromFlagset(flagset2), callback2)
	expectedWorkflowCount++
	assert.Nil(t, err)
	assert.NotNil(t, entry2)

	// create test workflow 3
	flagset3 := pflag.NewFlagSet("3", pflag.ExitOnError)
	entry3, err := engine.Register(workflowId3, ConfigurationOptionsFromFlagset(flagset3), callback3)
	expectedWorkflowCount++
	assert.Nil(t, err)
	assert.NotNil(t, entry3)

	// method under test: GetWorkflows()
	workflowIds := engine.GetWorkflows()
	assert.Equal(t, expectedWorkflowCount, len(workflowIds))

	assert.Nil(t, engine.GetAnalytics())

	// method under test: Init()
	err = engine.Init()
	assert.Nil(t, err)

	assert.NotNil(t, engine.GetAnalytics())

	// method under test: Invoke()
	copyOfId := *workflowId2
	actualData1, err := engine.Invoke(&copyOfId)
	assert.Nil(t, err)
	assert.NotNil(t, actualData1)
	assert.NotNil(t, actualData1[0])
	assert.Equal(t, expectedDataIdentifier[1], actualData1[0].GetIdentifier())

	// method under test: Invoke()
	actualData2, err := engine.InvokeWithInput(workflowId1, actualData1)
	assert.Nil(t, err)
	assert.NotNil(t, actualData2)
	assert.NotNil(t, actualData2[0])
	assert.Equal(t, expectedDataIdentifier[0], actualData2[0].GetIdentifier())
	assert.NotEqual(t, expectedDataIdentifier[0], expectedDataIdentifier[1])
	assert.Equal(t, expectedDataIdentifier[0].Fragment, expectedDataIdentifier[1].Fragment)

	// method under test: Invoke() a workflow that always returns an error
	actualData3, err := engine.Invoke(workflowId3)
	assert.NotNil(t, err)
	assert.Nil(t, actualData3)
	fmt.Printf("%#v\n", err)

	// method under test: Invoke() with a non-exitsing id
	actualData4, err := engine.Invoke(NewWorkflowIdentifier("not existing"))
	assert.NotNil(t, err)
	assert.Nil(t, actualData4)
	fmt.Printf("%#v\n", err)

	obj, err := analytics.GetV2InstrumentationObject(engine.GetAnalytics().GetInstrumentation())
	assert.NoError(t, err)
	assert.NotNil(t, obj)

	extension := *obj.Data.Attributes.Interaction.Extension
	assert.Equal(t, "callback1", extension["cmd1::hello"])
	assert.Equal(t, "callback2", extension["cmd2::hello"])
}

func Test_EngineBasics_InvokeWithCollector(t *testing.T) {
	engine := NewWorkFlowEngine(configuration.NewWithOpts())
	collector := analytics.NewInstrumentationCollector()

	expectedKey := "some"
	expectedValue := "value"

	test1Id := NewWorkflowIdentifier("test1")
	test2Id := NewWorkflowIdentifier("test2")
	noOpWorkflowOptions := ConfigurationOptionsFromFlagset(pflag.NewFlagSet("", pflag.ContinueOnError))
	input := []Data{NewData(NewTypeIdentifier(test1Id, "input"), "random", nil)}

	_, err := engine.Register(test1Id, noOpWorkflowOptions, func(invocation InvocationContext, input []Data) ([]Data, error) {
		invocation.GetAnalytics().AddExtensionStringValue(expectedKey, expectedValue)
		return invocation.GetEngine().Invoke(test2Id, WithInput(input)) // without specifying the collector, Invoke will use the default
	})
	assert.NoError(t, err)

	_, err = engine.Register(test2Id, noOpWorkflowOptions, func(invocation InvocationContext, input []Data) ([]Data, error) {
		invocation.GetAnalytics().AddExtensionStringValue(expectedKey, expectedValue)
		return input, nil
	})
	assert.NoError(t, err)

	err = engine.Init()
	assert.NoError(t, err)

	testcases := []struct {
		name            string
		invokeOptions   []EngineInvokeOption
		assertCollector analytics.InstrumentationCollector
	}{
		{
			name:            "Use specified Instrumentation Collector",
			assertCollector: collector,
			invokeOptions:   []EngineInvokeOption{WithInput(input), WithInstrumentationCollector(collector)},
		},
		{
			name:            "Use default Instrumentation Collector",
			assertCollector: engine.GetAnalytics().GetInstrumentation(),
			invokeOptions:   []EngineInvokeOption{WithInput(input)},
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			// invoke method under test, case collector is specified
			output, err := engine.Invoke(test1Id, tc.invokeOptions...)
			assert.NoError(t, err)
			assert.Equal(t, input, output)

			// ensure the provided collector has the expected data
			instrumentationData, err := analytics.GetV2InstrumentationObject(tc.assertCollector)
			assert.NoError(t, err)
			assert.NotNil(t, instrumentationData)

			extension := *instrumentationData.Data.Attributes.Interaction.Extension
			assert.Equal(t, expectedValue, extension["test1::some"])
			assert.Equal(t, expectedValue, extension["test2::some"])
		})
	}
}

func Test_EngineRegisterErrorHandling(t *testing.T) {
	configuration := configuration.New()
	engine := NewWorkFlowEngine(configuration)

	flagset := pflag.NewFlagSet("1", pflag.ExitOnError)
	callback := func(invocation InvocationContext, input []Data) ([]Data, error) {
		return nil, nil
	}

	entry, err := engine.Register(nil, ConfigurationOptionsFromFlagset(flagset), callback)
	assert.NotNil(t, err)
	assert.Nil(t, entry)

	entry, err = engine.Register(&url.URL{}, nil, callback)
	assert.NotNil(t, err)
	assert.Nil(t, entry)

	entry, err = engine.Register(&url.URL{}, ConfigurationOptionsFromFlagset(flagset), nil)
	assert.NotNil(t, err)
	assert.Nil(t, entry)
}

func Test_Engine_SetterGlobalValues(t *testing.T) {
	config := configuration.NewWithOpts(configuration.WithSupportedEnvVarPrefixes("snyk_"))
	config2 := configuration.NewWithOpts(configuration.WithSupportedEnvVarPrefixes("snyk_"))
	logger2 := &zerolog.Logger{}

	engine := NewWorkFlowEngine(config)

	err := engine.Init()
	logger := engine.GetLogger()
	assert.Nil(t, err)

	engine.SetConfiguration(config2)
	assert.Equal(t, config2, engine.GetConfiguration())
	assert.Equal(t, config2, engine.GetNetworkAccess().GetConfiguration())
	assert.NotEqual(t, config, engine.GetConfiguration())

	engine.SetLogger(logger2)
	assert.Equal(t, logger2, engine.GetLogger())
	assert.Equal(t, logger2, engine.GetNetworkAccess().GetLogger())
	assert.NotEqual(t, logger, engine.GetLogger())
}

func Test_Engine_SetterRuntimeInfo(t *testing.T) {
	ri := runtimeinfo.New(runtimeinfo.WithName("some-app"), runtimeinfo.WithVersion("1.2.3"))
	config := configuration.NewInMemory()
	engine := NewWorkFlowEngine(config)

	engine.SetRuntimeInfo(ri)

	assert.Equal(t, "some-app", engine.GetRuntimeInfo().GetName())
	assert.Equal(t, "1.2.3", engine.GetRuntimeInfo().GetVersion())
}

func Test_Engine_RuntimeInfo(t *testing.T) {
	t.Run("is nil when the host did not set one", func(t *testing.T) {
		engine := NewWorkFlowEngine(configuration.NewInMemory())

		assert.Nil(t, engine.GetRuntimeInfo())
	})

	t.Run("reads the machine id from the configuration on every call", func(t *testing.T) {
		config := configuration.NewInMemory()
		config.Set(configuration.MACHINE_ID, runtimeinfo.Machine{ID: "initial"})
		engine := NewWorkFlowEngine(config)
		engine.SetRuntimeInfo(runtimeinfo.New())
		ri := engine.GetRuntimeInfo()

		config.Set(configuration.MACHINE_ID, runtimeinfo.Machine{ID: "changed"})

		machine, err := ri.GetMachineID()

		assert.NoError(t, err)
		assert.Equal(t, "changed", machine.ID)
	})

	t.Run("returns ErrNoMachineID for a MACHINE_ID value that is a plain string", func(t *testing.T) {
		config := configuration.NewInMemory()
		config.Set(configuration.MACHINE_ID, "plain-string-id")
		engine := NewWorkFlowEngine(config)
		engine.SetRuntimeInfo(runtimeinfo.New())

		_, err := engine.GetRuntimeInfo().GetMachineID()

		assert.ErrorIs(t, err, runtimeinfo.ErrNoMachineID)
	})

	t.Run("reads the machine id from a configuration set later", func(t *testing.T) {
		engine := NewWorkFlowEngine(configuration.NewInMemory())
		engine.SetRuntimeInfo(runtimeinfo.New())
		replacement := configuration.NewInMemory()
		replacement.Set(configuration.MACHINE_ID, runtimeinfo.Machine{ID: "replacement"})

		engine.SetConfiguration(replacement)

		machine, err := engine.GetRuntimeInfo().GetMachineID()

		assert.NoError(t, err)
		assert.Equal(t, "replacement", machine.ID)
	})

	t.Run("reports no machine id when the configured value is empty", func(t *testing.T) {
		config := configuration.NewInMemory()
		config.Set(configuration.MACHINE_ID, runtimeinfo.Machine{})
		engine := NewWorkFlowEngine(config)
		engine.SetRuntimeInfo(runtimeinfo.New())

		machine, err := engine.GetRuntimeInfo().GetMachineID()

		assert.ErrorIs(t, err, runtimeinfo.ErrNoMachineID)
		assert.Empty(t, machine.ID)
	})

	t.Run("returns the error of the configuration when the machine id cannot be resolved", func(t *testing.T) {
		resolveErr := errors.New("machine id resolution failed")
		config := configuration.NewInMemory()
		config.AddDefaultValue(configuration.MACHINE_ID, func(configuration.Configuration, interface{}) (interface{}, error) {
			return nil, resolveErr
		})
		engine := NewWorkFlowEngine(config)
		engine.SetRuntimeInfo(runtimeinfo.New())

		machine, err := engine.GetRuntimeInfo().GetMachineID()

		assert.ErrorIs(t, err, resolveErr)
		assert.Empty(t, machine.ID)
	})

	t.Run("returns the machine id together with the error it was resolved with", func(t *testing.T) {
		resolveErr := cli.NewMachineIDFileUnreadableError("unreadable")
		config := configuration.NewInMemory()
		config.AddDefaultValue(configuration.MACHINE_ID, func(configuration.Configuration, interface{}) (interface{}, error) {
			return runtimeinfo.Machine{ID: "resolved"}, resolveErr
		})
		engine := NewWorkFlowEngine(config)
		engine.SetRuntimeInfo(runtimeinfo.New())

		machine, err := engine.GetRuntimeInfo().GetMachineID()

		var catalogErr snyk_errors.Error
		assert.ErrorAs(t, err, &catalogErr)
		assert.Equal(t, resolveErr.ErrorCode, catalogErr.ErrorCode)
		assert.Equal(t, "resolved", machine.ID)
	})

	t.Run("keeps the details given with no machine id", func(t *testing.T) {
		details := cli.NewMachineIDNotPersistedError("not persisted")
		config := configuration.NewInMemory()
		config.AddDefaultValue(configuration.MACHINE_ID, func(configuration.Configuration, interface{}) (interface{}, error) {
			return runtimeinfo.Machine{}, errors.Join(runtimeinfo.ErrNoMachineID, details)
		})
		engine := NewWorkFlowEngine(config)
		engine.SetRuntimeInfo(runtimeinfo.New())

		machine, err := engine.GetRuntimeInfo().GetMachineID()

		assert.ErrorIs(t, err, runtimeinfo.ErrNoMachineID)
		var catalogErr snyk_errors.Error
		assert.ErrorAs(t, err, &catalogErr)
		assert.Equal(t, details.ErrorCode, catalogErr.ErrorCode)
		assert.Empty(t, machine.ID)
	})

	t.Run("reports exactly ErrNoMachineID when no details are given", func(t *testing.T) {
		config := configuration.NewInMemory()
		config.AddDefaultValue(configuration.MACHINE_ID, func(configuration.Configuration, interface{}) (interface{}, error) {
			return runtimeinfo.Machine{}, runtimeinfo.ErrNoMachineID
		})
		engine := NewWorkFlowEngine(config)
		engine.SetRuntimeInfo(runtimeinfo.New())

		_, err := engine.GetRuntimeInfo().GetMachineID()

		assert.Equal(t, runtimeinfo.ErrNoMachineID, err)
	})

	t.Run("updates the application information of the host", func(t *testing.T) {
		hostRuntimeInfo := runtimeinfo.New(runtimeinfo.WithName("some-app"), runtimeinfo.WithVersion("1.0.0"))
		engine := NewWorkFlowEngine(configuration.NewInMemory())
		engine.SetRuntimeInfo(hostRuntimeInfo)

		engine.GetRuntimeInfo().SetVersion("2.0.0")
		engine.GetRuntimeInfo().SetName("other-app")

		assert.Equal(t, "2.0.0", hostRuntimeInfo.GetVersion())
		assert.Equal(t, "other-app", hostRuntimeInfo.GetName())
	})

	t.Run("provides the machine id through an engine wrapper", func(t *testing.T) {
		config := configuration.NewInMemory()
		config.Set(configuration.MACHINE_ID, runtimeinfo.Machine{ID: "wrapped"})
		engine := NewWorkFlowEngine(config)
		engine.SetRuntimeInfo(runtimeinfo.New())
		wrapper := &engineWrapper{WrappedEngine: engine}

		machine, err := wrapper.GetRuntimeInfo().GetMachineID()

		assert.NoError(t, err)
		assert.Equal(t, "wrapped", machine.ID)
	})
}

func Test_Engine_ClonedNetworkAccess(t *testing.T) {
	valueName := "randomValue"
	expected := 815
	config := configuration.NewInMemory()
	config.Set(valueName, expected)

	engine := NewWorkFlowEngine(config)

	workflowId := NewWorkflowIdentifier("cmd")
	_, err := engine.Register(workflowId, ConfigurationOptionsFromFlagset(pflag.NewFlagSet("1", pflag.ExitOnError)), func(invocation InvocationContext, input []Data) ([]Data, error) {
		assert.Equal(t, expected, invocation.GetNetworkAccess().GetConfiguration().GetInt(valueName))
		assert.Equal(t, expected, invocation.GetConfiguration().GetInt(valueName))

		newValue := 1

		// changing the network configuration inside a callback
		invocation.GetNetworkAccess().GetConfiguration().Set(valueName, newValue)

		assert.Equal(t, newValue, invocation.GetNetworkAccess().GetConfiguration().GetInt(valueName))
		assert.Equal(t, newValue, invocation.GetConfiguration().GetInt(valueName))
		return []Data{}, nil
	})
	assert.NoError(t, err)

	err = engine.Init()
	assert.NoError(t, err)

	_, err = engine.Invoke(workflowId)
	assert.NoError(t, err)

	// ensure that the config value in the original config wasn't changed
	actual := config.GetInt(valueName)
	assert.Equal(t, expected, actual)
}

func Test_GetCommandFromWorkflowIdentifier(t *testing.T) {
	tests := []struct {
		name     string
		id       Identifier
		expected string
	}{
		{"valid workflow id", NewWorkflowIdentifier("snyk test"), "snyk test"},
		{"single word", NewWorkflowIdentifier("analyze"), "analyze"},
		{"nil id", nil, ""},
		{"non-flw scheme", &url.URL{Scheme: "http", Host: "example"}, ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, GetCommandFromWorkflowIdentifier(tc.id))
		})
	}
}

func Test_GetGlobalConfiguration(t *testing.T) {
	opts := GetGlobalConfiguration()
	assert.NotNil(t, opts)

	fs := FlagsetFromConfigurationOptions(opts)
	assert.NotNil(t, fs)
	assert.NotNil(t, fs.Lookup(configuration.ORGANIZATION))
	assert.NotNil(t, fs.Lookup(configuration.TENANT))
	assert.NotNil(t, fs.Lookup(configuration.DEBUG))
	assert.NotNil(t, fs.Lookup(configuration.INSECURE_HTTPS))
	assert.NotNil(t, fs.Lookup(configuration.FLAG_FOLLOW_SYMLINKS))
}

func Test_GlobalTenantFlag_isVisibleToInvokedWorkflow(t *testing.T) {
	config := configuration.NewInMemory()
	globalFlags := FlagsetFromConfigurationOptions(GetGlobalConfiguration())
	require.NoError(t, globalFlags.Parse([]string{"--tenant", "my-tenant"}))
	require.NoError(t, config.AddFlagSet(globalFlags))

	engine := NewWorkFlowEngine(config)
	wfId := NewWorkflowIdentifier("tenanttest")
	var seenTenant string
	_, err := engine.Register(wfId, ConfigurationOptionsFromFlagset(pflag.NewFlagSet("tenanttest", pflag.ContinueOnError)), func(invocation InvocationContext, _ []Data) ([]Data, error) {
		seenTenant = invocation.GetConfiguration().GetString(configuration.TENANT)
		return nil, nil
	})
	require.NoError(t, err)
	require.NoError(t, engine.Init())

	_, err = engine.Invoke(wfId)
	require.NoError(t, err)
	assert.Equal(t, "my-tenant", seenTenant)
}

func Test_EngineImpl_InvokeWithConfig(t *testing.T) {
	config := configuration.NewInMemory()
	engine := NewWorkFlowEngine(config)

	wfId := NewWorkflowIdentifier("cfgtest")
	flagset := pflag.NewFlagSet("cfg", pflag.ContinueOnError)
	_, err := engine.Register(wfId, ConfigurationOptionsFromFlagset(flagset), func(invocation InvocationContext, input []Data) ([]Data, error) {
		return nil, nil
	})
	assert.NoError(t, err)

	err = engine.Init()
	assert.NoError(t, err)

	output, err := engine.Invoke(wfId, WithConfig(configuration.NewInMemory()))
	assert.NoError(t, err)
	assert.Nil(t, output)
}

func Test_EngineImpl_InvokeWithInputAndConfig(t *testing.T) {
	config := configuration.NewInMemory()
	engine := NewWorkFlowEngine(config)

	wfId := NewWorkflowIdentifier("iactest")
	flagset := pflag.NewFlagSet("iac", pflag.ContinueOnError)
	_, err := engine.Register(wfId, ConfigurationOptionsFromFlagset(flagset), func(invocation InvocationContext, input []Data) ([]Data, error) {
		return input, nil
	})
	assert.NoError(t, err)

	err = engine.Init()
	assert.NoError(t, err)

	inputData := []Data{NewData(NewTypeIdentifier(wfId, "d"), "text/plain", nil)}
	output, err := engine.Invoke(wfId, WithInput(inputData), WithConfig(configuration.NewInMemory()))
	assert.NoError(t, err)
	assert.Equal(t, inputData, output)
}

func Test_EngineImpl_AddExtensionInitializer(t *testing.T) {
	config := configuration.NewInMemory()
	engine := NewWorkFlowEngine(config)

	initCalled := false
	engine.AddExtensionInitializer(func(e Engine) error {
		initCalled = true
		return nil
	})

	err := engine.Init()
	assert.NoError(t, err)
	assert.True(t, initCalled)
}

func Test_EngineImpl_AddExtensionInitializer_Error(t *testing.T) {
	config := configuration.NewInMemory()
	engine := NewWorkFlowEngine(config)

	engine.AddExtensionInitializer(func(e Engine) error {
		return fmt.Errorf("init failed")
	})

	err := engine.Init()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "init failed")
}

func Test_EngineImpl_InvokeBeforeInit(t *testing.T) {
	config := configuration.NewInMemory()
	engine := NewWorkFlowEngine(config)

	wfId := NewWorkflowIdentifier("noinit")
	flagset := pflag.NewFlagSet("ni", pflag.ContinueOnError)
	_, err := engine.Register(wfId, ConfigurationOptionsFromFlagset(flagset), func(invocation InvocationContext, input []Data) ([]Data, error) {
		return nil, nil
	})
	assert.NoError(t, err)

	_, err = engine.Invoke(wfId)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "initialized")
}

func Test_EntryImpl_Methods(t *testing.T) {
	config := configuration.NewInMemory()
	engine := NewWorkFlowEngine(config)

	wfId := NewWorkflowIdentifier("entrytest")
	flagset := pflag.NewFlagSet("e", pflag.ContinueOnError)
	cfgOpts := ConfigurationOptionsFromFlagset(flagset)

	entry, err := engine.Register(wfId, cfgOpts, func(invocation InvocationContext, input []Data) ([]Data, error) {
		return nil, nil
	})
	assert.NoError(t, err)

	// GetConfigurationOptions
	assert.Equal(t, cfgOpts, entry.GetConfigurationOptions())

	// IsVisible (default true)
	assert.True(t, entry.IsVisible())

	// SetVisibility
	entry.SetVisibility(false)
	assert.False(t, entry.IsVisible())

	entry.SetVisibility(true)
	assert.True(t, entry.IsVisible())

	// GetEntryPoint
	assert.NotNil(t, entry.GetEntryPoint())
}

func Test_InvocationContext_AllMethods(t *testing.T) {
	config := configuration.NewInMemory()
	engine := NewWorkFlowEngine(config)

	wfId := NewWorkflowIdentifier("ictxtest")
	flagset := pflag.NewFlagSet("ic", pflag.ContinueOnError)

	ri := runtimeinfo.New(runtimeinfo.WithName("test-app"))
	engine.SetRuntimeInfo(ri)

	_, err := engine.Register(wfId, ConfigurationOptionsFromFlagset(flagset), func(invocation InvocationContext, input []Data) ([]Data, error) {
		// Context
		ctx := invocation.Context()
		assert.NotNil(t, ctx)

		// GetEnhancedLogger
		assert.NotNil(t, invocation.GetEnhancedLogger())

		// GetUserInterface
		assert.NotNil(t, invocation.GetUserInterface())

		// GetRuntimeInfo
		assert.Equal(t, "test-app", invocation.GetRuntimeInfo().GetName())

		// GetWorkflowIdentifier
		assert.Equal(t, wfId.String(), invocation.GetWorkflowIdentifier().String())

		// GetConfiguration
		assert.NotNil(t, invocation.GetConfiguration())

		// GetEngine
		assert.NotNil(t, invocation.GetEngine())

		// GetAnalytics
		assert.NotNil(t, invocation.GetAnalytics())

		// GetNetworkAccess
		assert.NotNil(t, invocation.GetNetworkAccess())

		return nil, nil
	})
	assert.NoError(t, err)

	err = engine.Init()
	assert.NoError(t, err)

	_, err = engine.Invoke(wfId)
	assert.NoError(t, err)
}

func Test_EngineWrapper_AddExtensionInitializer(t *testing.T) {
	engine := NewWorkFlowEngine(configuration.NewWithOpts())
	wrapper := &engineWrapper{WrappedEngine: engine}

	initCalled := false
	wrapper.AddExtensionInitializer(func(e Engine) error {
		initCalled = true
		return nil
	})

	err := wrapper.Init()
	assert.NoError(t, err)
	assert.True(t, initCalled)
}

func Test_EngineInvocationConcurrent(t *testing.T) {
	config := configuration.NewInMemory()
	engine := NewWorkFlowEngine(config)

	flagset := pflag.NewFlagSet("1", pflag.ExitOnError)
	callback := func(invocation InvocationContext, input []Data) ([]Data, error) {
		return nil, nil
	}

	workflowId := NewWorkflowIdentifier("test")
	_, err := engine.Register(workflowId, ConfigurationOptionsFromFlagset(flagset), callback)
	assert.NoError(t, err)

	err = engine.Init()
	assert.NoError(t, err)

	N := 10
	stop := make(chan struct{}, N)
	for range N {
		go func() {
			logger := zerolog.Nop()
			engine.SetLogger(&logger)
			engine.SetConfiguration(configuration.NewWithOpts())
			_, invokeErr := engine.Invoke(workflowId)
			assert.NoError(t, invokeErr)
			stop <- struct{}{}
		}()
	}

	for range N {
		select {
		case <-stop:
		case <-time.After(time.Second):
			assert.FailNow(t, "timeout reached")
			return
		}
	}
}

func Test_EngineImpl_InvokeWithContext_CustomContext(t *testing.T) {
	config := configuration.NewInMemory()
	engine := NewWorkFlowEngine(config)

	wfId := NewWorkflowIdentifier("ctxtest")
	wfIdNested := NewWorkflowIdentifier("ctxtest-nested")
	flagset := pflag.NewFlagSet("ctx", pflag.ContinueOnError)

	var receivedCtx context.Context
	// register entry workflow
	_, err := engine.Register(wfId, ConfigurationOptionsFromFlagset(flagset), func(invocation InvocationContext, input []Data) ([]Data, error) {
		output, localError := invocation.GetEngine().Invoke(wfIdNested)
		receivedCtx = invocation.Context()
		return output, localError
	})
	assert.NoError(t, err)

	var receivedCtxNested context.Context
	// register nested workflow
	_, err = engine.Register(wfIdNested, ConfigurationOptionsFromFlagset(flagset), func(invocation InvocationContext, input []Data) ([]Data, error) {
		receivedCtxNested = invocation.Context()
		return nil, nil
	})
	assert.NoError(t, err)

	err = engine.Init()
	assert.NoError(t, err)

	// Create a context with a specific value and deadline to verify it's passed through
	type ctxKey string
	testKey := ctxKey("test-key")
	testValue := "test-value"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, testKey, testValue)

	_, err = engine.Invoke(wfId, WithContext(ctx))
	assert.NoError(t, err)
	assert.NotNil(t, receivedCtx)
	assert.Equal(t, testValue, receivedCtx.Value(testKey))

	assert.NotNil(t, receivedCtxNested)
	assert.Equal(t, testValue, receivedCtxNested.Value(testKey))

	// Verify deadline is propagated
	deadline, hasDeadline := receivedCtxNested.Deadline()
	assert.True(t, hasDeadline, "context should have a deadline")
	assert.False(t, deadline.IsZero(), "deadline should not be zero")
}

func Test_EngineImpl_InvokeWithContext_DefaultContext(t *testing.T) {
	config := configuration.NewInMemory()
	engine := NewWorkFlowEngine(config)

	wfId := NewWorkflowIdentifier("ctxdefault")
	flagset := pflag.NewFlagSet("cd", pflag.ContinueOnError)

	var receivedCtx context.Context
	_, err := engine.Register(wfId, ConfigurationOptionsFromFlagset(flagset), func(invocation InvocationContext, input []Data) ([]Data, error) {
		receivedCtx = invocation.Context()
		return nil, nil
	})
	assert.NoError(t, err)

	err = engine.Init()
	assert.NoError(t, err)

	// Invoke without WithContext - should get a non-nil default context
	_, err = engine.Invoke(wfId)
	assert.NoError(t, err)
	assert.NotNil(t, receivedCtx)
}

func Test_PostInvokeHook_FiresOnTopLevel(t *testing.T) {
	engine, wfId := setupHookTestEngine(t, "hook-test", nil)

	var hookCalled bool
	var receivedOutput InvokeOutput
	addPostInvokeHook(t, engine, func(ctx context.Context, eng Engine, output InvokeOutput) {
		hookCalled = true
		receivedOutput = output
	})

	assert.NoError(t, engine.Init())
	_, err := engine.Invoke(wfId)
	assert.NoError(t, err)

	assert.True(t, hookCalled)
	assert.Equal(t, wfId.String(), receivedOutput.GetWorkflowIdentifier().String())
	assert.NoError(t, receivedOutput.GetError())
}

func Test_PostInvokeHook_ReceivesError(t *testing.T) {
	engine, wfId := setupHookTestEngine(t, "hook-err", func(InvocationContext, []Data) ([]Data, error) {
		return nil, fmt.Errorf("workflow failed")
	})

	var receivedErr error
	addPostInvokeHook(t, engine, func(ctx context.Context, eng Engine, output InvokeOutput) {
		receivedErr = output.GetError()
	})

	assert.NoError(t, engine.Init())
	_, err := engine.Invoke(wfId)
	assert.Error(t, err)
	assert.EqualError(t, receivedErr, "workflow failed")
}

func Test_PostInvokeHook_SkippedForNestedInvocations(t *testing.T) {
	engine := NewWorkFlowEngine(configuration.NewInMemory())
	innerWfId := NewWorkflowIdentifier("inner")
	outerWfId := NewWorkflowIdentifier("outer")
	opts := ConfigurationOptionsFromFlagset(pflag.NewFlagSet("", pflag.ContinueOnError))

	_, err := engine.Register(innerWfId, opts, func(InvocationContext, []Data) ([]Data, error) { return nil, nil })
	assert.NoError(t, err)
	_, err = engine.Register(outerWfId, opts, func(inv InvocationContext, _ []Data) ([]Data, error) {
		return inv.GetEngine().Invoke(innerWfId)
	})
	assert.NoError(t, err)

	hookCallCount := 0
	addPostInvokeHook(t, engine, func(ctx context.Context, eng Engine, output InvokeOutput) {
		hookCallCount++
	})

	assert.NoError(t, engine.Init())
	_, err = engine.Invoke(outerWfId)
	assert.NoError(t, err)
	assert.Equal(t, 1, hookCallCount, "hook should fire exactly once for the top-level invocation")
}

func Test_PostInvokeHook_MultipleHooksAllFire(t *testing.T) {
	engine, wfId := setupHookTestEngine(t, "multi-hook", nil)

	var mu sync.Mutex
	var fired []int
	for _, id := range []int{1, 2, 3} {
		addPostInvokeHook(t, engine, func(ctx context.Context, eng Engine, output InvokeOutput) {
			mu.Lock()
			fired = append(fired, id)
			mu.Unlock()
		})
	}

	assert.NoError(t, engine.Init())
	_, err := engine.Invoke(wfId)
	assert.NoError(t, err)
	assert.ElementsMatch(t, []int{1, 2, 3}, fired)
}

func Test_PostInvokeHook_ConcurrentTopLevelInvocations(t *testing.T) {
	engine, wfId := setupHookTestEngine(t, "concurrent-hook", nil)

	var mu sync.Mutex
	hookCallCount := 0
	addPostInvokeHook(t, engine, func(ctx context.Context, eng Engine, output InvokeOutput) {
		mu.Lock()
		hookCallCount++
		mu.Unlock()
	})

	assert.NoError(t, engine.Init())

	N := 10
	done := make(chan struct{}, N)
	for range N {
		go func() {
			_, invokeErr := engine.Invoke(wfId)
			assert.NoError(t, invokeErr)
			done <- struct{}{}
		}()
	}
	for range N {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			assert.FailNow(t, "timeout")
			return
		}
	}
	assert.Equal(t, N, hookCallCount)
}

func Test_PostInvokeHook_FiresForMissingWorkflow(t *testing.T) {
	engine := NewWorkFlowEngine(configuration.NewInMemory())
	missingWfId := NewWorkflowIdentifier("does-not-exist")

	var receivedOutput InvokeOutput
	addPostInvokeHook(t, engine, func(ctx context.Context, eng Engine, output InvokeOutput) {
		receivedOutput = output
	})

	assert.NoError(t, engine.Init())
	_, err := engine.Invoke(missingWfId)
	assert.Error(t, err)
	assert.Equal(t, missingWfId.String(), receivedOutput.GetWorkflowIdentifier().String())
	assert.Error(t, receivedOutput.GetError())
}

func Test_PostInvokeHook_IgnoredAfterInit(t *testing.T) {
	engine, wfId := setupHookTestEngine(t, "late-hook", nil)
	assert.NoError(t, engine.Init())

	hookCalled := false
	assert.Error(t, AddPostInvokeHook(engine, func(ctx context.Context, eng Engine, output InvokeOutput) {
		hookCalled = true
	}))

	_, err := engine.Invoke(wfId)
	assert.NoError(t, err)
	assert.False(t, hookCalled)
}

func Test_PostInvokeHook_NilHookIgnored(t *testing.T) {
	engine, wfId := setupHookTestEngine(t, "nil-hook", nil)
	addPostInvokeHook(t, engine, nil)
	assert.NoError(t, engine.Init())

	assert.NotPanics(t, func() {
		_, err := engine.Invoke(wfId)
		assert.NoError(t, err)
	})
}

func Test_PostInvokeHook_PanicRecovery(t *testing.T) {
	engine, wfId := setupHookTestEngine(t, "panic-hook", nil)

	var mu sync.Mutex
	var fired []int
	addPostInvokeHook(t, engine, func(ctx context.Context, eng Engine, output InvokeOutput) {
		mu.Lock()
		fired = append(fired, 1)
		mu.Unlock()
	})
	addPostInvokeHook(t, engine, func(context.Context, Engine, InvokeOutput) { panic("hook blew up") })
	addPostInvokeHook(t, engine, func(ctx context.Context, eng Engine, output InvokeOutput) {
		mu.Lock()
		fired = append(fired, 3)
		mu.Unlock()
	})

	assert.NoError(t, engine.Init())
	assert.NotPanics(t, func() {
		_, err := engine.Invoke(wfId)
		assert.NoError(t, err)
	})
	assert.ElementsMatch(t, []int{1, 3}, fired, "hooks before and after the panicking hook should still fire")
}

func Test_PostInvokeHook_FiresPerInvocation(t *testing.T) {
	engine, wfId := setupHookTestEngine(t, "per-invoke", nil)

	hookCallCount := 0
	addPostInvokeHook(t, engine, func(context.Context, Engine, InvokeOutput) { hookCallCount++ })

	assert.NoError(t, engine.Init())
	for range 3 {
		_, err := engine.Invoke(wfId)
		assert.NoError(t, err)
	}
	assert.Equal(t, 3, hookCallCount)
}

func Test_PostInvokeHook_ReceivesContextValues(t *testing.T) {
	engine, wfId := setupHookTestEngine(t, "ctx-hook", nil)

	type ctxKey string
	testKey := ctxKey("hook-test-key")

	var receivedCtx context.Context
	addPostInvokeHook(t, engine, func(ctx context.Context, _ Engine, _ InvokeOutput) { receivedCtx = ctx })

	assert.NoError(t, engine.Init())

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, testKey, "hook-test-value")

	_, err := engine.Invoke(wfId, WithContext(ctx))
	assert.NoError(t, err)
	assert.Equal(t, "hook-test-value", receivedCtx.Value(testKey))

	deadline, hasDeadline := receivedCtx.Deadline()
	assert.True(t, hasDeadline)
	assert.False(t, deadline.IsZero())
}

func Test_PostInvokeHook_NestedInvokeOfMissingWorkflow(t *testing.T) {
	engine, outerWfId := setupHookTestEngine(t, "outer-missing-inner", func(inv InvocationContext, _ []Data) ([]Data, error) {
		_, err := inv.GetEngine().Invoke(NewWorkflowIdentifier("nonexistent"))
		return nil, err
	})

	hookCallCount := 0
	addPostInvokeHook(t, engine, func(context.Context, Engine, InvokeOutput) { hookCallCount++ })

	assert.NoError(t, engine.Init())
	_, err := engine.Invoke(outerWfId)
	assert.Error(t, err)
	assert.Equal(t, 1, hookCallCount, "hook fires once for the top-level invocation only")
}

func Test_PostInvokeHook_FiresOnCallbackPanic(t *testing.T) {
	engine, wfId := setupHookTestEngine(t, "panic-callback", func(InvocationContext, []Data) ([]Data, error) {
		panic("callback blew up")
	})

	var hookErr error
	hookCalled := false
	addPostInvokeHook(t, engine, func(_ context.Context, _ Engine, output InvokeOutput) {
		hookCalled = true
		hookErr = output.GetError()
	})

	assert.NoError(t, engine.Init())
	assert.Panics(t, func() {
		engine.Invoke(wfId) //nolint:errcheck // panic prevents return
	})
	assert.True(t, hookCalled, "hook must fire even when the callback panics")
	assert.ErrorContains(t, hookErr, "callback blew up")
}

func Test_PostInvokeHook_PanicNilObserved(t *testing.T) {
	engine, wfId := setupHookTestEngine(t, "panic-nil", func(InvocationContext, []Data) ([]Data, error) {
		panic(any(nil)) //nolint:govet // intentional: verifying Go 1.21+ PanicNilError is observed by hooks
	})

	var hookErr error
	addPostInvokeHook(t, engine, func(_ context.Context, _ Engine, output InvokeOutput) {
		hookErr = output.GetError()
	})

	assert.NoError(t, engine.Init())
	assert.Panics(t, func() {
		engine.Invoke(wfId) //nolint:errcheck // panic prevents return
	})
	assert.NotNil(t, hookErr, "hook should observe error from panic(nil) via Go 1.21+ PanicNilError")
}

func Test_PostInvokeHook_Timeout(t *testing.T) {
	config := configuration.NewInMemory()
	config.Set(configuration.POST_INVOKE_HOOK_TIMEOUT, 50*time.Millisecond)
	engine := NewWorkFlowEngine(config)

	wfId := NewWorkflowIdentifier("timeout-test")
	_, err := engine.Register(wfId, ConfigurationOptionsFromFlagset(pflag.NewFlagSet("", pflag.ContinueOnError)), func(InvocationContext, []Data) ([]Data, error) {
		return nil, nil
	})
	assert.NoError(t, err)

	var secondHookDone sync.WaitGroup
	secondHookDone.Add(1)
	addPostInvokeHook(t, engine, func(ctx context.Context, _ Engine, _ InvokeOutput) {
		<-ctx.Done()
		time.Sleep(time.Second)
	})
	addPostInvokeHook(t, engine, func(context.Context, Engine, InvokeOutput) { secondHookDone.Done() })

	assert.NoError(t, engine.Init())

	start := time.Now()
	_, err = engine.Invoke(wfId)
	secondHookDone.Wait()
	assert.NoError(t, err)
	assert.Less(t, time.Since(start), 2*time.Second, "invoke should not block on the hanging hook")
}

func Test_PostInvokeHook_ConcurrentAddAndInit(t *testing.T) {
	const numAdders = 100
	engine := NewWorkFlowEngine(configuration.NewInMemory())

	wfId := NewWorkflowIdentifier("concurrent-test")
	_, err := engine.Register(wfId, ConfigurationOptionsFromFlagset(pflag.NewFlagSet("", pflag.ContinueOnError)), func(InvocationContext, []Data) ([]Data, error) {
		return nil, nil
	})
	assert.NoError(t, err)

	var wg sync.WaitGroup
	var barrier sync.WaitGroup
	barrier.Add(numAdders + 1) // All adders plus Init

	var countAfterInit int

	// Goroutine that will call Init, snapshot hook count, then signal
	wg.Add(1)
	initDone := make(chan struct{})
	go func() {
		defer wg.Done()
		barrier.Wait() // Wait for all adders to be ready

		assert.NoError(t, engine.Init())

		// Snapshot the hook count immediately after Init returns
		// Access the engine's internal postInvokeHooks slice under its mutex
		engineImpl, ok := engine.(*EngineImpl)
		assert.True(t, ok)
		engineImpl.mu.RLock()
		countAfterInit = len(engineImpl.postInvokeHooks)
		engineImpl.mu.RUnlock()

		close(initDone)
	}()

	// Multiple goroutines trying to add hooks concurrently with Init
	for i := 0; i < numAdders; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			barrier.Done() // Signal ready
			// Try to add a hook - this races with Init
			//nolint:errcheck // expected: some will fail after Init, some will succeed
			AddPostInvokeHook(engine, func(context.Context, Engine, InvokeOutput) {})
		}()
	}

	barrier.Done() // Init goroutine is also ready
	wg.Wait()

	// Wait for Init to complete and countAfterInit to be set
	<-initDone

	// Now check the final hook count
	engineImpl, ok := engine.(*EngineImpl)
	assert.True(t, ok)
	engineImpl.mu.RLock()
	countFinal := len(engineImpl.postInvokeHooks)
	engineImpl.mu.RUnlock()

	// The critical invariant: once Init has returned, the hook slice must not grow
	assert.Equal(t, countAfterInit, countFinal,
		"hook slice must not grow after Init returns; snapshot=%d, final=%d", countAfterInit, countFinal)
}

func Test_PostInvokeHook_TimeoutObservability(t *testing.T) {
	config := configuration.NewInMemory()
	config.Set(configuration.POST_INVOKE_HOOK_TIMEOUT, 50*time.Millisecond)
	engine := NewWorkFlowEngine(config)

	wfId := NewWorkflowIdentifier("timeout-observability")
	_, err := engine.Register(wfId, ConfigurationOptionsFromFlagset(pflag.NewFlagSet("", pflag.ContinueOnError)), func(InvocationContext, []Data) ([]Data, error) {
		return nil, nil
	})
	assert.NoError(t, err)

	// Create a buffer to capture log output
	var logBuffer bytes.Buffer
	logger := zerolog.New(&logBuffer).With().Timestamp().Logger()
	engine.SetLogger(&logger)

	// Register hooks: 2 that will hang past timeout, 1 that completes immediately
	hangingCtx := make(chan struct{})
	defer close(hangingCtx)

	addPostInvokeHook(t, engine, func(ctx context.Context, _ Engine, _ InvokeOutput) {
		<-ctx.Done()
		<-hangingCtx // Wait for test cleanup
	})

	addPostInvokeHook(t, engine, func(ctx context.Context, _ Engine, _ InvokeOutput) {
		<-ctx.Done()
		<-hangingCtx // Wait for test cleanup
	})

	addPostInvokeHook(t, engine, func(context.Context, Engine, InvokeOutput) {
		// This one returns immediately
	})

	assert.NoError(t, engine.Init())

	start := time.Now()
	_, err = engine.Invoke(wfId)
	elapsed := time.Since(start)

	assert.NoError(t, err)
	// Should timeout and not block waiting for the hanging hooks
	assert.Less(t, elapsed, 500*time.Millisecond, "invoke should not wait for all hooks to complete")

	logOutput := logBuffer.String()
	// Assert the log contains the warning about the timeout with the correct count of still-running hooks
	assert.Contains(t, logOutput, "post-invoke hooks timed out", "log should contain timeout warning")
	assert.Contains(t, logOutput, "(2 still running)", "log should contain the count of still-running hooks")
}

func Test_PostInvokeHook_PerInvocationTimeoutOverride(t *testing.T) {
	// Create engine with a LONG timeout in engine-wide config
	engineConfig := configuration.NewInMemory()
	engineConfig.Set(configuration.POST_INVOKE_HOOK_TIMEOUT, 10*time.Second) // Very long
	engine := NewWorkFlowEngine(engineConfig)

	wfId := NewWorkflowIdentifier("per-invocation-timeout")
	_, err := engine.Register(wfId, ConfigurationOptionsFromFlagset(pflag.NewFlagSet("", pflag.ContinueOnError)), func(InvocationContext, []Data) ([]Data, error) {
		return nil, nil
	})
	assert.NoError(t, err)

	// Track how long it takes for hook context to be canceled
	hookDone := make(chan time.Duration, 1)
	var wg sync.WaitGroup
	wg.Add(1)
	addPostInvokeHook(t, engine, func(ctx context.Context, _ Engine, _ InvokeOutput) {
		start := time.Now()
		<-ctx.Done()
		canceled := time.Since(start)
		hookDone <- canceled
		wg.Done()
	})

	assert.NoError(t, engine.Init())

	// Invoke with a SHORT timeout override via WithConfig
	invokeConfig := configuration.NewInMemory()
	invokeConfig.Set(configuration.POST_INVOKE_HOOK_TIMEOUT, 50*time.Millisecond) // Very short override

	start := time.Now()
	_, err = engine.Invoke(wfId, WithConfig(invokeConfig))
	totalElapsed := time.Since(start)
	assert.NoError(t, err)

	// Wait for hook to complete
	wg.Wait()
	hookCtxCanceledAfter := <-hookDone

	// Verify the hook saw its context canceled quickly (respecting the short timeout)
	// not after the long engine-wide timeout
	assert.Greater(t, hookCtxCanceledAfter, 30*time.Millisecond, "hook context should be canceled")
	assert.Less(t, hookCtxCanceledAfter, 200*time.Millisecond, "hook context should be canceled quickly, not wait for 10s engine-wide timeout")
	assert.Less(t, totalElapsed, 1*time.Second, "total invocation should complete quickly, not wait for 10s timeout")
}

func Test_PostInvokeHook_EngineWideTimeoutWhenNoOverride(t *testing.T) {
	// Create engine with a short timeout in engine-wide config
	engineConfig := configuration.NewInMemory()
	engineConfig.Set(configuration.POST_INVOKE_HOOK_TIMEOUT, 50*time.Millisecond)
	engine := NewWorkFlowEngine(engineConfig)

	wfId := NewWorkflowIdentifier("engine-wide-timeout")
	_, err := engine.Register(wfId, ConfigurationOptionsFromFlagset(pflag.NewFlagSet("", pflag.ContinueOnError)), func(InvocationContext, []Data) ([]Data, error) {
		return nil, nil
	})
	assert.NoError(t, err)

	// Track how long it takes for hook context to be canceled
	hookDone := make(chan time.Duration, 1)
	var wg sync.WaitGroup
	wg.Add(1)
	addPostInvokeHook(t, engine, func(ctx context.Context, _ Engine, _ InvokeOutput) {
		start := time.Now()
		<-ctx.Done()
		canceled := time.Since(start)
		hookDone <- canceled
		wg.Done()
	})

	assert.NoError(t, engine.Init())

	// Invoke WITHOUT WithConfig - should use engine-wide timeout
	start := time.Now()
	_, err = engine.Invoke(wfId)
	totalElapsed := time.Since(start)
	assert.NoError(t, err)

	// Wait for hook to complete
	wg.Wait()
	hookCtxCanceledAfter := <-hookDone

	// Verify the hook saw its context canceled with the engine-wide timeout
	assert.Greater(t, hookCtxCanceledAfter, 30*time.Millisecond, "hook context should be canceled")
	assert.Less(t, hookCtxCanceledAfter, 200*time.Millisecond, "hook context should be canceled with engine-wide timeout")
	assert.Less(t, totalElapsed, 500*time.Millisecond, "total invocation should complete quickly")
}

func Test_PostInvokeHook_InitRetryDeduplication(t *testing.T) {
	engine := NewWorkFlowEngine(configuration.NewInMemory())
	wfId := NewWorkflowIdentifier("test-retry-hook")

	_, err := engine.Register(wfId, ConfigurationOptionsFromFlagset(pflag.NewFlagSet("", pflag.ContinueOnError)), func(InvocationContext, []Data) ([]Data, error) {
		return nil, nil
	})
	assert.NoError(t, err)

	hookCallCount := 0
	engine.AddExtensionInitializer(func(e Engine) error {
		return AddPostInvokeHook(e, func(ctx context.Context, eng Engine, output InvokeOutput) {
			hookCallCount++
		})
	})

	initCallCount := 0
	engine.AddExtensionInitializer(func(e Engine) error {
		initCallCount++
		if initCallCount == 1 {
			return fmt.Errorf("init failed on first attempt")
		}
		return nil
	})

	err = engine.Init()
	assert.Error(t, err)
	assert.Equal(t, 1, initCallCount)

	err = engine.Init()
	assert.NoError(t, err)
	assert.Equal(t, 2, initCallCount)

	_, err = engine.Invoke(wfId)
	assert.NoError(t, err)

	assert.Equal(t, 1, hookCallCount, "hook should fire exactly once despite Init being retried")
}

func Test_PostInvokeHook_InitRetryPreservesPreInitHooks(t *testing.T) {
	engine := NewWorkFlowEngine(configuration.NewInMemory())
	wfId := NewWorkflowIdentifier("test-pre-init-hook")

	_, err := engine.Register(wfId, ConfigurationOptionsFromFlagset(pflag.NewFlagSet("", pflag.ContinueOnError)), func(InvocationContext, []Data) ([]Data, error) {
		return nil, nil
	})
	assert.NoError(t, err)

	preInitHookCalled := false
	addPostInvokeHook(t, engine, func(ctx context.Context, eng Engine, output InvokeOutput) {
		preInitHookCalled = true
	})

	initCallCount := 0
	engine.AddExtensionInitializer(func(e Engine) error {
		initCallCount++
		if initCallCount == 1 {
			return fmt.Errorf("init failed on first attempt")
		}
		return nil
	})

	err = engine.Init()
	assert.Error(t, err)

	err = engine.Init()
	assert.NoError(t, err)

	preInitHookCalled = false
	_, err = engine.Invoke(wfId)
	assert.NoError(t, err)

	assert.True(t, preInitHookCalled, "hook registered before Init should still fire after failed and retried Init")
}

func Test_PostInvokeHook_NestedInvokeContextBoundByHookTimeout(t *testing.T) {
	// Verify that nested invocations made through the engine given to a hook
	// are bound by the same timeout the hook is bound by.
	config := configuration.NewInMemory()
	config.Set(configuration.POST_INVOKE_HOOK_TIMEOUT, 50*time.Millisecond)
	engine := NewWorkFlowEngine(config)

	outerWfId := NewWorkflowIdentifier("outer-timeout-test")
	innerWfId := NewWorkflowIdentifier("inner-timeout-test")
	opts := ConfigurationOptionsFromFlagset(pflag.NewFlagSet("", pflag.ContinueOnError))

	_, err := engine.Register(outerWfId, opts, func(InvocationContext, []Data) ([]Data, error) {
		return nil, nil
	})
	assert.NoError(t, err)

	ctxCanceledDuringInvoke := make(chan bool, 1)
	_, err = engine.Register(innerWfId, opts, func(inv InvocationContext, _ []Data) ([]Data, error) {
		// Wait up to 200ms and check if context gets canceled.
		// With the bug: context won't be canceled (unbounded)
		// With the fix: context will be canceled (bounded by 50ms hook timeout)
		wasCanceled := false
		select {
		case <-inv.Context().Done():
			wasCanceled = true
		case <-time.After(200 * time.Millisecond):
		}
		ctxCanceledDuringInvoke <- wasCanceled
		return nil, nil
	})
	assert.NoError(t, err)

	addPostInvokeHook(t, engine, func(ctx context.Context, eng Engine, _ InvokeOutput) {
		// Invoke inner workflow WITHOUT passing WithContext.
		// It should inherit the hook's timeout-bounded context, not the unbounded parent.
		_, invokeErr := eng.Invoke(innerWfId)
		assert.NoError(t, invokeErr)
	})

	assert.NoError(t, engine.Init())

	_, err = engine.Invoke(outerWfId)
	assert.NoError(t, err)

	// Wait for inner workflow callback to report whether its context was canceled
	select {
	case canceled := <-ctxCanceledDuringInvoke:
		assert.True(t, canceled, "nested invoke context should be canceled by hook timeout")
	case <-time.After(1 * time.Second):
		assert.FailNow(t, "timeout waiting for inner workflow callback")
	}
}

func Test_PostInvokeHook_WithoutPostInvokeHooksSkipsOnlyThatInvocation(t *testing.T) {
	tests := map[string]struct {
		callback  Callback
		wantErr   bool
		wantPanic any
	}{
		"success": {},
		"workflow_error": {
			callback: func(InvocationContext, []Data) ([]Data, error) { return nil, errors.New("workflow failed") },
			wantErr:  true,
		},
		"callback_panic": {
			callback:  func(InvocationContext, []Data) ([]Data, error) { panic("callback blew up") },
			wantPanic: "callback blew up",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			engine, wfId := setupHookTestEngine(t, "skip-hooks-"+name, tc.callback)
			var hookCalls int
			addPostInvokeHook(t, engine, func(context.Context, Engine, InvokeOutput) { hookCalls++ })
			require.NoError(t, engine.Init())

			invoke := func(opts ...EngineInvokeOption) (recovered any, err error) {
				defer func() { recovered = recover() }()
				_, err = engine.Invoke(wfId, opts...)
				return nil, err
			}

			recovered, err := invoke(WithoutPostInvokeHooks())
			assert.Equal(t, tc.wantErr, err != nil)
			assert.Equal(t, tc.wantPanic, recovered)
			assert.Zero(t, hookCalls, "the hook must not fire for an invocation that skips the hooks")

			recovered, err = invoke()
			assert.Equal(t, tc.wantErr, err != nil)
			assert.Equal(t, tc.wantPanic, recovered)
			assert.Equal(t, 1, hookCalls, "the hook must still fire for an invocation that does not skip them")
		})
	}
}

func Test_PostInvokeHook_WithoutPostInvokeHooksLeavesNestedInvocationsAlone(t *testing.T) {
	engine := NewWorkFlowEngine(configuration.NewInMemory())
	innerWfId := NewWorkflowIdentifier("skip-hooks-inner")
	outerWfId := NewWorkflowIdentifier("skip-hooks-outer")
	opts := ConfigurationOptionsFromFlagset(pflag.NewFlagSet("", pflag.ContinueOnError))
	_, err := engine.Register(innerWfId, opts, func(InvocationContext, []Data) ([]Data, error) { return nil, nil })
	require.NoError(t, err)
	_, err = engine.Register(outerWfId, opts, func(inv InvocationContext, _ []Data) ([]Data, error) {
		return inv.GetEngine().Invoke(innerWfId, WithoutPostInvokeHooks())
	})
	require.NoError(t, err)
	var hookCalls int
	addPostInvokeHook(t, engine, func(context.Context, Engine, InvokeOutput) { hookCalls++ })
	require.NoError(t, engine.Init())

	// The option of a nested invocation does not reach its root, which fires the hook once as before.
	_, err = engine.Invoke(outerWfId)
	require.NoError(t, err)
	assert.Equal(t, 1, hookCalls)

	// The option of the root skips the hook of the root; the nested invocation never fires hooks.
	_, err = engine.Invoke(outerWfId, WithoutPostInvokeHooks())
	require.NoError(t, err)
	assert.Equal(t, 1, hookCalls)
}

// registerWorkflows registers the callbacks by name; the engine is not initialized yet.
func registerWorkflows(t *testing.T, engine Engine, callbacks map[string]Callback) {
	t.Helper()
	for name, callback := range callbacks {
		_, err := engine.Register(NewWorkflowIdentifier(name), ConfigurationOptionsFromFlagset(pflag.NewFlagSet("", pflag.ContinueOnError)), callback)
		require.NoError(t, err)
	}
}

func addPreInvokeHook(t *testing.T, e Engine, hook PreInvokeHook) {
	t.Helper()
	assert.NoError(t, AddPreInvokeHook(e, hook))
}

func noopCallback(InvocationContext, []Data) ([]Data, error) { return nil, nil }

func Test_PreInvokeHook_FiresOncePerRootAndNotForNested(t *testing.T) {
	engine := NewWorkFlowEngine(configuration.NewInMemory())
	outerId, innerId := NewWorkflowIdentifier("pre-outer"), NewWorkflowIdentifier("pre-inner")
	registerWorkflows(t, engine, map[string]Callback{
		"pre-outer": func(ictx InvocationContext, _ []Data) ([]Data, error) {
			return ictx.GetEngine().Invoke(innerId)
		},
		"pre-inner": noopCallback,
	})
	var fired []string
	addPreInvokeHook(t, engine, func(_ context.Context, _ Engine, setup InvokeSetup) {
		fired = append(fired, setup.GetWorkflowIdentifier().String())
	})
	require.NoError(t, engine.Init())

	_, err := engine.Invoke(outerId)
	require.NoError(t, err)
	assert.Equal(t, []string{outerId.String()}, fired, "the nested invocation must not fire the hook")

	_, err = engine.Invoke(innerId)
	require.NoError(t, err)
	assert.Equal(t, []string{outerId.String(), innerId.String()}, fired, "each root invocation fires the hook once")
}

func Test_PreInvokeHook_RunsBeforeTheRootWorkflowInRegistrationOrder(t *testing.T) {
	server, probes := newProbeServer(t)
	var order []string
	engine := NewWorkFlowEngine(configuration.NewInMemory())
	registerWorkflows(t, engine, map[string]Callback{
		"order-root": func(ictx InvocationContext, _ []Data) ([]Data, error) {
			order = append(order, "root")
			assert.NoError(t, probeFetch(ictx, server.URL, "/root"))
			return ictx.GetEngine().Invoke(NewWorkflowIdentifier("order-nested"))
		},
		"order-nested": func(ictx InvocationContext, _ []Data) ([]Data, error) {
			return nil, probeFetch(ictx, server.URL, "/nested")
		},
	})
	addPreInvokeHook(t, engine, func(_ context.Context, _ Engine, setup InvokeSetup) {
		order = append(order, "first")
		setup.GetNetworkAccess().AddHeaderField(probeSetupHeader, "first")
	})
	addPreInvokeHook(t, engine, func(_ context.Context, _ Engine, setup InvokeSetup) {
		order = append(order, "second")
		setup.GetNetworkAccess().AddHeaderField(probeSetupHeader, "second")
	})
	require.NoError(t, engine.Init())
	addNetworkProbes(engine)

	_, err := engine.Invoke(NewWorkflowIdentifier("order-root"))

	require.NoError(t, err)
	assert.Equal(t, []string{"first", "second", "root"}, order)
	assert.Equal(t, probeSeenWithSetup("first,second"), probes.get("/root"))
	assert.Equal(t, probeSeenWithSetup("first,second"), probes.get("/nested"))
}

func Test_PreInvokeHook_SeesTheConfigurationOfTheInvocation(t *testing.T) {
	engineConfig := configuration.NewInMemory()
	engineConfig.Set(probeConfigKey, "engine-value")
	withConfig := configuration.NewInMemory()
	withConfig.Set(probeConfigKey, "with-config-value")
	engine := NewWorkFlowEngine(engineConfig)
	registerWorkflows(t, engine, map[string]Callback{"pre-conf": noopCallback})
	var configs []configuration.Configuration
	addPreInvokeHook(t, engine, func(_ context.Context, _ Engine, setup InvokeSetup) {
		configs = append(configs, setup.GetConfiguration())
	})
	require.NoError(t, engine.Init())

	_, err := engine.Invoke(NewWorkflowIdentifier("pre-conf"))
	require.NoError(t, err)
	_, err = engine.Invoke(NewWorkflowIdentifier("pre-conf"), WithConfig(withConfig))
	require.NoError(t, err)

	require.Len(t, configs, 2)
	assert.Equal(t, "engine-value", configs[0].GetString(probeConfigKey), "a root without a configuration gets the engine's")
	assert.Same(t, withConfig, configs[1], "a root with WithConfig gets that configuration")
}

func Test_PreInvokeHook_UnknownWorkflowIdentifierFiresTheHook(t *testing.T) {
	engine := NewWorkFlowEngine(configuration.NewInMemory())
	var fired []string
	addPreInvokeHook(t, engine, func(_ context.Context, _ Engine, setup InvokeSetup) {
		fired = append(fired, setup.GetWorkflowIdentifier().String())
	})
	require.NoError(t, engine.Init())
	unknown := NewWorkflowIdentifier("pre-unknown")

	_, err := engine.Invoke(unknown)

	assert.ErrorContains(t, err, "not found")
	assert.Equal(t, []string{unknown.String()}, fired)
}

func Test_PreInvokeHook_PanicIsRecoveredLoggedAndTheRootRuns(t *testing.T) {
	var ran []string
	engine, wfId := setupHookTestEngine(t, "pre-panic", func(InvocationContext, []Data) ([]Data, error) {
		ran = append(ran, "workflow")
		return nil, nil
	})
	var logs bytes.Buffer
	logger := zerolog.New(&logs)
	engine.SetLogger(&logger)
	addPreInvokeHook(t, engine, func(context.Context, Engine, InvokeSetup) { ran = append(ran, "before") })
	addPreInvokeHook(t, engine, func(context.Context, Engine, InvokeSetup) { panic("pre hook blew up") })
	addPreInvokeHook(t, engine, func(context.Context, Engine, InvokeSetup) { ran = append(ran, "after") })
	require.NoError(t, engine.Init())

	var err error
	assert.NotPanics(t, func() { _, err = engine.Invoke(wfId) })

	require.NoError(t, err)
	assert.Equal(t, []string{"before", "after", "workflow"}, ran)
	assert.Contains(t, logs.String(), "pre-invoke hook panicked")
	assert.Contains(t, logs.String(), "pre hook blew up")
}

func Test_InvokeHooks_NestedInvokeIgnoresTheWithConfigOfTheRoot(t *testing.T) {
	engineConfig := configuration.NewInMemory()
	engineConfig.Set(probeConfigKey, "engine-value")
	withConfig := configuration.NewInMemory()
	withConfig.Set(probeConfigKey, "with-config-value")
	engine := NewWorkFlowEngine(engineConfig)
	nestedId := NewWorkflowIdentifier("wc-nested")
	var seen []string
	registerWorkflows(t, engine, map[string]Callback{
		"wc-root": func(ictx InvocationContext, _ []Data) ([]Data, error) {
			return ictx.GetEngine().Invoke(nestedId)
		},
		"wc-nested": func(ictx InvocationContext, _ []Data) ([]Data, error) {
			seen = append(seen, ictx.GetConfiguration().GetString(probeConfigKey))
			return nil, nil
		},
	})
	addPreInvokeHook(t, engine, func(_ context.Context, e Engine, _ InvokeSetup) {
		_, err := e.Invoke(nestedId)
		assert.NoError(t, err)
	})
	addPostInvokeHook(t, engine, func(_ context.Context, e Engine, _ InvokeOutput) {
		_, err := e.Invoke(nestedId)
		assert.NoError(t, err)
	})
	require.NoError(t, engine.Init())

	_, err := engine.Invoke(NewWorkflowIdentifier("wc-root"), WithConfig(withConfig))

	require.NoError(t, err)
	assert.Equal(t, []string{"engine-value", "engine-value", "engine-value"}, seen,
		"nested invocations of the pre-invoke hook, the root and the post-invoke hook")
}

func Test_PreInvokeHook_ContextValueReachesOnlyThePostInvokeHooksOfItsRoot(t *testing.T) {
	type key struct{}
	engine := NewWorkFlowEngine(configuration.NewInMemory())
	var preSeen, laterPreSeen, rootSeen, postSeen []any
	registerWorkflows(t, engine, map[string]Callback{
		"ctx-root": func(ictx InvocationContext, _ []Data) ([]Data, error) {
			rootSeen = append(rootSeen, ictx.Context().Value(key{}))
			return nil, nil
		},
	})
	addPreInvokeHook(t, engine, func(ctx context.Context, _ Engine, setup InvokeSetup) {
		preSeen = append(preSeen, ctx.Value(key{}))
		setup.SetContextValue(key{}, "bound by the pre-invoke hook")
	})
	addPreInvokeHook(t, engine, func(ctx context.Context, _ Engine, _ InvokeSetup) {
		laterPreSeen = append(laterPreSeen, ctx.Value(key{}))
	})
	addPostInvokeHook(t, engine, func(ctx context.Context, _ Engine, _ InvokeOutput) {
		postSeen = append(postSeen, ctx.Value(key{}))
	})
	require.NoError(t, engine.Init())

	for range 2 {
		_, err := engine.Invoke(NewWorkflowIdentifier("ctx-root"))
		require.NoError(t, err)
	}

	assert.Equal(t, []any{nil, nil}, preSeen, "a root must not see the value of an earlier root")
	assert.Equal(t, []any{nil, nil}, laterPreSeen, "later pre-invoke hooks do not see the value")
	assert.Equal(t, []any{nil, nil}, rootSeen, "the workflow does not see the value")
	assert.Equal(t, []any{"bound by the pre-invoke hook", "bound by the pre-invoke hook"}, postSeen)
}

func Test_PreInvokeHook_InvalidContextValueKeyIsRecoveredAndTheRootRuns(t *testing.T) {
	for name, key := range map[string]any{"nil key": nil, "non-comparable key": []int{1}} {
		t.Run(name, func(t *testing.T) {
			engine := NewWorkFlowEngine(configuration.NewInMemory())
			var ran []string
			registerWorkflows(t, engine, map[string]Callback{
				"ctx-invalid": func(InvocationContext, []Data) ([]Data, error) {
					ran = append(ran, "root")
					return nil, nil
				},
			})
			addPreInvokeHook(t, engine, func(_ context.Context, _ Engine, setup InvokeSetup) { setup.SetContextValue(key, "v") })
			addPostInvokeHook(t, engine, func(context.Context, Engine, InvokeOutput) { ran = append(ran, "post") })
			require.NoError(t, engine.Init())

			assert.NotPanics(t, func() {
				_, err := engine.Invoke(NewWorkflowIdentifier("ctx-invalid"))
				assert.NoError(t, err)
			})
			assert.Equal(t, []string{"root", "post"}, ran)
		})
	}
}

func Test_PreInvokeHook_SetupChangesOfAPanickingHookStayOnTheInvocation(t *testing.T) {
	server, probes := newProbeServer(t)
	engine := NewWorkFlowEngine(configuration.NewInMemory())
	registerWorkflows(t, engine, map[string]Callback{
		"panic-root": func(ictx InvocationContext, _ []Data) ([]Data, error) {
			return nil, probeFetch(ictx, server.URL, "/root")
		},
	})
	addPreInvokeHook(t, engine, func(_ context.Context, _ Engine, setup InvokeSetup) {
		setup.GetNetworkAccess().AddHeaderField(probeSetupHeader, "before-panic")
		panic("hook failed")
	})
	require.NoError(t, engine.Init())
	addNetworkProbes(engine)

	_, err := engine.Invoke(NewWorkflowIdentifier("panic-root"))

	require.NoError(t, err)
	assert.Equal(t, probeSeenWithSetup("before-panic"), probes.get("/root"))
}

func Test_PreInvokeHook_WithoutPreInvokeHooksSkipsOnlyThatRoot(t *testing.T) {
	tests := map[string]struct {
		opts              []EngineInvokeOption
		wantPre, wantPost int
	}{
		"no option":            {wantPre: 1, wantPost: 1},
		"without pre":          {opts: []EngineInvokeOption{WithoutPreInvokeHooks()}, wantPre: 0, wantPost: 1},
		"without post":         {opts: []EngineInvokeOption{WithoutPostInvokeHooks()}, wantPre: 1, wantPost: 0},
		"without pre and post": {opts: []EngineInvokeOption{WithoutPreInvokeHooks(), WithoutPostInvokeHooks()}, wantPre: 0, wantPost: 0},
		"without pre with config and context": {
			opts: []EngineInvokeOption{
				WithoutPreInvokeHooks(),
				WithConfig(configuration.NewInMemory()),
				WithContext(context.Background()),
			},
			wantPre:  0,
			wantPost: 1,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			engine := NewWorkFlowEngine(configuration.NewInMemory())
			registerWorkflows(t, engine, map[string]Callback{"pre-skip": noopCallback})
			var preCalls, postCalls int
			addPreInvokeHook(t, engine, func(context.Context, Engine, InvokeSetup) { preCalls++ })
			addPostInvokeHook(t, engine, func(context.Context, Engine, InvokeOutput) { postCalls++ })
			require.NoError(t, engine.Init())

			_, err := engine.Invoke(NewWorkflowIdentifier("pre-skip"), tc.opts...)
			require.NoError(t, err)
			assert.Equal(t, tc.wantPre, preCalls, "the option applies to its own root")
			assert.Equal(t, tc.wantPost, postCalls, "the post-invoke hooks follow their own option")

			_, err = engine.Invoke(NewWorkflowIdentifier("pre-skip"))
			require.NoError(t, err)
			assert.Equal(t, tc.wantPre+1, preCalls, "the next root fires the pre-invoke hooks")
			assert.Equal(t, tc.wantPost+1, postCalls, "the next root fires the post-invoke hooks")
		})
	}
}

func Test_PreInvokeHook_WithoutPreInvokeHooksOfNestedInvocationHasNoEffect(t *testing.T) {
	engine := NewWorkFlowEngine(configuration.NewInMemory())
	innerId, outerId := NewWorkflowIdentifier("pre-skip-inner"), NewWorkflowIdentifier("pre-skip-outer")
	registerWorkflows(t, engine, map[string]Callback{
		"pre-skip-inner": noopCallback,
		"pre-skip-outer": func(inv InvocationContext, _ []Data) ([]Data, error) {
			return inv.GetEngine().Invoke(innerId, WithoutPreInvokeHooks())
		},
	})
	var preCalls int
	addPreInvokeHook(t, engine, func(context.Context, Engine, InvokeSetup) { preCalls++ })
	require.NoError(t, engine.Init())

	_, err := engine.Invoke(outerId)

	require.NoError(t, err)
	assert.Equal(t, 1, preCalls)
}

// The nested invocation inherits the context of the hook, which the test checks too.
func Test_PreInvokeHook_InvokeThroughEngineIsNested(t *testing.T) {
	engine := NewWorkFlowEngine(configuration.NewInMemory())
	innerId, outerId := NewWorkflowIdentifier("pre-hook-inner"), NewWorkflowIdentifier("pre-hook-outer")
	type contextKey struct{}
	ctx := context.WithValue(context.Background(), contextKey{}, "invocation-value")
	var innerRuns int
	var innerCtxValue any
	registerWorkflows(t, engine, map[string]Callback{
		"pre-hook-inner": func(ictx InvocationContext, _ []Data) ([]Data, error) {
			innerRuns++
			innerCtxValue = ictx.Context().Value(contextKey{})
			return nil, nil
		},
		"pre-hook-outer": noopCallback,
	})
	var preCalls, postCalls int
	var hookErr error
	var hookCtxValue any
	addPreInvokeHook(t, engine, func(hookCtx context.Context, e Engine, _ InvokeSetup) {
		preCalls++
		hookCtxValue = hookCtx.Value(contextKey{})
		_, hookErr = e.Invoke(innerId)
	})
	addPostInvokeHook(t, engine, func(context.Context, Engine, InvokeOutput) { postCalls++ })
	require.NoError(t, engine.Init())

	_, err := engine.Invoke(outerId, WithContext(ctx))

	require.NoError(t, err)
	require.NoError(t, hookErr)
	assert.Equal(t, 1, innerRuns, "the nested invocation through the hook engine runs")
	assert.Equal(t, "invocation-value", hookCtxValue, "the hook receives the context of its invocation")
	assert.Equal(t, "invocation-value", innerCtxValue, "the nested invocation inherits the context of the hook")
	assert.Equal(t, 1, preCalls, "the nested invocation fires no pre-invoke hook")
	assert.Equal(t, 1, postCalls, "the nested invocation fires no post-invoke hook")
}

func Test_PreInvokeHook_InitRollbackDropsTheHooksOfAFailedInit(t *testing.T) {
	engine, wfId := setupHookTestEngine(t, "pre-retry", nil)
	var survivorCalls int
	addPreInvokeHook(t, engine, func(context.Context, Engine, InvokeSetup) { survivorCalls++ })

	initCalls := 0
	var firedBy []int
	engine.AddExtensionInitializer(func(e Engine) error {
		initCalls++
		attempt := initCalls
		if err := AddPreInvokeHook(e, func(context.Context, Engine, InvokeSetup) { firedBy = append(firedBy, attempt) }); err != nil {
			return err
		}
		if attempt == 1 {
			return fmt.Errorf("init failed on first attempt")
		}
		return nil
	})

	require.Error(t, engine.Init())
	require.NoError(t, engine.Init())

	_, err := engine.Invoke(wfId)
	require.NoError(t, err)
	assert.Equal(t, 1, survivorCalls, "the hook registered before Init survives the failed Init")
	assert.Equal(t, []int{2}, firedBy, "only the hook of the retried Init remains")
}

// Test_PreInvokeHook_SetupNetworkAccessRejectsAddErrorHandler checks that a recovered panic leaves the other hooks and the root running.
// Test_PreInvokeHook_SetConfigurationOnEngineIsLoggedAndKeepsTheConfiguration checks that a pre-invoke hook which calls
// SetConfiguration on the engine it is given panics, that the hook runner logs the panic instead of raising it, and that the
// root still runs on the configuration it had.
func Test_PreInvokeHook_SetConfigurationOnEngineIsLoggedAndKeepsTheConfiguration(t *testing.T) {
	var logs lockedBuffer
	logger := zerolog.New(&logs)
	var ran bool
	engine, wfId := setupHookTestEngine(t, "pre-set-config", func(InvocationContext, []Data) ([]Data, error) {
		ran = true
		return nil, nil
	})
	engineConfig := engine.GetConfiguration()
	engine.SetLogger(&logger)
	addPreInvokeHook(t, engine, func(_ context.Context, e Engine, _ InvokeSetup) {
		e.SetConfiguration(configuration.NewInMemory())
	})
	require.NoError(t, engine.Init())

	_, err := engine.Invoke(wfId)

	require.NoError(t, err)
	assert.True(t, ran, "the root still runs")
	assert.Same(t, engineConfig, engine.GetConfiguration(), "the engine keeps its configuration")
	assert.Contains(t, logs.String(), sandboxConfigPanic)
}

func Test_PreInvokeHook_SetupNetworkAccessRejectsAddErrorHandler(t *testing.T) {
	var logs bytes.Buffer
	logger := zerolog.New(&logs)
	var ran []string
	errHost := errors.New("host error handler")
	engine, wfId := setupHookTestEngine(t, "pre-error-handler", func(ictx InvocationContext, _ []Data) ([]Data, error) {
		ran = append(ran, "root")
		handled := ictx.GetNetworkAccess().GetErrorHandler()(errors.New("request failed"), ictx.Context())
		assert.ErrorIs(t, handled, errHost, "the invocation keeps the error handler of the host")
		return nil, nil
	})
	engine.GetNetworkAccess().AddErrorHandler(func(error, context.Context) error { return errHost })
	engine.SetLogger(&logger)
	addPreInvokeHook(t, engine, func(_ context.Context, _ Engine, setup InvokeSetup) {
		setup.GetNetworkAccess().AddErrorHandler(func(err error, _ context.Context) error { return err })
	})
	addPreInvokeHook(t, engine, func(context.Context, Engine, InvokeSetup) { ran = append(ran, "second") })
	require.NoError(t, engine.Init())

	_, err := engine.Invoke(wfId)

	require.NoError(t, err)
	assert.Equal(t, []string{"second", "root"}, ran, "the hook after the panicking one and the root still run")
	assert.Contains(t, logs.String(), "AddErrorHandler is not supported in an invoke hook")
}

// Test_InvokeHooks_NetworkAccessRejectsGuardedCalls checks that the network access of a pre-invoke hook's setup and engine, and
// of a post-invoke hook's engine, rejects the calls of guardedCalls, and that the root keeps the error handler of the host.
func Test_InvokeHooks_NetworkAccessRejectsGuardedCalls(t *testing.T) {
	errHost := errors.New("host error handler")
	engine, wfId := setupHookTestEngine(t, "guard-hooks", func(ictx InvocationContext, _ []Data) ([]Data, error) {
		handled := ictx.GetNetworkAccess().GetErrorHandler()(errors.New("request failed"), ictx.Context())
		assert.ErrorIs(t, handled, errHost, "the root keeps the error handler of the host")
		return nil, nil
	})
	engine.GetNetworkAccess().AddErrorHandler(func(error, context.Context) error { return errHost })
	var hookRuns atomic.Int32
	addPreInvokeHook(t, engine, func(_ context.Context, e Engine, setup InvokeSetup) {
		hookRuns.Add(1)
		for _, tc := range guardedCalls {
			assert.PanicsWithValue(t, tc.message, func() { tc.call(setup.GetNetworkAccess()) }, "pre-invoke setup: %s", tc.name)
			assert.PanicsWithValue(t, tc.message, func() { tc.call(e.GetNetworkAccess()) }, "pre-invoke engine: %s", tc.name)
		}
	})
	addPostInvokeHook(t, engine, func(_ context.Context, e Engine, _ InvokeOutput) {
		hookRuns.Add(1)
		for _, tc := range guardedCalls {
			assert.PanicsWithValue(t, tc.message, func() { tc.call(e.GetNetworkAccess()) }, "post-invoke engine: %s", tc.name)
		}
	})
	require.NoError(t, engine.Init())

	_, err := engine.Invoke(wfId)

	require.NoError(t, err)
	assert.Equal(t, int32(2), hookRuns.Load(), "both the pre-invoke and the post-invoke hook ran")
}

// Test_InvokeHooks_NestedWorkflowKeepsUnguardedTreeBase checks that a workflow which a hook invokes through its engine runs on
// the base of the invocation tree, which is not guarded. Its ictx.GetEngine().GetNetworkAccess() accepts AddErrorHandler, as in
// an ordinary workflow, while the hook itself still gets the panic.
func Test_InvokeHooks_NestedWorkflowKeepsUnguardedTreeBase(t *testing.T) {
	for _, kind := range []string{"pre-invoke", "post-invoke"} {
		t.Run(kind, func(t *testing.T) {
			engine := NewWorkFlowEngine(configuration.NewInMemory())
			rootName, innerName := "nested-root-"+kind, "nested-inner-"+kind
			var innerRan atomic.Bool
			errHost := errors.New("host error handler")
			engine.GetNetworkAccess().AddErrorHandler(func(error, context.Context) error { return errHost })
			replacement := errors.New("nested error handler")
			registerWorkflows(t, engine, map[string]Callback{
				rootName: noopCallback,
				innerName: func(ictx InvocationContext, _ []Data) ([]Data, error) {
					assert.NotPanics(t, func() {
						ictx.GetEngine().GetNetworkAccess().AddErrorHandler(func(error, context.Context) error { return replacement })
					}, "a nested workflow replaces the error handler of its tree, as an ordinary workflow does")
					handled := ictx.GetEngine().GetNetworkAccess().GetErrorHandler()(errors.New("request failed"), ictx.Context())
					assert.ErrorIs(t, handled, replacement, "the nested workflow's replacement is the handler of its tree")
					innerRan.Store(true)
					return nil, nil
				},
			})
			innerId := NewWorkflowIdentifier(innerName)
			hookCheck := func(e Engine) {
				assert.PanicsWithValue(t, "AddErrorHandler is not supported in an invoke hook: it replaces the error handler of the invocation", func() {
					e.GetNetworkAccess().AddErrorHandler(func(err error, _ context.Context) error { return err })
				}, "the hook itself keeps the guard")
				_, err := e.Invoke(innerId)
				assert.NoError(t, err, "the nested workflow runs without a panic")
			}
			if kind == "pre-invoke" {
				addPreInvokeHook(t, engine, func(_ context.Context, e Engine, _ InvokeSetup) { hookCheck(e) })
			} else {
				addPostInvokeHook(t, engine, func(_ context.Context, e Engine, _ InvokeOutput) { hookCheck(e) })
			}
			require.NoError(t, engine.Init())

			_, err := engine.Invoke(NewWorkflowIdentifier(rootName))

			require.NoError(t, err)
			assert.True(t, innerRan.Load(), "the nested workflow ran")
		})
	}
}

func Test_PreInvokeHook_IgnoredAfterInit(t *testing.T) {
	engine, wfId := setupHookTestEngine(t, "pre-after-init", nil)
	require.NoError(t, engine.Init())
	var fired bool

	err := AddPreInvokeHook(engine, func(context.Context, Engine, InvokeSetup) { fired = true })
	assert.ErrorContains(t, err, "after Init")

	_, invokeErr := engine.Invoke(wfId)
	require.NoError(t, invokeErr)
	assert.False(t, fired)
}

// Run with -race: AddPreInvokeHook appends to the hook slice that concurrent callers share.
func Test_PreInvokeHook_ConcurrentAddKeepsAllHooks(t *testing.T) {
	engine := NewWorkFlowEngine(configuration.NewInMemory())
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			assert.NoError(t, AddPreInvokeHook(engine, func(context.Context, Engine, InvokeSetup) {}))
		})
	}
	wg.Wait()

	require.NoError(t, engine.Init())
	engineImpl, ok := engine.(*EngineImpl)
	require.True(t, ok)
	assert.Len(t, engineImpl.preInvokeHooks, 8)
}

func Test_AddPreInvokeHook_ErrorsForEngineWithoutPreInvokeHookSupport(t *testing.T) {
	engine := &engineWrapper{WrappedEngine: NewWorkFlowEngine(configuration.NewInMemory())}

	err := AddPreInvokeHook(engine, func(context.Context, Engine, InvokeSetup) {})

	assert.ErrorContains(t, err, "does not support pre-invoke hooks")
}

// The hooks wait for each other so both roots are in flight; a shared base would carry both values.
func Test_PreInvokeHook_ConcurrentRootsKeepTheirBaseStacksIndependent(t *testing.T) {
	server, probes := newProbeServer(t)
	var arrived atomic.Int32
	bothAdded := make(chan struct{})
	callbacks := map[string]Callback{}
	for _, name := range []string{"a", "b"} {
		callbacks["base-root-"+name] = func(ictx InvocationContext, _ []Data) ([]Data, error) {
			assert.NoError(t, probeFetch(ictx, server.URL, "/root-"+name))
			return ictx.GetEngine().Invoke(NewWorkflowIdentifier("base-nested-" + name))
		}
		callbacks["base-nested-"+name] = func(ictx InvocationContext, _ []Data) ([]Data, error) {
			return nil, probeFetch(ictx, server.URL, "/nested-"+name)
		}
	}
	engine := NewWorkFlowEngine(configuration.NewInMemory())
	registerWorkflows(t, engine, callbacks)
	addPreInvokeHook(t, engine, func(_ context.Context, _ Engine, setup InvokeSetup) {
		setup.GetNetworkAccess().AddHeaderField(probeSetupHeader, strings.TrimPrefix(setup.GetWorkflowIdentifier().Host, "base-root-"))
		if arrived.Add(1) == 2 {
			close(bothAdded)
		}
		select {
		case <-bothAdded:
		case <-time.After(5 * time.Second):
			t.Error("the other root did not add its header within 5 seconds")
		}
	})
	require.NoError(t, engine.Init())
	addNetworkProbes(engine)

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, name := range []string{"a", "b"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = engine.Invoke(NewWorkflowIdentifier("base-root-" + name))
		}()
	}
	wg.Wait()

	require.NoError(t, errors.Join(errs...))
	assert.Equal(t, probeSeenWithSetup("a"), probes.get("/root-a"))
	assert.Equal(t, probeSeenWithSetup("b"), probes.get("/root-b"))
	assert.Equal(t, probeSeenWithSetup("a"), probes.get("/nested-a"))
	assert.Equal(t, probeSeenWithSetup("b"), probes.get("/nested-b"))
}

// Run with -race: a configuration read can happen while the configuration is being replaced.
func Test_Engine_GetConfigurationConcurrentWithSetConfigurationDoesNotRace(t *testing.T) {
	engine := NewWorkFlowEngine(configuration.NewWithOpts())
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 100 {
			engine.SetConfiguration(configuration.NewWithOpts())
		}
	})
	wg.Go(func() {
		for range 100 {
			_ = engine.GetConfiguration()
		}
	})
	wg.Wait()
}

func setupErrorAttributionEngine(t *testing.T, callbacks map[string]Callback) Engine {
	t.Helper()
	engine := NewWorkFlowEngine(configuration.NewWithOpts())
	registerWorkflows(t, engine, callbacks)
	require.NoError(t, engine.Init())
	return engine
}

func Test_Engine_Invoke_ErrorExtensionName(t *testing.T) {
	t.Run("a bare catalog error returned from a workflow carries the workflow name", func(t *testing.T) {
		engine := setupErrorAttributionEngine(t, map[string]Callback{
			"code test": func(InvocationContext, []Data) ([]Data, error) {
				return nil, cli.NewConnectionTimeoutError("")
			},
		})

		_, err := engine.Invoke(NewWorkflowIdentifier("code test"))

		var catalogErr snyk_errors.Error
		require.ErrorAs(t, err, &catalogErr)
		assert.Equal(t, "code.test", catalogErr.Meta[constants.ERROR_META_KEY_EXTENSION_NAME])
	})

	t.Run("wrapped catalog errors and plain errors come back unchanged", func(t *testing.T) {
		wrapped := fmt.Errorf("context: %w", cli.NewConnectionTimeoutError(""))
		plain := errors.New("plain")
		engine := setupErrorAttributionEngine(t, map[string]Callback{
			"wrapped": func(InvocationContext, []Data) ([]Data, error) { return nil, wrapped },
			"plain":   func(InvocationContext, []Data) ([]Data, error) { return nil, plain },
		})

		_, err := engine.Invoke(NewWorkflowIdentifier("wrapped"))
		assert.Same(t, wrapped, err)
		var catalogErr snyk_errors.Error
		require.ErrorAs(t, err, &catalogErr)
		assert.NotContains(t, catalogErr.Meta, constants.ERROR_META_KEY_EXTENSION_NAME)

		_, err = engine.Invoke(NewWorkflowIdentifier("plain"))
		assert.ErrorIs(t, err, plain)
		assert.Same(t, plain, err)
	})

	t.Run("a nested invocation keeps the inner workflow name", func(t *testing.T) {
		engine := setupErrorAttributionEngine(t, map[string]Callback{
			"outer": func(invocation InvocationContext, _ []Data) ([]Data, error) {
				return invocation.GetEngine().Invoke(NewWorkflowIdentifier("inner"))
			},
			"inner": func(InvocationContext, []Data) ([]Data, error) {
				return nil, cli.NewConnectionTimeoutError("")
			},
		})

		_, err := engine.Invoke(NewWorkflowIdentifier("outer"))

		var catalogErr snyk_errors.Error
		require.ErrorAs(t, err, &catalogErr)
		assert.Equal(t, "inner", catalogErr.Meta[constants.ERROR_META_KEY_EXTENSION_NAME])
	})

	t.Run("the workflow's own error is not modified", func(t *testing.T) {
		original := cli.NewConnectionTimeoutError("", snyk_errors.WithMeta("key", "value"))
		engine := setupErrorAttributionEngine(t, map[string]Callback{
			"wf": func(InvocationContext, []Data) ([]Data, error) { return nil, original },
		})

		_, err := engine.Invoke(NewWorkflowIdentifier("wf"))

		var catalogErr snyk_errors.Error
		require.ErrorAs(t, err, &catalogErr)
		assert.Equal(t, "wf", catalogErr.Meta[constants.ERROR_META_KEY_EXTENSION_NAME])
		assert.Equal(t, map[string]any{"key": "value"}, original.Meta)
	})

	t.Run("without a host error handler, the invocation has none and non-2xx responses are not errors", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
		}))
		t.Cleanup(server.Close)

		var handlerSeen bool
		var requestErr error
		engine := setupErrorAttributionEngine(t, map[string]Callback{
			"wf": func(invocation InvocationContext, _ []Data) ([]Data, error) {
				handlerSeen = invocation.GetNetworkAccess().GetErrorHandler() != nil
				res, err := invocation.GetNetworkAccess().GetHttpClient().Get(server.URL + "/rest/some/path")
				if res != nil {
					_ = res.Body.Close()
				}
				requestErr = err
				return nil, nil
			},
		})
		engine.GetConfiguration().Set(configuration.API_URL, server.URL)

		_, err := engine.Invoke(NewWorkflowIdentifier("wf"))

		require.NoError(t, err)
		assert.False(t, handlerSeen)
		assert.NoError(t, requestErr)
	})
}

func Test_Engine_Invoke_NetworkErrorAttribution_Integration(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	closedPortUrl := "http://" + listener.Addr().String() + "/rest/some/path?token=secret"
	require.NoError(t, listener.Close())

	var mu sync.Mutex
	var collected []error
	engine := setupErrorAttributionEngine(t, map[string]Callback{
		"code test": func(invocation InvocationContext, _ []Data) ([]Data, error) {
			res, requestErr := invocation.GetNetworkAccess().GetHttpClient().Get(closedPortUrl)
			if res != nil {
				_ = res.Body.Close()
			}
			return nil, requestErr
		},
	})
	engine.GetNetworkAccess().AddErrorHandler(func(err error, _ context.Context) error {
		mu.Lock()
		defer mu.Unlock()
		collected = append(collected, err)
		return err
	})

	_, err = engine.Invoke(NewWorkflowIdentifier("code test"))
	require.Error(t, err)

	mu.Lock()
	invocationErrs := slices.Clone(collected)
	mu.Unlock()

	untagged := engine.GetNetworkAccess().GetErrorHandler()(cli.NewConnectionTimeoutError(""), context.Background())
	var untaggedErr snyk_errors.Error
	require.ErrorAs(t, untagged, &untaggedErr)
	assert.NotContains(t, untaggedErr.Meta, constants.ERROR_META_KEY_EXTENSION_NAME, "the engine-level handler must stay unwrapped")

	require.Len(t, invocationErrs, 1)
	var catalogErr snyk_errors.Error
	require.ErrorAs(t, invocationErrs[0], &catalogErr)
	assert.Equal(t, "code.test", catalogErr.Meta[constants.ERROR_META_KEY_EXTENSION_NAME])
	assert.Equal(t, "/rest/some/path", catalogErr.Meta[constants.ERROR_META_KEY_REQUEST_PATH])

	ic := analytics.NewInstrumentationCollector()
	ic.AddError(invocationErrs[0])
	obj, err := analytics.GetV2InstrumentationObject(ic, analytics.WithConfiguration(engine.GetConfiguration()))
	require.NoError(t, err)

	errs := *obj.Data.Attributes.Interaction.Errors
	require.Len(t, errs, 1)
	require.NotNil(t, errs[0].Url)
	assert.Equal(t, "/rest/some/path", *errs[0].Url)
	require.NotNil(t, errs[0].Extension)
	assert.Equal(t, "code.test", *errs[0].Extension)
}

func Test_EngineImpl_InvokeWithEngineConfig_DoesNotLeakErrorHandlerIntoEngineNetworkAccess(t *testing.T) {
	config := configuration.NewInMemory()
	engine := NewWorkFlowEngine(config)

	wfId := NewWorkflowIdentifier("errhandlerleak")
	_, err := engine.Register(wfId, ConfigurationOptionsFromFlagset(pflag.NewFlagSet("cfg", pflag.ContinueOnError)), func(invocation InvocationContext, input []Data) ([]Data, error) {
		invocation.GetNetworkAccess().AddErrorHandler(func(err error, _ context.Context) error { return err })
		return nil, nil
	})
	require.NoError(t, err)
	require.NoError(t, engine.Init())

	_, err = engine.Invoke(wfId, WithConfig(engine.GetConfiguration()))
	require.NoError(t, err)

	assert.Nil(t, engine.GetNetworkAccess().GetErrorHandler())
}

// Probe values of the network stack tests. The engine network access of a test has a static header and a middleware. A
// workflow adds a local header to its own network access, and a late header goes to the engine network access while a
// root runs.
const (
	probeEngineHeader     = "X-Probe-Engine"
	probeLocalHeader      = "X-Probe-Local"
	probeLateHeader       = "X-Probe-Late"
	probeMiddlewareHeader = "X-Probe-Middleware"
	probeConfigKey        = "probe-key"
	// Headers that pre-invoke hooks set through their setup.
	probeSetupHeader           = "X-Probe-Setup"
	probeSetupMiddlewareHeader = "X-Probe-Setup-Middleware"
)

// probeSeen is what the probe server received for one request. Absent headers are empty.
type probeSeen struct {
	Engine, Local, Late, Middleware string
	Setup, SetupMiddleware          string
}

// probeSeenWithoutLocal is what a request carries from a workflow that adds no local header of its own.
func probeSeenWithoutLocal() probeSeen {
	return probeSeen{Engine: "engine-value", Middleware: "yes"}
}

func probeSeenWithSetup(setup string) probeSeen {
	seen := probeSeenWithoutLocal()
	seen.Setup = setup
	return seen
}

// probeSetupMiddleware sets probeSetupMiddlewareHeader on each request.
var probeSetupMiddleware = headerMiddleware(probeSetupMiddlewareHeader)

type probeRoundTripFunc func(*http.Request) (*http.Response, error)

func (f probeRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// addNetworkProbes gives the engine network access a static header and a middleware, which every clone carries. The
// engine must be initialized.
func addNetworkProbes(engine Engine) {
	networkAccess := engine.GetNetworkAccess()
	networkAccess.AddHeaderField(probeEngineHeader, "engine-value")
	networkAccess.AddMiddleware(headerMiddleware(probeMiddlewareHeader))
}

// headerMiddleware sets header to "yes" on each request it passes on.
func headerMiddleware(header string) func(http.RoundTripper) http.RoundTripper {
	return func(next http.RoundTripper) http.RoundTripper {
		return probeRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			clone := r.Clone(r.Context())
			clone.Header.Set(header, "yes")
			return next.RoundTrip(clone)
		})
	}
}

// probeLog holds what the probe server received, per request path.
type probeLog struct {
	mu   sync.Mutex
	seen map[string]probeSeen
}

func newProbeServer(t *testing.T) (*httptest.Server, *probeLog) {
	t.Helper()
	probes := &probeLog{seen: map[string]probeSeen{}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probes.mu.Lock()
		defer probes.mu.Unlock()
		probes.seen[r.URL.Path] = probeSeen{
			Engine:          r.Header.Get(probeEngineHeader),
			Local:           r.Header.Get(probeLocalHeader),
			Late:            r.Header.Get(probeLateHeader),
			Middleware:      r.Header.Get(probeMiddlewareHeader),
			Setup:           strings.Join(r.Header.Values(probeSetupHeader), ","),
			SetupMiddleware: r.Header.Get(probeSetupMiddlewareHeader),
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	return server, probes
}

func (p *probeLog) get(path string) probeSeen {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.seen[path]
}

func (p *probeLog) reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.seen = map[string]probeSeen{}
}

// probeFetch sends a request to baseURL+path through the unauthorized client of the network access of the invocation.
func probeFetch(ictx InvocationContext, baseURL, path string) error {
	res, err := ictx.GetNetworkAccess().GetUnauthorizedHttpClient().Get(baseURL + path)
	if res != nil {
		_ = res.Body.Close()
	}
	return err
}

// Test_Engine_Invoke_ErrorExtensionNameOfRootAndNestedRequests checks that an error of a request made by a root workflow
// carries the root workflow name and an error of a request made by a nested workflow carries the nested name, as seen by
// the error handler of the engine.
func Test_Engine_Invoke_ErrorExtensionNameOfRootAndNestedRequests(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	closedURL := "http://" + listener.Addr().String()
	require.NoError(t, listener.Close())

	engine := setupErrorAttributionEngine(t, map[string]Callback{
		"outer": func(ictx InvocationContext, _ []Data) ([]Data, error) {
			assert.Error(t, probeFetch(ictx, closedURL, "/outer")) // observed by the engine error handler below
			return ictx.GetEngine().Invoke(NewWorkflowIdentifier("inner"))
		},
		"inner": func(ictx InvocationContext, _ []Data) ([]Data, error) {
			return nil, probeFetch(ictx, closedURL, "/inner")
		},
	})
	var mu sync.Mutex
	extensions := map[string]any{}
	engine.GetNetworkAccess().AddErrorHandler(func(err error, _ context.Context) error {
		var catalogErr snyk_errors.Error
		if errors.As(err, &catalogErr) {
			mu.Lock()
			extensions[fmt.Sprint(catalogErr.Meta[constants.ERROR_META_KEY_REQUEST_PATH])] = catalogErr.Meta[constants.ERROR_META_KEY_EXTENSION_NAME]
			mu.Unlock()
		}
		return err
	})

	_, err = engine.Invoke(NewWorkflowIdentifier("outer"))

	require.Error(t, err)
	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, map[string]any{"/outer": "outer", "/inner": "inner"}, extensions)
}

// Test_Engine_Invoke_WithConfigRootUsesItsConfigurationAndACloneOfTheEngineNetworkStack checks a root invocation with WithConfig:
// its workflow and its network access are bound to the given configuration, its engine reports the engine's configuration
// and a network access bound to the given configuration, and that network stack reaches its requests and those of the
// nested workflow. A nested workflow runs on a clone of the engine configuration, not on the given one.
func Test_Engine_Invoke_WithConfigRootUsesItsConfigurationAndACloneOfTheEngineNetworkStack(t *testing.T) {
	server, probes := newProbeServer(t)
	custom := configuration.NewInMemory()
	custom.Set(probeConfigKey, "custom-value")
	var engine Engine
	engine = setupErrorAttributionEngine(t, map[string]Callback{
		"root": func(ictx InvocationContext, _ []Data) ([]Data, error) {
			assert.Same(t, custom, ictx.GetConfiguration())
			assert.Same(t, custom, ictx.GetNetworkAccess().GetConfiguration())
			assert.Same(t, engine.GetConfiguration(), ictx.GetEngine().GetConfiguration())
			// the engine accessor is the base stack of the root, which the nested workflow derives from; it is not the network
			// access of the engine, and it is bound to the configuration of the invocation, as the hooks' network access is
			assert.NotSame(t, engine.GetNetworkAccess(), ictx.GetEngine().GetNetworkAccess())
			assert.Same(t, custom, ictx.GetEngine().GetNetworkAccess().GetConfiguration())
			assert.NoError(t, probeFetch(ictx, server.URL, "/root"))
			return ictx.GetEngine().Invoke(NewWorkflowIdentifier("nested"))
		},
		"nested": func(ictx InvocationContext, _ []Data) ([]Data, error) {
			assert.Empty(t, ictx.GetConfiguration().GetString(probeConfigKey))
			assert.NoError(t, probeFetch(ictx, server.URL, "/nested"))
			return nil, nil
		},
	})
	addNetworkProbes(engine)

	_, err := engine.Invoke(NewWorkflowIdentifier("root"), WithConfig(custom))

	require.NoError(t, err)
	assert.Equal(t, probeSeenWithoutLocal(), probes.get("/root"))
	assert.Equal(t, probeSeenWithoutLocal(), probes.get("/nested"))
}

// probeSeenWithLocal is probeSeenWithoutLocal for a request made by a workflow that adds local as its own header.
func probeSeenWithLocal(local string) probeSeen {
	seen := probeSeenWithoutLocal()
	seen.Local = local
	return seen
}

// mutationTree returns the workflows of the local mutation test: root invokes mutator and then sibling, mutator adds a local
// header to its own network access and invokes relay, and relay invokes leaf. Each workflow fetches its own path.
func mutationTree(t *testing.T, server *httptest.Server) map[string]Callback {
	t.Helper()
	invoke := func(ictx InvocationContext, name string) ([]Data, error) {
		return ictx.GetEngine().Invoke(NewWorkflowIdentifier(name))
	}
	fetchThen := func(path, next string) Callback {
		return func(ictx InvocationContext, _ []Data) ([]Data, error) {
			assert.NoError(t, probeFetch(ictx, server.URL, path))
			if next == "" {
				return nil, nil
			}
			return invoke(ictx, next)
		}
	}
	return map[string]Callback{
		"root": func(ictx InvocationContext, _ []Data) ([]Data, error) {
			if _, err := invoke(ictx, "mutator"); err != nil {
				return nil, err
			}
			return invoke(ictx, "sibling")
		},
		"mutator": func(ictx InvocationContext, _ []Data) ([]Data, error) {
			ictx.GetNetworkAccess().AddHeaderField(probeLocalHeader, "local-value")
			return fetchThen("/mutator", "relay")(ictx, nil)
		},
		"relay":   fetchThen("/relay", "leaf"),
		"leaf":    fetchThen("/leaf", ""),
		"sibling": fetchThen("/sibling", ""),
	}
}

// Test_Engine_Invoke_LocalNetworkAccessMutationStaysInItsWorkflow checks that a header a workflow adds to its own network
// access is seen by its own requests only, not by the workflows it invokes or by a sibling, for the default and a named
// profile.
func Test_Engine_Invoke_LocalNetworkAccessMutationStaysInItsWorkflow(t *testing.T) {
	assertTree := func(t *testing.T, probes *probeLog) {
		t.Helper()
		assert.Equal(t, probeSeenWithLocal("local-value"), probes.get("/mutator"))
		for _, path := range []string{"/relay", "/leaf", "/sibling"} {
			assert.Equal(t, probeSeenWithLocal(""), probes.get(path), path)
		}
	}

	t.Run("default profile", func(t *testing.T) {
		server, probes := newProbeServer(t)
		engine := setupErrorAttributionEngine(t, mutationTree(t, server))
		addNetworkProbes(engine)

		_, err := engine.Invoke(NewWorkflowIdentifier("root"))

		require.NoError(t, err)
		assertTree(t, probes)
	})

	t.Run("named profile", func(t *testing.T) {
		env := newProfileEnv(t)
		env.writeProfile("machine", "machine-value")
		env.selectProfile("machine")
		server, probes := newProbeServer(t)
		for name, callback := range mutationTree(t, server) {
			env.register(name, callback)
		}
		addNetworkProbes(env.engine)

		_, err := env.engine.Invoke(NewWorkflowIdentifier("root"))

		require.NoError(t, err)
		assertTree(t, probes)
	})
}

// Test_Engine_Invoke_NestedWorkflowWithConfigIsBoundToItsOwnConfiguration checks that a nested workflow given its own
// configuration has a network access bound to it, not to the configuration of its root. The values are keyed by workflow
// name, so a swap between the two workflows fails.
func Test_Engine_Invoke_NestedWorkflowWithConfigIsBoundToItsOwnConfiguration(t *testing.T) {
	nestedConfig := configuration.NewInMemory()
	nestedConfig.Set(probeConfigKey, "nested-value")
	var mu sync.Mutex
	seen := map[string]string{}
	record := func(ictx InvocationContext, name string) {
		mu.Lock()
		defer mu.Unlock()
		seen[name] = ictx.GetNetworkAccess().GetConfiguration().GetString(probeConfigKey)
	}
	engine := setupErrorAttributionEngine(t, map[string]Callback{
		"root": func(ictx InvocationContext, _ []Data) ([]Data, error) {
			ictx.GetConfiguration().Set(probeConfigKey, "root-value")
			record(ictx, "root")
			return ictx.GetEngine().Invoke(NewWorkflowIdentifier("nested"), WithConfig(nestedConfig))
		},
		"nested": func(ictx InvocationContext, _ []Data) ([]Data, error) {
			assert.Same(t, nestedConfig, ictx.GetNetworkAccess().GetConfiguration())
			record(ictx, "nested")
			return nil, nil
		},
	})

	_, err := engine.Invoke(NewWorkflowIdentifier("root"))

	require.NoError(t, err)
	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, map[string]string{"root": "root-value", "nested": "nested-value"}, seen)
}

// Test_Engine_Invoke_ConcurrentRootsKeepTheirLocalNetworkAccessesIndependent runs two roots that overlap: each adds a local
// header to its own network access, and waits until the other root has done the same. Each root's own request carries its
// header, and the request of its nested workflow carries none. The test runs under the race detector.
func Test_Engine_Invoke_ConcurrentRootsKeepTheirLocalNetworkAccessesIndependent(t *testing.T) {
	server, probes := newProbeServer(t)
	var arrived atomic.Int32
	bothAdded := make(chan struct{})
	callbacks := map[string]Callback{}
	for _, name := range []string{"a", "b"} {
		callbacks["root-"+name] = func(ictx InvocationContext, _ []Data) ([]Data, error) {
			ictx.GetNetworkAccess().AddHeaderField(probeLocalHeader, name)
			if arrived.Add(1) == 2 {
				close(bothAdded)
			}
			select {
			case <-bothAdded:
			case <-time.After(5 * time.Second):
				return nil, errors.New("other root never started")
			}
			assert.NoError(t, probeFetch(ictx, server.URL, "/root-"+name))
			return ictx.GetEngine().Invoke(NewWorkflowIdentifier("nested-" + name))
		}
		callbacks["nested-"+name] = func(ictx InvocationContext, _ []Data) ([]Data, error) {
			return nil, probeFetch(ictx, server.URL, "/nested-"+name)
		}
	}
	engine := setupErrorAttributionEngine(t, callbacks)
	addNetworkProbes(engine)

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, name := range []string{"a", "b"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = engine.Invoke(NewWorkflowIdentifier("root-" + name))
		}()
	}
	wg.Wait()

	require.NoError(t, errors.Join(errs...))
	assert.Equal(t, probeSeenWithLocal("a"), probes.get("/root-a"))
	assert.Equal(t, probeSeenWithLocal("b"), probes.get("/root-b"))
	assert.Equal(t, probeSeenWithLocal(""), probes.get("/nested-a"))
	assert.Equal(t, probeSeenWithLocal(""), probes.get("/nested-b"))
}

// Test_Engine_Invoke_NestedWorkflowKeepsTheLoggerOfItsRootStart checks the boundary of a running root: a logger that the
// engine object itself is given during a root run does not reach the network access of the nested workflows, which keep the
// logger that the root had when it started. A logger that the root sets through its engine accessor does reach them, see
// Test_Replica_LoggerSetDuringRootReachesNestedNetworkLogs.
func Test_Engine_Invoke_NestedWorkflowKeepsTheLoggerOfItsRootStart(t *testing.T) {
	var engine Engine
	var nestedLogger *zerolog.Logger
	engine = setupErrorAttributionEngine(t, map[string]Callback{
		"root": func(ictx InvocationContext, _ []Data) ([]Data, error) {
			later := zerolog.Nop()
			engine.SetLogger(&later)
			return ictx.GetEngine().Invoke(NewWorkflowIdentifier("nested"))
		},
		"nested": func(ictx InvocationContext, _ []Data) ([]Data, error) {
			nestedLogger = ictx.GetNetworkAccess().GetLogger()
			return nil, nil
		},
	})
	start := engine.GetLogger()

	_, err := engine.Invoke(NewWorkflowIdentifier("root"))

	require.NoError(t, err)
	assert.Same(t, start, nestedLogger)
}

func Test_PreInvokeHook_NilHookIsIgnored(t *testing.T) {
	engine, wfId := setupHookTestEngine(t, "pre-nil", nil)
	var logs bytes.Buffer
	logger := zerolog.New(&logs)
	engine.SetLogger(&logger)
	require.NoError(t, AddPreInvokeHook(engine, nil))
	var calls int
	addPreInvokeHook(t, engine, func(context.Context, Engine, InvokeSetup) { calls++ })
	require.NoError(t, engine.Init())

	_, err := engine.Invoke(wfId)

	require.NoError(t, err)
	assert.Equal(t, 1, calls, "the hook after the nil hook runs once")
	// Matches the log text of runPreInvokeHook ("pre-invoke hook panicked"): keep them in sync.
	assert.NotContains(t, logs.String(), "panicked", "a nil hook must not be called")
}

// Test_PreInvokeHook_RunsWithoutTheEngineLock turns a held engine lock into a failure instead of a hang.
func Test_PreInvokeHook_RunsWithoutTheEngineLock(t *testing.T) {
	engine, wfId := setupHookTestEngine(t, "pre-lock", nil)
	innerId := NewWorkflowIdentifier("pre-lock-inner")
	registerWorkflows(t, engine, map[string]Callback{"pre-lock-inner": noopCallback})
	var configured bool
	var nestedErr error
	addPreInvokeHook(t, engine, func(_ context.Context, e Engine, _ InvokeSetup) {
		configured = e.GetConfiguration() != nil
		// The nested Invoke takes the write lock in runWorkflow, so it returns only if no read or write lock is held.
		_, nestedErr = e.Invoke(innerId)
	})
	require.NoError(t, engine.Init())
	done := make(chan error, 1)
	go func() {
		_, err := engine.Invoke(wfId)
		done <- err
	}()

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("Invoke did not return within 5 seconds: an engine lock is held while the pre-invoke hooks run")
	}
	assert.True(t, configured, "the hook reads the configuration through the engine")
	assert.NoError(t, nestedErr, "the hook's nested Invoke takes the engine write lock and returns")
}
