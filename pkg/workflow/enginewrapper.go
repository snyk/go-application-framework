package workflow

import (
	"context"

	"github.com/rs/zerolog"

	"github.com/snyk/go-application-framework/pkg/analytics"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/profile"
	"github.com/snyk/go-application-framework/pkg/networking"
	"github.com/snyk/go-application-framework/pkg/runtimeinfo"
	"github.com/snyk/go-application-framework/pkg/ui"
)

// engineWrapper is used to cache values that are not global for an engine but for an Invoke Chain. This way values can be preserved
// for subsequent invocations without explicitly specifying them
type engineWrapper struct {
	WrappedEngine                   Engine
	defaultInstrumentationCollector analytics.InstrumentationCollector
	defaultCtxFunc                  func() context.Context
	// config and networkAccess replace the engine's own when the invocation runs on a profile; nil otherwise.
	config        configuration.Configuration
	networkAccess networking.NetworkAccess
	// invocationBase is the base network stack of the invocation tree. The engine sets it on every wrapper it builds for an
	// invocation, and nested invocations derive their network access from it.
	invocationBase networking.NetworkAccess
}

// invocationProfile returns the profile that a nested invocation through this wrapper keeps, or nil when the invocation
// runs on the engine's own configuration.
func (e *engineWrapper) invocationProfile() *engineWrapper {
	if e.config == nil {
		return nil
	}
	return &engineWrapper{config: e.config, networkAccess: e.networkAccess}
}

var _ Engine = (*engineWrapper)(nil)

func (e *engineWrapper) Init() error {
	return e.WrappedEngine.Init()
}

func (e *engineWrapper) AddExtensionInitializer(initializer ExtensionInit) {
	e.WrappedEngine.AddExtensionInitializer(initializer)
}

func (e *engineWrapper) Register(id Identifier, config ConfigurationOptions, callback Callback) (Entry, error) {
	return e.WrappedEngine.Register(id, config, callback)
}

func (e *engineWrapper) GetWorkflows() []Identifier {
	return e.WrappedEngine.GetWorkflows()
}

func (e *engineWrapper) GetWorkflow(id Identifier) (Entry, bool) {
	return e.WrappedEngine.GetWorkflow(id)
}

// Invoke invokes the workflow with the given identifier.
// Calls through the wrapper are marked as nested so post-invoke hooks are skipped.
func (e *engineWrapper) Invoke(id Identifier, opts ...EngineInvokeOption) ([]Data, error) {
	if e.invocationBase == nil {
		// A nested invocation derives from the base, and a nil base would panic while the engine lock is held.
		panic("nested invocation through an engine wrapper without an invocation base")
	}
	opts = append([]EngineInvokeOption{
		withNested(),
		withInvocationProfile(e.invocationProfile()),
		withInvocationBase(e.invocationBase),
	}, opts...)

	options := &engineRuntimeConfig{}
	for _, opt := range opts {
		opt(options)
	}

	// if no InstrumentationCollector is specified, and a default is available, the default be used
	if options.ic == nil && e.defaultInstrumentationCollector != nil {
		opts = append(opts, WithInstrumentationCollector(e.defaultInstrumentationCollector))
	}

	// if no context is specified, and a context is available, the default is used.
	if options.ctxFunc == nil && e.defaultCtxFunc != nil {
		opts = append(opts, WithContext(e.defaultCtxFunc()))
	}

	return e.WrappedEngine.Invoke(id, opts...)
}

// Deprecated: Use Invoke() with WithInput() instead
//
// InvokeWithInput invokes the workflow with the given identifier and input data.
func (e *engineWrapper) InvokeWithInput(id Identifier, input []Data) ([]Data, error) {
	return e.Invoke(id, WithInput(input))
}

// Deprecated: Use Invoke() with WithConfig() instead
//
// InvokeWithConfig invokes the workflow with the given identifier and configuration.
func (e *engineWrapper) InvokeWithConfig(id Identifier, config configuration.Configuration) ([]Data, error) {
	return e.Invoke(id, WithConfig(config))
}

// Deprecated: Use Invoke() with WithInput() and WithConfig() instead
//
// InvokeWithInputAndConfig invokes the workflow with the given identifier, input data, and configuration.
func (e *engineWrapper) InvokeWithInputAndConfig(id Identifier, input []Data, config configuration.Configuration) ([]Data, error) {
	return e.Invoke(id, WithInput(input), WithConfig(config))
}

func (e *engineWrapper) GetAnalytics() analytics.Analytics {
	return e.WrappedEngine.GetAnalytics()
}

func (e *engineWrapper) GetNetworkAccess() networking.NetworkAccess {
	if e.networkAccess != nil {
		return e.networkAccess
	}
	return e.WrappedEngine.GetNetworkAccess()
}

func (e *engineWrapper) GetConfiguration() configuration.Configuration {
	if e.config != nil {
		return e.config
	}
	return e.WrappedEngine.GetConfiguration()
}

// profileRegistry lets GetProfileRegistry reach the registry of the engine that the wrapper wraps.
func (e *engineWrapper) profileRegistry() (profile.Registry, error) {
	return GetProfileRegistry(e.WrappedEngine)
}

func (e *engineWrapper) SetLogger(logger *zerolog.Logger) {
	e.WrappedEngine.SetLogger(logger)
}

func (e *engineWrapper) SetConfiguration(config configuration.Configuration) {
	e.WrappedEngine.SetConfiguration(config)
}

func (e *engineWrapper) GetLogger() *zerolog.Logger {
	return e.WrappedEngine.GetLogger()
}

func (e *engineWrapper) GetUserInterface() ui.UserInterface {
	return e.WrappedEngine.GetUserInterface()
}

func (e *engineWrapper) SetUserInterface(ui ui.UserInterface) {
	e.WrappedEngine.SetUserInterface(ui)
}

func (e *engineWrapper) GetRuntimeInfo() runtimeinfo.RuntimeInfo {
	return e.WrappedEngine.GetRuntimeInfo()
}

func (e *engineWrapper) SetRuntimeInfo(ri runtimeinfo.RuntimeInfo) {
	e.WrappedEngine.SetRuntimeInfo(ri)
}
