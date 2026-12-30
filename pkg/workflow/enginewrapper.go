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

// engineWrapper is the engine that an invocation reaches through its context, and the engine that its hooks receive.
// It is scoped to an invocation tree: values that are not global for an engine but for an Invoke Chain are cached here, so
// they are preserved for subsequent invocations without explicitly specifying them.
//
// Its network access is the invocationBase of the tree, not the network access of the engine, and a hook engine returns a
// guarded view of it (see networkAccessGuard). Headers that a workflow adds
// through it reach the nested workflows of its own tree only: not the engine network access, and not other trees. A logger
// set through it is set on the engine too, as EngineImpl.SetLogger does, so later roots log to it; it is also set on the
// tree. SetConfiguration through it panics.
//
// Its configuration is the profile of the invocation when the invocation runs on one, else the engine's. A hook engine
// replaces it with the configuration of the invocation (see EngineImpl.hookEngine), so the hooks see the configuration that
// the invocation runs with.
type engineWrapper struct {
	WrappedEngine                   Engine
	defaultInstrumentationCollector analytics.InstrumentationCollector
	defaultCtxFunc                  func() context.Context
	// config replaces the engine's own: the profile's for a scoped engine, the invocation's for a hook engine. nil means the
	// engine's own.
	config configuration.Configuration
	// invocationBase is the base network stack of the invocation tree. The engine sets it on every wrapper it builds for an
	// invocation, and nested invocations derive their network access from it.
	invocationBase networking.NetworkAccess
	// networkAccess is the network access that GetNetworkAccess returns, when it is not the base: the guarded view of a hook
	// engine. Nested invocations still derive from invocationBase, so the guard does not reach them. nil means invocationBase.
	networkAccess networking.NetworkAccess
	// treeProfile is the profile that nested invocations through this wrapper keep, nil when the tree runs on the engine's
	// own configuration. It is kept apart from config, which a hook engine sets to the configuration of its invocation.
	treeProfile *engineWrapper
}

const (
	executionModeKey       = "execution-mode"
	executionModeExtension = "extension"
)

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
		withInvocationProfile(e.treeProfile),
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

// GetNetworkAccess returns the view of the network access of the invocation tree, see engineWrapper: the guarded view of a hook
// engine, else the base network stack of the tree. Without a base, which only a wrapper that the engine did not build has, it
// returns the network access of the engine.
func (e *engineWrapper) GetNetworkAccess() networking.NetworkAccess {
	if e.networkAccess != nil {
		return e.networkAccess
	}
	if e.invocationBase == nil {
		return e.WrappedEngine.GetNetworkAccess()
	}
	config := e.GetConfiguration()
	isExtensionMode := config.GetString(executionModeKey) == executionModeExtension
	if isExtensionMode {
		e.invocationBase.SetConfiguration(config)
	}
	return e.invocationBase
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

// SetLogger sets the logger of the engine, as EngineImpl.SetLogger does, and the logger of the invocation tree, so that the
// nested workflows log their requests to it.
func (e *engineWrapper) SetLogger(logger *zerolog.Logger) {
	e.WrappedEngine.SetLogger(logger)
	if e.invocationBase != nil {
		e.invocationBase.SetLogger(logger)
	}
}

// SetConfiguration always panics: the configuration of an invocation is fixed, so a workflow cannot replace it through the
// engine it reaches. EngineImpl.SetConfiguration is unchanged.
func (e *engineWrapper) SetConfiguration(_ configuration.Configuration) {
	panic("configuration cannot be replaced during an invocation")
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
