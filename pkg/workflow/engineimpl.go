package workflow

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"
	zlog "github.com/rs/zerolog/log"
	"github.com/snyk/error-catalog-golang-public/cli"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"
	"github.com/spf13/pflag"

	"github.com/snyk/go-application-framework/internal/constants"
	"github.com/snyk/go-application-framework/pkg/analytics"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/profile"
	"github.com/snyk/go-application-framework/pkg/networking"
	"github.com/snyk/go-application-framework/pkg/runtimeinfo"
	"github.com/snyk/go-application-framework/pkg/ui"
)

// EngineImpl is the default implementation of the Engine interface.
type EngineImpl struct {
	extensionInitializer []ExtensionInit
	workflows            map[string]Entry
	config               configuration.Configuration
	analytics            analytics.Analytics
	networkAccess        networking.NetworkAccess
	initialized          atomic.Bool
	logger               *zerolog.Logger
	ui                   ui.UserInterface
	runtimeInfo          runtimeinfo.RuntimeInfo

	mu                sync.RWMutex
	workflowsMu       sync.RWMutex // guards workflows; separate from mu so registry access never waits on config or hooks
	invocationCounter int
	postInvokeHooks   []PostInvokeHook
	preInvokeHooks    []PreInvokeHook
	// profiles is built on first use from the configuration of the engine, see profileRegistry. profilesDir is the
	// profile directory that it was built with.
	profiles    profile.Registry
	profilesDir string
}

var _ Engine = (*EngineImpl)(nil)
var _ PostInvokeHookRegistrar = (*EngineImpl)(nil)
var _ PreInvokeHookRegistrar = (*EngineImpl)(nil)

// AddPostInvokeHook registers a hook on the given engine if it supports post-invoke hooks.
// This is the preferred way to register hooks — it handles the type assertion internally.
func AddPostInvokeHook(engine Engine, hook PostInvokeHook) error {
	if registrar, ok := engine.(PostInvokeHookRegistrar); ok {
		return registrar.AddPostInvokeHook(hook)
	}
	return fmt.Errorf("engine does not support post-invoke hooks")
}

// AddPreInvokeHook registers a hook on the given engine if it supports pre-invoke hooks.
// This is the preferred way to register hooks — it handles the type assertion internally.
func AddPreInvokeHook(engine Engine, hook PreInvokeHook) error {
	if registrar, ok := engine.(PreInvokeHookRegistrar); ok {
		return registrar.AddPreInvokeHook(hook)
	}
	return fmt.Errorf("engine does not support pre-invoke hooks")
}

type engineRuntimeConfig struct {
	config  configuration.Configuration
	input   []Data
	ic      analytics.InstrumentationCollector
	ctxFunc func() context.Context
	nested  bool
	// skipPostInvokeHooks keeps the post-invoke hooks from firing for this invocation only.
	skipPostInvokeHooks bool
	// skipPreInvokeHooks keeps the pre-invoke hooks from firing for this invocation only.
	skipPreInvokeHooks bool
	// invocationProfile is the configuration and network access of the profile the invocation runs on, nil for the
	// engine's own.
	invocationProfile *engineWrapper
	// invocationBase is the base network stack of the invocation tree: the root creates it, and every workflow of the tree
	// derives its own network access from it.
	invocationBase networking.NetworkAccess
}

type EngineInvokeOption func(*engineRuntimeConfig)

func WithConfig(config configuration.Configuration) EngineInvokeOption {
	return func(e *engineRuntimeConfig) {
		e.config = config
	}
}

func WithInput(input []Data) EngineInvokeOption {
	return func(e *engineRuntimeConfig) {
		e.input = input
	}
}

func WithInstrumentationCollector(ic analytics.InstrumentationCollector) EngineInvokeOption {
	return func(e *engineRuntimeConfig) {
		e.ic = ic
	}
}

func WithContext(ctx context.Context) EngineInvokeOption {
	return func(e *engineRuntimeConfig) {
		if ctx != nil {
			e.ctxFunc = func() context.Context { return ctx }
		}
	}
}

func withInvocationProfile(invocationProfile *engineWrapper) EngineInvokeOption {
	return func(e *engineRuntimeConfig) {
		e.invocationProfile = invocationProfile
	}
}

func withInvocationBase(invocationBase networking.NetworkAccess) EngineInvokeOption {
	return func(e *engineRuntimeConfig) {
		e.invocationBase = invocationBase
	}
}

// WithoutPostInvokeHooks skips the post-invoke hooks for this root invocation only. Hooks of other invocations still
// fire, nested invocations are unaffected (they never fire hooks), and the hook timeout handling is unchanged.
// Passed to a nested invocation, it has no effect.
func WithoutPostInvokeHooks() EngineInvokeOption {
	return func(e *engineRuntimeConfig) {
		e.skipPostInvokeHooks = true
	}
}

// WithoutPreInvokeHooks skips the pre-invoke hooks for this root invocation only. Hooks of other invocations still fire,
// nested invocations are unaffected (they never fire hooks), and the base network stack is still created. Passed to a
// nested invocation, it has no effect.
func WithoutPreInvokeHooks() EngineInvokeOption {
	return func(e *engineRuntimeConfig) {
		e.skipPreInvokeHooks = true
	}
}

func withNested() EngineInvokeOption {
	return func(e *engineRuntimeConfig) {
		e.nested = true
	}
}

type invokeOutputImpl struct {
	workflowID Identifier
	output     []Data
	err        error
}

func (p *invokeOutputImpl) GetWorkflowIdentifier() Identifier {
	return p.workflowID
}

func (p *invokeOutputImpl) GetOutput() []Data {
	return p.output
}

func (p *invokeOutputImpl) GetError() error {
	return p.err
}

func (e *EngineImpl) GetLogger() *zerolog.Logger {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.logger
}

func (e *EngineImpl) SetLogger(logger *zerolog.Logger) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.logger = logger

	if e.networkAccess != nil {
		e.networkAccess.SetLogger(logger)
	}
}

func (e *EngineImpl) SetConfiguration(config configuration.Configuration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.config = config
	e.profiles, e.profilesDir = nil, "" // profiles derive from the engine configuration, so they are rebuilt from the new one

	if e.networkAccess != nil {
		e.networkAccess.SetConfiguration(config)
	}
}

// NewWorkflowIdentifier creates a new workflow identifier represented in parsed URL format.
// It accepts a command param which is converted to a dot separated string and used as the host part of the URL.
func NewWorkflowIdentifier(command string) Identifier {
	dotSeparatedCommand := strings.ReplaceAll(command, " ", ".")
	id := url.URL{Scheme: "flw", Host: dotSeparatedCommand}
	return &id
}

// GetCommandFromWorkflowIdentifier returns the command string from a workflow identifier.
// It returns an empty string if the identifier is not a workflow identifier.
//
//goland:noinspection GoUnusedExportedFunction
func GetCommandFromWorkflowIdentifier(id Identifier) string {
	if id != nil && id.Scheme == "flw" {
		spaceSeparatedCommand := strings.ReplaceAll(id.Host, ".", " ")
		return spaceSeparatedCommand
	} else {
		return ""
	}
}

// NewTypeIdentifier creates a new type identifier represented in parsed URL format.
// It accepts a workflow identifier and a data type string which is used as the path part of the URL.
func NewTypeIdentifier(workflowID Identifier, dataType string) Identifier {
	id := *workflowID
	id.Scheme = "tpe"
	id.Path = dataType
	return &id
}

// NewWorkFlowEngine is an implementation of the Engine interface.
// It is called when creating a new app engine via CreateAppEngine().
func NewWorkFlowEngine(configuration configuration.Configuration) Engine {
	engine := NewDefaultWorkFlowEngine()
	engine.SetConfiguration(configuration)
	return engine
}

// NewDefaultWorkFlowEngine is an implementation of the Engine interface.
func NewDefaultWorkFlowEngine() Engine {
	engine := &EngineImpl{
		workflows:            make(map[string]Entry),
		extensionInitializer: make([]ExtensionInit, 0),
		invocationCounter:    0,
		logger:               &zlog.Logger,
		config:               configuration.New(),
		ui:                   ui.DefaultUi(),
	}
	return engine
}

// Init initializes the engine by setting up the necessary defaults.
func (e *EngineImpl) Init() error {
	var err error

	e.mu.Lock()
	e.invocationCounter = 0
	preInitHookCount := len(e.postInvokeHooks)
	preInitPreHookCount := len(e.preInvokeHooks)
	e.mu.Unlock()

	_ = e.GetNetworkAccess()

	for i := range e.extensionInitializer {
		err = e.extensionInitializer[i](e)
		if err != nil {
			e.mu.Lock()
			e.postInvokeHooks = e.postInvokeHooks[:preInitHookCount]
			e.preInvokeHooks = e.preInvokeHooks[:preInitPreHookCount]
			e.mu.Unlock()
			return err
		}
	}

	// later scan here for extension binaries

	if e.analytics == nil {
		e.analytics = e.initAnalytics()
	}

	if err == nil {
		e.mu.Lock()
		e.initialized.Store(true)
		e.mu.Unlock()
	}

	return err
}

func (e *EngineImpl) initAnalytics() analytics.Analytics {
	a := analytics.New()
	a.SetIntegration(e.config.GetString(configuration.INTEGRATION_NAME), e.config.GetString(configuration.INTEGRATION_VERSION))
	a.SetApiUrl(e.config.GetString(configuration.API_URL))
	a.SetClient(func() *http.Client {
		return e.networkAccess.GetHttpClient()
	})

	return a
}

// Register registers a new workflow entry with the engine.
// In order to register a workflow, the following parameters are required:
// - id: the workflow identifier
// - config: the configuration options for the workflow
// - entryPoint: the entry point function for the workflow
// If the configuration options cannot be added to the configuration, the workflow is not registered.
func (e *EngineImpl) Register(id Identifier, config ConfigurationOptions, entryPoint Callback) (Entry, error) {
	if entryPoint == nil {
		return nil, fmt.Errorf("EntryPoint must not be nil")
	}

	if config == nil {
		return nil, fmt.Errorf("config must not be nil")
	}

	if id == nil {
		return nil, fmt.Errorf("ID must not be nil")
	}

	flagset := FlagsetFromConfigurationOptions(config)
	if flagset != nil {
		err := e.config.AddFlagSet(flagset)
		if err != nil {
			return nil, err
		}
	}

	entry := &EntryImpl{
		visible:        true,
		expectedConfig: config,
		entryPoint:     entryPoint,
	}

	e.workflowsMu.Lock()
	defer e.workflowsMu.Unlock()
	e.workflows[id.String()] = entry

	return entry, nil
}

// GetWorkflows returns a list of all registered workflows.
func (e *EngineImpl) GetWorkflows() []Identifier {
	var result []Identifier

	e.workflowsMu.RLock()
	keys := make([]string, 0, len(e.workflows))
	for k := range e.workflows {
		keys = append(keys, k)
	}
	e.workflowsMu.RUnlock()

	for _, k := range keys {
		u, err := url.Parse(k)
		if err != nil {
			// a panic here is reasonable; how did we register an invalid URL in the first place?
			panic(fmt.Sprintf("invalid workflow url: %q", k))
		}
		result = append(result, u)
	}

	return result
}

// GetWorkflow returns the workflow entry for the given workflow identifier.
func (e *EngineImpl) GetWorkflow(id Identifier) (Entry, bool) {
	e.workflowsMu.RLock()
	defer e.workflowsMu.RUnlock()
	workflow, ok := e.workflows[id.String()]
	return workflow, ok
}

// Deprecated: Use Invoke() with WithInput() instead
//
// InvokeWithInput invokes the workflow with the given identifier and input data.
func (e *EngineImpl) InvokeWithInput(id Identifier, input []Data) ([]Data, error) {
	return e.Invoke(id, WithInput(input))
}

// Deprecated: Use Invoke() with WithConfig() instead
//
// InvokeWithConfig invokes the workflow with the given identifier and configuration.
func (e *EngineImpl) InvokeWithConfig(id Identifier, config configuration.Configuration) ([]Data, error) {
	return e.Invoke(id, WithConfig(config))
}

// Deprecated: Use Invoke() with WithInput() and WithConfig() instead
//
// InvokeWithInputAndConfig invokes the workflow with the given identifier, input data, and configuration.
func (e *EngineImpl) InvokeWithInputAndConfig(
	id Identifier,
	input []Data,
	config configuration.Configuration,
) ([]Data, error) {
	return e.Invoke(id, WithConfig(config), WithInput(input))
}

// Invoke invokes the workflow with the given identifier.
//
// Every root invocation that does not bring its own configuration with WithConfig runs on the profile that the
// configuration of the engine selects with profile.ConfigKey. InvokeWithConfig and WithConfig skip the profile
// selection. The default profile keeps the configuration of the engine, and a nested invocation keeps the profile of
// its parent.
func (e *EngineImpl) Invoke(
	id Identifier,
	opts ...EngineInvokeOption,
) ([]Data, error) {
	if !e.initialized.Load() {
		return nil, fmt.Errorf("workflow must be initialized with init() before it can be invoked")
	}

	// Parse options once upfront.
	options := engineRuntimeConfig{
		ctxFunc: context.Background,
		input:   []Data{},
	}
	for _, opt := range opts {
		opt(&options)
	}

	hookCtx := options.ctxFunc()

	// Only a root invocation without a configuration of its own selects a profile; a nested one keeps the profile of its
	// parent. A failed selection fails the invocation, and the hooks see an empty configuration rather than the engine's.
	invocationProfile, selected, selectErr := e.selectInvocationProfile(&options)
	if selected {
		options.invocationProfile = invocationProfile
		if selectErr != nil {
			options.config = invocationProfile.config
		}
	}

	// A root resolves its configuration and creates the base network stack here, under the lock; hooks run later without it.
	// runWorkflow's applyInvocationDefaults is then a no-op for roots.
	if !options.nested {
		e.mu.Lock()
		e.applyInvocationDefaults(&options)
		options.invocationBase = e.rootNetworkBase(&options)
		e.mu.Unlock()
	}

	// The pre-invoke hooks prepare the base network stack, so they run after it is created and before the root workflow.
	// A failed profile selection skips them.
	if !options.nested && selectErr == nil && !options.skipPreInvokeHooks {
		e.firePreInvokeHooks(hookCtx, id, &options)
	}

	var output []Data
	var err error
	var panicked *callbackPanic
	workflow, ok := e.GetWorkflow(id)
	switch {
	case selectErr != nil:
		err = selectErr
	case ok:
		output, panicked, err = e.runWorkflow(id, workflow, &options)
	default:
		err = fmt.Errorf("workflow '%v' not found", id)
	}

	if !options.nested && !options.skipPostInvokeHooks {
		e.firePostInvokeHooks(hookCtx, id, output, err, &options)
	}

	if panicked != nil {
		panic(panicked.value)
	}

	return output, err
}

// callbackPanic records a panic of a workflow callback, which is re-raised after the post-invoke hooks ran.
type callbackPanic struct {
	value any
	stack []byte
}

// runWorkflow runs the callback of the workflow on a fresh invocation context. It returns the panic of the callback, if
// any, and the error of the invocation, which includes the panic. A workflow without a callback runs nothing.
func (e *EngineImpl) runWorkflow(id Identifier, workflow Entry, options *engineRuntimeConfig) ([]Data, *callbackPanic, error) {
	callback := workflow.GetEntryPoint()
	if callback == nil {
		return nil, nil, nil
	}

	e.mu.Lock()
	e.invocationCounter++
	e.applyInvocationDefaults(options)

	prefix := fmt.Sprintf("%s:%d", id.Host, e.invocationCounter)
	localLogger := e.logger.With().Str("ext", prefix).Logger()

	localUi := e.ui
	localAnalytics := e.invocationAnalytics(id, options.ic)
	localNetworkAccess := invocationNetworkAccess(id, options.invocationBase, options.config)
	localEngine := e.scopedEngine(options, options.ctxFunc)
	e.mu.Unlock()

	invocationCtx := newInvocationContext(options.ctxFunc, id, options.config, localEngine, localNetworkAccess, localLogger, localAnalytics, localUi)

	// invoke workflow through its callback, recovering panics so hooks can observe them
	localLogger.Printf("Workflow Start")
	output, panicked, err := runCallback(callback, invocationCtx, options.input)
	err = withExtensionName(err, id.Host)
	localLogger.Printf("Workflow End")

	if panicked != nil {
		localLogger.Printf("Workflow callback panicked: %v\n%s", panicked.value, panicked.stack)
		if panicErr, ok := panicked.value.(error); ok {
			err = fmt.Errorf("workflow callback panicked: %w", panicErr)
		} else {
			err = fmt.Errorf("workflow callback panicked: %v", panicked.value)
		}
	}
	return output, panicked, err
}

// runCallback runs the callback and reports a panic of it instead of raising it.
func runCallback(callback Callback, invocationCtx InvocationContext, input []Data) (output []Data, panicked *callbackPanic, err error) {
	defer func() {
		if r := recover(); r != nil {
			panicked = &callbackPanic{value: r, stack: debug.Stack()}
		}
	}()
	output, err = callback(invocationCtx, input)
	return output, panicked, err
}

// applyInvocationDefaults sets the configuration of an invocation the caller gave none: a clone of the configuration of
// its profile, or else of the engine's. The caller holds the engine lock.
func (e *EngineImpl) applyInvocationDefaults(options *engineRuntimeConfig) {
	if options.config != nil {
		return
	}
	if options.invocationProfile != nil {
		options.config = options.invocationProfile.config.Clone()
		return
	}
	options.config = e.config.Clone()
}

// rootNetworkBase returns the base network stack of a root invocation: a clone of the network access of the engine, bound to
// the configuration that the engine reports to the root, which is the configuration of its profile or else the engine's.
// The nested invocations of the root derive from it, and so does the network access that the root reaches through its
// engine. The caller holds the engine lock.
func (e *EngineImpl) rootNetworkBase(options *engineRuntimeConfig) networking.NetworkAccess {
	config := e.config
	if options.invocationProfile != nil {
		config = options.invocationProfile.config
	}
	return CreateNetworkAccess(e.networkAccess, config)
}

// invocationAnalytics returns the analytics of an invocation, with the instrumentation collector of the caller if it
// gave one. The caller holds the engine lock.
func (e *EngineImpl) invocationAnalytics(id Identifier, ic analytics.InstrumentationCollector) analytics.Analytics {
	if ic == nil {
		return NewAnalyticsWrapper(e.analytics, id.Host)
	}
	tmpAnalytics := &analytics.AnalyticsImpl{}
	tmpAnalytics.SetInstrumentation(ic)
	return NewAnalyticsWrapper(tmpAnalytics, id.Host)
}

// invocationNetworkAccess returns a clone of the base network stack of an invocation, bound to its configuration. The
// invocation mutates it, so it is never shared. The base is never nil: engineWrapper.Invoke checks it first.
func invocationNetworkAccess(id Identifier, base networking.NetworkAccess, config configuration.Configuration) networking.NetworkAccess {
	localNetworkAccess := CreateNetworkAccess(base, config)
	if hostErrorHandler := localNetworkAccess.GetErrorHandler(); hostErrorHandler != nil {
		// Installed once per invocation: a later AddErrorHandler on this network access replaces it and drops extension-name.
		localNetworkAccess.AddErrorHandler(func(err error, ctx context.Context) error {
			return hostErrorHandler(withExtensionName(err, id.Host), ctx)
		})
	}
	return localNetworkAccess
}

// scopedEngine returns the engine that an invocation reaches through its context, and that its hooks receive. Its
// configuration is that of the invocation's profile, which the hooks share, so both views of a profile agree. It reports
// ctxFunc as its default context and carries the base network stack of the invocation, which it returns from
// GetNetworkAccess, so Invoke calls through it are nested and derive from that base.
func (e *EngineImpl) scopedEngine(options *engineRuntimeConfig, ctxFunc func() context.Context) *engineWrapper {
	scoped := &engineWrapper{
		WrappedEngine:                   e,
		defaultInstrumentationCollector: options.ic,
		defaultCtxFunc:                  ctxFunc,
		invocationBase:                  options.invocationBase,
	}
	if options.invocationProfile != nil {
		scoped.config = options.invocationProfile.config
	}
	return scoped
}

// withExtensionName keeps an extension name that is already set, so a nested workflow's attribution survives the outer one.
func withExtensionName(err error, extensionName string) error {
	catalogErr, ok := err.(snyk_errors.Error) //nolint:errorlint // replacing a wrapped catalog error would drop the wrappers callers type-assert on
	if !ok {
		return err
	}
	if _, set := catalogErr.Meta[constants.ERROR_META_KEY_EXTENSION_NAME]; set {
		return err
	}
	catalogErr.Meta = maps.Clone(catalogErr.Meta)
	snyk_errors.WithMeta(constants.ERROR_META_KEY_EXTENSION_NAME, extensionName)(&catalogErr)
	return catalogErr
}

// firePostInvokeHooks runs the hooks of the engine for an invocation with the given options. The profile of the invocation
// replaces the engine's configuration and network access for the hooks, if it has one.
func (e *EngineImpl) firePostInvokeHooks(
	ctx context.Context,
	id Identifier,
	invokeOutput []Data,
	invokeErr error,
	options *engineRuntimeConfig,
) {
	e.mu.RLock()
	if len(e.postInvokeHooks) == 0 {
		e.mu.RUnlock()
		return
	}
	hooks := make([]PostInvokeHook, len(e.postInvokeHooks))
	copy(hooks, e.postInvokeHooks)
	e.mu.RUnlock()

	result := &invokeOutputImpl{
		workflowID: id,
		output:     invokeOutput,
		err:        invokeErr,
	}

	// Use per-invocation config if provided, otherwise fall back to engine-wide config
	resolvedCfg := options.config
	if resolvedCfg == nil {
		resolvedCfg = e.config
	}

	hookTimeout := resolvedCfg.GetDuration(configuration.POST_INVOKE_HOOK_TIMEOUT)
	if hookTimeout <= 0 {
		hookTimeout = 5 * time.Second
	}

	boundedHookCtx, cancel := context.WithTimeout(ctx, hookTimeout)
	defer cancel()

	// Nested invocations made through hookEngine must be bound by the same timeout.
	hookEngine := e.scopedEngine(options, func() context.Context { return boundedHookCtx })

	var wg sync.WaitGroup
	var completedCount atomic.Int32
	for _, hook := range hooks {
		wg.Add(1)
		go func() {
			defer func() {
				completedCount.Add(1)
				wg.Done()
			}()
			defer func() {
				if r := recover(); r != nil {
					e.GetLogger().Error().Msgf("post-invoke hook panicked: %v\n%s", r, debug.Stack())
				}
			}()
			hook(boundedHookCtx, hookEngine, result)
		}()
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-boundedHookCtx.Done():
		stillRunning := len(hooks) - int(completedCount.Load())
		e.GetLogger().Warn().Msgf("post-invoke hooks timed out after %s (%d still running)", hookTimeout, stillRunning)
	}
}

// firePreInvokeHooks runs the pre-invoke hooks of a root invocation with the given options. The hooks run one after the
// other on the calling goroutine, without the engine lock, because the base network stack is private to the invocation until
// its workflows clone it. All hooks get the same setup, which is frozen when the last of them returns.
func (e *EngineImpl) firePreInvokeHooks(ctx context.Context, id Identifier, options *engineRuntimeConfig) {
	e.mu.RLock()
	if len(e.preInvokeHooks) == 0 {
		e.mu.RUnlock()
		return
	}
	hooks := slices.Clone(e.preInvokeHooks)
	logger := e.logger
	e.mu.RUnlock()

	setup := newInvokeSetup(id, options.config, options.invocationBase, logger)
	// Deferred, so that a hook which exits the goroutine with runtime.Goexit still leaves the setup frozen.
	defer setup.freeze()
	hookEngine := e.scopedEngine(options, func() context.Context { return ctx })
	for _, hook := range hooks {
		runPreInvokeHook(ctx, hook, hookEngine, setup, logger)
	}
}

// runPreInvokeHook runs one pre-invoke hook. A panic of the hook is recovered and logged, so the hooks after it still run.
func runPreInvokeHook(ctx context.Context, hook PreInvokeHook, engine Engine, setup InvokeSetup, logger *zerolog.Logger) {
	defer func() {
		if r := recover(); r != nil {
			logger.Error().Msgf("pre-invoke hook panicked: %v\n%s", r, debug.Stack())
		}
	}()
	hook(ctx, engine, setup)
}

// GetAnalytics returns the analytics object.
func (e *EngineImpl) GetAnalytics() analytics.Analytics {
	return e.analytics
}

// GetNetworkAccess returns the network access object.
func (e *EngineImpl) GetNetworkAccess() networking.NetworkAccess {
	if e.networkAccess == nil {
		e.networkAccess = networking.NewNetworkAccess(e.config)
		e.networkAccess.SetLogger(e.logger)
	}

	return e.networkAccess
}

// AddExtensionInitializer adds an extension initializer to the engine.
func (e *EngineImpl) AddExtensionInitializer(initializer ExtensionInit) {
	e.extensionInitializer = append(e.extensionInitializer, initializer)
}

// AddPostInvokeHook registers a hook that fires after each top-level Invoke completes, unless that invocation passes
// WithoutPostInvokeHooks.
// Hooks fire in registration order and are skipped for nested (sub-workflow) invocations.
// Hooks must be registered before or during Init; calls after Init return an error.
func (e *EngineImpl) AddPostInvokeHook(hook PostInvokeHook) error {
	if hook == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.initialized.Load() {
		return fmt.Errorf("AddPostInvokeHook called after Init")
	}
	e.postInvokeHooks = append(e.postInvokeHooks, hook)
	return nil
}

// AddPreInvokeHook registers a pre-invoke hook. See PreInvokeHook for the contract.
// Hooks must be registered before or during Init: a call after Init returns an error, and hooks registered during an Init
// that fails are rolled back.
func (e *EngineImpl) AddPreInvokeHook(hook PreInvokeHook) error {
	if hook == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.initialized.Load() {
		return fmt.Errorf("AddPreInvokeHook called after Init")
	}
	e.preInvokeHooks = append(e.preInvokeHooks, hook)
	return nil
}

// GetConfiguration returns the configuration object. It is safe to call concurrently with
// SetConfiguration; other reads of the configuration inside the engine are not yet synchronized.
func (e *EngineImpl) GetConfiguration() configuration.Configuration {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.config
}

func (e *EngineImpl) GetUserInterface() ui.UserInterface {
	return e.ui
}

func (e *EngineImpl) SetUserInterface(userInterface ui.UserInterface) {
	e.ui = userInterface
}

func (e *EngineImpl) GetRuntimeInfo() runtimeinfo.RuntimeInfo {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.runtimeInfo == nil {
		return nil
	}
	return &engineRuntimeInfo{RuntimeInfo: e.runtimeInfo, engine: e}
}

func (e *EngineImpl) SetRuntimeInfo(ri runtimeinfo.RuntimeInfo) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.runtimeInfo = ri
}

// engineRuntimeInfo reads the machine id from the engine configuration on each call so the configuration key stays the single source.
type engineRuntimeInfo struct {
	runtimeinfo.RuntimeInfo
	engine *EngineImpl
}

// GetMachineID reads through GetWithError rather than GetStringWithError, which drops the value
// whenever there is an error, because resolution can return a usable id together with an error.
func (ri *engineRuntimeInfo) GetMachineID() (runtimeinfo.Machine, error) {
	value, err := ri.engine.GetConfiguration().GetWithError(configuration.MACHINE_ID)
	var machine runtimeinfo.Machine
	if m, isMachine := value.(runtimeinfo.Machine); isMachine {
		machine = m
	}
	var details snyk_errors.Error
	if errors.Is(err, runtimeinfo.ErrNoMachineID) && errors.As(err, &details) {
		return runtimeinfo.Machine{}, err
	}
	if errors.Is(err, runtimeinfo.ErrNoMachineID) || (err == nil && machine.ID == "") {
		return runtimeinfo.Machine{}, runtimeinfo.ErrNoMachineID
	}
	if err != nil && machine.ID == "" {
		return runtimeinfo.Machine{}, fmt.Errorf("failed to read machine id: %w", err)
	}
	return machine, err
}

// GetGlobalConfiguration returns the global configuration options.
//
//goland:noinspection GoUnusedExportedFunction
func GetGlobalConfiguration() ConfigurationOptions {
	globalFLags := pflag.NewFlagSet("global", pflag.ContinueOnError)
	globalFLags.String(configuration.ORGANIZATION, "", "")
	globalFLags.String(configuration.TENANT, "", "")
	globalFLags.BoolP(configuration.DEBUG, "d", false, "")
	globalFLags.Bool(configuration.INSECURE_HTTPS, false, "")
	return ConfigurationOptionsFromFlagset(globalFLags)
}

func profilesUnavailableError(reason string) error {
	return cli.NewConfigProfilesUnavailableError(
		fmt.Sprintf("Profiles are unavailable: %s.", reason),
	)
}

// profileRegistryProvider is implemented by the engines that own a profile registry.
type profileRegistryProvider interface {
	profileRegistry() (profile.Registry, error)
}

// selectInvocationProfile returns the profile that a root invocation without a configuration of its own runs on, which
// is the profile that the configuration of the engine selects with profile.ConfigKey. The result selected is false, with
// no profile and no error, when the invocation keeps the configuration of the engine: a nested invocation, an invocation
// with WithConfig, or the default profile. A failed selection returns selected true, the error, and the empty profile of
// failedInvocationProfile, so that the invocation fails rather than falls back to another profile.
func (e *EngineImpl) selectInvocationProfile(options *engineRuntimeConfig) (invocationProfile *engineWrapper, selected bool, err error) {
	if options.nested || options.config != nil {
		return nil, false, nil
	}

	e.mu.RLock()
	name := e.config.GetString(profile.ConfigKey)
	e.mu.RUnlock()
	// the default profile is the engine's own configuration, so it needs no registry
	if name == "" || name == profile.DefaultName {
		return nil, false, nil
	}

	registry, err := e.profileRegistry()
	if err != nil {
		return e.failedInvocationProfile(), true, err
	}
	p, err := registry.Profile(name)
	if err != nil {
		return e.failedInvocationProfile(), true, err
	}
	if p == nil || p.Configuration() == nil {
		return e.failedInvocationProfile(), true, profilesUnavailableError(fmt.Sprintf("profile %q has no configuration", name))
	}
	if p.Name() == profile.DefaultName {
		return nil, false, nil
	}

	cfg := p.Configuration()
	return &engineWrapper{config: cfg}, true, nil
}

// GetProfileRegistry returns the registry of configuration profiles that the engine selects from. Its profile files are
// read from the directory set with profile.DirKey. The engine rebuilds the registry when SetConfiguration replaces its
// configuration or when profile.DirKey changes, so ask for it on every use and do not keep it. A registry that is
// rebuilt loses the names set with profile.Registry.SetIgnoredEnvVars, so call it on each registry obtained here,
// before the first profile is loaded. It fails if the directory is not set or not absolute, or if the engine does not
// support profiles.
func GetProfileRegistry(engine Engine) (profile.Registry, error) {
	provider, ok := engine.(profileRegistryProvider)
	if !ok {
		return nil, profilesUnavailableError("the engine does not support profiles")
	}
	return provider.profileRegistry()
}

// profileRegistry returns the registry of the engine's profiles. It is built on first use from the current configuration
// of the engine, and built again when profile.DirKey resolves to another directory than the one it was built with. A
// failed build is not kept, so the next use retries it. The caller must not hold the engine lock.
func (e *EngineImpl) profileRegistry() (profile.Registry, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	value, dirErr := e.config.GetWithError(profile.DirKey)
	dir, _ := value.(string) //nolint:errcheck // a missing or non-string value is rejected by the registry as not set
	if dirErr != nil {
		return nil, cli.NewConfigProfileDirectoryInvalidError(
			fmt.Sprintf("The profile directory is not set and has no default: %v. Set %s to an absolute path.", dirErr, profile.DirKey),
			snyk_errors.WithCause(dirErr),
		)
	}
	if e.profiles != nil && e.profilesDir == dir {
		return e.profiles, nil
	}
	opts := []profile.FileRegistryOption{profile.WithLogger(e.logger)}
	registry, err := profile.NewFileRegistry(dir, e.config, opts...)
	if err != nil {
		return nil, err
	}
	e.profiles, e.profilesDir = registry, dir
	return registry, nil
}

// failedInvocationProfile returns the profile of an invocation whose profile selection failed: an empty configuration that
// reads no files and no environment.
func (e *EngineImpl) failedInvocationProfile() *engineWrapper {
	return &engineWrapper{config: configuration.NewWithOpts()}
}
