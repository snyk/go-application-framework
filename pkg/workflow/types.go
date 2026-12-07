package workflow

import (
	"context"
	"log"
	"net/url"

	"github.com/rs/zerolog"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"

	"github.com/snyk/go-application-framework/pkg/analytics"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/networking"
	"github.com/snyk/go-application-framework/pkg/runtimeinfo"
	"github.com/snyk/go-application-framework/pkg/ui"
	"github.com/snyk/go-application-framework/pkg/utils"
)

//go:generate go tool github.com/golang/mock/mockgen -source=types.go -destination ../mocks/workflow.go -package mocks -self_package github.com/snyk/go-application-framework/pkg/workflow/

// typedefs
type Identifier = *url.URL
type Callback func(invocation InvocationContext, input []Data) ([]Data, error)
type ExtensionInit func(engine Engine) error

// InvokeOutput provides read access to the result of a top-level Invoke call.
// Hooks fire globally for every top-level Invoke, so GetError may return an error originating
// from any registered workflow — not necessarily one the hook "owns."
type InvokeOutput interface {
	GetWorkflowIdentifier() Identifier
	GetOutput() []Data
	GetError() error
}

// PostInvokeHook is called once per top-level Invoke call, after the workflow callback returns
// (including when the workflow is not found). Nested invocations (sub-workflow calls within an
// invocation chain) do not trigger hooks.
//
// All hooks run concurrently in separate goroutines under a shared timeout-bounded context.
// Invoke returns once every hook completes or the timeout expires. If a hook exceeds the timeout
// it is ABANDONED: Invoke returns and the hook keeps running in the background. The timeout
// warning reports how many hooks were still running when it fired.
//
// The timeout is configurable via configuration.POST_INVOKE_HOOK_TIMEOUT and defaults to 5 seconds.
// Hooks MUST honor ctx.Done() and return promptly when it fires. A hook MUST NOT write to
// caller-owned state without its own synchronization, because a timed-out hook can race with the
// caller after Invoke has returned (a real hazard, verified with the Go race detector).
//
// The engine parameter passed to the hook is scoped so that any Invoke calls from within the hook
// are treated as nested and will not re-trigger hooks. Nested invocations are also bound by the
// hook's timeout: if a nested Invoke is in progress when the timeout fires, its context will be
// canceled. WARNING: this recursion guard is convention-based — hooks must use the provided
// engine parameter for invocations. A hook that captures and calls the original *EngineImpl directly
// will bypass the guard. The engine parameter's GetConfiguration is the configuration of the invocation, and its
// GetNetworkAccess is a guarded view of the base network access of the invocation: AddErrorHandler, AddRootCAs and
// SetConfiguration panic there, and the hook logs the panic instead of raising it. The post-invoke hooks share that base
// and run concurrently, so a hook must not change it: the other hooks would see the change, and the guard rejects only
// those three calls. A SetConfiguration call on the engine parameter panics, and the hook logs that panic instead of
// raising it. A failed profile selection still runs the post-invoke hooks, with the empty configuration of the failed
// profile. Invoke calls through the engine parameter run on the configuration of the invocation's profile, or else the
// engine's, as the nested invocations of a workflow do: a WithConfig configuration does not carry over to them, although
// GetConfiguration returns it.
type PostInvokeHook func(ctx context.Context, engine Engine, output InvokeOutput)

// PreInvokeHook is called once per top-level Invoke, after profile selection and before the root workflow runs. It is
// skipped for nested invocations, failed profile selections and WithoutPreInvokeHooks. It fires for every other root,
// including an unknown workflow identifier, so filter on setup.GetWorkflowIdentifier().
//
// Hooks run one after the other, in registration order, on the invoking goroutine, without a timeout: honor ctx.Done().
// A panicking hook is recovered and logged; the remaining hooks and the root still run. Changes it made to
// setup.GetNetworkAccess() before it panicked stay on the invocation: the later hooks and the root see them.
//
// Configure the invocation through setup.GetNetworkAccess(): AddErrorHandler, AddRootCAs and SetConfiguration panic there.
// The setup is valid only during the call; do not keep it or use it from another goroutine.
//
// The engine is scoped to the invocation, as the engine of a post-invoke hook is. Its GetConfiguration is
// setup.GetConfiguration() and its GetNetworkAccess is setup.GetNetworkAccess(), with the same panics for
// AddErrorHandler, AddRootCAs and SetConfiguration, not the network access of the engine. Its SetConfiguration panics, which
// the hook runner logs. Invoke calls through it are nested and fire no hooks. They run on the configuration of the
// invocation's profile, or else the engine's, as the nested invocations of a workflow do: a WithConfig configuration does
// not carry over to them, although GetConfiguration returns it. A hook that calls Invoke on the original engine can recurse
// without end, as there is no timeout. A workflow that the hook invokes through its engine runs on the base of the
// invocation tree, which is not guarded: its own GetEngine().GetNetworkAccess() accepts all of these calls, as in an
// ordinary workflow.
type PreInvokeHook func(ctx context.Context, engine Engine, setup InvokeSetup)

// InvokeSetup gives a pre-invoke hook the invocation it prepares. It is valid only during the hook call.
type InvokeSetup interface {
	// GetWorkflowIdentifier returns the identifier of the root workflow.
	GetWorkflowIdentifier() Identifier
	// GetConfiguration returns the configuration of the invocation, read-only by convention.
	GetConfiguration() configuration.Configuration
	// GetNetworkAccess returns the network access of the invocation; changes reach its workflows. AddErrorHandler,
	// AddRootCAs and SetConfiguration panic there (see PreInvokeHook).
	GetNetworkAccess() networking.NetworkAccess
	// SetContextValue binds value to key in the context of the post-invoke hooks of this invocation, so a pre-invoke hook
	// can hand them per-invocation state. Use an unexported, comparable key type, as for context.WithValue; a nil or
	// non-comparable key panics. Neither the pre-invoke hooks nor the workflow see the value.
	SetContextValue(key, value any)
}

// interfaces

// Data is an interface that wraps the methods that are used to manage data that is passed between workflows.
type Data interface {
	SetMetaData(key string, value string)
	GetMetaData(key string) (string, error)
	SetPayload(payload interface{})
	GetPayload() interface{}
	GetIdentifier() Identifier
	GetContentType() string
	GetContentLocation() string
	SetContentLocation(string)
	AddError(err snyk_errors.Error)
	GetErrorList() []snyk_errors.Error
}

// InvocationContext is an interface that wraps various context information that is passed to a workflow when it is invoked.
type InvocationContext interface {
	Context() context.Context
	GetWorkflowIdentifier() Identifier
	GetConfiguration() configuration.Configuration
	// GetEngine returns the engine of the invocation tree. Its GetConfiguration is the configuration of the engine, or of the
	// profile that the invocation runs on, not the configuration of the invocation: a value written to it reaches the nested
	// invocations that start later, but not the network access of this invocation. Its GetNetworkAccess is the base network
	// stack that the root of the tree created, bound to the configuration the root runs with. The workflows of the tree share
	// that base, so a nested invocation without WithConfig authenticates its own requests with its configuration but reaches
	// the base through GetEngine with the root's. Network access changes, such as headers, reach the invocation tree only.
	// SetConfiguration through it panics. An unrecovered panic of a root is re-raised in the Invoke that called the root. A
	// panic in a goroutine that the workflow starts is not recovered and ends the process.
	GetEngine() Engine
	GetAnalytics() analytics.Analytics
	GetNetworkAccess() networking.NetworkAccess
	GetLogger() *log.Logger
	GetEnhancedLogger() *zerolog.Logger
	GetUserInterface() ui.UserInterface
	GetRuntimeInfo() runtimeinfo.RuntimeInfo
	GetFileFilter(path string, options ...utils.FileFilterOption) *utils.FileFilter
}

// ConfigurationOptionsMetaData provides read access to Annotations on registered Configuration Options.
type ConfigurationOptionsMetaData interface {
	// GetConfigurationOptionAnnotation returns the first value for the given annotation on the named ConfigurationOption.
	// Returns ("", false) when the ConfigurationOption or annotation does not exist.
	GetConfigurationOptionAnnotation(name, annotation string) (string, bool)

	// ConfigurationOptionsByAnnotation returns all ConfigurationOption names whose annotation matches the given value.
	ConfigurationOptionsByAnnotation(annotation, value string) []string

	// ConfigurationOptionNameByAnnotation returns the ConfigurationOption name whose annotation equals value.
	// Useful for reverse-lookup: given a remote key, find the canonical ConfigurationOption name.
	// Returns ("", false) when no ConfigurationOption matches.
	ConfigurationOptionNameByAnnotation(annotation, value string) (string, bool)

	// GetConfigurationOptionType returns the pConfigurationOption type string (e.g. "bool", "string", "int") for the named ConfigurationOption.
	// Returns "" when the ConfigurationOption does not exist.
	GetConfigurationOptionType(name string) string

	// GetConfigurationOptionUsage returns the usage string for the named ConfigurationOption.
	// Returns "" when the ConfigurationOption does not exist.
	GetConfigurationOptionUsage(name string) string
}

// ConfigurationOptions is an interface that can be implemented by any type that can be used to pass configuration options to a workflow.
// It embeds ConfigurationOptionsMetaData so registered options expose annotation lookups without coupling callers to pflag.
type ConfigurationOptions interface {
	ConfigurationOptionsMetaData
}

// Entry is an interface that wraps the methods that are used to manage workflow entries.
type Entry interface {
	GetEntryPoint() Callback
	GetConfigurationOptions() ConfigurationOptions
	IsVisible() bool
	SetVisibility(visible bool)
}

// EntryWithMetadata is an optional interface for an Entry that carries metadata. Entry itself does not change; check
// for this interface with a type assertion. Entries returned by Engine.Register implement it.
type EntryWithMetadata interface {
	// SetMetadata stores value under key. The engine does not interpret keys or values. A key can be set only once:
	// setting a key that already has a value returns an error and keeps the first value.
	SetMetadata(key string, value any) error

	// Metadata returns a shallow copy of all metadata. Changing the copy does not change the entry. Values are treated
	// as immutable.
	Metadata() map[string]any
}

// Engine is the interface that wraps the methods that are used to manage workflows.
type Engine interface {
	Init() error
	AddExtensionInitializer(initializer ExtensionInit)
	Register(id Identifier, config ConfigurationOptions, callback Callback) (Entry, error)
	GetWorkflows() []Identifier
	GetWorkflow(id Identifier) (Entry, bool)
	Invoke(id Identifier, opts ...EngineInvokeOption) ([]Data, error)
	InvokeWithInput(id Identifier, input []Data) ([]Data, error)
	InvokeWithConfig(id Identifier, config configuration.Configuration) ([]Data, error)
	InvokeWithInputAndConfig(id Identifier, input []Data, config configuration.Configuration) ([]Data, error)

	GetAnalytics() analytics.Analytics
	GetNetworkAccess() networking.NetworkAccess
	GetConfiguration() configuration.Configuration
	SetLogger(logger *zerolog.Logger)
	// SetConfiguration replaces the configuration of the engine. On an engine reached through InvocationContext.GetEngine or
	// given to a post-invoke hook it panics; pass the configuration to Invoke with WithConfig instead. In a hook the panic
	// is logged, not raised.
	SetConfiguration(config configuration.Configuration)
	GetLogger() *zerolog.Logger
	GetUserInterface() ui.UserInterface
	SetUserInterface(ui ui.UserInterface)
	GetRuntimeInfo() runtimeinfo.RuntimeInfo
	SetRuntimeInfo(ri runtimeinfo.RuntimeInfo)
}

// PostInvokeHookRegistrar is implemented by engines that support post-invoke hooks.
// Use the package-level AddPostInvokeHook helper instead of type-asserting manually.
type PostInvokeHookRegistrar interface {
	AddPostInvokeHook(hook PostInvokeHook) error
}

// PreInvokeHookRegistrar is implemented by engines that support pre-invoke hooks. Use AddPreInvokeHook.
type PreInvokeHookRegistrar interface {
	AddPreInvokeHook(hook PreInvokeHook) error
}
