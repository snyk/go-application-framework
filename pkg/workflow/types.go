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
	networktypes "github.com/snyk/go-application-framework/pkg/networking/network_types"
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
// will bypass the guard. A SetConfiguration call on the engine parameter panics, and the hook logs that panic instead of raising it.
type PostInvokeHook func(ctx context.Context, engine Engine, output InvokeOutput)

// PreInvokeHook is called once per top-level Invoke call, after the profile of the invocation is selected and its base
// network stack is created, and before the root workflow runs. It is skipped for nested invocations (sub-workflow calls
// within an invocation chain), when the profile selection fails, and by WithoutPreInvokeHooks. Otherwise it fires for every
// root invocation, including one whose workflow identifier is unknown, so a hook that applies to some workflows only must
// filter on setup.GetWorkflowIdentifier().
//
// The hooks of an invocation run one after the other, in registration order, on the goroutine that invokes the workflow.
// Unlike post-invoke hooks they have no timeout and are never abandoned: Invoke waits for each hook before it runs the next
// one. A hook that panics is recovered and logged, and the remaining hooks and the root workflow still run. A hook that exits
// through runtime.Goexit ends the invoking goroutine, so the remaining hooks and the root workflow do not run. Hooks MUST
// honor ctx.Done() and return promptly, because the invocation waits for them.
//
// Changes made through the setup go to the base network stack of the invocation, from which the root workflow and its nested
// workflows derive their network access. When the last hook of the invocation has returned, the setup is frozen, and later
// changes are ignored and logged as warnings. This also holds when a hook exits through runtime.Goexit. The setup and the
// engine are valid only during the call of the hook, on the goroutine that runs it. A hook must not keep them or use them
// from another goroutine (changes are not synchronized with workflows that clone the base).
//
// A workflow that a hook invokes through the engine derives its network access from the base at that moment, so changes made
// by later hooks do not reach it; hooks should not invoke workflows.
//
// The engine is scoped to the invocation, as the engine of PostInvokeHook is: Invoke calls through it are nested, fire no
// hooks and derive their network access from the base of this invocation. This recursion guard is convention-based. A hook that captures the original engine and calls Invoke on it bypasses
// the guard, and because pre-invoke hooks have no timeout, such a call can recurse without end. The configuration of this
// engine is that of the profile or of the engine, while setup.GetConfiguration is the configuration of the invocation.
//
// Engine.GetNetworkAccess is not the base stack: use the setup.
//
// setup.GetConfiguration is read-only by convention.
type PreInvokeHook func(ctx context.Context, engine Engine, setup InvokeSetup)

// InvokeSetup gives a pre-invoke hook access to the invocation it prepares. It is valid only during the call of the hook.
type InvokeSetup interface {
	// GetWorkflowIdentifier returns the identifier of the root workflow of the invocation.
	GetWorkflowIdentifier() Identifier
	// GetConfiguration returns the configuration of the invocation. It is read-only by convention.
	GetConfiguration() configuration.Configuration
	// AddMiddleware adds a middleware to the base network stack of the invocation, see networking.NetworkAccess.AddMiddleware.
	AddMiddleware(networktypes.MiddlewareFunc)
	// AddHeaderField adds a static header field to the base network stack of the invocation, see
	// networking.NetworkAccess.AddHeaderField.
	AddHeaderField(key, value string)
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
	// GetEngine returns the engine of the invocation tree. SetConfiguration through it panics. An unrecovered panic of a root
	// is re-raised in the Invoke that called the root. A panic in a goroutine that the workflow starts is not recovered and
	// ends the process. The configuration and network stack of the tree stay as the root started them; GetEngine().GetConfiguration
	// is the engine's, which a host can still replace. Network access changes, such as headers, reach the invocation tree only.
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

// PreInvokeHookRegistrar is implemented by engines that support pre-invoke hooks.
// Use the package-level AddPreInvokeHook helper instead of type-asserting manually.
type PreInvokeHookRegistrar interface {
	AddPreInvokeHook(hook PreInvokeHook) error
}
