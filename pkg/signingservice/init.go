package signingservice

import (
	"context"
	"os/signal"
	"syscall"

	"github.com/spf13/pflag"

	"github.com/snyk/go-application-framework/internal/signingwire"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/workflow"
)

// WORKFLOWID is the signing service workflow. Its command is `signing-service start`.
var WORKFLOWID = workflow.NewWorkflowIdentifier("signing-service.start")

// Init registers the signing service workflow as a hidden workflow, so `snyk --help` does not list it. A host opts in
// by calling Init on its engine; localworkflows.Init does not.
//
// Init registers on every platform. On platforms other than Linux and macOS the workflow returns an error that wraps
// errors.ErrUnsupported, so the command exists everywhere and fails with the same error text, and the host does not
// need a build tag.
//
// Init is the workflow's registration. Run stays exported for a Go caller that wants to run the daemon without an
// engine.
func Init(engine workflow.Engine) error {
	flags := pflag.NewFlagSet("signing-service start", pflag.ContinueOnError)
	entry, err := engine.Register(WORKFLOWID, workflow.ConfigurationOptionsFromFlagset(flags), entryPoint)
	if err != nil {
		return err
	}
	entry.SetVisibility(false)
	return nil
}

// entryPoint is the thin callback: it runs the daemon until the invocation is canceled or the process gets SIGINT
// or SIGTERM. It returns no data; the daemon's output is its stderr line and its error.
func entryPoint(invocation workflow.InvocationContext, _ []workflow.Data) ([]workflow.Data, error) {
	return nil, runWithConfiguration(invocation.Context(), invocation.GetConfiguration(), Run)
}

// runFunc is the signature of Run. It is a parameter so that the wiring from configuration can be tested without a
// daemon.
type runFunc func(context.Context, ...Option) error

// runWithConfiguration reads the service directory from config, the internal key signingwire.ServiceDirConfigKey, and
// runs the daemon with it until parent is done or the process gets SIGINT or SIGTERM. An unset key runs the daemon
// with the compiled-in paths. The error from run is returned unchanged.
func runWithConfiguration(parent context.Context, config configuration.Configuration, run runFunc) error {
	dir := config.GetString(signingwire.ServiceDirConfigKey)
	return runUntilSignal(parent, func(ctx context.Context) error { return run(ctx, WithDirectory(dir)) })
}

// runUntilSignal calls run with a context that is canceled when parent is done or the process gets SIGINT or
// SIGTERM. The error from run is returned unchanged.
func runUntilSignal(parent context.Context, run func(context.Context) error) error {
	ctx, stop := signal.NotifyContext(parent, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return run(ctx)
}
