package hook

import (
	"context"

	"github.com/rs/zerolog"

	"github.com/snyk/go-application-framework/internal/contributors"
	"github.com/snyk/go-application-framework/pkg/local_workflows/config_utils"
	"github.com/snyk/go-application-framework/pkg/networking/middleware/contributor_capture"
	"github.com/snyk/go-application-framework/pkg/workflow"
)

const (
	featureFlagEnableEntityContributorsPublish = "enable-entity-contributors-publish"
	configEnableEntityContributorsPublish      = "internal_snyk_contributors_enabled"
)

var flagMap = map[string]string{
	configEnableEntityContributorsPublish: featureFlagEnableEntityContributorsPublish,
}

type sinkKey struct{}

// Init registers a pre-invoke hook that adds the capture middleware to a root invocation whose flag is on, and a
// post-invoke hook that reports what was captured. Init reads no feature flag and makes no network call. The hooks read
// the flag from their own configuration, and the configuration caches the flag per organization and API URL. Each
// invocation gets its own sink.
func Init(engine workflow.Engine) error {
	config_utils.AddFeatureFlagsToConfig(engine, flagMap)
	logger := engine.GetLogger()

	if err := workflow.AddPreInvokeHook(engine, func(_ context.Context, _ workflow.Engine, setup workflow.InvokeSetup) {
		attachCapture(setup, logger)
	}); err != nil {
		logger.Warn().Err(err).Msg("contributors: failed to register pre-invoke hook, capture is disabled")
	}

	if err := workflow.AddPostInvokeHook(engine, func(ctx context.Context, e workflow.Engine, _ workflow.InvokeOutput) {
		// Report records an outcome even for an empty sink, so only an invocation whose pre-invoke hook attached capture reports.
		if sink, ok := ctx.Value(sinkKey{}).(*contributors.Sink); ok {
			contributors.Report(ctx, e, sink)
		}
	}); err != nil {
		logger.Debug().Err(err).Msg("contributors: failed to register post-invoke hook")
	}

	return nil
}

// attachCapture adds a capture middleware, built with the invocation's configuration, when the flag is on for that
// configuration, and hands its sink to the post-invoke hooks. With the flag off the middleware is not attached, so no
// request is inspected or has its body read.
func attachCapture(setup workflow.InvokeSetup, logger *zerolog.Logger) {
	config := setup.GetConfiguration()
	if !config.GetBool(configEnableEntityContributorsPublish) {
		return
	}
	sink := &contributors.Sink{}
	setup.GetNetworkAccess().AddMiddleware(contributor_capture.NewContributorCaptureMiddleware(config, sink, logger))
	setup.SetContextValue(sinkKey{}, sink)
}
