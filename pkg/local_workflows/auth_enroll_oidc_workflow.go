package localworkflows

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/pflag"

	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/internal/oidctoken"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/local_workflows/config_utils"
	"github.com/snyk/go-application-framework/pkg/networking/middleware"
	"github.com/snyk/go-application-framework/pkg/workflow"
)

const (
	authEnrollOIDCWorkflowName = "auth.enroll.oidc"
	flagOIDCToken              = machinecredential.CONFIG_KEY_OIDC_TOKEN
	flagOIDCAudience           = "audience"
	// oidcTokenEnv is read when --token is not given.
	oidcTokenEnv = "SNYK_OIDC_TOKEN" //nolint:gosec // an environment variable's name, not a credential
)

var WORKFLOWID_AUTH_ENROLL_OIDC workflow.Identifier = workflow.NewWorkflowIdentifier(authEnrollOIDCWorkflowName)

// InitAuthEnrollOIDCWorkflow initializes the auth.enroll.oidc workflow before registering it with the engine.
func InitAuthEnrollOIDCWorkflow(engine workflow.Engine) error {
	flags := pflag.NewFlagSet(authEnrollOIDCWorkflowName, pflag.ExitOnError)
	flags.String(flagOIDCToken, "", "OIDC ID token of the CI job, issued for the audience of the enrollment; defaults to "+oidcTokenEnv+", then to the token GitHub Actions issues; other users of this system may see a command line argument")
	flags.String(flagOIDCAudience, "", "audience to request the token for, instead of the URL of the enrollment endpoint of the API; for GitHub Actions only, as a --token has its audience already")
	flags.Bool(jsonFlag, false, "output the client id, enrolled machine id and key id in json format")

	_, err := engine.Register(WORKFLOWID_AUTH_ENROLL_OIDC, workflow.ConfigurationOptionsFromFlagset(config_utils.MarkAsExperimental(flags)), authEnrollOIDCEntryPoint)
	return err
}

// authEnrollOIDCEntryPoint enrolls this machine with the OIDC token of the CI job it runs in and
// stores its credential; neither the token nor the private key reaches the output.
func authEnrollOIDCEntryPoint(invocationCtx workflow.InvocationContext, _ []workflow.Data) ([]workflow.Data, error) {
	config := invocationCtx.GetConfiguration()
	if storage := config.GetStorage(); storage == nil || isEmptyStorage(storage) {
		return nil, errors.New("enrolling is refused because the credential cannot be stored: the configuration has no storage")
	}
	token := strings.TrimSpace(config.GetString(flagOIDCToken))
	if token == "" {
		token = strings.TrimSpace(os.Getenv(oidcTokenEnv))
	}
	audience := config.GetString(flagOIDCAudience)
	if token != "" && audience != "" {
		return nil, fmt.Errorf("--%s applies to requesting a token, so it can't be combined with one given as --%s or %s", flagOIDCAudience, flagOIDCToken, oidcTokenEnv)
	}
	if err := checkCredentialStorage(invocationCtx.Context(), storeTimeout, config); err != nil {
		return nil, err
	}

	// The host's error handler would replace the service's error response, which carries the
	// enrollment error code, with an error catalog error.
	networkAccess := invocationCtx.GetNetworkAccess().Clone()
	networkAccess.AddErrorHandler(nil)
	// The CI provider must not get the Snyk credentials, nor the enrollment service any.
	httpClient := networkAccess.GetUnauthorizedHttpClient()
	apiURL := config.GetString(configuration.API_URL)
	// The client key enrolls once: a replay after the server accepted it fails and orphans the client it created.
	ctx := middleware.WithoutRetry(invocationCtx.Context())

	if token == "" {
		if audience == "" {
			audience = machineenrollment.EnrollmentURL(apiURL)
		}
		var err error
		// The request is idempotent and may be retried.
		if token, err = oidctoken.Fetch(invocationCtx.Context(), httpClient, os.LookupEnv, audience); err != nil {
			return nil, err
		}
	}

	enrollment, err := machineenrollment.EnrollWithOIDC(ctx, httpClient, apiURL, token, time.Now())
	if err != nil {
		return nil, err
	}
	return finishEnrollment(invocationCtx, config, enrollment, false, WORKFLOWID_AUTH_ENROLL_OIDC, authEnrollOIDCWorkflowName)
}
