package app

import (
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/fakeapi"
	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/pkg/analytics"
	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configuration"
	localworkflows "github.com/snyk/go-application-framework/pkg/local_workflows"
	pkgMocks "github.com/snyk/go-application-framework/pkg/mocks"
	"github.com/snyk/go-application-framework/pkg/workflow"
)

// enrolUserScope enrolls this machine in the user scope against server, leaving a credential bound to its origin.
func enrolUserScope(t *testing.T, server *fakeapi.Server, serialNumber string) {
	t.Helper()
	engine := newFileBackedAppEngine(t)
	invoke := engine.GetConfiguration().Clone()
	invoke.Set(configuration.API_URL, server.URL)
	invoke.Set(machinecredential.CONFIG_KEY_DEVICE_TOKEN, server.IssueDeviceToken(server.RegisterMachine(serialNumber)))
	_, err := engine.InvokeWithConfig(localworkflows.WORKFLOWID_MACHINE_ENROLL, invoke)
	require.NoError(t, err)
}

// startBoundTo starts an engine over the user's file, which holds a credential bound to origin, with configuredURL
// as the API URL setting.
func startBoundTo(t *testing.T, origin *fakeapi.Server, configuredURL string) workflow.Engine {
	t.Helper()
	enrolUserScope(t, origin, "SERIAL-1")
	engine := newFileBackedAppEngine(t)
	config := engine.GetConfiguration()
	config.Set(configuration.API_URL, configuredURL)
	require.Equal(t, origin.URL, config.GetString(configuration.API_URL), "the stored credential is bound to its origin")
	return engine
}

func Test_HiddenCredentials_ASecondUserScopeEnrolmentTargetsTheConfiguredAPIURL(t *testing.T) {
	origin, _ := newPrivateKeyLoginServer(t)
	other := fakeapi.NewServer(t)
	engine := startBoundTo(t, origin, other.URL)

	invoke := engine.GetConfiguration().Clone()
	invoke.Set(machinecredential.CONFIG_KEY_DEVICE_TOKEN, other.IssueDeviceToken(other.RegisterMachine("SERIAL-2")))
	_, err := engine.InvokeWithConfig(localworkflows.WORKFLOWID_MACHINE_ENROLL, invoke)

	require.NoError(t, err)
	assert.Equal(t, 1, other.EnrollmentRequests(), "the enrolment goes to the configured API URL")
	assert.Equal(t, 1, origin.EnrollmentRequests(), "the old origin receives no second enrolment")
	credential, err := machinecredential.Load(newFileBackedAppEngine(t).GetConfiguration())
	require.NoError(t, err)
	assert.Equal(t, other.URL, credential.Origin)
}

func Test_HiddenCredentials_APrivateKeyLoginMintsAtTheConfiguredAPIURLNotTheBoundOrigin(t *testing.T) {
	server, keyPEM := newPrivateKeyLoginServer(t)
	origin := fakeapi.NewServer(t)
	engine := startBoundTo(t, origin, server.URL)

	require.NoError(t, loginWithPrivateKey(engine, keyPEM))

	assert.Equal(t, 1, server.TokenRequests, "the token is minted at the configured API URL")
}

func Test_HiddenCredentials_AnOAuthLoginOpensTheConfiguredRegionNotTheBoundOrigin(t *testing.T) {
	origin, _ := newPrivateKeyLoginServer(t)
	const configuredURL = "https://api.eu.snyk.io"
	engine := startBoundTo(t, origin, configuredURL)
	globalConfig := engine.GetConfiguration()
	invocationConfig := globalConfig.Clone()
	invocationConfig.Set(localworkflows.AuthTypeParameter, auth.AUTH_TYPE_OAUTH)

	ctrl := gomock.NewController(t)
	invocationCtx := pkgMocks.NewMockInvocationContext(ctrl)
	invocationCtx.EXPECT().GetConfiguration().Return(invocationConfig).AnyTimes()
	invocationCtx.EXPECT().GetEnhancedLogger().Return(engine.GetLogger()).AnyTimes()
	invocationCtx.EXPECT().GetAnalytics().Return(analytics.New()).AnyTimes()
	invocationCtx.EXPECT().Context().Return(t.Context()).AnyTimes()
	invocationCtx.EXPECT().GetEngine().Return(engine).AnyTimes()

	var loginConfig configuration.Configuration
	var loginAPIURL string
	authenticator := pkgMocks.NewMockAuthenticator(ctrl)
	authenticator.EXPECT().Authenticate().DoAndReturn(func() error {
		loginAPIURL = loginConfig.GetString(configuration.API_URL)
		return nil
	})

	err := localworkflows.AuthEntryPointDI(invocationCtx, engine.GetLogger(), engine, func(c configuration.Configuration) auth.Authenticator {
		loginConfig = c
		return authenticator
	})

	require.NoError(t, err)
	assert.Equal(t, configuredURL, loginAPIURL)
}
