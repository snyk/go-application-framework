package localworkflows

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang/mock/gomock"
	"github.com/rs/zerolog"

	"github.com/snyk/go-application-framework/internal/activecredential"
	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/pkg/analytics"
	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/mocks"
	"github.com/snyk/go-application-framework/pkg/workflow"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// builtOn hands out authenticator and records in loginConfig, unless nil, the configuration the login builds it on.
func builtOn(authenticator auth.Authenticator, loginConfig *configuration.Configuration) func(configuration.Configuration) auth.Authenticator {
	return func(config configuration.Configuration) auth.Authenticator {
		if loginConfig != nil {
			*loginConfig = config
		}
		return authenticator
	}
}

// setFileStorage gives config a storage in a temporary file, so a login can store its credentials.
func setFileStorage(t *testing.T, config configuration.Configuration) {
	t.Helper()
	config.SetStorage(configuration.NewJsonStorage(filepath.Join(t.TempDir(), "snyk.json")))
}

func Test_auth_oauth(t *testing.T) {
	mockCtl := gomock.NewController(t)
	logContent := &bytes.Buffer{}
	config := configuration.NewWithOpts(configuration.WithAutomaticEnv())
	setFileStorage(t, config)
	logger := zerolog.New(logContent)
	engine := mocks.NewMockEngine(mockCtl)
	authenticator := mocks.NewMockAuthenticator(mockCtl)
	analytics := analytics.New()
	config.Set(configuration.PREVIEW_FEATURES_ENABLED, true)
	engine.EXPECT().Register(gomock.Any(), gomock.Any(), gomock.Any()).Times(1)
	engine.EXPECT().Init().Times(1)
	engine.EXPECT().GetConfiguration().Return(config).AnyTimes()
	err := InitAuth(engine)
	assert.NoError(t, err)

	err = engine.Init()
	assert.NoError(t, err)

	t.Run("happy", func(t *testing.T) {
		config.Set(AuthTypeParameter, nil)
		authenticator.EXPECT().Authenticate().Times(2).Return(nil)
		mockInvocationContext := mocks.NewMockInvocationContext(mockCtl)
		mockInvocationContext.EXPECT().GetConfiguration().Return(config).AnyTimes()
		mockInvocationContext.EXPECT().GetEnhancedLogger().Return(&logger).AnyTimes()
		mockInvocationContext.EXPECT().GetAnalytics().Return(analytics).AnyTimes()
		mockInvocationContext.EXPECT().Context().Return(t.Context()).AnyTimes()
		err = AuthEntryPointDI(mockInvocationContext, &logger, engine, builtOn(authenticator, nil))
		err = AuthEntryPointDI(mockInvocationContext, &logger, engine, builtOn(authenticator, nil))
		assert.NoError(t, err)
	})

	t.Run("unhappy", func(t *testing.T) {
		config.Set(AuthTypeParameter, nil)
		expectedErr := fmt.Errorf("someting went wrong")
		authenticator.EXPECT().Authenticate().Times(1).Return(expectedErr)
		mockInvocationContext := mocks.NewMockInvocationContext(mockCtl)
		mockInvocationContext.EXPECT().GetConfiguration().Return(config).AnyTimes()
		mockInvocationContext.EXPECT().GetEnhancedLogger().Return(&logger).AnyTimes()
		mockInvocationContext.EXPECT().GetAnalytics().Return(analytics).AnyTimes()
		mockInvocationContext.EXPECT().Context().Return(t.Context()).AnyTimes()
		err = AuthEntryPointDI(mockInvocationContext, &logger, engine, builtOn(authenticator, nil))
		assert.Equal(t, expectedErr, err)
	})
}

func Test_auth_token(t *testing.T) {
	mockCtl := gomock.NewController(t)
	logContent := &bytes.Buffer{}
	config := configuration.NewWithOpts(configuration.WithAutomaticEnv())
	setFileStorage(t, config)
	analytics := analytics.New()
	logger := zerolog.New(logContent)
	engine := mocks.NewMockEngine(mockCtl)
	authenticator := mocks.NewMockAuthenticator(mockCtl)

	engine.EXPECT().Register(gomock.Any(), gomock.Any(), gomock.Any()).Times(1)
	engine.EXPECT().Init().Times(1)
	engine.EXPECT().GetConfiguration().Return(config).AnyTimes()
	err := InitAuth(engine)
	assert.NoError(t, err)

	err = engine.Init()
	assert.NoError(t, err)

	t.Run("happy", func(t *testing.T) {
		config.Set(AuthTypeParameter, auth.AUTH_TYPE_TOKEN)
		engine.EXPECT().InvokeWithConfig(gomock.Any(), gomock.Any())
		mockInvocationContext := mocks.NewMockInvocationContext(mockCtl)
		mockInvocationContext.EXPECT().GetConfiguration().Return(config).AnyTimes()
		mockInvocationContext.EXPECT().GetEnhancedLogger().Return(&logger).AnyTimes()
		mockInvocationContext.EXPECT().GetAnalytics().Return(analytics).AnyTimes()
		mockInvocationContext.EXPECT().Context().Return(t.Context()).AnyTimes()

		err = AuthEntryPointDI(mockInvocationContext, &logger, engine, builtOn(authenticator, nil))
		assert.NoError(t, err)
	})

	t.Run("automatically switch to token when API token is given", func(t *testing.T) {
		config.Set(AuthTypeParameter, nil)
		config.Set(ConfigurationNewAuthenticationToken, "00000000-0000-0000-0000-000000000000")
		engine.EXPECT().InvokeWithConfig(gomock.Any(), gomock.Any())
		mockInvocationContext := mocks.NewMockInvocationContext(mockCtl)
		mockInvocationContext.EXPECT().GetConfiguration().Return(config).AnyTimes()
		mockInvocationContext.EXPECT().GetEnhancedLogger().Return(&logger).AnyTimes()
		mockInvocationContext.EXPECT().GetAnalytics().Return(analytics).AnyTimes()
		mockInvocationContext.EXPECT().Context().Return(t.Context()).AnyTimes()

		err = AuthEntryPointDI(mockInvocationContext, &logger, engine, builtOn(authenticator, nil))
		assert.NoError(t, err)
	})
}

func Test_pat(t *testing.T) {
	mockCtl := gomock.NewController(t)
	defer mockCtl.Finish()

	logContent := &bytes.Buffer{}
	logger := zerolog.New(logContent)
	analytics := analytics.New()

	engine := mocks.NewMockEngine(mockCtl)
	authenticator := mocks.NewMockAuthenticator(mockCtl)
	pat := "myPAT"

	t.Run("happy", func(t *testing.T) {
		config := configuration.NewWithOpts()
		setFileStorage(t, config)
		config.Set(AuthTypeParameter, auth.AUTH_TYPE_PAT)
		config.Set(ConfigurationNewAuthenticationToken, pat)

		config.Set(auth.CONFIG_KEY_OAUTH_TOKEN, "some-oauth-token")
		config.Set(configuration.AUTHENTICATION_TOKEN, "some-legacy-api-token")

		mockInvocationContext := mocks.NewMockInvocationContext(mockCtl)
		mockInvocationContext.EXPECT().GetConfiguration().Return(config).AnyTimes()
		mockInvocationContext.EXPECT().GetEnhancedLogger().Return(&logger).AnyTimes()
		mockInvocationContext.EXPECT().GetAnalytics().Return(analytics).Times(1)
		mockInvocationContext.EXPECT().Context().Return(t.Context()).AnyTimes()

		engine.EXPECT().GetConfiguration().Return(config).AnyTimes()
		engine.EXPECT().InvokeWithConfig(gomock.Any(), gomock.Any())

		err := AuthEntryPointDI(mockInvocationContext, &logger, engine, builtOn(authenticator, nil))
		assert.NoError(t, err)

		assert.Empty(t, config.GetString(auth.CONFIG_KEY_OAUTH_TOKEN))
		assert.Empty(t, config.GetString(configuration.AUTHENTICATION_TOKEN))
	})

	t.Run("invalid pat should fail", func(t *testing.T) {
		config := configuration.NewWithOpts()
		setFileStorage(t, config)
		config.Set(AuthTypeParameter, auth.AUTH_TYPE_PAT)
		config.Set(ConfigurationNewAuthenticationToken, pat)

		config.Set(auth.CONFIG_KEY_OAUTH_TOKEN, "some-oauth-token")
		config.Set(configuration.AUTHENTICATION_TOKEN, "some-legacy-api-token")

		mockInvocationContext := mocks.NewMockInvocationContext(mockCtl)
		mockInvocationContext.EXPECT().GetConfiguration().Return(config).AnyTimes()
		mockInvocationContext.EXPECT().GetEnhancedLogger().Return(&logger).AnyTimes()
		mockInvocationContext.EXPECT().GetAnalytics().Return(analytics).Times(1)
		mockInvocationContext.EXPECT().Context().Return(t.Context()).AnyTimes()

		engine.EXPECT().GetConfiguration().Return(config).AnyTimes()

		mockWhoAmIError := fmt.Errorf("mock whoami failure")
		engine.EXPECT().InvokeWithConfig(gomock.Any(), gomock.Any()).Return(nil, mockWhoAmIError)

		err := AuthEntryPointDI(mockInvocationContext, &logger, engine, builtOn(authenticator, nil))
		assert.ErrorIs(t, err, mockWhoAmIError)

		assert.Empty(t, config.GetString(auth.CONFIG_KEY_OAUTH_TOKEN))
		assert.Empty(t, config.GetString(configuration.AUTHENTICATION_TOKEN))
	})
}

func Test_clearAllCredentialsBeforeAuth(t *testing.T) {
	mockCtl := gomock.NewController(t)
	defer mockCtl.Finish()

	logContent := &bytes.Buffer{}
	logger := zerolog.New(logContent)
	analytics := analytics.New()
	engine := mocks.NewMockEngine(mockCtl)
	authenticator := mocks.NewMockAuthenticator(mockCtl)
	engine.EXPECT().GetConfiguration().Return(configuration.NewWithOpts()).AnyTimes()
	testCases := []struct {
		name       string
		authType   string
		setupMocks func()
	}{
		{
			name:     "OAuth flow clears all credentials",
			authType: auth.AUTH_TYPE_OAUTH,
			setupMocks: func() {
				authenticator.EXPECT().Authenticate().Return(nil)
			},
		},
		{
			name:     "PAT flow clears all credentials",
			authType: auth.AUTH_TYPE_PAT,
			setupMocks: func() {
				engine.EXPECT().GetConfiguration().Return(configuration.NewWithOpts()).AnyTimes()
				engine.EXPECT().InvokeWithConfig(gomock.Any(), gomock.Any()).Return(nil, nil)
			},
		},
		{
			name:     "Token flow clears all credentials",
			authType: auth.AUTH_TYPE_TOKEN,
			setupMocks: func() {
				engine.EXPECT().InvokeWithConfig(gomock.Any(), gomock.Any()).Return(nil, nil)
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := configuration.NewWithOpts()
			setFileStorage(t, config)
			config.Set(AuthTypeParameter, tc.authType)
			if tc.authType == auth.AUTH_TYPE_PAT {
				config.Set(ConfigurationNewAuthenticationToken, "snyk_uat.12345678.abcdefg-hijklmnop.qrstuvwxyz-123456")
			}

			// Set existing tokens that should be cleared
			config.Set(auth.CONFIG_KEY_OAUTH_TOKEN, "existing-oauth-token")
			config.Set(configuration.AUTHENTICATION_TOKEN, "existing-auth-token")

			mockInvocationContext := mocks.NewMockInvocationContext(mockCtl)
			mockInvocationContext.EXPECT().GetConfiguration().Return(config).AnyTimes()
			mockInvocationContext.EXPECT().GetEnhancedLogger().Return(&logger).AnyTimes()
			mockInvocationContext.EXPECT().GetAnalytics().Return(analytics).AnyTimes()
			mockInvocationContext.EXPECT().Context().Return(t.Context()).AnyTimes()

			tc.setupMocks()

			err := AuthEntryPointDI(mockInvocationContext, &logger, engine, builtOn(authenticator, nil))
			assert.NoError(t, err)

			// Verify both tokens are cleared regardless of auth type
			assert.Empty(t, config.GetString(auth.CONFIG_KEY_OAUTH_TOKEN), "OAuth token should be cleared for %s flow", tc.authType)
			assert.Empty(t, config.GetString(configuration.AUTHENTICATION_TOKEN), "Authentication token should be cleared for %s flow", tc.authType)
		})
	}
}

func Test_autodetectAuth(t *testing.T) {
	t.Run("in stable versions, token by default", func(t *testing.T) {
		expected := auth.AUTH_TYPE_OAUTH
		config := configuration.NewWithOpts(configuration.WithAutomaticEnv())
		config.Set(configuration.PREVIEW_FEATURES_ENABLED, false)
		actual := autoDetectAuthType(config)
		assert.Equal(t, expected, actual)
	})

	t.Run("token for IDEs", func(t *testing.T) {
		expected := auth.AUTH_TYPE_TOKEN
		config := configuration.NewWithOpts(configuration.WithAutomaticEnv())
		config.Set(configuration.INTEGRATION_NAME, "VS_CODE")
		actual := autoDetectAuthType(config)
		assert.Equal(t, expected, actual)
	})

	t.Run("token for given API token", func(t *testing.T) {
		expected := auth.AUTH_TYPE_TOKEN
		config := configuration.NewWithOpts(configuration.WithAutomaticEnv())
		config.Set(ConfigurationNewAuthenticationToken, "00000000-0000-0000-0000-000000000000")
		actual := autoDetectAuthType(config)
		assert.Equal(t, expected, actual)
	})

	t.Run("token for given PAT", func(t *testing.T) {
		expected := auth.AUTH_TYPE_PAT
		config := configuration.NewWithOpts(configuration.WithAutomaticEnv())
		config.Set(ConfigurationNewAuthenticationToken, "snyk_uat.12345678.abcdefg-hijklmnop.qrstuvwxyz-123456")
		actual := autoDetectAuthType(config)
		assert.Equal(t, expected, actual)
	})
}

func Test_InitAuth_NoLongerOffersAClientPrivateKeyFile(t *testing.T) {
	engine := workflow.NewWorkFlowEngine(configuration.NewWithOpts())
	require.NoError(t, InitAuth(engine))

	entry, ok := engine.GetWorkflow(WORKFLOWID_AUTH)
	require.True(t, ok)
	flags := workflow.FlagsetFromConfigurationOptions(entry.GetConfigurationOptions())
	assert.Nil(t, flags.Lookup("client-private-key-file"))
	assert.NotNil(t, flags.Lookup(auth.PARAMETER_CLIENT_ID))
}

func Test_AuthEntryPointDI_ClearsStoredTokensInLocalAndGlobalConfig(t *testing.T) {
	const pat = "snyk_uat.12345678.abcdefg-hijklmnop.qrstuvwxyz-123456"

	// The flows overwrite some of these keys after clearing them, so the cleared state is
	// asserted at the moment each flow starts authenticating, not only after it returns.
	assertCleared := func(t *testing.T, localConfig, globalConfig configuration.Configuration) {
		t.Helper()
		for name, config := range map[string]configuration.Configuration{"local": localConfig, "global": globalConfig} {
			assert.Empty(t, config.GetString(auth.CONFIG_KEY_OAUTH_TOKEN), "%s config oauth token", name)
			assert.Empty(t, config.GetString(configuration.AUTHENTICATION_TOKEN), "%s config authentication token", name)
		}
	}

	testCases := []struct {
		name       string
		authType   string
		setupMocks func(t *testing.T, engine *mocks.MockEngine, authenticator *mocks.MockAuthenticator, localConfig, globalConfig configuration.Configuration)
		assertPost func(t *testing.T, localConfig, globalConfig configuration.Configuration)
	}{
		{
			name:     "OAuth flow",
			authType: auth.AUTH_TYPE_OAUTH,
			setupMocks: func(t *testing.T, _ *mocks.MockEngine, authenticator *mocks.MockAuthenticator, localConfig, globalConfig configuration.Configuration) {
				t.Helper()
				authenticator.EXPECT().Authenticate().DoAndReturn(func() error {
					assertCleared(t, localConfig, globalConfig)
					return nil
				})
			},
		},
		{
			name:     "PAT flow",
			authType: auth.AUTH_TYPE_PAT,
			setupMocks: func(t *testing.T, engine *mocks.MockEngine, _ *mocks.MockAuthenticator, localConfig, globalConfig configuration.Configuration) {
				t.Helper()
				engine.EXPECT().InvokeWithConfig(workflow.NewWorkflowIdentifier("whoami"), gomock.Any()).
					DoAndReturn(func(_ workflow.Identifier, _ configuration.Configuration) ([]workflow.Data, error) {
						assertCleared(t, localConfig, globalConfig)
						return nil, nil
					})
			},
			assertPost: func(t *testing.T, localConfig, globalConfig configuration.Configuration) {
				t.Helper()
				assert.Equal(t, pat, globalConfig.GetString(auth.CONFIG_KEY_TOKEN))
				assert.Empty(t, localConfig.GetString(auth.CONFIG_KEY_TOKEN))
			},
		},
		{
			name:     "legacy flow",
			authType: auth.AUTH_TYPE_TOKEN,
			setupMocks: func(t *testing.T, engine *mocks.MockEngine, _ *mocks.MockAuthenticator, localConfig, globalConfig configuration.Configuration) {
				t.Helper()
				engine.EXPECT().InvokeWithConfig(workflow.NewWorkflowIdentifier("legacycli"), gomock.Any()).
					DoAndReturn(func(_ workflow.Identifier, _ configuration.Configuration) ([]workflow.Data, error) {
						assertCleared(t, localConfig, globalConfig)
						return nil, nil
					})
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			mockCtl := gomock.NewController(t)
			logger := zerolog.New(&bytes.Buffer{})
			engine := mocks.NewMockEngine(mockCtl)
			authenticator := mocks.NewMockAuthenticator(mockCtl)

			localConfig := configuration.NewWithOpts()
			setFileStorage(t, localConfig)
			globalConfig := configuration.NewWithOpts()
			for _, config := range []configuration.Configuration{localConfig, globalConfig} {
				config.Set(auth.CONFIG_KEY_OAUTH_TOKEN, "existing-oauth-token")
				config.Set(configuration.AUTHENTICATION_TOKEN, "existing-auth-token")
				config.Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, `{"client_id":"c","private_key_pem":"k"}`)
			}
			localConfig.Set(AuthTypeParameter, tc.authType)
			if tc.authType == auth.AUTH_TYPE_PAT {
				localConfig.Set(ConfigurationNewAuthenticationToken, pat)
			}

			engine.EXPECT().GetConfiguration().Return(globalConfig).AnyTimes()
			mockInvocationContext := mocks.NewMockInvocationContext(mockCtl)
			mockInvocationContext.EXPECT().GetConfiguration().Return(localConfig).AnyTimes()
			mockInvocationContext.EXPECT().GetEnhancedLogger().Return(&logger).AnyTimes()
			mockInvocationContext.EXPECT().GetAnalytics().Return(analytics.New()).AnyTimes()
			mockInvocationContext.EXPECT().Context().Return(t.Context()).AnyTimes()
			tc.setupMocks(t, engine, authenticator, localConfig, globalConfig)

			err := AuthEntryPointDI(mockInvocationContext, &logger, engine, builtOn(authenticator, nil))
			require.NoError(t, err)

			assertCleared(t, localConfig, globalConfig)
			assert.Empty(t, localConfig.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE), "the login deletes the local machine credential")
			assert.Empty(t, globalConfig.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE), "the login deletes the global machine credential")
			if tc.assertPost != nil {
				tc.assertPost(t, localConfig, globalConfig)
			}
		})
	}
}

func Test_AuthEntryPointDI_OAuthFlow_CopiesNewOAuthTokenFromLocalToGlobalConfig(t *testing.T) {
	const newToken = "newly-obtained-oauth-token"

	mockCtl := gomock.NewController(t)
	logger := zerolog.New(&bytes.Buffer{})
	engine := mocks.NewMockEngine(mockCtl)
	authenticator := mocks.NewMockAuthenticator(mockCtl)

	localConfig := configuration.NewWithOpts()
	setFileStorage(t, localConfig)
	globalConfig := configuration.NewWithOpts()
	for _, config := range []configuration.Configuration{localConfig, globalConfig} {
		config.Set(auth.CONFIG_KEY_OAUTH_TOKEN, "existing-oauth-token")
	}
	localConfig.Set(AuthTypeParameter, auth.AUTH_TYPE_OAUTH)

	engine.EXPECT().GetConfiguration().Return(globalConfig).AnyTimes()
	mockInvocationContext := mocks.NewMockInvocationContext(mockCtl)
	mockInvocationContext.EXPECT().GetConfiguration().Return(localConfig).AnyTimes()
	mockInvocationContext.EXPECT().GetEnhancedLogger().Return(&logger).AnyTimes()
	mockInvocationContext.EXPECT().GetAnalytics().Return(analytics.New()).AnyTimes()
	mockInvocationContext.EXPECT().Context().Return(t.Context()).AnyTimes()
	var loginConfig configuration.Configuration
	authenticator.EXPECT().Authenticate().DoAndReturn(func() error {
		loginConfig.Set(auth.CONFIG_KEY_OAUTH_TOKEN, newToken)
		return nil
	})

	err := AuthEntryPointDI(mockInvocationContext, &logger, engine, builtOn(authenticator, &loginConfig))
	require.NoError(t, err)

	assert.Equal(t, newToken, localConfig.GetString(auth.CONFIG_KEY_OAUTH_TOKEN))
	assert.Equal(t, newToken, globalConfig.GetString(auth.CONFIG_KEY_OAUTH_TOKEN))
}

func Test_AuthEntryPointDI_FailedDeleteAfterTheLoginReportsTheCredentialIsStillStored(t *testing.T) {
	mockCtl := gomock.NewController(t)
	logs := &bytes.Buffer{}
	logger := zerolog.New(logs)
	engine := mocks.NewMockEngine(mockCtl)
	authenticator := mocks.NewMockAuthenticator(mockCtl)

	deleteErr := errors.New("disk full")
	storage := mocks.NewMockStorage(mockCtl)
	storage.EXPECT().Lock(gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
	storage.EXPECT().Unlock().Return(nil).AnyTimes()
	storage.EXPECT().Refresh(gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
	storage.EXPECT().Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, gomock.Any()).Return(deleteErr).AnyTimes()
	storage.EXPECT().Set(gomock.Any(), gomock.Any()).Return(nil).AnyTimes()

	localConfig := configuration.NewWithOpts()
	globalConfig := configuration.NewWithOpts()
	localConfig.SetStorage(storage)
	globalConfig.SetStorage(storage)
	localConfig.Set(AuthTypeParameter, auth.AUTH_TYPE_OAUTH)
	secret := `{"client_id":"c","private_key_pem":"super-secret-key-material"}`
	localConfig.Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, secret)
	machineToken := `{"access_token":"machine-access-token","token_type":"Bearer"}`
	localConfig.Set(auth.CONFIG_KEY_MACHINE_TOKEN, machineToken)

	engine.EXPECT().GetConfiguration().Return(globalConfig).AnyTimes()
	invocationCtx := mocks.NewMockInvocationContext(mockCtl)
	invocationCtx.EXPECT().GetConfiguration().Return(localConfig).AnyTimes()
	invocationCtx.EXPECT().GetAnalytics().Return(analytics.New()).AnyTimes()
	invocationCtx.EXPECT().Context().Return(t.Context()).AnyTimes()
	authenticator.EXPECT().Authenticate().Return(nil).Times(1)
	engine.EXPECT().InvokeWithConfig(gomock.Any(), gomock.Any()).Return(nil, nil).AnyTimes()

	err := AuthEntryPointDI(invocationCtx, &logger, engine, builtOn(authenticator, nil))

	require.ErrorIs(t, err, deleteErr)
	assert.ErrorContains(t, err, "login succeeded")
	assert.ErrorContains(t, err, "machine credential is still stored")
	assert.Equal(t, secret, localConfig.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE), "the credential that will be used stays visible")
	assert.Equal(t, machineToken, localConfig.GetString(auth.CONFIG_KEY_MACHINE_TOKEN), "the machine keeps its token and the region it was minted in")
	assert.NotContains(t, err.Error(), "super-secret-key-material")
	assert.NotContains(t, logs.String(), "super-secret-key-material")
}

func Test_AuthEntryPointDI_NothingStoredLeavesTheStorageUntouched(t *testing.T) {
	mockCtl := gomock.NewController(t)
	logger := zerolog.New(&bytes.Buffer{})
	engine := mocks.NewMockEngine(mockCtl)
	authenticator := mocks.NewMockAuthenticator(mockCtl)

	storage := mocks.NewMockStorage(mockCtl)
	storage.EXPECT().Set(gomock.Any(), gomock.Any()).DoAndReturn(func(key string, _ any) error {
		assert.NotEqual(t, machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, key, "nothing stored, so nothing to clear")
		return nil
	}).AnyTimes()
	storage.EXPECT().Lock(gomock.Any(), gomock.Any()).Return(nil).Times(1)
	storage.EXPECT().Unlock().Return(nil).Times(1)
	localConfig := configuration.NewWithOpts()
	globalConfig := configuration.NewWithOpts()
	localConfig.SetStorage(storage)
	globalConfig.SetStorage(storage)
	localConfig.Set(AuthTypeParameter, auth.AUTH_TYPE_OAUTH)

	engine.EXPECT().GetConfiguration().Return(globalConfig).AnyTimes()
	invocationCtx := mocks.NewMockInvocationContext(mockCtl)
	invocationCtx.EXPECT().GetConfiguration().Return(localConfig).AnyTimes()
	invocationCtx.EXPECT().GetAnalytics().Return(analytics.New()).AnyTimes()
	invocationCtx.EXPECT().Context().Return(t.Context()).AnyTimes()
	authenticator.EXPECT().Authenticate().Return(nil).Times(1)

	require.NoError(t, AuthEntryPointDI(invocationCtx, &logger, engine, builtOn(authenticator, nil)))
}

type enrolledAuthEnv struct {
	localConfig, globalConfig   configuration.Configuration
	localStorage, globalStorage configuration.Storage
	engine                      *mocks.MockEngine
	authenticator               *mocks.MockAuthenticator
	loginConfig                 configuration.Configuration
	invocationCtx               *mocks.MockInvocationContext
	logger                      zerolog.Logger
}

// The local configuration is file-backed, so its clones re-read the file.
func newEnrolledAuthEnv(t *testing.T, authType string) *enrolledAuthEnv {
	t.Helper()
	return newEnrolledAuthEnvWithMachineToken(t, authType, true)
}

func newEnrolledAuthEnvWithMachineToken(t *testing.T, authType string, machineTokenCached bool) *enrolledAuthEnv {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	mockCtl := gomock.NewController(t)
	env := &enrolledAuthEnv{
		localConfig:   openFileBackedConfig(),
		globalConfig:  configuration.NewWithOpts(),
		globalStorage: configuration.NewJsonStorage(filepath.Join(t.TempDir(), "snyk.json")),
		engine:        mocks.NewMockEngine(mockCtl),
		authenticator: mocks.NewMockAuthenticator(mockCtl),
		invocationCtx: mocks.NewMockInvocationContext(mockCtl),
		logger:        zerolog.New(&bytes.Buffer{}),
	}
	env.localStorage = env.localConfig.GetStorage()
	env.globalConfig.SetStorage(env.globalStorage)
	key, err := machineenrollment.GenerateKey()
	require.NoError(t, err)
	for _, config := range []configuration.Configuration{env.localConfig, env.globalConfig} {
		require.NoError(t, machinecredential.Save(t.Context(), config, machinecredential.Credential{ClientID: "client-1", Key: key}))
	}
	env.localConfig.Set(AuthTypeParameter, authType)
	// assertCredentialKept reads the active credential from both configurations, as the app registers it
	for _, config := range []configuration.Configuration{env.localConfig, env.globalConfig} {
		require.NoError(t, auth.RegisterActiveCredential(config))
	}
	for _, config := range []configuration.Configuration{env.localConfig, env.globalConfig} {
		// a host default that ignores Set, like the CLI's, under which the enrolled machine is the active credential
		config.AddDefaultValue(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, func(configuration.Configuration, any) (any, error) { return true, nil })
	}
	for _, config := range []configuration.Configuration{env.localConfig, env.globalConfig} {
		config.PersistInStorage(auth.CONFIG_KEY_MACHINE_TOKEN)
		if machineTokenCached {
			config.Set(auth.CONFIG_KEY_MACHINE_TOKEN, `{"access_token":"machine-access-token","token_type":"Bearer","expiry":"2999-01-01T00:00:00Z"}`)
		}
	}
	if authType == auth.AUTH_TYPE_PAT {
		env.localConfig.Set(ConfigurationNewAuthenticationToken, "snyk_uat.12345678.abcdefg-hijklmnop.qrstuvwxyz-123456")
	}

	env.engine.EXPECT().GetConfiguration().Return(env.globalConfig).AnyTimes()
	env.invocationCtx.EXPECT().GetConfiguration().Return(env.localConfig).AnyTimes()
	env.invocationCtx.EXPECT().GetEnhancedLogger().Return(&env.logger).AnyTimes()
	env.invocationCtx.EXPECT().GetAnalytics().Return(analytics.New()).AnyTimes()
	env.invocationCtx.EXPECT().Context().Return(t.Context()).AnyTimes()
	return env
}

func (e *enrolledAuthEnv) run() error {
	return AuthEntryPointDI(e.invocationCtx, &e.logger, e.engine, builtOn(e.authenticator, &e.loginConfig))
}

// loadStoredCredential reads the machine credential from storage alone, ignoring any in-memory view.
func loadStoredCredential(t *testing.T, storage configuration.Storage) error {
	t.Helper()
	fresh := configuration.NewWithOpts()
	require.NoError(t, storage.Refresh(fresh, machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE))
	_, err := machinecredential.Load(fresh)
	return err
}

func (e *enrolledAuthEnv) assertCredentialKept(t *testing.T) {
	t.Helper()
	assert.NoError(t, loadStoredCredential(t, e.localStorage), "local storage")
	assert.NoError(t, loadStoredCredential(t, e.globalStorage), "global storage")
	for name, config := range map[string]configuration.Configuration{"local": e.localConfig, "global": e.globalConfig} {
		_, err := machinecredential.Load(config)
		assert.NoError(t, err, "%s configuration still holds the machine credential", name)
		assert.Equal(t, string(auth.CredentialKindMachine), config.GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL), "%s configuration still authenticates as the machine", name)
		assert.NotEmpty(t, config.GetString(auth.CONFIG_KEY_MACHINE_TOKEN), "%s configuration keeps the machine token", name)
	}
}

// storedMachineToken reads the machine token from storage alone, ignoring any in-memory view.
func storedMachineToken(t *testing.T, storage configuration.Storage) string {
	t.Helper()
	fresh := configuration.NewWithOpts()
	require.NoError(t, storage.Refresh(fresh, auth.CONFIG_KEY_MACHINE_TOKEN))
	return fresh.GetString(auth.CONFIG_KEY_MACHINE_TOKEN)
}

func Test_AuthEntryPointDI_FailedPATValidationKeepsTheMachineCredential(t *testing.T) {
	env := newEnrolledAuthEnv(t, auth.AUTH_TYPE_PAT)
	validationErr := errors.New("invalid pat")
	env.engine.EXPECT().InvokeWithConfig(workflow.NewWorkflowIdentifier("whoami"), gomock.Any()).
		DoAndReturn(func(_ workflow.Identifier, validationConfig configuration.Configuration) ([]workflow.Data, error) {
			req, reqErr := http.NewRequest(http.MethodGet, "http://localhost/rest/self", http.NoBody)
			require.NoError(t, reqErr)
			require.NoError(t, auth.CreateAuthenticator(validationConfig, http.DefaultClient).AddAuthenticationHeader(req))
			assert.Equal(t, "token snyk_uat.12345678.abcdefg-hijklmnop.qrstuvwxyz-123456", req.Header.Get("Authorization"), "the PAT is checked with the PAT, not the machine token")
			return nil, validationErr
		})

	err := env.run()

	require.ErrorIs(t, err, validationErr)
	env.assertCredentialKept(t)
}

func Test_AuthEntryPointDI_FailedLegacyLoginKeepsTheMachineCredential(t *testing.T) {
	env := newEnrolledAuthEnv(t, auth.AUTH_TYPE_TOKEN)
	legacyErr := errors.New("legacy login failed")
	env.engine.EXPECT().InvokeWithConfig(workflow.NewWorkflowIdentifier("legacycli"), gomock.Any()).
		DoAndReturn(func(_ workflow.Identifier, legacyConfig configuration.Configuration) ([]workflow.Data, error) {
			req, reqErr := http.NewRequest(http.MethodGet, "http://localhost/rest/self", http.NoBody)
			require.NoError(t, reqErr)
			require.NoError(t, auth.CreateAuthenticator(legacyConfig, http.DefaultClient).AddAuthenticationHeader(req))
			assert.Empty(t, req.Header.Get("Authorization"), "the legacy login sends no machine token")
			return nil, legacyErr
		})

	err := env.run()

	require.ErrorIs(t, err, legacyErr)
	env.assertCredentialKept(t)
}

func Test_AuthEntryPointDI_FailedOAuthLoginKeepsTheMachineCredential(t *testing.T) {
	for name, loginErr := range map[string]error{
		"failed":   errors.New("oauth failure"),
		"canceled": context.Canceled,
	} {
		t.Run(name, func(t *testing.T) {
			env := newEnrolledAuthEnv(t, auth.AUTH_TYPE_OAUTH)
			env.authenticator.EXPECT().Authenticate().Return(loginErr)

			err := env.run()

			require.ErrorIs(t, err, loginErr)
			env.assertCredentialKept(t)
		})
	}
}

func Test_AuthEntryPointDI_PanickingLoginKeepsTheMachineCredential(t *testing.T) {
	testCases := map[string]func(env *enrolledAuthEnv){
		auth.AUTH_TYPE_OAUTH: func(env *enrolledAuthEnv) {
			env.authenticator.EXPECT().Authenticate().DoAndReturn(func() error { panic("login crashed") })
		},
		auth.AUTH_TYPE_PAT: func(env *enrolledAuthEnv) {
			env.engine.EXPECT().InvokeWithConfig(workflow.NewWorkflowIdentifier("whoami"), gomock.Any()).
				DoAndReturn(func(workflow.Identifier, configuration.Configuration) ([]workflow.Data, error) {
					panic("validation crashed")
				})
		},
	}
	for authType, makeLoginPanic := range testCases {
		t.Run(authType, func(t *testing.T) {
			env := newEnrolledAuthEnv(t, authType)
			makeLoginPanic(env)

			assert.Panics(t, func() { _ = env.run() }) //nolint:errcheck // the login panics before an error exists

			env.assertCredentialKept(t)
		})
	}
}

func Test_AuthEntryPointDI_SuccessfulLoginDeletesTheMachineCredential(t *testing.T) {
	for _, authType := range []string{auth.AUTH_TYPE_OAUTH, auth.AUTH_TYPE_PAT, auth.AUTH_TYPE_TOKEN} {
		t.Run(authType, func(t *testing.T) {
			env := newEnrolledAuthEnv(t, authType)
			env.authenticator.EXPECT().Authenticate().Return(nil).AnyTimes()
			env.engine.EXPECT().InvokeWithConfig(gomock.Any(), gomock.Any()).Return(nil, nil).AnyTimes()

			require.NoError(t, env.run())

			assert.ErrorIs(t, loadStoredCredential(t, env.localStorage), machinecredential.ErrNotEnrolled, "local storage")
			assert.ErrorIs(t, loadStoredCredential(t, env.globalStorage), machinecredential.ErrNotEnrolled, "global storage")
			assert.Empty(t, storedMachineToken(t, env.localStorage), "local storage machine token")
			assert.Empty(t, storedMachineToken(t, env.globalStorage), "global storage machine token")
			assert.Empty(t, env.localConfig.GetString(auth.CONFIG_KEY_MACHINE_TOKEN), "local configuration machine token")
			assert.Empty(t, env.globalConfig.GetString(auth.CONFIG_KEY_MACHINE_TOKEN), "global configuration machine token")
		})
	}
}

func Test_AuthEntryPointDI_SuccessfulLoginDeletesAMachineTokenStoredByAnotherProcess(t *testing.T) {
	env := newEnrolledAuthEnvWithMachineToken(t, auth.AUTH_TYPE_OAUTH, false)
	mintedElsewhere := `{"access_token":"minted-elsewhere","token_type":"Bearer","expiry":"2999-01-01T00:00:00Z"}`
	env.authenticator.EXPECT().Authenticate().DoAndReturn(func() error {
		require.NoError(t, env.localStorage.Set(auth.CONFIG_KEY_MACHINE_TOKEN, mintedElsewhere))
		require.NoError(t, env.globalStorage.Set(auth.CONFIG_KEY_MACHINE_TOKEN, mintedElsewhere))
		return nil
	})

	require.NoError(t, env.run())

	assert.Empty(t, storedMachineToken(t, env.localStorage), "local storage machine token")
	assert.Empty(t, storedMachineToken(t, env.globalStorage), "global storage machine token")
}

func Test_AuthEntryPointDI_OAuthLoginRunsAsTheUserOnAnEnrolledMachine(t *testing.T) {
	env := newEnrolledAuthEnv(t, auth.AUTH_TYPE_OAUTH)
	env.authenticator.EXPECT().Authenticate().DoAndReturn(func() error {
		assert.Equal(t, auth.CONFIG_KEY_OAUTH_TOKEN, activecredential.OAuthTokenKey(env.loginConfig), "the login configuration reads the user token")
		assert.Equal(t, string(auth.CredentialKindMachine), env.localConfig.GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL), "the invocation configuration keeps its credential during the login")
		return nil
	})

	require.NoError(t, env.run())
}

func Test_AuthEntryPointDI_UnusableCredentialStorageStopsBeforeTheLogin(t *testing.T) {
	cause := errors.New("storage failure")
	testCases := []struct {
		name         string
		configName   string
		breakStorage func(storage *mocks.MockStorage)
	}{
		{
			name:       "global storage cannot be locked",
			configName: "global",
			breakStorage: func(storage *mocks.MockStorage) {
				storage.EXPECT().Lock(gomock.Any(), gomock.Any()).Return(cause).AnyTimes()
			},
		},
		{
			// passes configuration.CheckStorage, which does not read
			name:       "local storage cannot be read",
			configName: "local",
			breakStorage: func(storage *mocks.MockStorage) {
				storage.EXPECT().Lock(gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
				storage.EXPECT().Unlock().Return(nil).AnyTimes()
				storage.EXPECT().Set("storage-check", struct{}{}).Return(nil).AnyTimes()
				storage.EXPECT().Refresh(gomock.Any(), gomock.Any()).Return(cause).AnyTimes()
			},
		},
	}

	for _, tc := range testCases {
		for _, authType := range []string{auth.AUTH_TYPE_OAUTH, auth.AUTH_TYPE_PAT} {
			t.Run(tc.name+" "+authType, func(t *testing.T) {
				env := newEnrolledAuthEnv(t, authType)
				brokenConfig, healthyStorage := env.localConfig, env.globalStorage
				if tc.configName == "global" {
					brokenConfig, healthyStorage = env.globalConfig, env.localStorage
				}
				brokenStorage := mocks.NewMockStorage(gomock.NewController(t))
				tc.breakStorage(brokenStorage)
				brokenConfig.SetStorage(brokenStorage)
				env.authenticator.EXPECT().Authenticate().Times(0)
				env.engine.EXPECT().InvokeWithConfig(gomock.Any(), gomock.Any()).Times(0)

				err := env.run()

				require.ErrorIs(t, err, cause)
				assert.ErrorContains(t, err, tc.configName+" configuration")
				assert.NoError(t, loadStoredCredential(t, healthyStorage), "the other storage keeps the credential")
			})
		}
	}
}

func Test_useUserCredential_OverridesACachedMachineCredentialOnTheConfigAndItsLaterClones(t *testing.T) {
	parent := configuration.NewWithOpts(configuration.WithCachingEnabled(time.Hour))
	require.NoError(t, auth.RegisterActiveCredential(parent))
	parent.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, true)
	parent.Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, `{"client_id":"c","private_key_pem":"k"}`)
	child := parent.Clone()
	require.Equal(t, string(auth.CredentialKindMachine), child.GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL), "cached before the override")

	useUserCredential(child)

	assert.Equal(t, string(auth.CredentialKindUser), child.GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL))
	assert.Equal(t, string(auth.CredentialKindUser), child.Clone().GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL))
	assert.Equal(t, string(auth.CredentialKindMachine), parent.GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL))
}

func Test_deleteMachineCredentials_clearsAMachineTokenFromAConfigurationWithoutStorage(t *testing.T) {
	config := configuration.NewWithOpts()
	config.Set(auth.CONFIG_KEY_MACHINE_TOKEN, "orphaned-machine-token")

	require.NoError(t, deleteMachineCredentials(map[string]configuration.Configuration{"local": config}, nil, true))

	assert.Empty(t, config.GetString(auth.CONFIG_KEY_MACHINE_TOKEN))
}

func Test_deleteMachineCredentials_aFailedTokenRemovalStillClearsTheOtherConfiguration(t *testing.T) {
	mockCtl := gomock.NewController(t)
	storageErr := errors.New("disk full")
	failing := mocks.NewMockStorage(mockCtl)
	failing.EXPECT().Lock(gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
	failing.EXPECT().Unlock().Return(nil).AnyTimes()
	failing.EXPECT().Set(auth.CONFIG_KEY_MACHINE_TOKEN, gomock.Any()).Return(storageErr).AnyTimes()
	failingConfig := configuration.NewWithOpts()
	failingConfig.SetStorage(failing)
	failingConfig.Set(auth.CONFIG_KEY_MACHINE_TOKEN, "machine-token")
	working := configuration.NewWithOpts()
	working.Set(auth.CONFIG_KEY_MACHINE_TOKEN, "machine-token")

	for range 5 {
		err := deleteMachineCredentials(map[string]configuration.Configuration{"global": failingConfig, "local": working}, nil, true)

		require.ErrorIs(t, err, storageErr)
		assert.ErrorContains(t, err, "machine token is still stored in the global configuration")
		assert.Empty(t, working.GetString(auth.CONFIG_KEY_MACHINE_TOKEN), "the other configuration is cleared")
		working.Set(auth.CONFIG_KEY_MACHINE_TOKEN, "machine-token")
	}
}

func Test_deleteMachineCredentials_aSharedFailingStorageIsReportedOnce(t *testing.T) {
	storageErr := errors.New("disk full")
	shared := mocks.NewMockStorage(gomock.NewController(t))
	shared.EXPECT().Lock(gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
	shared.EXPECT().Unlock().Return(nil).AnyTimes()
	shared.EXPECT().Set(auth.CONFIG_KEY_MACHINE_TOKEN, gomock.Any()).Return(storageErr).AnyTimes()
	global := configuration.NewWithOpts()
	global.SetStorage(shared)
	global.Set(auth.CONFIG_KEY_MACHINE_TOKEN, "machine-token")
	local := configuration.NewWithOpts()
	local.SetStorage(shared)
	local.Set(auth.CONFIG_KEY_MACHINE_TOKEN, "machine-token")

	err := deleteMachineCredentials(map[string]configuration.Configuration{"global": global, "local": local}, nil, true)

	require.ErrorIs(t, err, storageErr)
	assert.Equal(t, 1, strings.Count(err.Error(), storageErr.Error()), err.Error())
}

func Test_deleteMachineCredentials_leavesAConfigurationOutsideNamesWithoutAMachineTokenAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snyk.json")
	storage := configuration.NewJsonStorage(path)
	require.NoError(t, storage.Set(auth.CONFIG_KEY_MACHINE_TOKEN, "machine-token"))
	local := configuration.NewWithOpts()
	local.SetStorage(storage)
	local.Set(auth.CONFIG_KEY_MACHINE_TOKEN, "machine-token")
	global := configuration.NewWithOpts()
	global.SetStorage(mocks.NewMockStorage(gomock.NewController(t)))

	require.NoError(t, deleteMachineCredentials(map[string]configuration.Configuration{"global": global, "local": local}, []string{"local"}, true))

	assert.Empty(t, local.GetString(auth.CONFIG_KEY_MACHINE_TOKEN))
	assert.NotContains(t, storedJSON(t, path), auth.CONFIG_KEY_MACHINE_TOKEN)
}

func Test_deleteMachineCredentials_aRemovedMachineTokenIsNotRemovedAgain(t *testing.T) {
	mockCtl := gomock.NewController(t)
	storage := mocks.NewMockStorage(mockCtl)
	storage.EXPECT().Lock(gomock.Any(), gomock.Any()).Return(nil).Times(1)
	storage.EXPECT().Unlock().Return(nil).Times(1)
	storage.EXPECT().Set(auth.CONFIG_KEY_MACHINE_TOKEN, gomock.Any()).Return(nil).Times(1)
	config := configuration.NewWithOpts()
	config.SetStorage(storage)
	config.Set(auth.CONFIG_KEY_MACHINE_TOKEN, "machine-token")
	configs := map[string]configuration.Configuration{"local": config}

	require.NoError(t, deleteMachineCredentials(configs, nil, true))
	require.NoError(t, deleteMachineCredentials(configs, nil, true), "a later login in the same process leaves the storage alone")
}
