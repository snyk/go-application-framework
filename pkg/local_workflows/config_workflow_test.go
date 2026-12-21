package localworkflows

import (
	"errors"
	"io"
	"net"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/rs/zerolog"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/api"
	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/mocks"
	"github.com/snyk/go-application-framework/pkg/ui"
	"github.com/snyk/go-application-framework/pkg/workflow"
)

func Test_ConfigEnvironment_determineUrlFromAlias(t *testing.T) {
	defaultUrl, defaultErr := determineUrlFromAlias("default")
	assert.NoError(t, defaultErr)
	assert.Equal(t, "https://api.snyk.io", defaultUrl)

	envUrl, envErr := determineUrlFromAlias("SNYK-US-01")
	assert.NoError(t, envErr)
	assert.NotEmpty(t, envUrl)

	nonCanonicalizedUrl := "https://app.snyk.io/api"
	canonicalizedUrl, err := api.GetCanonicalApiUrlFromString(nonCanonicalizedUrl)
	envUrl, envErr = determineUrlFromAlias(nonCanonicalizedUrl)
	assert.NoError(t, err)
	assert.NoError(t, envErr)
	assert.NotEmpty(t, envUrl)
	assert.Equal(t, canonicalizedUrl, envUrl)

	nonCanonicalizedUrl = "https://app.random.io/api"
	envUrl, envErr = determineUrlFromAlias(nonCanonicalizedUrl)
	assert.Error(t, envErr)
	assert.Empty(t, envUrl)

	envUrl, envErr = determineUrlFromAlias("eu")
	assert.NoError(t, envErr)
	assert.NotEmpty(t, envUrl)

	envUrl, envErr = determineUrlFromAlias("totalNonSense")
	assert.Error(t, envErr)
	assert.Empty(t, envUrl)
}

func stubLookupHostResolving(t *testing.T, host string) {
	t.Helper()
	original := lookupHost
	t.Cleanup(func() { lookupHost = original })
	lookupHost = func(h string) ([]string, error) {
		if h == host {
			return []string{"127.0.0.1"}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: h, IsNotFound: true}
	}
}

func Test_ConfigEnvironment_entryPoint_changeEnv(t *testing.T) {
	stubLookupHostResolving(t, "api.dev.snyk.io")
	var inputData []workflow.Data
	config := configuration.NewInMemory()
	engine := workflow.NewWorkFlowEngine(config)
	logger := zerolog.New(io.Discard)

	config.Set(configuration.INPUT_DIRECTORY, "dev")
	config.Set(configuration.API_URL, "random")

	mockctl := gomock.NewController(t)
	storage := mocks.NewMockStorage(mockctl)
	config.SetStorage(storage)

	storage.EXPECT().Set(configuration.API_URL, gomock.Any())
	storage.EXPECT().Set(configuration.AUTHENTICATION_TOKEN, gomock.Any())
	storage.EXPECT().Set(auth.CONFIG_KEY_OAUTH_TOKEN, gomock.Any())
	storage.EXPECT().Set(configuration.ORGANIZATION, gomock.Any())
	storage.EXPECT().Set(configuration.TENANT, gomock.Any())
	expectStorageCheck(storage)

	invocationCtx := mocks.NewMockInvocationContext(mockctl)
	invocationCtx.EXPECT().GetConfiguration().Return(config)
	invocationCtx.EXPECT().GetEnhancedLogger().Return(&logger)
	invocationCtx.EXPECT().GetUserInterface().Return(ui.DefaultUi())
	invocationCtx.EXPECT().Context().Return(t.Context())

	err := InitConfigWorkflow(engine)
	assert.NoError(t, err)

	outputData, outputErr := configEnvironmentWorkflowEntryPoint(invocationCtx, inputData)
	assert.Nil(t, outputData)
	assert.NoError(t, outputErr)
}

func Test_ConfigEnvironment_entryPoint_NoChangeEnv(t *testing.T) {
	stubLookupHostResolving(t, "api.dev.snyk.io")
	var inputData []workflow.Data
	config := configuration.NewInMemory()
	engine := workflow.NewWorkFlowEngine(config)
	logger := zerolog.New(io.Discard)

	config.Set(configuration.INPUT_DIRECTORY, "dev")
	config.Set(configuration.API_URL, "https://api.dev.snyk.io")

	mockctl := gomock.NewController(t)
	storage := mocks.NewMockStorage(mockctl)
	config.SetStorage(storage)

	invocationCtx := mocks.NewMockInvocationContext(mockctl)
	invocationCtx.EXPECT().GetConfiguration().Return(config)
	invocationCtx.EXPECT().GetEnhancedLogger().Return(&logger)
	invocationCtx.EXPECT().GetUserInterface().Return(ui.DefaultUi())

	err := InitConfigWorkflow(engine)
	assert.NoError(t, err)

	outputData, outputErr := configEnvironmentWorkflowEntryPoint(invocationCtx, inputData)
	assert.Nil(t, outputData)
	assert.NoError(t, outputErr)
}

func Test_ConfigEnvironment_entryPoint_tenantFromEnvVarBlocksChange(t *testing.T) {
	stubLookupHostResolving(t, "api.dev.snyk.io")
	t.Setenv("SNYK_CFG_TENANT", "env-tenant")
	config := configuration.NewWithOpts(configuration.WithSupportedEnvVarPrefixes("snyk_"))
	config.AddAlternativeKeys(configuration.TENANT, []string{"snyk_cfg_tenant"})
	engine := workflow.NewWorkFlowEngine(config)
	logger := zerolog.New(io.Discard)

	config.Set(configuration.INPUT_DIRECTORY, "dev")
	config.Set(configuration.API_URL, "random")

	mockctl := gomock.NewController(t)
	storage := mocks.NewMockStorage(mockctl)
	config.SetStorage(storage)

	invocationCtx := mocks.NewMockInvocationContext(mockctl)
	invocationCtx.EXPECT().GetConfiguration().Return(config)
	invocationCtx.EXPECT().GetEnhancedLogger().Return(&logger)
	invocationCtx.EXPECT().GetUserInterface().Return(ui.DefaultUi())

	err := InitConfigWorkflow(engine)
	assert.NoError(t, err)

	outputData, outputErr := configEnvironmentWorkflowEntryPoint(invocationCtx, nil)
	assert.Nil(t, outputData)
	var snykErr snyk_errors.Error
	require.True(t, errors.As(outputErr, &snykErr), "expected a catalog error, got %v", outputErr)
	assert.Equal(t, "SNYK-CLI-0002", snykErr.ErrorCode)
	assert.Contains(t, snykErr.Detail, "SNYK_CFG_TENANT")
}

func Test_ConfigEnvironment_entryPoint_Failed(t *testing.T) {
	var inputData []workflow.Data
	config := configuration.NewInMemory()
	engine := workflow.NewWorkFlowEngine(config)
	logger := zerolog.New(io.Discard)

	config.Set(configuration.INPUT_DIRECTORY, "random")
	config.Set(configuration.API_URL, "https://api.dev.snyk.io")

	mockctl := gomock.NewController(t)
	storage := mocks.NewMockStorage(mockctl)
	config.SetStorage(storage)

	invocationCtx := mocks.NewMockInvocationContext(mockctl)
	invocationCtx.EXPECT().GetConfiguration().Return(config)
	invocationCtx.EXPECT().GetEnhancedLogger().Return(&logger)
	invocationCtx.EXPECT().GetUserInterface().Return(ui.DefaultUi())

	err := InitConfigWorkflow(engine)
	assert.NoError(t, err)

	outputData, outputErr := configEnvironmentWorkflowEntryPoint(invocationCtx, inputData)
	assert.Nil(t, outputData)
	assert.Error(t, outputErr)
}

func Test_DetermineRegionFromUrl(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		want    string
		wantErr bool
	}{
		{
			name:    "Empty URL",
			url:     "",
			want:    "",
			wantErr: true,
		},
		{
			name:    "US Region 1",
			url:     "https://api.snyk.io/something",
			want:    "snyk-us-01",
			wantErr: false,
		},
		{
			name:    "US Region 2",
			url:     "https://api.us.snyk.io/something",
			want:    "snyk-us-02",
			wantErr: false,
		},
		{
			name:    "AU Region",
			url:     "https://api.au.snyk.io/something",
			want:    "snyk-au-01",
			wantErr: false,
		},
		{
			name:    "EU Region",
			url:     "https://api.eu.snyk.io/something",
			want:    "snyk-eu-01",
			wantErr: false,
		},
		{
			name:    "Gov Region",
			url:     "https://api.snykgov.io/something",
			want:    "snyk-gov-01",
			wantErr: false,
		},
		{
			name:    "Invalid URL",
			url:     "invalid_url",
			want:    "",
			wantErr: true,
		},
		{
			name:    "Unknown Region",
			url:     "https://unknown.snyk.io/something",
			want:    "",
			wantErr: true,
		},
		{
			name:    "Look-alike host with an extra suffix label",
			url:     "https://api.snyk.io.evil.example/x",
			want:    "",
			wantErr: true,
		},
		{
			name:    "Look-alike host sharing only a string prefix",
			url:     "https://api.snyk.iomalicious.example/",
			want:    "",
			wantErr: true,
		},
		{
			name:    "Userinfo before a region host",
			url:     "https://api.snyk.io@evil.example/x",
			want:    "",
			wantErr: true,
		},
		{
			name:    "Unparseable URL with a region host prefix",
			url:     "https://api.snyk.io/%zz",
			want:    "",
			wantErr: true,
		},
		{
			name:    "Region host with a trailing dot",
			url:     "https://api.snyk.io./x",
			want:    "snyk-us-01",
			wantErr: false,
		},
		{
			name:    "Region host with a non-default port",
			url:     "https://api.snyk.io:8443/x",
			want:    "snyk-us-01",
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := DetermineRegionFromUrl(tt.url)
			if (err != nil) != tt.wantErr {
				t.Errorf("DetermineRegionFromUrl() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.want {
				t.Errorf("DetermineRegionFromUrl() = %v, want %v", got, tt.want)
			}
		})
	}
}
