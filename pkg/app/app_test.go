package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang/mock/gomock"
	zlog "github.com/rs/zerolog/log"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/jws"

	"github.com/snyk/go-application-framework/internal/api"
	"github.com/snyk/go-application-framework/internal/constants"
	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/internal/mocks"
	"github.com/snyk/go-application-framework/pkg/analytics"
	v20241015 "github.com/snyk/go-application-framework/pkg/apiclients/feature_flag_gateway/2024-10-15"
	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configtest"
	"github.com/snyk/go-application-framework/pkg/configuration"
	localworkflows "github.com/snyk/go-application-framework/pkg/local_workflows"
	"github.com/snyk/go-application-framework/pkg/local_workflows/config_utils"
	pkgMocks "github.com/snyk/go-application-framework/pkg/mocks"
	"github.com/snyk/go-application-framework/pkg/networking/middleware"
	"github.com/snyk/go-application-framework/pkg/runtimeinfo"
	pkg_utils "github.com/snyk/go-application-framework/pkg/utils"
	"github.com/snyk/go-application-framework/pkg/workflow"
)

func newSequencedStatusServer(t *testing.T, statusSequence []int) (*httptest.Server, *int32) {
	t.Helper()
	var count int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		idx := int(atomic.AddInt32(&count, 1)) - 1
		status := statusSequence[len(statusSequence)-1]
		if idx < len(statusSequence) {
			status = statusSequence[idx]
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(server.Close)
	return server, &count
}

type resettingServerLog struct {
	mu     sync.Mutex
	bodies [][]byte
}

func (l *resettingServerLog) add(body []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.bodies = append(l.bodies, body)
}

func (l *resettingServerLog) Bodies() [][]byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([][]byte, len(l.bodies))
	copy(out, l.bodies)
	return out
}

// Reads each connection to completion so the reset is deterministically read-side, not a write race.
func newResettingServer(t *testing.T, resetsBeforeSuccess int) (baseURL string, connCount *int32, log *resettingServerLog) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	var count int32
	log = &resettingServerLog{}

	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			idx := int(atomic.AddInt32(&count, 1))
			go serveResettingConnection(conn, idx, resetsBeforeSuccess, log)
		}
	}()
	t.Cleanup(func() { _ = listener.Close() })

	return "http://" + listener.Addr().String(), &count, log
}

func serveResettingConnection(conn net.Conn, idx int, resetsBeforeSuccess int, log *resettingServerLog) {
	defer conn.Close()

	reader := bufio.NewReader(conn)
	contentLength := 0
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			break
		}
		if name, value, found := strings.Cut(trimmed, ":"); found && strings.EqualFold(strings.TrimSpace(name), "Content-Length") {
			parsed, convErr := strconv.Atoi(strings.TrimSpace(value))
			if convErr == nil {
				contentLength = parsed
			}
		}
	}

	body := make([]byte, contentLength)
	if contentLength > 0 {
		if _, err := io.ReadFull(reader, body); err != nil {
			return
		}
	}
	log.add(body)

	if idx <= resetsBeforeSuccess {
		// SetLinger(0) makes the following Close() emit a real RST instead of a graceful FIN.
		if tcpConn, ok := conn.(*net.TCPConn); ok {
			_ = tcpConn.SetLinger(0) //nolint:errcheck // best-effort RST simulation on a test-only raw socket
		}
		return
	}

	_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")) //nolint:errcheck // best-effort write on a test-only raw socket
}

func createOAuthTokenWithAudience(t *testing.T, audience string) string {
	t.Helper()
	return createOAuthTokenWithClaims(t, audience, nil)
}

func createOAuthTokenWithClaims(t *testing.T, audience string, privateClaims map[string]any) string {
	t.Helper()
	header := &jws.Header{}
	claims := &jws.ClaimSet{
		Aud:           audience,
		PrivateClaims: privateClaims,
	}
	pk, err := rsa.GenerateKey(rand.Reader, 2048)
	assert.NoError(t, err)

	accessToken, err := jws.Encode(header, claims, pk)
	assert.NoError(t, err)

	token := oauth2.Token{
		AccessToken: accessToken,
	}

	tokenBytes, err := json.Marshal(token)
	assert.NoError(t, err)

	return string(tokenBytes)
}

func Test_AddsDefaultFunctionForCustomConfigFiles(t *testing.T) {
	t.Run("should load default config files (without given command line)", func(t *testing.T) {
		localConfig := configuration.NewWithOpts()
		engine := CreateAppEngineWithOptions(WithConfiguration(localConfig))
		conf := engine.GetConfiguration()

		actual := conf.GetStringSlice(configuration.CUSTOM_CONFIG_FILES)
		assert.Lenf(t, actual, 5, "defaults not set")
		assert.Equal(t, ".snyk.env", actual[0])
		assert.Equal(t, ".envrc", actual[1])
		assert.Equal(t, ".snyk.env."+runtime.GOOS, actual[2])
		assert.Equal(t, ".envrc."+runtime.GOOS, actual[3])
		home, err := os.UserHomeDir()
		if err == nil {
			assert.Equal(t, filepath.Join(home, actual[0]), actual[4])
		}
	})

	t.Run("should load default config files (with given command line)", func(t *testing.T) {
		localConfig := configuration.NewWithOpts()
		engine := CreateAppEngineWithOptions(WithConfiguration(localConfig))
		conf := engine.GetConfiguration()
		conf.Set("configfile", "abc/d")

		actual := conf.GetStringSlice(configuration.CUSTOM_CONFIG_FILES)
		assert.Lenf(t, actual, 6, "defaults not set")
		assert.Equal(t, ".snyk.env", actual[0])
		assert.Equal(t, ".envrc", actual[1])
		assert.Equal(t, ".snyk.env."+runtime.GOOS, actual[2])
		assert.Equal(t, ".envrc."+runtime.GOOS, actual[3])
		assert.Equal(t, "abc/d", actual[4])
		home, err := os.UserHomeDir()
		if err == nil {
			assert.Equal(t, filepath.Join(home, actual[0]), actual[5])
		}
	})
}

func Test_CreateAppEngine(t *testing.T) {
	localConfig := configuration.NewWithOpts()
	engine := CreateAppEngineWithOptions(WithConfiguration(localConfig))
	assert.NotNil(t, engine)

	err := engine.Init()
	assert.Nil(t, err)

	expectApiUrl := constants.SNYK_DEFAULT_API_URL
	actualApiUrl := engine.GetConfiguration().GetString(configuration.API_URL)
	assert.Equal(t, expectApiUrl, actualApiUrl)
}

// isolateMachineIDStorage points machine id storage at temp directories through the environment
// and clears any supplied machine id. It returns the shared file that generated ids are written to. On
// Linux and macOS the machine-wide shared file and Studio locations are fixed paths, so it skips
// when either directory exists: an existing file there would be read, and a privileged run could
// write one. In CI it fails instead, so coverage is never lost silently.
func isolateMachineIDStorage(t *testing.T) (sharedFilePath string) {
	t.Helper()
	configtest.IsolateEnvironmentForTest(t, "SNYK_API", "INTERNAL_SNYK_MACHINE_ID", "INTERNAL_SNYK_CLIENT_MACHINE_ID")
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	// A file in place of ProgramData stops the machine-wide directory being created on Windows.
	notADirectory := filepath.Join(t.TempDir(), "not-a-directory")
	require.NoError(t, os.WriteFile(notADirectory, nil, 0o600))
	t.Setenv("ProgramData", notADirectory)
	localAppData := t.TempDir()
	t.Setenv("LOCALAPPDATA", localAppData)

	switch runtime.GOOS {
	case "windows":
		return filepath.Join(localAppData, "Snyk", "machine-id.json")
	case "darwin":
		skipIfExists(t, "/Library/Application Support/Snyk", "/Library/Application Support/snyk-studio")
	default:
		skipIfExists(t, "/etc/snyk", "/var/lib/snyk-studio")
	}
	return filepath.Join(home, ".snyk", "machine-id.json")
}

func skipIfExists(t *testing.T, machineWideDirs ...string) {
	t.Helper()
	for _, dir := range machineWideDirs {
		if _, err := os.Stat(dir); err != nil {
			continue
		}
		if os.Getenv("CI") != "" {
			t.Fatalf("machine-wide machine id directory %s exists on a CI runner; these tests would be skipped", dir)
		}
		t.Skipf("machine-wide machine id directory %s exists", dir)
	}
}

func Test_CreateAppEngine_providesMachineId(t *testing.T) {
	for name, serial := range map[string]string{"with serial": "TEST-SERIAL-123", "without serial": ""} {
		t.Run(name, func(t *testing.T) {
			sharedFilePath := isolateMachineIDStorage(t)
			engine := newAppEngineWithHost(t, hostOpts(serial))

			machineID := machineIDOf(t, engine.GetConfiguration())

			content, err := os.ReadFile(sharedFilePath)
			require.NoError(t, err)
			assert.Contains(t, string(content), `"machine_id":"`+machineID+`"`, "the machine id must be the one stored in the shared file")
			assert.Equal(t, machineID, machineIDOf(t, newAppEngineWithHost(t, hostOpts(serial)).GetConfiguration()),
				"a second engine on the same machine must resolve the same machine id")
		})
	}
}

func Test_CreateAppEngine_suppliedMachineIdAfterAFirstLookupIsUsed(t *testing.T) {
	for name, serial := range map[string]string{"with serial": "TEST-SERIAL-123", "without serial": ""} {
		t.Run(name, func(t *testing.T) {
			isolateMachineIDStorage(t)
			engine := newAppEngineWithHost(t, hostOpts(serial))
			resolved := machineIDOf(t, engine.GetConfiguration())

			engine.GetConfiguration().Set(configuration.MACHINE_ID, "supplied-machine-id")

			assert.NotEqual(t, "supplied-machine-id", resolved)
			assert.Equal(t, "supplied-machine-id", machineIDOf(t, engine.GetConfiguration()))
		})
	}
}

func Test_CreateAppEngine_workflowsReceiveTheMachineIdOfTheEngineViaRuntimeInfo(t *testing.T) {
	isolateMachineIDStorage(t)
	engine := newAppEngineWithHost(t, hostOpts("TEST-SERIAL-123"),
		WithRuntimeInfo(runtimeinfo.New(runtimeinfo.WithName("x"), runtimeinfo.WithVersion("1.0.0"))),
	)
	wfId := workflow.NewWorkflowIdentifier("machine-id-app-test")
	_, err := engine.Register(wfId, workflow.ConfigurationOptionsFromFlagset(pflag.NewFlagSet("", pflag.ContinueOnError)), func(invocation workflow.InvocationContext, input []workflow.Data) ([]workflow.Data, error) {
		machine, machineIDErr := invocation.GetRuntimeInfo().GetMachineID()
		if machineIDErr != nil {
			return nil, machineIDErr
		}
		return []workflow.Data{workflow.NewData(workflow.NewTypeIdentifier(wfId, "machine-id"), "text/plain", machine.ID)}, nil
	})
	require.NoError(t, err)
	require.NoError(t, engine.Init())

	output, err := engine.Invoke(wfId)

	require.NoError(t, err)
	require.Len(t, output, 1)
	assert.Equal(t, machineIDOf(t, engine.GetConfiguration()), output[0].GetPayload())
}

func Test_CreateAppEngine_hostsReadTheMachineIdFromTheRuntimeInfoOfTheEngine(t *testing.T) {
	isolateMachineIDStorage(t)
	engine := newAppEngineWithHost(t, hostOpts("TEST-SERIAL-123"),
		WithRuntimeInfo(runtimeinfo.New(runtimeinfo.WithName("x"), runtimeinfo.WithVersion("1.0.0"))),
	)

	machine, err := engine.GetRuntimeInfo().GetMachineID()

	require.NoError(t, err)
	assert.Equal(t, machineIDOf(t, engine.GetConfiguration()), machine.ID)
}

func Test_CreateAppEngine_reportAnalyticsSendsTheRuntimeFieldsOfTheEngine(t *testing.T) {
	isolateMachineIDStorage(t)
	var requestBody atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/analytics") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		body, err := io.ReadAll(r.Body)
		assert.NoError(t, err)
		requestBody.Store(string(body))
		w.WriteHeader(http.StatusCreated)
	}))
	t.Cleanup(server.Close)

	config := configuration.NewInMemory()
	config.Set(configuration.API_URL, server.URL)
	config.Set(configuration.ORGANIZATION, "0d2bc57c-1df9-4115-996f-4f19aa12912b")
	config.Set(configuration.FLAG_EXPERIMENTAL, true)
	config.Set(configuration.MACHINE_ID, "supplied-machine-id")
	engine := CreateAppEngineWithOptions(
		WithConfiguration(config),
		WithRuntimeInfo(runtimeinfo.New(runtimeinfo.WithName("x"), runtimeinfo.WithVersion("1.0.0"))),
	)
	require.NoError(t, engine.Init())
	event := `{"data":{"type":"analytics","attributes":{"interaction":{"id":"urn:snyk:interaction:0d2bc57c-1df9-4115-996f-4f19aa12912b",` +
		`"timestamp_ms":1693569600000,"type":"Scan done","status":"success","target":{"id":"pkg:filesystem/abc/file"}}}}}`
	input := workflow.NewData(workflow.NewTypeIdentifier(localworkflows.WORKFLOWID_REPORT_ANALYTICS, "test"), "application/json", []byte(event))

	_, err := engine.Invoke(localworkflows.WORKFLOWID_REPORT_ANALYTICS, workflow.WithInput([]workflow.Data{input}))

	require.NoError(t, err)
	assert.Contains(t, requestBody.Load(), `"machine_id":"supplied-machine-id"`)
	assert.Contains(t, requestBody.Load(), `"network_request_attempts":1,`)
}

func Test_CreateAppEngine_config_replaceV1inApi(t *testing.T) {
	localConfig := configuration.NewWithOpts()
	engine := CreateAppEngineWithOptions(WithConfiguration(localConfig))
	assert.NotNil(t, engine)

	err := engine.Init()
	assert.Nil(t, err)

	config := engine.GetConfiguration()

	expectApiUrl := "https://api.somehost:2134"
	config.Set(configuration.API_URL, expectApiUrl+"/v1")

	actualApiUrl := config.GetString(configuration.API_URL)
	assert.Equal(t, expectApiUrl, actualApiUrl)
}

func Test_EnsureAuthConfigurationPrecedence(t *testing.T) {
	tests := []struct {
		name              string
		patPayload        string
		oauthJWTPayload   string
		userDefinedApiUrl interface{}
		expectedURL       string
	}{
		{
			name:              "no user-specified input, should default to the hard-coded default URL",
			patPayload:        "",
			oauthJWTPayload:   "",
			userDefinedApiUrl: "",
			expectedURL:       constants.SNYK_DEFAULT_API_URL,
		},
		{
			name:              "broken user-defined API URL is defined, should default to the hard-coded default URL",
			patPayload:        "",
			oauthJWTPayload:   "",
			userDefinedApiUrl: 123,
			expectedURL:       constants.SNYK_DEFAULT_API_URL,
		},
		{
			name:              "only user-defined API URL is defined, use that",
			patPayload:        "",
			oauthJWTPayload:   "",
			userDefinedApiUrl: "https://api.user",
			expectedURL:       "https://api.user",
		},
		{
			name:              "with a broken PAT configured and a user-defined API URL, user-defined API URL should take precedence",
			patPayload:        `{broken`,
			oauthJWTPayload:   "",
			userDefinedApiUrl: "https://api.user",
			expectedURL:       "https://api.user",
		},
		{
			name:              "with an empty PAT configured and a user-defined API URL, user-defined API URL should take precedence",
			patPayload:        `{}`,
			oauthJWTPayload:   "",
			userDefinedApiUrl: "https://api.user",
			expectedURL:       "https://api.user",
		},
		{
			name:              "with a PAT configured and a user-defined API URL, PAT host should take precedence",
			patPayload:        `{"h":"api.snyk.io"}`,
			oauthJWTPayload:   "",
			userDefinedApiUrl: "https://api.user",
			expectedURL:       "https://api.snyk.io",
		},
		{
			name:              "with a broken OAuth with no host configured and a user-defined API URL, user-defined API URL should take precedence",
			patPayload:        "",
			oauthJWTPayload:   `{broken`,
			userDefinedApiUrl: "https://api.user",
			expectedURL:       "https://api.user",
		},
		{
			name:              "with OAuth with no host configured and a user-defined API URL, user-defined API URL should take precedence",
			patPayload:        "",
			oauthJWTPayload:   `{"sub":"1234567890","name":"John Doe","iat":1516239022,"aud":[]}`,
			userDefinedApiUrl: "https://api.user",
			expectedURL:       "https://api.user",
		},
		{
			name:              "with OAuth configured and a user-defined API URL, OAuth audience should take precedence",
			patPayload:        "",
			oauthJWTPayload:   `{"sub":"1234567890","name":"John Doe","iat":1516239022,"aud":["https://api.oauth"]}`,
			userDefinedApiUrl: "https://api.user",
			expectedURL:       "https://api.oauth",
		},
		{
			name:              "with only PAT configured, use PAT host",
			patPayload:        `{"h":"api.eu.snyk.io"}`,
			oauthJWTPayload:   "",
			userDefinedApiUrl: "",
			expectedURL:       "https://api.eu.snyk.io",
		},
		{
			name:              "with only OAuth configured, use OAuth audience",
			patPayload:        "",
			oauthJWTPayload:   `{"sub":"1234567890","name":"John Doe","iat":1516239022,"aud":["https://api.oauth"]}`,
			userDefinedApiUrl: "",
			expectedURL:       "https://api.oauth",
		},
		// This is not a likely scenario, as you cannot define both at the same time. However, it will potentially
		// catch regressions if this test starts to fail.
		{
			name:              "with PAT, OAuth and user-defined API URL, PAT should take precedence over OAuth",
			patPayload:        `{"h":"api.au.snyk.io"}`,
			oauthJWTPayload:   `{"sub":"1234567890","name":"John Doe","iat":1516239022,"aud":["https://api.oauth"]}`,
			userDefinedApiUrl: "https://api.user",
			expectedURL:       "https://api.au.snyk.io",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := configuration.NewWithOpts()
			engine := CreateAppEngineWithOptions(WithConfiguration(config))
			assert.NotNil(t, engine)

			if tt.userDefinedApiUrl != "" {
				config.Set(configuration.API_URL, tt.userDefinedApiUrl)
			}

			if tt.patPayload != "" {
				pat := createMockPAT(t, tt.patPayload)
				config.Set(configuration.AUTHENTICATION_TOKEN, pat)
			}

			if tt.oauthJWTPayload != "" {
				jwtHeader := `{"alg":"HS256","typ":"JWT"}`
				encodedHeader := base64.RawURLEncoding.EncodeToString([]byte(jwtHeader))
				encodedPayload := base64.RawURLEncoding.EncodeToString([]byte(tt.oauthJWTPayload))
				signature := "hWq0fKukObQSkphAdyEC7-m4jXIb4VdWyQySmmgy0GU"

				jwtToken := fmt.Sprintf("%s.%s.%s", encodedHeader, encodedPayload, signature)
				oauthTokenJSON := fmt.Sprintf(`{"access_token": "%s"}`, jwtToken)

				config.Set(auth.CONFIG_KEY_OAUTH_TOKEN, oauthTokenJSON)
			}

			actualApiUrl := config.GetString(configuration.API_URL)
			assert.Equal(t, tt.expectedURL, actualApiUrl)
		})
	}
}

func Test_CreateAppEngine_config_PAT_autoRegionDetection(t *testing.T) {
	t.Run("default", func(t *testing.T) {
		apiUrl := "api.snyk.io"
		euPAT := createMockPAT(t, fmt.Sprintf(`{"h":"%s"}`, apiUrl))
		config := configuration.NewWithOpts()
		engine := CreateAppEngineWithOptions(WithConfiguration(config))
		assert.NotNil(t, engine)

		config.Set(configuration.AUTHENTICATION_TOKEN, euPAT)

		actualApiUrl := config.GetString(configuration.API_URL)
		assert.Equal(t, fmt.Sprintf("https://%s", apiUrl), actualApiUrl)
	})

	t.Run("eu", func(t *testing.T) {
		apiUrl := "api.eu.snyk.io"
		euPAT := createMockPAT(t, fmt.Sprintf(`{"h":"%s"}`, apiUrl))
		config := configuration.NewWithOpts()
		engine := CreateAppEngineWithOptions(WithConfiguration(config))
		assert.NotNil(t, engine)

		config.Set(configuration.AUTHENTICATION_TOKEN, euPAT)

		actualApiUrl := config.GetString(configuration.API_URL)
		assert.Equal(t, fmt.Sprintf("https://%s", apiUrl), actualApiUrl)
	})

	t.Run("invalid PAT reverts to default API URL (with wrong payload)", func(t *testing.T) {
		patWithExtraSegments := "snyk_uat.12345678.payload.signature.extra"
		config := configuration.NewWithOpts()
		engine := CreateAppEngineWithOptions(WithConfiguration(config))
		assert.NotNil(t, engine)

		config.Set(configuration.AUTHENTICATION_TOKEN, patWithExtraSegments)

		actualApiUrl := config.GetString(configuration.API_URL)
		assert.Equal(t, constants.SNYK_DEFAULT_API_URL, actualApiUrl)
	})

	t.Run("invalid PAT reverts to default API URL (with no hostname in claim)", func(t *testing.T) {
		pat := createMockPAT(t, `{}`)
		config := configuration.NewWithOpts()
		engine := CreateAppEngineWithOptions(WithConfiguration(config))
		assert.NotNil(t, engine)

		config.Set(configuration.AUTHENTICATION_TOKEN, pat)

		actualApiUrl := config.GetString(configuration.API_URL)
		assert.Equal(t, constants.SNYK_DEFAULT_API_URL, actualApiUrl)
	})
}

func Test_CreateAppEngine_config_OauthAudHasPrecedence(t *testing.T) {
	config := configuration.New()
	config.Set(auth.CONFIG_KEY_OAUTH_TOKEN,
		// JWT generated at https://jwt.io with claim:
		//   "aud": ["https://api.example.com"]
		`{"access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyLCJhdWQiOlsiaHR0cHM6Ly9hcGkuZXhhbXBsZS5jb20iXX0.hWq0fKukObQSkphAdyEC7-m4jXIb4VdWyQySmmgy0GU"}`,
	)
	logger := log.New(os.Stderr, "", 0)

	t.Run("Audience claim takes precedence of configured value", func(t *testing.T) {
		expectedApiUrl := "https://api.example.com"
		localConfig := config.Clone()
		localConfig.Set(configuration.API_URL, "https://api.dev.snyk.io")

		engine := CreateAppEngineWithOptions(WithConfiguration(localConfig), WithLogger(logger))
		assert.NotNil(t, engine)

		actualApiUrl := localConfig.GetString(configuration.API_URL)
		assert.Equal(t, expectedApiUrl, actualApiUrl)
	})

	t.Run("nothing configured", func(t *testing.T) {
		expectedApiUrl := "https://api.example.com"
		localConfig := config.Clone()

		engine := CreateAppEngineWithOptions(WithConfiguration(localConfig), WithLogger(logger))
		assert.NotNil(t, engine)

		actualApiUrl := localConfig.GetString(configuration.API_URL)
		assert.Equal(t, expectedApiUrl, actualApiUrl)
	})
}

func Test_initConfiguration_updateDefaultOrgId(t *testing.T) {
	orgName := "someOrgName"
	orgId := "someOrgId"

	// setup mock
	ctrl := gomock.NewController(t)
	mockApiClient := mocks.NewMockApiClient(ctrl)

	// mock assertion
	mockApiClient.EXPECT().Init(gomock.Any(), gomock.Any()).AnyTimes()
	mockApiClient.EXPECT().GetOrgIdFromSlug(gomock.Any(), orgName).Return(orgId, nil).AnyTimes()
	mockApiClient.EXPECT().GetSlugFromOrgId(gomock.Any(), orgId).Return(orgName, nil).AnyTimes()

	config := configuration.NewInMemory()
	engine := workflow.NewWorkFlowEngine(config)
	apiClientFactory := func(url string, client *http.Client) api.ApiClient {
		return mockApiClient
	}
	initConfiguration(engine, config, &zlog.Logger, apiClientFactory)

	config.Set(configuration.ORGANIZATION, orgName)

	actualOrgId := config.GetString(configuration.ORGANIZATION)
	actualOrgSlug := config.GetString(configuration.ORGANIZATION_SLUG)
	assert.Equal(t, orgId, actualOrgId)
	assert.Equal(t, orgName, actualOrgSlug)
}

func Test_initConfiguration_useDefaultOrg(t *testing.T) {
	defaultOrgId := "someDefaultOrgId"
	defaultOrgSlug := "someDefaultOrgSlug"

	// setup mock
	ctrl := gomock.NewController(t)
	mockApiClient := mocks.NewMockApiClient(ctrl)

	// mock assertion
	mockApiClient.EXPECT().Init(gomock.Any(), gomock.Any()).AnyTimes()
	mockApiClient.EXPECT().GetDefaultOrgId(gomock.Any()).Return(defaultOrgId, nil).AnyTimes()
	mockApiClient.EXPECT().GetSlugFromOrgId(gomock.Any(), defaultOrgId).Return(defaultOrgSlug, nil).AnyTimes()

	config := configuration.NewInMemory()
	engine := workflow.NewWorkFlowEngine(config)
	apiClientFactory := func(url string, client *http.Client) api.ApiClient {
		return mockApiClient
	}
	initConfiguration(engine, config, &zlog.Logger, apiClientFactory)

	actualOrgId := config.GetString(configuration.ORGANIZATION)
	actualOrgSlug := config.GetString(configuration.ORGANIZATION_SLUG)
	assert.Equal(t, defaultOrgId, actualOrgId)
	assert.Equal(t, defaultOrgSlug, actualOrgSlug)
}

func Test_initConfiguration_failDefaultOrgLookup(t *testing.T) {
	orgId := "someOrgId"
	// setup mock
	ctrl := gomock.NewController(t)
	mockApiClient := mocks.NewMockApiClient(ctrl)

	// mock assertion
	mockApiClient.EXPECT().Init(gomock.Any(), gomock.Any()).AnyTimes()
	mockApiClient.EXPECT().GetDefaultOrgId(gomock.Any()).Return("", errors.New("error")).Times(2)
	mockApiClient.EXPECT().GetDefaultOrgId(gomock.Any()).Return(orgId, nil).Times(1)

	config := configuration.NewWithOpts(configuration.WithCachingEnabled(10 * time.Second))
	engine := workflow.NewWorkFlowEngine(config)
	apiClientFactory := func(url string, client *http.Client) api.ApiClient {
		return mockApiClient
	}
	initConfiguration(engine, config, &zlog.Logger, apiClientFactory)

	actualOrgId, orgIdError := config.GetStringWithError(configuration.ORGANIZATION)
	assert.Error(t, orgIdError)
	assert.Empty(t, actualOrgId)

	actualOrgSlug, slugError := config.GetStringWithError(configuration.ORGANIZATION_SLUG)
	assert.Error(t, slugError)
	assert.Empty(t, actualOrgSlug)

	// ensure that if the error resolves, a valid value is returned
	actualOrgId, orgIdError = config.GetStringWithError(configuration.ORGANIZATION)
	assert.NoError(t, orgIdError)
	assert.Equal(t, orgId, actualOrgId)
}

func Test_initConfiguration_useDefaultOrgAsFallback(t *testing.T) {
	orgName := "someOrgName"
	defaultOrgId := "someDefaultOrgId"

	// setup mock
	ctrl := gomock.NewController(t)
	mockApiClient := mocks.NewMockApiClient(ctrl)

	// mock assertion
	mockApiClient.EXPECT().Init(gomock.Any(), gomock.Any()).AnyTimes()
	mockApiClient.EXPECT().GetOrgIdFromSlug(gomock.Any(), orgName).Return("", errors.New("Failed to fetch org id from slug")).AnyTimes()
	mockApiClient.EXPECT().GetDefaultOrgId(gomock.Any()).Return(defaultOrgId, nil).AnyTimes()
	mockApiClient.EXPECT().GetSlugFromOrgId(gomock.Any(), defaultOrgId).Return(orgName, nil).AnyTimes()

	config := configuration.NewInMemory()
	engine := workflow.NewWorkFlowEngine(config)
	apiClientFactory := func(url string, client *http.Client) api.ApiClient {
		return mockApiClient
	}
	initConfiguration(engine, config, &zlog.Logger, apiClientFactory)

	config.Set(configuration.ORGANIZATION, orgName)

	actualOrgId := config.GetString(configuration.ORGANIZATION)
	actualOrgSlug := config.GetString(configuration.ORGANIZATION_SLUG)
	assert.Equal(t, defaultOrgId, actualOrgId)
	assert.Equal(t, orgName, actualOrgSlug)
}

func Test_initConfiguration_uuidOrgId(t *testing.T) {
	orgId := "0d2bc57c-1df9-4115-996f-4f19aa12912b"

	// setup mock
	ctrl := gomock.NewController(t)
	mockApiClient := mocks.NewMockApiClient(ctrl)

	config := configuration.NewInMemory()
	engine := workflow.NewWorkFlowEngine(config)
	apiClientFactory := func(url string, client *http.Client) api.ApiClient {
		return mockApiClient
	}
	initConfiguration(engine, config, &zlog.Logger, apiClientFactory)
	config.Set(configuration.ORGANIZATION, orgId)

	actualOrgId := config.GetString(configuration.ORGANIZATION)
	assert.Equal(t, actualOrgId, orgId)
}

func Test_CreateAppEngineWithLogger(t *testing.T) {
	logger := &zlog.Logger

	engine := CreateAppEngineWithOptions(WithZeroLogger(logger))

	assert.NotNil(t, engine)
	assert.Equal(t, logger, engine.GetLogger())
}

func Test_CreateAppEngineWithConfigAndLoggerOptions(t *testing.T) {
	logger := &zlog.Logger
	config := configuration.NewInMemory()

	engine := CreateAppEngineWithOptions(WithZeroLogger(logger), WithConfiguration(config))

	assert.NotNil(t, engine)
	assert.Equal(t, logger, engine.GetLogger())
	assert.Equal(t, config, engine.GetConfiguration())
}

func Test_CreateAppEngineWithRuntimeInfo(t *testing.T) {
	ri := runtimeinfo.New(
		runtimeinfo.WithName("some-app"),
		runtimeinfo.WithVersion("some.version"))
	engine := CreateAppEngineWithOptions(WithRuntimeInfo(ri))

	assert.NotNil(t, engine)
	assert.Equal(t, "some-app", engine.GetRuntimeInfo().GetName())
	assert.Equal(t, "some.version", engine.GetRuntimeInfo().GetVersion())
}

func Test_initConfiguration_snykgov(t *testing.T) {
	endpoint := "https://snykgov.io"

	// setup mock
	ctrl := gomock.NewController(t)
	mockApiClient := mocks.NewMockApiClient(ctrl)

	config := configuration.NewInMemory()
	apiClientFactory := func(url string, client *http.Client) api.ApiClient {
		return mockApiClient
	}
	initConfiguration(workflow.NewWorkFlowEngine(config), config, &zlog.Logger, apiClientFactory)

	config.Set(configuration.API_URL, endpoint)

	actualOAuthFF := config.GetBool(configuration.FF_OAUTH_AUTH_FLOW_ENABLED)
	assert.True(t, actualOAuthFF)

	isFedramp := config.GetBool(configuration.IS_FEDRAMP)
	assert.True(t, isFedramp)
}

func Test_initConfiguration_NOT_snykgov(t *testing.T) {
	endpoint := "https://api.eu.snyk.io"

	// setup mock
	ctrl := gomock.NewController(t)
	mockApiClient := mocks.NewMockApiClient(ctrl)

	config := configuration.NewInMemory()
	apiClientFactory := func(url string, client *http.Client) api.ApiClient {
		return mockApiClient
	}
	initConfiguration(workflow.NewWorkFlowEngine(config), config, &zlog.Logger, apiClientFactory)

	config.Set(configuration.API_URL, endpoint)

	isFedramp := config.GetBool(configuration.IS_FEDRAMP)
	assert.False(t, isFedramp)
}

func Test_initConfiguration_PREVIEW_FEATURES_ENABLED(t *testing.T) {
	config := configuration.NewInMemory()
	engine := workflow.NewWorkFlowEngine(config)

	// setup mock
	ctrl := gomock.NewController(t)
	mockApiClient := mocks.NewMockApiClient(ctrl)

	apiClientFactory := func(url string, client *http.Client) api.ApiClient {
		return mockApiClient
	}
	initConfiguration(engine, config, &zlog.Logger, apiClientFactory)

	engine.SetRuntimeInfo(runtimeinfo.New(runtimeinfo.WithVersion("1.2.3-preview.456")))

	actual := config.GetBool(configuration.PREVIEW_FEATURES_ENABLED)
	assert.True(t, actual)

	engine.SetRuntimeInfo(runtimeinfo.New(runtimeinfo.WithVersion("1.2.3-dev.456")))
	actual = config.GetBool(configuration.PREVIEW_FEATURES_ENABLED)
	assert.True(t, actual)

	engine.SetRuntimeInfo(runtimeinfo.New(runtimeinfo.WithVersion("1.2.3-rc.456")))
	actual = config.GetBool(configuration.PREVIEW_FEATURES_ENABLED)
	assert.False(t, actual)

	engine.SetRuntimeInfo(runtimeinfo.New(runtimeinfo.WithVersion("1.2.3")))
	actual = config.GetBool(configuration.PREVIEW_FEATURES_ENABLED)
	assert.False(t, actual)

	config.Set(configuration.PREVIEW_FEATURES_ENABLED, true)
	actual = config.GetBool(configuration.PREVIEW_FEATURES_ENABLED)
	assert.True(t, actual)
}

func Test_initConfiguration_DEFAULT_TEMP_DIRECTORY(t *testing.T) {
	config := configuration.NewInMemory()
	engine := workflow.NewWorkFlowEngine(config)

	//	setup mock
	mockCachePath := "someuser/caches"
	config.Set(configuration.CACHE_PATH, mockCachePath)
	ctrl := gomock.NewController(t)
	mockApiClient := mocks.NewMockApiClient(ctrl)

	apiClientFactory := func(url string, client *http.Client) api.ApiClient {
		return mockApiClient
	}
	initConfiguration(engine, config, &zlog.Logger, apiClientFactory)

	t.Run("version is not set", func(t *testing.T) {
		engine.SetRuntimeInfo(runtimeinfo.New(runtimeinfo.WithVersion("")))
		expected := fmt.Sprint(mockCachePath, "/0.0.0", "/tmp/pid", os.Getpid())
		actual := config.GetString(configuration.TEMP_DIR_PATH)
		assert.Equal(t, expected, actual)
	})

	t.Run("Version is set", func(t *testing.T) {
		engine.SetRuntimeInfo(runtimeinfo.New(runtimeinfo.WithVersion("1.2.3-preview.456")))
		expected := fmt.Sprint(mockCachePath, "/1.2.3-preview.456", "/tmp/pid", os.Getpid())
		actual := config.GetString(configuration.TEMP_DIR_PATH)
		assert.Equal(t, expected, actual)
	})

	t.Run("Custom temp path is set in config", func(t *testing.T) {
		customTempPath := "/custom/tmp/path"
		config.Set(configuration.TEMP_DIR_PATH, customTempPath)
		engine.SetRuntimeInfo(runtimeinfo.New(runtimeinfo.WithVersion("1.2.3-preview.456")))
		expected := customTempPath
		actual := config.GetString(configuration.TEMP_DIR_PATH)
		assert.Equal(t, expected, actual)
	})
}

func Test_initConfiguration_allowedHostDefaults(t *testing.T) {
	config := configuration.NewInMemory()
	engine := workflow.NewWorkFlowEngine(config)

	ctrl := gomock.NewController(t)
	mockApiClient := mocks.NewMockApiClient(ctrl)
	apiClientFactory := func(url string, client *http.Client) api.ApiClient {
		return mockApiClient
	}

	initConfiguration(engine, config, &zlog.Logger, apiClientFactory)

	t.Run("deprecated regex default is still registered", func(t *testing.T) {
		actual := config.GetString(auth.CONFIG_KEY_ALLOWED_HOST_REGEXP)
		assert.Equal(t, constants.SNYK_DEFAULT_ALLOWED_HOST_REGEXP, actual)
	})

	t.Run("new allowed host domains default is registered", func(t *testing.T) {
		actual := config.GetStringSlice(auth.CONFIG_KEY_ALLOWED_HOSTS)
		assert.Equal(t, constants.SNYK_DEFAULT_ALLOWED_HOST_DOMAINS, actual)
	})
}

func createMockPAT(t *testing.T, payload string) string {
	t.Helper()

	encodedPayload := base64.RawURLEncoding.EncodeToString([]byte(payload))
	signature := "signature"
	return fmt.Sprintf("snyk_uat.12345678.%s.%s", encodedPayload, signature)
}

func TestDefaultInputDirectory(t *testing.T) {
	defaultFunction := defaultInputDirectory()
	assert.NotNil(t, defaultFunction)

	// Create a mock configuration for testing
	mockConfig := configuration.New()

	tests := []struct {
		name           string
		existingValue  interface{}
		expectedError  bool
		expectedResult interface{}
		description    string
	}{
		{
			name:           "nil input",
			existingValue:  nil,
			expectedError:  false,
			expectedResult: nil, // Will fall back to current working directory
			description:    "should handle nil input gracefully and return current working directory",
		},
		{
			name:           "empty string",
			existingValue:  "",
			expectedError:  false,
			expectedResult: nil, // Will fall back to current working directory
			description:    "should handle empty string and return current working directory",
		},
		{
			name:           "whitespace only string",
			existingValue:  "   \t\n  ",
			expectedError:  false,
			expectedResult: nil, // Will fall back to current working directory after trimming
			description:    "should handle whitespace-only string and return current working directory",
		},
		{
			name:           "valid absolute path",
			existingValue:  "/usr/local/bin",
			expectedError:  false,
			expectedResult: "/usr/local/bin",
			description:    "should return valid absolute path as-is",
		},
		{
			name:           "valid relative path",
			existingValue:  "./relative/path",
			expectedError:  false,
			expectedResult: "./relative/path",
			description:    "should return valid relative path as-is",
		},
		{
			name:           "path with leading/trailing whitespace",
			existingValue:  "  /path/with/whitespace  ",
			expectedError:  false,
			expectedResult: "  /path/with/whitespace  ",
			description:    "should preserve whitespace and return path exactly as provided",
		},
		{
			name:           "non-string type - integer",
			existingValue:  123,
			expectedError:  false,
			expectedResult: nil, // Will fall back to current working directory
			description:    "should handle non-string types gracefully and return current working directory",
		},
		{
			name:           "non-string type - boolean",
			existingValue:  true,
			expectedError:  false,
			expectedResult: nil, // Will fall back to current working directory
			description:    "should handle non-string types gracefully and return current working directory",
		},
		{
			name:           "non-string type - slice",
			existingValue:  []string{"path1", "path2"},
			expectedError:  false,
			expectedResult: []string{"path1", "path2"},
			description:    "should handle non-string types gracefully and return the slice as there are multiple paths possible",
		},
		{
			name:           "non-string type - slice with empty strings",
			existingValue:  []string{"path1", "", "path2"},
			expectedError:  false,
			expectedResult: []string{"path1", "path2"},
			description:    "should ignore empty strings in slices",
		},
		{
			name:           "non-string type - map",
			existingValue:  map[string]string{"key": "value"},
			expectedError:  false,
			expectedResult: nil, // Will fall back to current working directory
			description:    "should handle non-string types gracefully and return current working directory",
		},
		{
			name:           "current directory symbol",
			existingValue:  ".",
			expectedError:  false,
			expectedResult: ".",
			description:    "should return current directory symbol as-is",
		},
		{
			name:           "parent directory symbol",
			existingValue:  "..",
			expectedError:  false,
			expectedResult: "..",
			description:    "should return parent directory symbol as-is",
		},
		{
			name:           "home directory symbol",
			existingValue:  "~",
			expectedError:  false,
			expectedResult: "~",
			description:    "should return home directory symbol as-is",
		},
		{
			name:           "path with special characters",
			existingValue:  "/path/with/special-chars_123",
			expectedError:  false,
			expectedResult: "/path/with/special-chars_123",
			description:    "should handle paths with special characters",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := defaultFunction(mockConfig, tt.existingValue)

			// Check error expectations
			if tt.expectedError {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}

			// Check result expectations
			if tt.expectedResult != nil {
				// For specific expected results, check exact match
				assert.Equal(t, tt.expectedResult, result, tt.description)
			} else {
				// For fallback cases, just ensure we get a non-empty result
				assert.NotNil(t, result, tt.description)
				if str, ok := result.(string); ok {
					assert.NotEmpty(t, str, tt.description)
				} else {
					assert.Fail(t, "result is not a string", tt.description)
				}
			}
		})
	}

	// Additional test to verify the function actually returns a function
	t.Run("returns callable function", func(t *testing.T) {
		assert.IsType(t, defaultFunction, defaultFunction)
	})
}

func Test_defaultFuncOrganizationSlug_UsesClonedConfig(t *testing.T) {
	org1Id := "00000000-0000-0000-0000-000000000001"
	org1Slug := "org-slug-1"
	org2Id := "00000000-0000-0000-0000-000000000002"
	org2Slug := "org-slug-2"

	// setup mock
	ctrl := gomock.NewController(t)
	mockApiClient := mocks.NewMockApiClient(ctrl)

	// mock assertions
	mockApiClient.EXPECT().Init(gomock.Any(), gomock.Any()).AnyTimes()
	mockApiClient.EXPECT().GetSlugFromOrgId(gomock.Any(), org1Id).Return(org1Slug, nil).AnyTimes()
	mockApiClient.EXPECT().GetSlugFromOrgId(gomock.Any(), org2Id).Return(org2Slug, nil).AnyTimes()

	config := configuration.NewInMemory()
	engine := workflow.NewWorkFlowEngine(config)
	apiClientFactory := func(url string, client *http.Client) api.ApiClient {
		return mockApiClient
	}
	initConfiguration(engine, config, &zlog.Logger, apiClientFactory)

	// Set org in original config
	config.Set(configuration.ORGANIZATION, org1Id)
	actualOrgSlug := config.GetString(configuration.ORGANIZATION_SLUG)
	assert.Equal(t, org1Slug, actualOrgSlug, "original config should have org1 slug")

	// Clone the config
	clonedConfig := config.Clone()

	// Change org in cloned config
	clonedConfig.Set(configuration.ORGANIZATION, org2Id)

	// Verify cloned config has correct slug for org2 (not org1)
	clonedOrgSlug := clonedConfig.GetString(configuration.ORGANIZATION_SLUG)
	assert.Equal(t, org2Slug, clonedOrgSlug, "cloned config should have org2 slug, not org1 slug")

	// Verify original config still has org1
	originalOrgSlug := config.GetString(configuration.ORGANIZATION_SLUG)
	assert.Equal(t, org1Slug, originalOrgSlug, "original config should still have org1 slug")
}

func Test_defaultFuncOrganizationSlug_UsesClonedNetworkAccess(t *testing.T) {
	orgId := "00000000-0000-0000-0000-000000000001"
	orgSlug := "org-slug"

	globalAPIEndpoint := "https://api.snyk.io"
	cloneAPIEndpoint := "https://api.eu.snyk.io"

	// setup mock
	ctrl := gomock.NewController(t)
	mockApiClient := mocks.NewMockApiClient(ctrl)

	mockApiClient.EXPECT().Init(gomock.Any(), gomock.Any()).AnyTimes()
	mockApiClient.EXPECT().GetSlugFromOrgId(gomock.Any(), orgId).Return(orgSlug, nil).AnyTimes()

	config := configuration.NewInMemory()
	config.Set(configuration.API_URL, globalAPIEndpoint)
	engine := workflow.NewWorkFlowEngine(config)

	// Track API client creations with their URLs
	var apiCalls []string
	apiClientFactory := func(url string, client *http.Client) api.ApiClient {
		apiCalls = append(apiCalls, url)
		return mockApiClient
	}
	initConfiguration(engine, config, &zlog.Logger, apiClientFactory)

	// Use an immutable default value function for the org to avoid defaultFuncOrganization (which we are not testing here)
	config.AddDefaultValue(configuration.ORGANIZATION, configuration.ImmutableDefaultValueFunction(orgId))

	// Verify no API calls were made before the first fetch
	assert.Len(t, apiCalls, 0, "Not expectig any API calls before the first fetch")

	// Fetch slug from the global config and verify an API call was made on the first endpoint
	actualSlug1 := config.GetString(configuration.ORGANIZATION_SLUG)
	assert.Equal(t, orgSlug, actualSlug1)
	assert.Equal(t, []string{globalAPIEndpoint}, apiCalls, "First fetch should create 1 API client using global API URL")

	// Clone the config and change the API URL
	clonedConfig := config.Clone()
	clonedConfig.Set(configuration.API_URL, cloneAPIEndpoint)
	assert.Len(t, apiCalls, 1, "Cloning and changing API URL should not create API clients")

	// Fetch slug from the cloned config and verify an API call was made on the second endpoint
	actualSlug2 := clonedConfig.GetString(configuration.ORGANIZATION_SLUG)
	assert.Equal(t, orgSlug, actualSlug2)
	assert.Equal(t,
		[]string{globalAPIEndpoint, cloneAPIEndpoint},
		apiCalls,
		"Second fetch should create a second API client using the cloned config's API URL",
	)
}

func Test_defaultFuncOrganization_UsesClonedNetworkAccess(t *testing.T) {
	orgId := "00000000-0000-0000-0000-000000000001"
	token := "00000000-0000-4000-8000-000000000002"

	authHeaders := make(chan string, 1)
	// the engine's host must not be used for a clone with its own host
	engineServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer engineServer.Close()
	cloneServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeaders <- r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer cloneServer.Close()

	ctrl := gomock.NewController(t)
	mockApiClient := mocks.NewMockApiClient(ctrl)
	mockApiClient.EXPECT().Init(gomock.Any(), gomock.Any()).AnyTimes()
	mockApiClient.EXPECT().GetDefaultOrgId(gomock.Any()).Return(orgId, nil).AnyTimes()

	config := configuration.NewInMemory()
	config.Set(configuration.API_URL, engineServer.URL)
	engine := workflow.NewWorkFlowEngine(config)

	// Track API client creations with their URLs and send a request with the client handed over
	var apiCalls []string
	apiClientFactory := func(url string, client *http.Client) api.ApiClient {
		apiCalls = append(apiCalls, url)
		req, err := http.NewRequest(http.MethodGet, url, nil)
		require.NoError(t, err)
		resp, err := client.Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
		return mockApiClient
	}
	initConfiguration(engine, config, &zlog.Logger, apiClientFactory)

	clonedConfig := config.Clone()
	clonedConfig.Set(configuration.API_URL, cloneServer.URL)
	clonedConfig.Set(configuration.AUTHENTICATION_TOKEN, token)

	assert.Equal(t, orgId, clonedConfig.GetString(configuration.ORGANIZATION))
	assert.Equal(t, []string{cloneServer.URL}, apiCalls, "the organization lookup should use the cloned config's API URL")
	select {
	case authHeader := <-authHeaders:
		assert.Equal(t, "token "+token, authHeader, "the organization lookup should use the cloned config's token")
	case <-time.After(5 * time.Second):
		assert.Fail(t, "the cloned config's host was not called")
	}
}

func Test_defaultFuncOrganization_CloneWithoutAccessFailsInsteadOfUsingEngineCredentials(t *testing.T) {
	engineOrgId := "00000000-0000-0000-0000-000000000009"
	token := "00000000-0000-4000-8000-000000000001"
	// the engine's server accepts only the engine's token and answers with the engine's default org
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "token "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, `{"data":{"attributes":{"default_org_context":%q}}}`, engineOrgId)
	}))
	defer server.Close()
	unreachable := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	unreachableURL := unreachable.URL
	unreachable.Close()

	tests := map[string]func(c configuration.Configuration){
		"blank token":     func(c configuration.Configuration) { c.Set(configuration.AUTHENTICATION_TOKEN, "") },
		"unreachable URL": func(c configuration.Configuration) { c.Set(configuration.API_URL, unreachableURL) },
		"invalid URL":     func(c configuration.Configuration) { c.Set(configuration.API_URL, "://invalid") },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			config := configuration.NewInMemory()
			config.Set(configuration.API_URL, server.URL)
			config.Set(configuration.AUTHENTICATION_TOKEN, token)
			engine := workflow.NewWorkFlowEngine(config)
			logger := zlog.Logger
			initConfiguration(engine, config, &logger, nil)
			require.Equal(t, engineOrgId, config.GetString(configuration.ORGANIZATION))

			clonedConfig := config.Clone()
			mutate(clonedConfig)

			// observed behavior: the lookup fails with an error and yields an empty organization
			org, err := clonedConfig.GetWithError(configuration.ORGANIZATION)
			require.Error(t, err)
			assert.Empty(t, org)
			assert.Empty(t, clonedConfig.GetString(configuration.ORGANIZATION))
		})
	}
}

func Test_auth_oauth(t *testing.T) {
	mockCtl := gomock.NewController(t)
	config := configuration.NewWithOpts()
	config.SetStorage(configuration.NewJsonStorage(filepath.Join(t.TempDir(), "snyk.json")))
	engine := CreateAppEngineWithOptions(WithConfiguration(config))
	assert.NotNil(t, engine)

	logger := engine.GetLogger()
	analytics := analytics.New()

	t.Run("oauth token is set on global config", func(t *testing.T) {
		// Create separate configs for invocation and global
		globalConfig := engine.GetConfiguration()
		invocationConfig := globalConfig.Clone()

		// Expected OAuth token that will be set after authentication
		expectedOAuthToken := "test-oauth-token-12345"

		invocationConfig.Set(localworkflows.AuthTypeParameter, auth.AUTH_TYPE_OAUTH)

		// Create mocks
		mockInvocationContext := pkgMocks.NewMockInvocationContext(mockCtl)
		mockInvocationContext.EXPECT().GetConfiguration().Return(invocationConfig).AnyTimes()
		mockInvocationContext.EXPECT().GetEnhancedLogger().Return(logger).AnyTimes()
		mockInvocationContext.EXPECT().GetAnalytics().Return(analytics).AnyTimes()
		mockInvocationContext.EXPECT().Context().Return(t.Context()).AnyTimes()
		mockInvocationContext.EXPECT().GetEngine().Return(engine).AnyTimes()

		var loginConfig configuration.Configuration
		mockAuthenticator := pkgMocks.NewMockAuthenticator(mockCtl)
		mockAuthenticator.EXPECT().Authenticate().DoAndReturn(func() error {
			// Simulate successful OAuth authentication by setting the token
			loginConfig.Set(auth.CONFIG_KEY_OAUTH_TOKEN, expectedOAuthToken)
			return nil
		})
		newAuthenticator := func(c configuration.Configuration) auth.Authenticator {
			loginConfig = c
			return mockAuthenticator
		}

		// Execute the auth workflow
		err := localworkflows.AuthEntryPointDI(mockInvocationContext, logger, engine, newAuthenticator)
		assert.NoError(t, err)

		// Verify that the OAuth token was set on the global config
		actualToken := globalConfig.Get(auth.CONFIG_KEY_OAUTH_TOKEN)
		assert.Equal(t, expectedOAuthToken, actualToken, "OAuth token should be set on global config after successful authentication")

		// Verify that the authentication token is not set (should be cleared)
		assert.Empty(t, globalConfig.GetString(configuration.AUTHENTICATION_TOKEN), "Legacy authentication token should be cleared")
	})

	t.Run("oauth token change updates api url extraction", func(t *testing.T) {
		globalConfig := engine.GetConfiguration()
		globalConfig.Set(configuration.API_URL, "https://api.snyk.io")
		invocationConfig := globalConfig.Clone()

		firstAPIURL := "https://api.eu.snyk.io"
		firstOAuthToken := createOAuthTokenWithAudience(t, firstAPIURL)

		// Set auth type to OAuth
		invocationConfig.Set(localworkflows.AuthTypeParameter, auth.AUTH_TYPE_OAUTH)

		// Create mocks
		mockInvocationContext := pkgMocks.NewMockInvocationContext(mockCtl)
		mockInvocationContext.EXPECT().GetConfiguration().Return(invocationConfig).AnyTimes()
		mockInvocationContext.EXPECT().GetEnhancedLogger().Return(logger).AnyTimes()
		mockInvocationContext.EXPECT().GetAnalytics().Return(analytics).AnyTimes()
		mockInvocationContext.EXPECT().Context().Return(t.Context()).AnyTimes()

		// First authentication with US token
		var loginConfig configuration.Configuration
		mockAuthenticator := pkgMocks.NewMockAuthenticator(mockCtl)
		mockAuthenticator.EXPECT().Authenticate().DoAndReturn(func() error {
			loginConfig.Set(auth.CONFIG_KEY_OAUTH_TOKEN, firstOAuthToken)
			return nil
		})
		newAuthenticator := func(c configuration.Configuration) auth.Authenticator {
			loginConfig = c
			return mockAuthenticator
		}

		// Execute first auth workflow
		err := localworkflows.AuthEntryPointDI(mockInvocationContext, logger, engine, newAuthenticator)
		assert.NoError(t, err)

		// Verify first OAuth token was set
		actualToken := globalConfig.GetString(auth.CONFIG_KEY_OAUTH_TOKEN)
		assert.Equal(t, firstOAuthToken, actualToken)

		actualApiUrl := globalConfig.GetString(configuration.API_URL)
		assert.Equal(t, firstAPIURL, actualApiUrl, "First OAuth token should contain EU API URL")

		// Now simulate re-authentication with EU
		secondAPIURL := "https://api.us.snyk.io"
		secondOAuthToken := createOAuthTokenWithAudience(t, secondAPIURL)

		// Mock second authentication
		mockAuthenticator.EXPECT().Authenticate().DoAndReturn(func() error {
			loginConfig.Set(auth.CONFIG_KEY_OAUTH_TOKEN, secondOAuthToken)
			return nil
		})

		// Execute second workflow
		err = localworkflows.AuthEntryPointDI(mockInvocationContext, logger, engine, newAuthenticator)
		assert.NoError(t, err)

		// Verify second OAuth token was set
		actualToken = globalConfig.GetString(auth.CONFIG_KEY_OAUTH_TOKEN)
		assert.Equal(t, secondOAuthToken, actualToken)

		// Extract and verify second API URL from token
		actualApiUrl = globalConfig.GetString(configuration.API_URL)
		assert.Equal(t, secondAPIURL, actualApiUrl, "Second OAuth token should contain US API URL")
	})
}

// this tests compares the behavior of the config when it has caching enabled and when it doesn't
func Test_config_compareCachedAndUncachedConfig(t *testing.T) {
	tests := []struct {
		name   string
		config configuration.Configuration
	}{
		{
			name:   "Cached config",
			config: configuration.NewWithOpts(configuration.WithCachingEnabled(time.Hour * 1)),
		},
		{
			name:   "Uncached config",
			config: configuration.NewWithOpts(),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			engine := CreateAppEngineWithOptions(WithConfiguration(tt.config))
			assert.NotNil(t, engine)

			// Default API URL
			assert.Equal(t, constants.SNYK_DEFAULT_API_URL, tt.config.GetString(configuration.API_URL))

			// set API URL explicitly
			tt.config.Set(configuration.API_URL, "https://api.us.snyk.io")
			assert.Equal(t, "https://api.us.snyk.io", tt.config.GetString(configuration.API_URL))
			assert.Equal(t, "https://app.us.snyk.io", tt.config.GetString(configuration.WEB_APP_URL))

			// set PAT and derive API URL
			tt.config.Set(configuration.AUTHENTICATION_TOKEN, createMockPAT(t, `{"h":"api.au.snyk.io"}`))
			assert.Equal(t, "https://api.au.snyk.io", tt.config.GetString(configuration.API_URL))
			assert.Equal(t, "https://app.au.snyk.io", tt.config.GetString(configuration.WEB_APP_URL))
			tt.config.Unset(configuration.AUTHENTICATION_TOKEN)

			// set OAuth token and derive API URL
			tt.config.Set(auth.CONFIG_KEY_OAUTH_TOKEN, createOAuthTokenWithAudience(t, "https://api.snykgov.io"))
			assert.Equal(t, "https://api.snykgov.io", tt.config.GetString(configuration.API_URL))
			assert.Equal(t, "https://app.snykgov.io", tt.config.GetString(configuration.WEB_APP_URL))

			// set PAT and derive API URL
			tt.config.Set(configuration.AUTHENTICATION_TOKEN, createMockPAT(t, `{"h":"api.eu.snyk.io"}`))
			assert.Equal(t, "https://api.eu.snyk.io", tt.config.GetString(configuration.API_URL))
			assert.Equal(t, "https://app.eu.snyk.io", tt.config.GetString(configuration.WEB_APP_URL))

			// unset PAT and OAuth token
			tt.config.Unset(configuration.AUTHENTICATION_TOKEN)
			tt.config.Unset(auth.CONFIG_KEY_OAUTH_TOKEN)

			// exlicitly set API URL is restored
			assert.Equal(t, "https://api.us.snyk.io", tt.config.GetString(configuration.API_URL))
			assert.Equal(t, "https://app.us.snyk.io", tt.config.GetString(configuration.WEB_APP_URL))
		})
	}
}

func Test_defaultMaxNetworkRequestAttempts(t *testing.T) {
	tests := []struct {
		name           string
		existingValue  interface{}
		previewEnabled bool
		retriesEnabled *bool // nil = key absent
		expected       int
	}{
		{
			name:           "existing value=nil and preview, return 3",
			existingValue:  nil,
			previewEnabled: true,
			expected:       3,
		},
		{
			name:           "existing value=-1 and preview, return 3",
			existingValue:  -1,
			previewEnabled: true,
			expected:       3,
		},
		{
			name:           "existing value=10 and preview, return 10",
			existingValue:  10,
			previewEnabled: true,
			expected:       10,
		},
		{
			name:           "existing value=11 and not preview, return 11",
			existingValue:  11,
			previewEnabled: false,
			expected:       11,
		},
		{
			name:           "existing value=-1 and not preview, return 1",
			existingValue:  -1,
			previewEnabled: false,
			expected:       1,
		},
		{
			name:           "existing value=-1 string and not preview, return 1",
			existingValue:  "-1",
			previewEnabled: false,
			expected:       1,
		},
		{
			name:           "existing value=MaxInt64 and not preview, returns 1",
			existingValue:  math.MaxInt64,
			previewEnabled: false,
			expected:       1,
		},
		{
			name:           "nil, not preview, opt-in absent, return 1",
			existingValue:  nil,
			previewEnabled: false,
			retriesEnabled: nil,
			expected:       1,
		},
		{
			name:           "nil, not preview, opt-in true, return 3",
			existingValue:  nil,
			previewEnabled: false,
			retriesEnabled: pkg_utils.Ptr(true),
			expected:       3,
		},
		{
			name:           "nil, not preview, opt-in false, return 1",
			existingValue:  nil,
			previewEnabled: false,
			retriesEnabled: pkg_utils.Ptr(false),
			expected:       1,
		},
		{
			name:           "nil, preview, opt-in true, return 3",
			existingValue:  nil,
			previewEnabled: true,
			retriesEnabled: pkg_utils.Ptr(true),
			expected:       3,
		},
		{
			name:           "existing value=5, not preview, opt-in true, return 5",
			existingValue:  5,
			previewEnabled: false,
			retriesEnabled: pkg_utils.Ptr(true),
			expected:       5,
		},
		{
			name:           "existing value=5, preview, opt-in true, return 5",
			existingValue:  5,
			previewEnabled: true,
			retriesEnabled: pkg_utils.Ptr(true),
			expected:       5,
		},
		{
			name:           "existing value=1, not preview, opt-in true, return 1",
			existingValue:  1,
			previewEnabled: false,
			retriesEnabled: pkg_utils.Ptr(true),
			expected:       1,
		},
		{
			name:           "existing value=-1, not preview, opt-in true, return 3",
			existingValue:  -1,
			previewEnabled: false,
			retriesEnabled: pkg_utils.Ptr(true),
			expected:       3,
		},
		{
			name:           "existing value=0, not preview, opt-in true, return 3",
			existingValue:  0,
			previewEnabled: false,
			retriesEnabled: pkg_utils.Ptr(true),
			expected:       3,
		},
		{
			name:           "existing value=-1 string, not preview, opt-in true, return 3",
			existingValue:  "-1",
			previewEnabled: false,
			retriesEnabled: pkg_utils.Ptr(true),
			expected:       3,
		},
		{
			name:           "existing value=MaxInt64, not preview, opt-in true, return 3",
			existingValue:  math.MaxInt64,
			previewEnabled: false,
			retriesEnabled: pkg_utils.Ptr(true),
			expected:       3,
		},
		{
			name:           "existing value=\"3\" string, not preview, opt-in absent, return 3",
			existingValue:  "3",
			previewEnabled: false,
			retriesEnabled: nil,
			expected:       3,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := configuration.NewWithOpts()
			config.Set(configuration.PREVIEW_FEATURES_ENABLED, tt.previewEnabled)
			if tt.retriesEnabled != nil {
				config.Set(configuration.NETWORK_REQUEST_RETRIES_ENABLED, *tt.retriesEnabled)
			}
			defaultFunction := defaultMaxNetworkRequestAttempts()

			result, err := defaultFunction(config, tt.existingValue)

			assert.NoError(t, err)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func Test_defaultNetworkRequestRetryAllowedPaths(t *testing.T) {
	tests := []struct {
		name          string
		existingValue interface{}
		expected      interface{}
	}{
		{"nil yields framework default", nil, []string{"oauth2/token"}},
		{"csv string splits and merges with defaults", "a,b", []string{"oauth2/token", "a", "b"}},
		{"csv string trims whitespace and merges", "a, b", []string{"oauth2/token", "a", "b"}},
		{"empty string yields just framework default", "", []string{"oauth2/token"}},
		{"non-empty slice merges with default", []string{"x"}, []string{"oauth2/token", "x"}},
		{"empty slice yields framework default", []string{}, []string{"oauth2/token"}},
	}

	config := configuration.NewWithOpts()
	defaultFunction := defaultNetworkRequestRetryAllowedPaths()

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := defaultFunction(config, tt.existingValue)

			assert.NoError(t, err)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func Test_NetworkRetryOptIn_TransientFailureRecovers(t *testing.T) {
	tests := []struct {
		name       string
		enableFlag string
	}{
		{"via NETWORK_REQUEST_RETRIES_ENABLED", configuration.NETWORK_REQUEST_RETRIES_ENABLED},
		{"via PREVIEW_FEATURES_ENABLED alone", configuration.PREVIEW_FEATURES_ENABLED},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server, requestCount := newSequencedStatusServer(t, []int{http.StatusServiceUnavailable, http.StatusOK})

			config := configuration.NewWithOpts()
			config.Set(tt.enableFlag, true)
			config.Set(middleware.ConfigurationKeyRetryAfter, 1)

			engine := CreateAppEngineWithOptions(WithConfiguration(config))
			client := engine.GetNetworkAccess().GetUnauthorizedHttpClient()

			resp, err := client.Get(server.URL)
			require.NoError(t, err)
			defer resp.Body.Close()

			assert.Equal(t, http.StatusOK, resp.StatusCode)
			assert.GreaterOrEqual(t, atomic.LoadInt32(requestCount), int32(2))
		})
	}
}

func Test_NetworkRetryOptIn_NotOptedIn_SingleAttempt(t *testing.T) {
	server, requestCount := newSequencedStatusServer(t, []int{http.StatusServiceUnavailable, http.StatusOK})

	config := configuration.NewWithOpts()
	config.Set(middleware.ConfigurationKeyRetryAfter, 1)

	engine := CreateAppEngineWithOptions(WithConfiguration(config))
	client := engine.GetNetworkAccess().GetUnauthorizedHttpClient()

	resp, err := client.Get(server.URL)
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	assert.Equal(t, int32(1), atomic.LoadInt32(requestCount))
}

func Test_NetworkRetryOptIn_ExplicitAttemptCountWins(t *testing.T) {
	server, requestCount := newSequencedStatusServer(t, []int{http.StatusServiceUnavailable, http.StatusOK})

	config := configuration.NewWithOpts()
	config.Set(configuration.NETWORK_REQUEST_RETRIES_ENABLED, true)
	config.Set(middleware.ConfigurationKeyRequestAttempts, 1)
	config.Set(middleware.ConfigurationKeyRetryAfter, 1)

	engine := CreateAppEngineWithOptions(WithConfiguration(config))
	client := engine.GetNetworkAccess().GetUnauthorizedHttpClient()

	resp, err := client.Get(server.URL)
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	assert.Equal(t, int32(1), atomic.LoadInt32(requestCount))
}

func Test_NetworkRetryOptIn_NonRetryableResponseNotRetried(t *testing.T) {
	server, requestCount := newSequencedStatusServer(t, []int{http.StatusNotFound})

	config := configuration.NewWithOpts()
	config.Set(configuration.NETWORK_REQUEST_RETRIES_ENABLED, true)
	config.Set(middleware.ConfigurationKeyRetryAfter, 1)

	engine := CreateAppEngineWithOptions(WithConfiguration(config))
	client := engine.GetNetworkAccess().GetUnauthorizedHttpClient()

	resp, err := client.Get(server.URL)
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	assert.Equal(t, int32(1), atomic.LoadInt32(requestCount))
}

func Test_NetworkRetryOptIn_GivesUpAfterPolicyLimit(t *testing.T) {
	server, requestCount := newSequencedStatusServer(t, []int{http.StatusServiceUnavailable})

	config := configuration.NewWithOpts()
	config.Set(configuration.NETWORK_REQUEST_RETRIES_ENABLED, true)
	config.Set(middleware.ConfigurationKeyRetryAfter, 1)

	engine := CreateAppEngineWithOptions(WithConfiguration(config))
	client := engine.GetNetworkAccess().GetUnauthorizedHttpClient()

	resp, err := client.Get(server.URL)
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	assert.Equal(t, int32(3), atomic.LoadInt32(requestCount))
}

// Bare configuration.NewWithOpts() doesn't enable env var lookups at all.
func newCLIStyleConfig() configuration.Configuration {
	return configuration.NewWithOpts(
		configuration.WithSupportedEnvVars("NODE_EXTRA_CA_CERTS"),
		configuration.WithSupportedEnvVarPrefixes("snyk_", "internal_", "test_"),
		configuration.WithCachingEnabled(configuration.NoCacheExpiration),
	)
}

func Test_NetworkRetryOptIn_AllowedPathsFromEnvVar(t *testing.T) {
	tests := []struct {
		name   string
		envVar string
		path   string
	}{
		{"multi-entry list, first entry", "my-endpoint,other/endpoint", "/v1/my-endpoint"},
		{"multi-entry list, second entry", "my-endpoint,other/endpoint", "/v1/other/endpoint"},
		{"whitespace trimmed", "my-endpoint, other/endpoint", "/v1/other/endpoint"},
		{"single entry", "my-endpoint", "/v1/my-endpoint"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server, requestCount := newSequencedStatusServer(t, []int{http.StatusServiceUnavailable, http.StatusOK})

			config := newCLIStyleConfig()
			config.Set(configuration.NETWORK_REQUEST_RETRIES_ENABLED, true)
			config.Set(middleware.ConfigurationKeyRetryAfter, 1)
			t.Setenv("INTERNAL_NETWORK_REQUEST_RETRY_ALLOWED_PATHS", tt.envVar)

			engine := CreateAppEngineWithOptions(WithConfiguration(config))
			client := engine.GetNetworkAccess().GetUnauthorizedHttpClient()

			req, err := http.NewRequest(http.MethodPost, server.URL+tt.path, bytes.NewReader([]byte(`{}`)))
			require.NoError(t, err)

			resp, err := client.Do(req)
			require.NoError(t, err)
			defer resp.Body.Close()

			assert.Equal(t, http.StatusOK, resp.StatusCode)
			assert.GreaterOrEqual(t, atomic.LoadInt32(requestCount), int32(2))
		})
	}
}

func Test_NetworkRetryOptIn_NoPathsDeclared_UnsafeRequestNotRetried(t *testing.T) {
	for _, path := range []string{"/v1/test-dep-graph", "/v1/verify/token", "/v1/feature_flags/evaluation", "/v1/monitor/npm"} {
		t.Run(path, func(t *testing.T) {
			server, requestCount := newSequencedStatusServer(t, []int{http.StatusServiceUnavailable, http.StatusOK})

			config := newCLIStyleConfig()
			config.Set(configuration.NETWORK_REQUEST_RETRIES_ENABLED, true)
			config.Set(middleware.ConfigurationKeyRetryAfter, 1)

			engine := CreateAppEngineWithOptions(WithConfiguration(config))
			client := engine.GetNetworkAccess().GetUnauthorizedHttpClient()

			req, err := http.NewRequest(http.MethodPost, server.URL+path, bytes.NewReader([]byte(`{}`)))
			require.NoError(t, err)

			resp, err := client.Do(req)
			require.NoError(t, err)
			defer resp.Body.Close()

			assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
			assert.Equal(t, int32(1), atomic.LoadInt32(requestCount))
		})
	}
}

func Test_NetworkRetryOptIn_DeclaredPathRetried_NearMissNot(t *testing.T) {
	tests := []struct {
		name        string
		path        string
		wantStatus  int
		wantRetried bool
	}{
		{"declared endpoint is replayed", "/v1/my-endpoint", http.StatusOK, true},
		{"near-miss endpoint is not replayed", "/v1/my-endpoint-other", http.StatusServiceUnavailable, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server, requestCount := newSequencedStatusServer(t, []int{http.StatusServiceUnavailable, http.StatusOK})

			config := newCLIStyleConfig()
			config.Set(configuration.NETWORK_REQUEST_RETRIES_ENABLED, true)
			config.Set(configuration.NETWORK_REQUEST_RETRY_ALLOWED_PATHS, []string{"my-endpoint"})
			config.Set(middleware.ConfigurationKeyRetryAfter, 1)

			engine := CreateAppEngineWithOptions(WithConfiguration(config))
			client := engine.GetNetworkAccess().GetUnauthorizedHttpClient()

			req, err := http.NewRequest(http.MethodPost, server.URL+tt.path, bytes.NewReader([]byte(`{}`)))
			require.NoError(t, err)

			resp, err := client.Do(req)
			require.NoError(t, err)
			defer resp.Body.Close()

			assert.Equal(t, tt.wantStatus, resp.StatusCode)
			if tt.wantRetried {
				assert.GreaterOrEqual(t, atomic.LoadInt32(requestCount), int32(2))
			} else {
				assert.Equal(t, int32(1), atomic.LoadInt32(requestCount))
			}
		})
	}
}

func Test_NetworkRetryOptIn_AllowedPathsFromPersistedJSONConfig(t *testing.T) {
	tests := []struct {
		name        string
		configJSON  string
		path        string
		wantStatus  int
		wantRetried bool
	}{
		{
			"custom-retryable path is retried",
			fmt.Sprintf(`{%q: ["custom-retryable"]}`, configuration.NETWORK_REQUEST_RETRY_ALLOWED_PATHS),
			"/v1/custom-retryable",
			http.StatusOK,
			true,
		},
		{
			"empty path entry allows nothing",
			fmt.Sprintf(`{%q: [""]}`, configuration.NETWORK_REQUEST_RETRY_ALLOWED_PATHS),
			"/v1/monitor/npm",
			http.StatusServiceUnavailable,
			false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakehome := t.TempDir()
			t.Setenv("HOME", fakehome)
			t.Setenv("USERPROFILE", fakehome)

			configFile, err := configuration.CreateConfigurationFile("gaf-retry-test.json")
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(configFile, []byte(tt.configJSON), 0600))

			server, requestCount := newSequencedStatusServer(t, []int{http.StatusServiceUnavailable, http.StatusOK})

			config := configuration.NewWithOpts(
				configuration.WithFiles("gaf-retry-test"),
				configuration.WithSupportedEnvVarPrefixes("snyk_", "internal_"),
				configuration.WithCachingEnabled(configuration.NoCacheExpiration),
			)
			config.Set(configuration.NETWORK_REQUEST_RETRIES_ENABLED, true)
			config.Set(middleware.ConfigurationKeyRetryAfter, 1)

			engine := CreateAppEngineWithOptions(WithConfiguration(config))
			client := engine.GetNetworkAccess().GetUnauthorizedHttpClient()

			req, err := http.NewRequest(http.MethodPost, server.URL+tt.path, bytes.NewReader([]byte(`{}`)))
			require.NoError(t, err)

			resp, err := client.Do(req)
			require.NoError(t, err)
			defer resp.Body.Close()

			assert.Equal(t, tt.wantStatus, resp.StatusCode)
			if tt.wantRetried {
				assert.GreaterOrEqual(t, atomic.LoadInt32(requestCount), int32(2))
			} else {
				assert.Equal(t, int32(1), atomic.LoadInt32(requestCount))
			}
		})
	}
}

func Test_NetworkRetryOptIn_OAuth2TokenRetriedByDefault(t *testing.T) {
	server, requestCount := newSequencedStatusServer(t, []int{http.StatusServiceUnavailable, http.StatusOK})

	config := newCLIStyleConfig()
	config.Set(configuration.NETWORK_REQUEST_RETRIES_ENABLED, true)
	config.Set(middleware.ConfigurationKeyRetryAfter, 1)

	engine := CreateAppEngineWithOptions(WithConfiguration(config))
	client := engine.GetNetworkAccess().GetUnauthorizedHttpClient()

	req, err := http.NewRequest(http.MethodPost, server.URL+"/oauth2/token", bytes.NewReader([]byte(`{}`)))
	require.NoError(t, err)

	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.GreaterOrEqual(t, atomic.LoadInt32(requestCount), int32(2))
}

func Test_initConfiguration_RetryAllowedPaths(t *testing.T) {
	t.Run("framework contributes oauth2/token by default", func(t *testing.T) {
		config := newCLIStyleConfig()

		engine := CreateAppEngineWithOptions(WithConfiguration(config))
		assert.NotNil(t, engine)

		assert.Equal(t, []string{"oauth2/token"}, config.GetStringSlice(configuration.NETWORK_REQUEST_RETRY_ALLOWED_PATHS))
	})

	t.Run("comma-separated setting merges with framework defaults", func(t *testing.T) {
		config := newCLIStyleConfig()
		t.Setenv("INTERNAL_NETWORK_REQUEST_RETRY_ALLOWED_PATHS", "a, b")

		engine := CreateAppEngineWithOptions(WithConfiguration(config))
		assert.NotNil(t, engine)

		assert.Equal(t, []string{"oauth2/token", "a", "b"}, config.GetStringSlice(configuration.NETWORK_REQUEST_RETRY_ALLOWED_PATHS))
	})
}

func Test_initConfiguration_NetworkRetryOptIn_YieldsResilientAttempts(t *testing.T) {
	tests := []struct {
		name  string
		value interface{}
	}{
		{"bool value", true},
		{"string value", "true"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := configuration.NewWithOpts()
			config.Set(configuration.NETWORK_REQUEST_RETRIES_ENABLED, tt.value)

			engine := CreateAppEngineWithOptions(WithConfiguration(config))
			assert.NotNil(t, engine)

			assert.Equal(t, 3, config.GetInt(middleware.ConfigurationKeyRequestAttempts))
		})
	}
}

func Test_initConfiguration_NetworkRetryOptIn_DefaultUnchangedWhenAbsent(t *testing.T) {
	config := configuration.NewWithOpts()

	engine := CreateAppEngineWithOptions(WithConfiguration(config))
	assert.NotNil(t, engine)

	assert.Equal(t, 1, config.GetInt(middleware.ConfigurationKeyRequestAttempts))
}

func Test_initConfiguration_NetworkRetryOptIn_SurvivesConfigClone(t *testing.T) {
	config := configuration.NewWithOpts()
	config.Set(configuration.NETWORK_REQUEST_RETRIES_ENABLED, true)

	engine := CreateAppEngineWithOptions(WithConfiguration(config))
	assert.NotNil(t, engine)

	cloned := config.Clone()

	assert.Equal(t, 3, cloned.GetInt(middleware.ConfigurationKeyRequestAttempts))
}

func Test_TransportRetry_OptIn_ConnectionResetRecovers(t *testing.T) {
	tests := []struct {
		name       string
		enableFlag string
	}{
		{"via NETWORK_REQUEST_RETRIES_ENABLED", configuration.NETWORK_REQUEST_RETRIES_ENABLED},
		{"via PREVIEW_FEATURES_ENABLED alone", configuration.PREVIEW_FEATURES_ENABLED},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			baseURL, connCount, _ := newResettingServer(t, 1)

			config := configuration.NewWithOpts()
			config.Set(tt.enableFlag, true)
			config.Set(middleware.ConfigurationKeyRetryAfter, 1)

			engine := CreateAppEngineWithOptions(WithConfiguration(config))
			client := engine.GetNetworkAccess().GetUnauthorizedHttpClient()

			resp, err := client.Get(baseURL)
			require.NoError(t, err)
			defer resp.Body.Close()

			assert.Equal(t, http.StatusOK, resp.StatusCode)
			assert.GreaterOrEqual(t, atomic.LoadInt32(connCount), int32(2))
		})
	}
}

func Test_TransportRetry_OptIn_RetriedRequestSentInFull(t *testing.T) {
	expectedBody := []byte(`{"hello":"world"}`)
	baseURL, _, log := newResettingServer(t, 1)

	config := configuration.NewWithOpts()
	config.Set(configuration.NETWORK_REQUEST_RETRIES_ENABLED, true)
	config.Set(configuration.NETWORK_REQUEST_RETRY_ALLOWED_PATHS, []string{"my-endpoint"})
	config.Set(middleware.ConfigurationKeyRetryAfter, 1)

	engine := CreateAppEngineWithOptions(WithConfiguration(config))
	client := engine.GetNetworkAccess().GetUnauthorizedHttpClient()

	req, err := http.NewRequest(http.MethodPost, baseURL+"/v1/my-endpoint", bytes.NewReader(expectedBody))
	require.NoError(t, err)
	req.Header.Set("Idempotency-Key", "test-key")

	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	bodies := log.Bodies()
	require.NotEmpty(t, bodies)
	for i, body := range bodies {
		assert.Equal(t, expectedBody, body, "attempt %d", i+1)
	}
}

func Test_TransportRetry_OptIn_PostRetried(t *testing.T) {
	baseURL, connCount, _ := newResettingServer(t, 1)

	config := configuration.NewWithOpts()
	config.Set(configuration.NETWORK_REQUEST_RETRIES_ENABLED, true)
	config.Set(configuration.NETWORK_REQUEST_RETRY_ALLOWED_PATHS, []string{"my-endpoint"})
	config.Set(middleware.ConfigurationKeyRetryAfter, 1)

	engine := CreateAppEngineWithOptions(WithConfiguration(config))
	client := engine.GetNetworkAccess().GetUnauthorizedHttpClient()

	resp, err := client.Post(baseURL+"/v1/my-endpoint", "application/json", bytes.NewReader([]byte(`{"a":1}`))) //nolint:noctx // test-only request
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.GreaterOrEqual(t, atomic.LoadInt32(connCount), int32(2))
}

func Test_TransportRetry_OptIn_UndeclaredPathNotRetried(t *testing.T) {
	baseURL, connCount, _ := newResettingServer(t, 1)

	config := configuration.NewWithOpts()
	config.Set(configuration.NETWORK_REQUEST_RETRIES_ENABLED, true)
	config.Set(configuration.NETWORK_REQUEST_RETRY_ALLOWED_PATHS, []string{"my-endpoint"})
	config.Set(middleware.ConfigurationKeyRetryAfter, 1)

	engine := CreateAppEngineWithOptions(WithConfiguration(config))
	client := engine.GetNetworkAccess().GetUnauthorizedHttpClient()

	resp, err := client.Post(baseURL+"/v1/other/npm", "application/json", bytes.NewReader([]byte(`{"a":1}`))) //nolint:noctx // test-only request
	if err == nil {
		defer resp.Body.Close()
	}
	require.Error(t, err)
	assert.Equal(t, int32(1), atomic.LoadInt32(connCount))
}

func Test_TransportRetry_NotOptedIn_ConnectionResetFailsImmediately(t *testing.T) {
	baseURL, connCount, _ := newResettingServer(t, 1)

	config := configuration.NewWithOpts()
	config.Set(middleware.ConfigurationKeyRetryAfter, 1)

	engine := CreateAppEngineWithOptions(WithConfiguration(config))
	client := engine.GetNetworkAccess().GetUnauthorizedHttpClient()

	resp, err := client.Get(baseURL)
	if err == nil {
		defer resp.Body.Close()
	}
	require.Error(t, err)
	assert.Equal(t, int32(1), atomic.LoadInt32(connCount))
}

func Test_TransportRetry_ExplicitAttemptCountOnly_ConnectionResetNotRetried(t *testing.T) {
	baseURL, connCount, _ := newResettingServer(t, 2)

	config := configuration.NewWithOpts()
	config.Set(middleware.ConfigurationKeyRequestAttempts, 3)
	config.Set(middleware.ConfigurationKeyRetryAfter, 1)

	engine := CreateAppEngineWithOptions(WithConfiguration(config))
	client := engine.GetNetworkAccess().GetUnauthorizedHttpClient()

	resp, err := client.Get(baseURL)
	if err == nil {
		defer resp.Body.Close()
	}
	require.Error(t, err)
	assert.Equal(t, int32(1), atomic.LoadInt32(connCount))
}

func Test_TransportRetry_OptIn_NeverRecovers_GivesUpAfterPolicyLimit(t *testing.T) {
	baseURL, connCount, _ := newResettingServer(t, math.MaxInt32) // reset on every connection

	config := configuration.NewWithOpts()
	config.Set(configuration.NETWORK_REQUEST_RETRIES_ENABLED, true)
	config.Set(middleware.ConfigurationKeyRetryAfter, 1)

	engine := CreateAppEngineWithOptions(WithConfiguration(config))
	client := engine.GetNetworkAccess().GetUnauthorizedHttpClient()

	resp, err := client.Get(baseURL)
	if err == nil {
		defer resp.Body.Close()
	}
	require.Error(t, err)

	var retryAttemptErr *middleware.RetryAttemptError
	assert.False(t, errors.As(err, &retryAttemptErr), "exhaustion must surface the original transport error, not a RetryAttemptError")
	assert.Equal(t, int32(3), atomic.LoadInt32(connCount))
}

func Test_TransportRetry_OptIn_ExplicitSingleAttemptForcesOff(t *testing.T) {
	baseURL, connCount, _ := newResettingServer(t, 1)

	config := configuration.NewWithOpts()
	config.Set(configuration.NETWORK_REQUEST_RETRIES_ENABLED, true)
	config.Set(middleware.ConfigurationKeyRequestAttempts, 1)
	config.Set(middleware.ConfigurationKeyRetryAfter, 1)

	engine := CreateAppEngineWithOptions(WithConfiguration(config))
	client := engine.GetNetworkAccess().GetUnauthorizedHttpClient()

	resp, err := client.Get(baseURL)
	if err == nil {
		defer resp.Body.Close()
	}
	require.Error(t, err)
	assert.Equal(t, int32(1), atomic.LoadInt32(connCount))
}

func Test_WithPostInvokeHooks(t *testing.T) {
	hookCalled := false
	hook := func(ctx context.Context, eng workflow.Engine, output workflow.InvokeOutput) {
		hookCalled = true
	}

	engine := CreateAppEngineWithOptions(
		WithConfiguration(configuration.NewInMemory()),
		WithPostInvokeHooks(hook),
	)

	wfId := workflow.NewWorkflowIdentifier("hook-app-test")
	_, err := engine.Register(wfId, workflow.ConfigurationOptionsFromFlagset(pflag.NewFlagSet("", pflag.ContinueOnError)), func(invocation workflow.InvocationContext, input []workflow.Data) ([]workflow.Data, error) {
		return nil, nil
	})
	assert.NoError(t, err)

	err = engine.Init()
	assert.NoError(t, err)

	_, err = engine.Invoke(wfId)
	assert.NoError(t, err)
	assert.True(t, hookCalled, "hook registered via WithPostInvokeHooks should fire")
}

// flagGatewayRecorder stands in for the feature flag gateway. It reports every
// requested flag as enabled and records what it was asked to evaluate.
type flagGatewayRecorder struct {
	mutex sync.Mutex
	flags []string
}

func (r *flagGatewayRecorder) requestedFlags() []string {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	return slices.Clone(r.flags)
}

func newFlagGatewayServer(t *testing.T) (*httptest.Server, *flagGatewayRecorder) {
	t.Helper()

	recorder := &flagGatewayRecorder{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "feature_flags") {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		// The handler runs on its own goroutine, where t.FailNow - and with it
		// require - must not be called: it would abandon the handler without a
		// response and surface as an opaque client side error instead of this
		// assertion. Report and answer with a status the caller can act on.
		var request v20241015.FeatureFlagRequest
		if !assert.NoError(t, json.NewDecoder(r.Body).Decode(&request)) {
			http.Error(w, "malformed feature flag request", http.StatusInternalServerError)
			return
		}

		recorder.mutex.Lock()
		recorder.flags = append(recorder.flags, request.Data.Attributes.Flags...)
		recorder.mutex.Unlock()

		enabled := true
		evaluations := make([]v20241015.FeatureFlagAttributes, 0, len(request.Data.Attributes.Flags))
		for _, flag := range request.Data.Attributes.Flags {
			evaluations = append(evaluations, v20241015.FeatureFlagAttributes{Key: flag, Value: &enabled})
		}

		w.Header().Set("Content-Type", "application/vnd.api+json")
		err := json.NewEncoder(w).Encode(map[string]interface{}{
			"data": v20241015.FeatureFlagsDataItem{
				Attributes: v20241015.FeatureFlagAttributesList{Evaluations: evaluations},
			},
		})
		assert.NoError(t, err)
	}))
	t.Cleanup(server.Close)

	return server, recorder
}

// Test_CreateAppEngine_featureFlagOfDownstreamExtensionIsResolved guards an
// ordering property that is easy to break: the framework's own extension
// initializers all run before those of the consuming application, and some of
// them read a feature flag while initializing. A lookup that fixes the set of
// known flags at that moment would silently resolve every flag registered by a
// downstream extension to false.
func Test_CreateAppEngine_featureFlagOfDownstreamExtensionIsResolved(t *testing.T) {
	orgId := "0d2bc57c-1df9-4115-996f-4f19aa12912b"
	downstreamFlag := "downstream-extension-flag"
	downstreamConfigKey := "internal_downstream_extension_enabled"

	server, gateway := newFlagGatewayServer(t)

	config := configuration.NewInMemory()
	config.Set(configuration.API_URL, server.URL)
	config.Set(configuration.ORGANIZATION, orgId)

	engine := CreateAppEngineWithOptions(WithConfiguration(config))

	// mimics an extension of the consuming application, which is initialized
	// after every extension the framework brings along
	engine.AddExtensionInitializer(func(e workflow.Engine) error {
		config_utils.AddFeatureFlagsToConfig(e, map[string]string{downstreamConfigKey: downstreamFlag})
		return nil
	})

	require.NoError(t, engine.Init())

	assert.True(t, config.GetBool(downstreamConfigKey),
		"a feature flag registered by a downstream extension must be looked up")

	assert.Contains(t, gateway.requestedFlags(), downstreamFlag)
}

// Test_CreateAppEngine_locallySetFeatureFlagIsNotEvaluatedRemotely pins the
// contract a consumer relies on when it forces a feature on or off: a key that
// already holds a value never consults its default value function, so its flag
// must not be evaluated remotely. Batching makes that easy to lose, because an
// extension initializer reading its own flag drags every registered flag into
// one request while the engine starts up.
func Test_CreateAppEngine_locallySetFeatureFlagIsNotEvaluatedRemotely(t *testing.T) {
	orgId := "0d2bc57c-1df9-4115-996f-4f19aa12912b"

	server, gateway := newFlagGatewayServer(t)

	config := configuration.NewInMemory()
	config.Set(configuration.API_URL, server.URL)
	config.Set(configuration.ORGANIZATION, orgId)

	engine := CreateAppEngineWithOptions(WithConfiguration(config))

	// mimics an application forcing the feature off while it registers its
	// extensions, which is before the engine initializes them and therefore
	// before any of them reads a feature flag
	config.Set(pkg_utils.FF_GITIGNORE_RESPECT_TRACKED_FILES, false)

	require.NoError(t, engine.Init())
	// Engine start-up reads no feature flag, so a read has to come from the
	// application: this is what sends the batch.
	_ = config.GetBool("internal_snyk_contributors_enabled")

	// The sibling flag is registered next to the overridden one and is not set
	// locally, so it has to be in the batch. Requiring it keeps the assertion
	// below meaningful: without it, renaming either flag would leave a negative
	// assertion that passes because nothing matches it any more.
	requested := gateway.requestedFlags()
	require.Contains(t, requested, "clientFileFilterGitignore_MetaCharFix",
		"the batch must cover the registration group the overridden flag belongs to")
	assert.NotContains(t, requested, "clientFileFilterGitignore_TrackedFilesRollout",
		"the flag behind a locally set key must not be evaluated remotely")
	assert.False(t, config.GetBool(pkg_utils.FF_GITIGNORE_RESPECT_TRACKED_FILES),
		"the local value must win over the remote one")
}

func Test_defaultFuncOrganization_CachedClonesReResolveWithTheirOwnToken(t *testing.T) {
	orgA := "00000000-0000-0000-0000-00000000000a"
	orgB := "00000000-0000-0000-0000-00000000000b"
	tokenA := "00000000-0000-4000-8000-00000000000a"
	tokenB := "00000000-0000-4000-8000-00000000000b"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var orgId string
		switch r.Header.Get("Authorization") {
		case "token " + tokenA:
			orgId = orgA
		case "Bearer " + tokenB:
			orgId = orgB
		default:
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, `{"data":{"attributes":{"default_org_context":%q}}}`, orgId)
	}))
	defer server.Close()

	config := configuration.NewWithOpts(configuration.WithCachingEnabled(time.Hour))
	config.Set(configuration.API_URL, server.URL)
	config.Set(configuration.AUTHENTICATION_TOKEN, tokenA)
	engine := workflow.NewWorkFlowEngine(config)
	logger := zlog.Logger
	initConfiguration(engine, config, &logger, nil)
	require.Equal(t, orgA, config.GetString(configuration.ORGANIZATION))

	// the clone only changes the bearer token, which no other key depends on, so the parent's cached organization must not be reused
	clonedConfig := config.Clone()
	clonedConfig.Set(configuration.AUTHENTICATION_BEARER_TOKEN, tokenB)

	assert.Equal(t, orgB, clonedConfig.GetString(configuration.ORGANIZATION))
}

func Test_CreateAppEngine_config_apiUrlFollowsTheTokenOfTheActiveCredential(t *testing.T) {
	const machineRegion, userRegion = "https://api.eu.snyk.io", "https://api.au.snyk.io"
	key, err := machineenrollment.GenerateKey()
	require.NoError(t, err)
	scratch := configuration.NewWithOpts()
	require.NoError(t, machinecredential.Publish(scratch, machinecredential.Credential{ClientID: "client-1", Key: key}))
	machineCredential := scratch.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)

	tests := []struct {
		name   string
		values map[string]string
		want   string
	}{
		{
			name: "machine: the region of the machine token",
			values: map[string]string{
				machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: machineCredential,
				auth.CONFIG_KEY_MACHINE_TOKEN:                         createOAuthTokenWithAudience(t, machineRegion),
			},
			want: machineRegion,
		},
		{
			name: "machine credential and a user token: the region of the user token",
			values: map[string]string{
				machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: machineCredential,
				auth.CONFIG_KEY_MACHINE_TOKEN:                         createOAuthTokenWithAudience(t, machineRegion),
				auth.CONFIG_KEY_OAUTH_TOKEN:                           createOAuthTokenWithAudience(t, userRegion),
			},
			want: userRegion,
		},
		{
			name: "user: the region of the user token, not of a machine token left behind",
			values: map[string]string{
				auth.CONFIG_KEY_MACHINE_TOKEN: createOAuthTokenWithAudience(t, machineRegion),
				auth.CONFIG_KEY_OAUTH_TOKEN:   createOAuthTokenWithAudience(t, userRegion),
			},
			want: userRegion,
		},
		{
			name: "machine enrolled before the upgrade: the configured region, not the machine token under the OAuth key",
			values: map[string]string{
				configuration.API_URL: machineRegion,
				machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: machineCredential,
				auth.CONFIG_KEY_OAUTH_TOKEN:                           createOAuthTokenWithClaims(t, userRegion, map[string]any{"azp": "client-1"}),
			},
			want: machineRegion,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := configuration.NewWithOpts()
			CreateAppEngineWithOptions(WithConfiguration(config))
			config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, true)
			for key, value := range tt.values {
				config.Set(key, value)
			}

			assert.Equal(t, tt.want, config.GetString(configuration.API_URL))
		})
	}
}

func Test_CreateAppEngine_config_apiUrlFollowsTheTokenOfTheActiveCredentialWithCachingOn(t *testing.T) {
	const machineRegion, otherMachineRegion, userRegion = "https://api.eu.snyk.io", "https://api.us.snyk.io", "https://api.au.snyk.io"
	key, err := machineenrollment.GenerateKey()
	require.NoError(t, err)
	scratch := configuration.NewWithOpts()
	require.NoError(t, machinecredential.Publish(scratch, machinecredential.Credential{ClientID: "client-1", Key: key}))
	machineCredential := scratch.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)

	newConfig := func(t *testing.T) configuration.Configuration {
		t.Helper()
		config := configuration.NewWithOpts(configuration.WithCachingEnabled(time.Hour))
		CreateAppEngineWithOptions(WithConfiguration(config))
		config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, true)
		return config
	}

	t.Run("the machine token changes", func(t *testing.T) {
		config := newConfig(t)
		config.Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, machineCredential)
		config.Set(auth.CONFIG_KEY_MACHINE_TOKEN, createOAuthTokenWithAudience(t, machineRegion))
		require.Equal(t, machineRegion, config.GetString(configuration.API_URL))

		config.Set(auth.CONFIG_KEY_MACHINE_TOKEN, createOAuthTokenWithAudience(t, otherMachineRegion))

		assert.Equal(t, otherMachineRegion, config.GetString(configuration.API_URL))
	})

	t.Run("the user enrolls the machine", func(t *testing.T) {
		config := newConfig(t)
		config.Set(auth.CONFIG_KEY_OAUTH_TOKEN, createOAuthTokenWithAudience(t, userRegion))
		config.Set(auth.CONFIG_KEY_MACHINE_TOKEN, createOAuthTokenWithAudience(t, machineRegion))
		require.Equal(t, userRegion, config.GetString(configuration.API_URL))

		config.Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, machineCredential)
		config.Unset(auth.CONFIG_KEY_OAUTH_TOKEN)

		assert.Equal(t, machineRegion, config.GetString(configuration.API_URL))
	})
}
