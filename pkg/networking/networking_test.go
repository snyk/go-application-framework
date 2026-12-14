package networking

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/snyk/error-catalog-golang-public/cli"
	"github.com/snyk/error-catalog-golang-public/snyk"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"
	"github.com/snyk/go-application-framework/pkg/configtest"
	"github.com/snyk/go-httpauth/pkg/httpauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/snyk/go-application-framework/internal/constants"
	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/networking/certs"
	networktypes "github.com/snyk/go-application-framework/pkg/networking/network_types"
)

func getConfig() configuration.Configuration {
	config := configuration.NewWithOpts(configuration.WithSupportedEnvVarPrefixes("snyk_"))
	config.Set(configuration.API_URL, constants.SNYK_DEFAULT_API_URL)
	config.Set(auth.CONFIG_KEY_OAUTH_TOKEN, "")
	config.Set(configuration.AUTHENTICATION_TOKEN, "")
	config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, true)
	if err := auth.RegisterActiveCredential(config); err != nil {
		panic(err)
	}
	return config
}

func Test_BearerTokenScoper_ThroughNetworkClient_RefreshesExpiredTokenThroughConfiguredCA(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.NoError(t, r.ParseForm())
		w.Header().Set("Content-Type", "application/json")

		switch r.PostForm.Get("grant_type") {
		case "refresh_token":
			assert.Equal(t, "stored-refresh-token", r.PostForm.Get("refresh_token"))
			_, err := w.Write([]byte(`{"access_token":"refreshed-access-token","token_type":"Bearer","refresh_token":"stored-refresh-token","expires_in":3600}`))
			assert.NoError(t, err)
		case "urn:ietf:params:oauth:grant-type:token-exchange":
			assert.Equal(t, "refreshed-access-token", r.PostForm.Get("subject_token"))
			_, err := w.Write([]byte(`{"access_token":"scoped-token","token_type":"bearer","expires_in":2874}`))
			assert.NoError(t, err)
		default:
			assert.Fail(t, "unexpected grant type", r.PostForm.Get("grant_type"))
		}
	}))
	t.Cleanup(server.Close)

	caPath := filepath.Join(t.TempDir(), "server-ca.pem")
	require.NoError(t, os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600))

	config := getConfig()
	config.Set(configuration.API_URL, server.URL)
	config.Set(auth.CONFIG_KEY_OAUTH_TOKEN, `{"access_token":"expired-access-token","token_type":"Bearer","refresh_token":"stored-refresh-token","expiry":"2001-01-01T00:00:00Z"}`)
	config.Set(configuration.AUTHENTICATION_ADDITIONAL_URLS, []string{server.URL})
	net := NewNetworkAccess(config)
	require.NoError(t, net.AddRootCAs(caPath))

	scoper := auth.NewBearerTokenScoper(config, net)
	type result struct {
		token string
		err   error
	}
	done := make(chan result, 1)
	go func() {
		token, err := scoper.GetToken(context.Background(), []string{"org.read"}, time.Hour)
		done <- result{token, err}
	}()

	select {
	case res := <-done:
		require.NoError(t, res.err)
		assert.Equal(t, "scoped-token", res.token)
	case <-time.After(5 * time.Second):
		t.Fatal("GetToken did not return; the token refresh is likely deadlocked")
	}
}

func Test_BearerTokenScoper_ThroughNetworkClient_RefreshFailureReturnsUnauthorised(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.NoError(t, r.ParseForm())
		assert.Equal(t, "refresh_token", r.PostForm.Get("grant_type"))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, err := w.Write([]byte(`{"error":"invalid_grant"}`))
		assert.NoError(t, err)
	}))
	t.Cleanup(server.Close)

	config := getConfig()
	config.Set(configuration.API_URL, server.URL)
	config.Set(auth.CONFIG_KEY_OAUTH_TOKEN, `{"access_token":"expired-access-token","token_type":"Bearer","refresh_token":"stored-refresh-token","expiry":"2001-01-01T00:00:00Z"}`)
	config.Set(configuration.AUTHENTICATION_ADDITIONAL_URLS, []string{server.URL})
	net := NewNetworkAccess(config)
	net.AddErrorHandler(func(err error, _ context.Context) error { return err })

	scoper := auth.NewBearerTokenScoper(config, net)
	type result struct {
		token string
		err   error
	}
	done := make(chan result, 1)
	go func() {
		token, err := scoper.GetToken(context.Background(), []string{"org.read"}, time.Hour)
		done <- result{token, err}
	}()

	select {
	case res := <-done:
		require.Empty(t, res.token)
		var catalogErr snyk_errors.Error
		require.ErrorAs(t, res.err, &catalogErr)
		assert.Equal(t, snyk.NewUnauthorisedError("").ErrorCode, catalogErr.ErrorCode)

		var responseErr snyk_errors.Error
		t.Logf("errors.As snyk_errors.Error in cause: %v", errors.As(catalogErr.Cause, &responseErr))
		var retrieveErr *oauth2.RetrieveError
		t.Logf("errors.As *oauth2.RetrieveError in cause: %v", errors.As(catalogErr.Cause, &retrieveErr))
		t.Logf("cause: %#v", catalogErr.Cause)
		t.Logf("error: %v", res.err)
	case <-time.After(5 * time.Second):
		t.Fatal("GetToken did not return; the token refresh is likely deadlocked")
	}
}

func Test_BearerTokenScoper_ThroughNetworkClient_WrapsMiddlewareCatalogErrorWithCause(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, err := w.Write([]byte(`{"error":"invalid_client"}`))
		assert.NoError(t, err)
	}))
	t.Cleanup(server.Close)

	config := getConfig()
	config.Set(configuration.API_URL, server.URL)
	config.Set(auth.CONFIG_KEY_OAUTH_TOKEN, `{"access_token":"subject-token","token_type":"Bearer"}`)
	config.Set(configuration.AUTHENTICATION_ADDITIONAL_URLS, []string{server.URL})
	net := NewNetworkAccess(config)
	net.AddErrorHandler(func(err error, _ context.Context) error { return err })

	scoper := auth.NewBearerTokenScoper(config, net)
	token, err := scoper.GetToken(context.Background(), []string{"org.read"}, time.Hour)

	require.Empty(t, token)
	var catalogErr snyk_errors.Error
	require.ErrorAs(t, err, &catalogErr)
	assert.Equal(t, cli.NewTokenScoperError("").ErrorCode, catalogErr.ErrorCode)
	var causeErr snyk_errors.Error
	require.ErrorAs(t, catalogErr.Cause, &causeErr)
	assert.Equal(t, snyk.NewUnauthorisedError("").ErrorCode, causeErr.ErrorCode)
}

func Test_HttpClient_CallingApiUrl_Unauthorized(t *testing.T) {
	config := getConfig()
	net := NewNetworkAccess(config)
	client := net.GetUnauthorizedHttpClient()
	token := "1265457"
	userAgent := "James Bond"
	config.Set(configuration.AUTHENTICATION_TOKEN, token)
	net.AddHeaderField("User-Agent", userAgent)
	expectedHeader := http.Header{
		"User-Agent": {userAgent},
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for key, expectedValue := range expectedHeader {
			assert.Equal(t, expectedValue, r.Header[key])
		}
	})
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	config.Set(configuration.API_URL, server.URL)
	rsp, err := client.Get(server.URL)
	require.NoError(t, err)
	require.NotNil(t, rsp)
	defer rsp.Body.Close()
}

func Test_HttpClient_CallingApiUrl_UsesAuthHeaders(t *testing.T) {
	config := getConfig()
	net := NewNetworkAccess(config)
	client := net.GetHttpClient()
	token := "1265457"
	userAgent := "James Bond"
	config.Set(configuration.AUTHENTICATION_TOKEN, token)
	net.AddHeaderField("User-Agent", userAgent)
	expectedHeader := http.Header{
		"User-Agent":    {userAgent},
		"Authorization": {"token " + token},
		"Session-Token": {"token " + token},
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for key, expectedValue := range expectedHeader {
			assert.Equal(t, expectedValue, r.Header[key])
		}
	})
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	config.Set(configuration.API_URL, server.URL)
	rsp, err := client.Get(server.URL)
	require.NoError(t, err)
	require.NotNil(t, rsp)
	defer rsp.Body.Close()
}

func Test_HttpClient_CallingApiUrl_UsesAuthHeaders_OAuth(t *testing.T) {
	config := getConfig()
	accessToken := "access me"
	integrationName := "my-integration"
	integrationVersion := "1.0.0"

	expectedToken := &oauth2.Token{
		AccessToken:  accessToken,
		TokenType:    "b",
		RefreshToken: "c",
		Expiry:       time.Now().Add(time.Minute * 20),
	}

	expectedTokenString, err := json.Marshal(expectedToken)
	assert.NoError(t, err)

	expectedHeaders := map[string]string{
		// deepcode ignore HardcodedPassword/test: <please specify a reason of ignoring this>
		"Authorization": "Bearer " + accessToken,
		"Session-Token": "Bearer " + accessToken,
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for key, expectedValue := range expectedHeaders {
			assert.Equal(t, expectedValue, r.Header.Get(key)) // Use Get for case-insensitive comparison
		}
	})
	config.Set(auth.CONFIG_KEY_OAUTH_TOKEN, string(expectedTokenString))
	config.Set(configuration.INTEGRATION_NAME, integrationName)
	config.Set(configuration.INTEGRATION_VERSION, integrationVersion)
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	config.Set(configuration.API_URL, server.URL)
	net := NewNetworkAccess(config)
	client := net.GetHttpClient()

	rsp, err := client.Get(server.URL)
	require.NoError(t, err)
	require.NotNil(t, rsp)
	defer rsp.Body.Close()
}

func Test_HttpClient_CallingNonApiUrl(t *testing.T) {
	config := getConfig()
	net := NewNetworkAccess(config)
	client := net.GetHttpClient()
	token := "1265457"
	config.Set(configuration.AUTHENTICATION_TOKEN, token)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers := make(map[string]string)
		for key := range r.Header {
			headers[key] = r.Header.Get(key)
		}
		headersJson, err := json.Marshal(headers)
		assert.NoError(t, err)
		_, err = w.Write(headersJson)
		assert.NoError(t, err)
	})
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	config.Set(configuration.API_URL, "https://www.example.com/not/the/server/URL")
	rsp, err := client.Get(server.URL)
	require.NoError(t, err)
	require.NotNil(t, rsp)
	defer rsp.Body.Close()
	capturedHeaders := make(map[string]string)
	rspBody, err := io.ReadAll(rsp.Body)
	assert.NoError(t, err)
	assert.NoError(t, json.Unmarshal(rspBody, &capturedHeaders))

	t.Run("No auth headers", func(t *testing.T) { assert.NotContains(t, capturedHeaders, "Authorization") })
	t.Run("No User-Agent", func(t *testing.T) {
		ua := capturedHeaders["User-Agent"]
		assert.NotEmpty(t, ua)
		assert.NotContains(t, ua, "snyk")
		assert.Contains(t, ua, "Go-http-client") // By default, this is the User-Agent in go HTTP client
	})
}

func Test_RoundTripper_SecureHTTPS(t *testing.T) {
	config := getConfig()
	net, ok := NewNetworkAccess(config).(*networkImpl)
	assert.True(t, ok)
	transport := net.configureRoundTripper(http.DefaultTransport.(*http.Transport)) //nolint:errcheck //in this test, the type is clear
	assert.False(t, transport.TLSClientConfig.InsecureSkipVerify)
}

func Test_RoundTripper_InsecureHTTPS(t *testing.T) {
	config := getConfig()
	net, ok := NewNetworkAccess(config).(*networkImpl)
	assert.True(t, ok)

	config.Set(configuration.INSECURE_HTTPS, true)
	transport := net.configureRoundTripper(http.DefaultTransport.(*http.Transport)) //nolint:errcheck //in this test, the type is clear
	assert.True(t, transport.TLSClientConfig.InsecureSkipVerify)
}

func Test_RoundTripper_ProxyAuth(t *testing.T) {
	config := getConfig()
	net, ok := NewNetworkAccess(config).(*networkImpl)
	assert.True(t, ok)

	// case: enable AnyAuth
	config.Set(configuration.PROXY_AUTHENTICATION_MECHANISM, httpauth.StringFromAuthenticationMechanism(httpauth.AnyAuth))

	// invoke method under test
	transport := net.configureRoundTripper(http.DefaultTransport.(*http.Transport)) //nolint:errcheck //in this test, the type is clear

	assert.NotNil(t, transport.DialContext)
	assert.Nil(t, transport.Proxy)

	// case: disable Auth
	config.Set(configuration.PROXY_AUTHENTICATION_MECHANISM, httpauth.StringFromAuthenticationMechanism(httpauth.NoAuth))

	// invoke method under test
	transport = net.configureRoundTripper(http.DefaultTransport.(*http.Transport)) //nolint:errcheck //in this test, the type is clear

	// with Auth disabled, no proxyAuthenticator should be available
	assert.Nil(t, transport.DialContext)
	assert.NotNil(t, transport.Proxy)
}

func Test_GetHTTPClient(t *testing.T) {
	config := getConfig()
	net := NewNetworkAccess(config)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	client := net.GetHttpClient()
	response, err := client.Get(server.URL)
	require.NoError(t, err)
	defer response.Body.Close()
	assert.Equal(t, http.StatusOK, response.StatusCode)
}

func Test_GetHTTPClient_EmptyCAs(t *testing.T) {
	config := getConfig()
	config.Set(configuration.DEBUG, true)

	certPem, _keyPem, err := certs.MakeSelfSignedCert("mycert", []string{"localhost"}, log.Default())
	assert.NoError(t, err)
	certFile, err := os.CreateTemp("", "")
	assert.NoError(t, err)
	_, err = certFile.Write(certPem)
	assert.NoError(t, err)

	keyFile, err := os.CreateTemp("", "")
	assert.NoError(t, err)
	_, err = keyFile.Write(_keyPem)
	assert.NoError(t, err)

	http.HandleFunc("/", func(w http.ResponseWriter, req *http.Request) {
		_, err = io.WriteString(w, "Hello, TLS!\n")
		assert.NoError(t, err)
		fmt.Println("hello")
	})

	listenerReady := make(chan struct{})
	serverStopped := make(chan error)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	assert.NoError(t, err)
	t.Cleanup(func() {
		listener.Close()

		// Now wait for server goroutine to exit
		serveErr, ok := <-serverStopped
		if !ok {
			t.Log("server stopped channel closed before server stopped")
			return
		}
		t.Log("server stopped", serveErr)
	})

	serverURL := fmt.Sprintf("https://localhost:%d/", listener.Addr().(*net.TCPAddr).Port) //nolint:errcheck //in this test, the type is clear
	listen := func() {
		defer close(serverStopped)  // Signal that server has stopped even if we don't write to the channel
		listenerReady <- struct{}{} // Signal that listener is ready (using empty struct)
		//nolint:gosec // client timeouts not a concern in tests
		serveErr := http.ServeTLS(listener, nil, certFile.Name(), keyFile.Name())
		serverStopped <- serveErr
	}
	go listen()

	<-listenerReady // Block until listener is ready

	// test that we can't connect without adding the ca certificates
	networkAccess := NewNetworkAccess(config)
	client := networkAccess.GetHttpClient()
	_, err = client.Get(serverURL)
	assert.NotNil(t, err)

	// invoke method under test
	config.Set(configuration.ADD_TRUSTED_CA_FILE, certFile.Name())
	networkAccess = NewNetworkAccess(config)

	// test connectability after adding ca certificates
	client = networkAccess.GetHttpClient()
	_, err = client.Get(serverURL)
	assert.Nil(t, err)
}

func Test_AddHeaders_AddsDefaultAndAuthHeaders(t *testing.T) {
	expectedHeader := http.Header{
		"Secret-Header": {"secret-value"},
		"Authorization": {"Bearer MyToken"},
		"Session-Token": {"Bearer MyToken"},
		"Request-Id":    {"my-request"},
	}

	replaceableHeader := "I was here first"

	config := getConfig()
	config.Set(configuration.AUTHENTICATION_BEARER_TOKEN, "MyToken")
	net := NewNetworkAccess(config)
	net.AddHeaderField("secret-header", "secret-value")
	net.AddDynamicHeaderField("request-id", func(values []string) []string {
		assert.Equal(t, []string{replaceableHeader}, values)
		return []string{"my-request"}
	})

	request, err := http.NewRequest(http.MethodGet, "https://api.snyk.io", nil)
	request.Header.Add("request-id", replaceableHeader)
	assert.NoError(t, err)
	err = net.AddHeaders(request)
	assert.NoError(t, err)

	assert.Equal(t, expectedHeader, request.Header)
}

func Test_AddUserAgent_AddsUserAgentHeaderToSnykApiRequests(t *testing.T) {
	app := "snyk-ls"
	appVersion := "20230508.144458"
	osName := "DARWIN"
	arch := "ARM64"
	integrationName := "VS_CODE"
	integrationVersion := "1.20.1"
	integrationEnvironment := "language-server"
	integrationEnvironmentVersion := "1.2.3.4"
	expectedHeader := fmt.Sprint(
		app, "/", appVersion,
		" (", osName, ";", arch, ") ",
		integrationName, "/", integrationVersion,
		" (", integrationEnvironment, "/", integrationEnvironmentVersion, ")",
	)

	config := getConfig()
	net := NewNetworkAccess(config)
	request, err := http.NewRequest(http.MethodGet, "https://api.snyk.io", nil)
	assert.Nil(t, err)
	userAgentInfo := UserAgentInfo{
		App:                           app,
		AppVersion:                    appVersion,
		Integration:                   integrationName,
		IntegrationVersion:            integrationVersion,
		IntegrationEnvironment:        integrationEnvironment,
		IntegrationEnvironmentVersion: integrationEnvironmentVersion,
		OS:                            osName,
		Arch:                          arch,
	}
	net.AddHeaderField("User-Agent", userAgentInfo.String())
	err = net.AddHeaders(request)
	assert.Nil(t, err)
	assert.Equal(t, expectedHeader, request.Header.Get("User-Agent"))
}

func Test_AddUserAgent_MissingIntegrationEnvironment_FormattedCorrectly(t *testing.T) {
	app := "snyk-ls"
	appVersion := "20230508.144458"
	osName := "DARWIN"
	arch := "ARM64"
	integrationName := "VS_CODE"
	integrationVersion := "1.20.1"
	expectedHeader := fmt.Sprint(
		app, "/", appVersion,
		" (", osName, ";", arch, ") ",
		integrationName, "/", integrationVersion,
	)

	config := getConfig()
	net := NewNetworkAccess(config)
	request, err := http.NewRequest(http.MethodGet, "https://api.snyk.io", nil)
	assert.Nil(t, err)

	userAgentInfo := UserAgentInfo{
		App:                app,
		AppVersion:         appVersion,
		Integration:        integrationName,
		IntegrationVersion: integrationVersion,
		OS:                 osName,
		Arch:               arch,
	}
	net.AddHeaderField("User-Agent", userAgentInfo.String())
	err = net.AddHeaders(request)
	assert.Nil(t, err)
	assert.Equal(t, expectedHeader, request.Header.Get("User-Agent"))
}

func Test_AddUserAgent_NoIntegrationInfo_FormattedCorrectly(t *testing.T) {
	app := "snyk-ls"
	appVersion := "20230508.144458"
	osName := "DARWIN"
	arch := "ARM64"
	expectedHeader := fmt.Sprint(
		app, "/", appVersion,
		" (", osName, ";", arch, ")",
	)

	config := getConfig()
	net := NewNetworkAccess(config)
	request, err := http.NewRequest(http.MethodGet, "https://api.snyk.io", nil)
	assert.Nil(t, err)
	t.Run("Without integration environment", func(t *testing.T) {
		userAgentInfo := UserAgentInfo{
			App:        app,
			AppVersion: appVersion,
			OS:         osName,
			Arch:       arch,
		}
		net.AddHeaderField("User-Agent", userAgentInfo.String())
		err = net.AddHeaders(request)
		assert.Nil(t, err)
		assert.Equal(t, expectedHeader, request.Header.Get("User-Agent"))
	})

	t.Run("With integration environment", func(t *testing.T) {
		userAgentInfo := UserAgentInfo{
			App:                           app,
			AppVersion:                    appVersion,
			OS:                            osName,
			Arch:                          arch,
			IntegrationEnvironment:        "Doesn't matter",
			IntegrationEnvironmentVersion: "Shouldn't show",
		}
		net.AddHeaderField("User-Agent", userAgentInfo.String())
		err = net.AddHeaders(request)
		assert.Nil(t, err)
		assert.Equal(t, expectedHeader, request.Header.Get("User-Agent"))
	})
}

func Test_UserAgentInfo_WithOSManuallySet(t *testing.T) {
	expectedOs := "myOs"
	ua := UserAgent(UaWithOS(expectedOs))
	assert.Equal(t, expectedOs, ua.OS)
}

func Test_UserAgentInfo_Complete(t *testing.T) {
	expectedOs := "myOs"
	expectedAppName := "myApp"
	expectedAppVersion := "12.23.5"
	expectedIntName := "Int"
	expectedIntVersion := "1.2.3"
	expectedIntEnvName := "IntEnv"
	expectedIntEnvVersion := "4.5.6"

	t.Setenv("SNYK_INTEGRATION_NAME", expectedIntName)
	t.Setenv("SNYK_INTEGRATION_VERSION", expectedIntVersion)
	t.Setenv("SNYK_INTEGRATION_ENVIRONMENT", expectedIntEnvName)
	t.Setenv("SNYK_INTEGRATION_ENVIRONMENT_VERSION", expectedIntEnvVersion)

	config := getConfig()

	ua := UserAgent(UaWithOS(expectedOs), UaWithConfig(config), UaWithApplication(expectedAppName, expectedAppVersion))

	t.Log(ua.String())

	assert.Equal(t, expectedOs, ua.OS)
	assert.Equal(t, expectedAppName, ua.App)
	assert.Equal(t, expectedAppVersion, ua.AppVersion)
	assert.Equal(t, expectedIntName, ua.Integration)
	assert.Equal(t, expectedIntVersion, ua.IntegrationVersion)
	assert.Equal(t, expectedIntEnvName, ua.IntegrationEnvironment)
	assert.Equal(t, expectedIntEnvVersion, ua.IntegrationEnvironmentVersion)
}

func TestNetworkImpl_Clone(t *testing.T) {
	configtest.IsolateEnvironmentForTest(t)

	config := configuration.NewWithOpts(configuration.WithAutomaticEnv())
	network := NewNetworkAccess(config)

	config2 := configuration.NewWithOpts(configuration.WithAutomaticEnv())
	require.NoError(t, auth.RegisterActiveCredential(config2))
	config2.Set(configuration.AUTHENTICATION_TOKEN, "test")
	clonedNetwork := network.Clone()
	clonedNetwork.SetConfiguration(config2)

	url1, err := url.Parse("")
	assert.NoError(t, err)
	req1 := &http.Request{
		Header: http.Header{},
		URL:    url1,
	}
	req2 := &http.Request{
		Header: http.Header{},
		URL:    url1,
	}

	err = network.AddHeaders(req1)
	assert.NoError(t, err)
	err = clonedNetwork.AddHeaders(req2)
	assert.NoError(t, err)

	assert.NotEqual(t, req1, req2)
	assert.NotEqual(t, network.GetConfiguration(), clonedNetwork.GetConfiguration())
}

func TestNetworkImpl_ErrorHandler(t *testing.T) {
	expectedErr := snyk.NewUnauthorisedError("no auth")
	config := configuration.NewWithOpts(configuration.WithAutomaticEnv())

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	t.Run("returns the error from the handler", func(t *testing.T) {
		network := NewNetworkAccess(config)
		network.AddErrorHandler(func(err error, ctx context.Context) error {
			return expectedErr // overrides the previous error
		})
		client := network.GetHttpClient()
		res, err := client.Get(server.URL)
		if res != nil {
			res.Body.Close()
		}
		assert.ErrorAs(t, err, &expectedErr)
	})

	t.Run("no error if the handler is not specified", func(t *testing.T) {
		network := NewNetworkAccess(config)
		network.AddErrorHandler(nil)
		client := network.GetHttpClient()
		res, err := client.Get(server.URL)
		require.NoError(t, err)
		require.NotNil(t, res)
		defer res.Body.Close()
		assert.Equal(t, res.StatusCode, http.StatusUnauthorized)
	})

	t.Run("unauthorized http client", func(t *testing.T) {
		network := NewNetworkAccess(config)
		network.AddErrorHandler(func(err error, ctx context.Context) error {
			return expectedErr // overrides the previous error
		})
		client := network.GetUnauthorizedHttpClient()
		res, err := client.Get(server.URL)
		if res != nil {
			res.Body.Close()
		}
		assert.ErrorAs(t, err, &expectedErr)
	})
}

func TestNetworkImpl_GetUnauthorizedHttpClient_NetworkStackErrorHandlerMiddleware(t *testing.T) {
	config := configuration.NewWithOpts(configuration.WithAutomaticEnv())
	network, ok := NewNetworkAccess(config).(*networkImpl)
	require.True(t, ok)
	network.proxy = http.ProxyURL(nil)
	count := 0

	// Add error handler to capture and verify the processed error
	var capturedError error
	network.AddErrorHandler(func(err error, ctx context.Context) error {
		count++
		capturedError = err
		return err
	})

	client := network.GetUnauthorizedHttpClient()
	assert.NotNil(t, client)

	// Create a request to a non-existent domain to trigger a network error
	req, err := http.NewRequest(http.MethodGet, "http://nonexistent-domain-that-should-not-exist.abcdefghijklmnopqrstuvwxyz", nil)
	assert.NoError(t, err)

	// Make the request - this should trigger DNS resolution error
	_, err = client.Do(req)

	// Verify that an error occurred and was processed by the middleware
	assert.Error(t, err)
	assert.NotNil(t, capturedError)

	// Verify that the error was properly categorized by the NetworkStackErrorHandlerMiddleware
	var snykError snyk_errors.Error
	assert.True(t, errors.As(capturedError, &snykError))
	assert.Equal(t, 1, count)

	// Verify it's a DNS resolution error specifically
	expectedDNSError := cli.NewDNSResolutionError("")
	assert.Equal(t, expectedDNSError.ErrorCode, snykError.ErrorCode)
}

func Test_AddMiddleware_AppliesInRegistrationOrder(t *testing.T) {
	appendToHeader := func(value string) networktypes.MiddlewareFunc {
		return func(next http.RoundTripper) http.RoundTripper {
			return roundTripFunc(func(req *http.Request) (*http.Response, error) {
				req.Header.Set("X-Order", req.Header.Get("X-Order")+value)
				return next.RoundTrip(req)
			})
		}
	}

	var gotOrder string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotOrder = r.Header.Get("X-Order")
	})
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	config := getConfig()
	config.Set(configuration.API_URL, server.URL)

	net := NewNetworkAccess(config)
	net.AddMiddleware(appendToHeader("a"))
	net.AddMiddleware(appendToHeader("b"))

	res, err := net.GetUnauthorizedHttpClient().Get(server.URL)
	require.NoError(t, err)
	require.NoError(t, res.Body.Close())

	assert.Equal(t, "ba", gotOrder, "the last registered middleware wraps the others, so it runs first")
}

func Test_AddMiddleware_SurvivesClone(t *testing.T) {
	var called bool
	middlewareFunc := func(next http.RoundTripper) http.RoundTripper {
		return roundTripFunc(func(req *http.Request) (*http.Response, error) {
			called = true
			return next.RoundTrip(req)
		})
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(server.Close)

	config := getConfig()
	config.Set(configuration.API_URL, server.URL)

	net := NewNetworkAccess(config)
	net.AddMiddleware(middlewareFunc)

	res, err := net.Clone().GetUnauthorizedHttpClient().Get(server.URL)
	require.NoError(t, err)
	require.NoError(t, res.Body.Close())

	assert.True(t, called, "a clone must keep the middleware registered on the original")
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func Test_GetHttpClient_StoredOAuthTokenAndFlagOn_ServerReceivesBearerAccessToken(t *testing.T) {
	tokenJSON, err := json.Marshal(&oauth2.Token{
		AccessToken:  "stored-access-token",
		TokenType:    "bearer",
		RefreshToken: "stored-refresh-token",
		Expiry:       time.Now().Add(20 * time.Minute).UTC(),
	})
	require.NoError(t, err)

	received := make(chan http.Header, 1)
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		received <- r.Header.Clone()
	}))
	t.Cleanup(server.Close)

	config := getConfig()
	config.Set(configuration.API_URL, server.URL)
	config.Set(auth.CONFIG_KEY_OAUTH_TOKEN, string(tokenJSON))
	config.Set(configuration.AUTHENTICATION_TOKEN, "ignored-legacy-token")
	config.Set(configuration.AUTHENTICATION_BEARER_TOKEN, "")

	rsp, err := NewNetworkAccess(config).GetHttpClient().Get(server.URL)
	require.NoError(t, err)
	defer rsp.Body.Close()

	headers := <-received
	assert.Equal(t, []string{"Bearer stored-access-token"}, headers.Values("Authorization"))
	assert.Equal(t, []string{"Bearer stored-access-token"}, headers.Values("Session-Token"))
}

func Test_GetHttpClient_StoredLegacyTokenAndOAuthFlagOff_ServerReceivesTokenScheme(t *testing.T) {
	received := make(chan http.Header, 1)
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		received <- r.Header.Clone()
	}))
	t.Cleanup(server.Close)

	config := getConfig()
	config.Set(configuration.API_URL, server.URL)
	config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, false)
	config.Set(configuration.AUTHENTICATION_TOKEN, "legacy-api-token")
	config.Set(configuration.AUTHENTICATION_BEARER_TOKEN, "")

	rsp, err := NewNetworkAccess(config).GetHttpClient().Get(server.URL)
	require.NoError(t, err)
	defer rsp.Body.Close()

	headers := <-received
	assert.Equal(t, []string{"token legacy-api-token"}, headers.Values("Authorization"))
	assert.Equal(t, []string{"token legacy-api-token"}, headers.Values("Session-Token"))
}

func Test_AddRootCAs_DoesNotChangeTrustOfExistingClients(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(server.Close)
	serverCA := filepath.Join(t.TempDir(), "server-ca.pem")
	require.NoError(t, os.WriteFile(serverCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600))
	otherCert, _, err := certs.MakeSelfSignedCert("other", []string{"localhost"}, log.Default())
	require.NoError(t, err)
	otherCA := filepath.Join(t.TempDir(), "other-ca.pem")
	require.NoError(t, os.WriteFile(otherCA, otherCert, 0o600))

	access := NewNetworkAccess(getConfig())
	require.NoError(t, access.AddRootCAs(otherCA)) // the pool exists before the client is built
	existing := access.GetUnauthorizedHttpClient()

	require.NoError(t, access.AddRootCAs(serverCA))

	res, err := existing.Get(server.URL)
	if res != nil {
		assert.NoError(t, res.Body.Close())
	}
	assert.Error(t, err)
	res, err = access.GetUnauthorizedHttpClient().Get(server.URL)
	require.NoError(t, err)
	assert.NoError(t, res.Body.Close())
}
