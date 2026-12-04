package networking

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/snyk/error-catalog-golang-public/snyk"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/pkg/configuration"
)

const (
	concurrencyIterations = 25
	concurrencyTimeout    = 30 * time.Second
)

// newConcurrencyConfig returns a configuration whose API URL is apiURL and which authenticates with a legacy token,
// so that GetHttpClient round trips against the test server succeed without an OAuth exchange.
func newConcurrencyConfig(apiURL string) configuration.Configuration {
	config := getConfig()
	config.Set(configuration.API_URL, apiURL)
	config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, false)
	config.Set(configuration.AUTHENTICATION_TOKEN, "legacy-token")
	config.Set(configuration.AUTHENTICATION_BEARER_TOKEN, "")
	return config
}

func newConcurrencyServer(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	return server
}

// runConcurrently starts every function at the same time and waits for all of them. It fails the test instead of
// hanging when a function never returns, which is how a lock-order or re-entrancy bug would show up.
func runConcurrently(t *testing.T, fns ...func()) {
	t.Helper()
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, fn := range fns {
		wg.Go(func() {
			<-start
			fn()
		})
	}
	close(start)

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(concurrencyTimeout):
		t.Fatal("concurrent calls did not finish in time: possible deadlock")
	}
}

// getAndCheck performs a GET against url and asserts a 200 response. It is safe to call from any goroutine.
func getAndCheck(t *testing.T, client *http.Client, url string) {
	t.Helper()
	res, err := client.Get(url)
	if !assert.NoError(t, err) {
		return
	}
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.NoError(t, res.Body.Close())
}

// addHeadersTo builds a request to url and applies the network access headers to it. It is safe to call from any
// goroutine: failures are reported with assert, never with require. It returns nil if the request cannot be built.
func addHeadersTo(t *testing.T, access NetworkAccess, url string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if !assert.NoError(t, err) {
		return nil
	}
	assert.NoError(t, access.AddHeaders(req))
	return req
}

func Test_NetworkAccess_ConcurrentHeaderMutationAndRequests_NoRace(t *testing.T) {
	server := newConcurrencyServer(t)
	access := NewNetworkAccess(newConcurrencyConfig(server.URL))

	mutateHeaders := func() {
		for i := range concurrencyIterations {
			key := fmt.Sprintf("X-Test-%d", i%4)
			access.AddHeaderField(key, "value")
			access.AddDynamicHeaderField(key, func(values []string) []string { return append(values, "dyn") })
			access.RemoveHeaderField(key)
		}
	}
	roundTripsWithClient := func() {
		for range concurrencyIterations {
			getAndCheck(t, access.GetHttpClient(), server.URL)
		}
	}
	roundTripsUnauthorized := func() {
		for range concurrencyIterations {
			getAndCheck(t, access.GetUnauthorizedHttpClient(), server.URL)
		}
	}
	addHeadersAndClone := func() {
		for range concurrencyIterations {
			_ = addHeadersTo(t, access, server.URL)
			_ = addHeadersTo(t, access.Clone(), server.URL)
		}
	}

	runConcurrently(t, mutateHeaders, mutateHeaders, roundTripsWithClient, roundTripsUnauthorized, addHeadersAndClone)

	// Writes made during the concurrent phase must not be lost: they apply to requests issued afterwards.
	access.AddHeaderField("X-Final", "static")
	access.AddDynamicHeaderField("X-Final-Dynamic", func([]string) []string { return []string{"dynamic"} })
	req := addHeadersTo(t, access, server.URL)
	require.NotNil(t, req)
	assert.Equal(t, "static", req.Header.Get("X-Final"))
	assert.Equal(t, "dynamic", req.Header.Get("X-Final-Dynamic"))
	// Every key's last static write was a RemoveHeaderField, so only the dynamic function's output remains.
	for i := range 4 {
		assert.Equal(t, []string{"dyn"}, req.Header.Values(fmt.Sprintf("X-Test-%d", i)))
	}
}

func Test_NetworkAccess_ConcurrentMiddlewareAndErrorHandlerRegistration_NoRace(t *testing.T) {
	server := newConcurrencyServer(t)
	access := NewNetworkAccess(newConcurrencyConfig(server.URL))

	var built atomic.Int64
	countedPassThrough := func(next http.RoundTripper) http.RoundTripper {
		built.Add(1)
		return next
	}
	registerMiddlewareAndHandler := func() {
		for range concurrencyIterations {
			access.AddMiddleware(countedPassThrough)
			access.AddErrorHandler(func(err error, _ context.Context) error { return err })
		}
	}
	cloneAndRoundTrip := func() {
		for range concurrencyIterations {
			_ = access.GetErrorHandler()
			getAndCheck(t, access.Clone().GetUnauthorizedHttpClient(), server.URL)
		}
	}
	roundTripWithClient := func() {
		for range concurrencyIterations {
			getAndCheck(t, access.GetHttpClient(), server.URL)
		}
	}

	runConcurrently(t, registerMiddlewareAndHandler, registerMiddlewareAndHandler, cloneAndRoundTrip, roundTripWithClient)

	// Every registration must survive the concurrent phase: a build runs each middleware constructor exactly once.
	built.Store(0)
	access.AddMiddleware(func(next http.RoundTripper) http.RoundTripper {
		built.Add(1)
		return roundTripFunc(func(req *http.Request) (*http.Response, error) {
			req.Header.Set("X-Final-Middleware", "applied")
			return next.RoundTrip(req)
		})
	})
	// The last error handler registered must be the one that handles an error after the concurrent phase.
	access.AddErrorHandler(func(_ error, _ context.Context) error { return snyk.NewUnauthorisedError("final") })
	received := make(chan http.Header, 1)
	final := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received <- r.Header.Clone()
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(final.Close)
	res, err := access.GetUnauthorizedHttpClient().Get(final.URL)
	if res != nil {
		assert.NoError(t, res.Body.Close())
	}
	var snykErr snyk_errors.Error
	assert.ErrorAs(t, err, &snykErr)
	assert.Equal(t, "final", snykErr.Detail)
	assert.Equal(t, int64(2*concurrencyIterations+1), built.Load())
	assert.Equal(t, "applied", (<-received).Get("X-Final-Middleware"))
}

func Test_NetworkAccess_ConcurrentLoggerAndConfigurationChanges_NoRace(t *testing.T) {
	server := newConcurrencyServer(t)
	access := NewNetworkAccess(newConcurrencyConfig(server.URL))

	setLoggerAndConfiguration := func() {
		for range concurrencyIterations {
			logger := zerolog.New(io.Discard).Level(zerolog.TraceLevel)
			access.SetLogger(&logger)
			access.SetConfiguration(newConcurrencyConfig(server.URL))
		}
	}
	// The trace-level logger makes every round trip read the logger field on the logging path.
	roundTripAndReadState := func() {
		for range concurrencyIterations {
			getAndCheck(t, access.GetHttpClient(), server.URL)
			assert.NotNil(t, access.GetLogger())
			assert.NotNil(t, access.GetConfiguration())
		}
	}
	cloneAndAddHeaders := func() {
		for range concurrencyIterations {
			clone := access.Clone()
			assert.NotNil(t, clone.GetLogger())
			_ = addHeadersTo(t, clone, server.URL)
		}
	}

	runConcurrently(t, setLoggerAndConfiguration, roundTripAndReadState, cloneAndAddHeaders)

	finalLogger := zerolog.New(io.Discard).Level(zerolog.ErrorLevel)
	finalConfig := newConcurrencyConfig(server.URL)
	access.SetLogger(&finalLogger)
	access.SetConfiguration(finalConfig)
	assert.Same(t, &finalLogger, access.GetLogger())
	assert.Same(t, finalConfig, access.GetConfiguration())
}

// writeTestCAFiles writes count distinct self-signed CA certificates to dir and returns their PEM file paths.
// Distinct certificates force the trust pool to be modified, which re-adding one certificate would not do.
func writeTestCAFiles(t *testing.T, dir string, count int) []string {
	t.Helper()
	paths := make([]string, 0, count)
	for i := range count {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		template := &x509.Certificate{
			SerialNumber:          big.NewInt(int64(i + 1)),
			Subject:               pkix.Name{CommonName: fmt.Sprintf("concurrency-test-ca-%d", i)},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(time.Hour),
			KeyUsage:              x509.KeyUsageCertSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		require.NoError(t, err)
		path := filepath.Join(dir, fmt.Sprintf("ca-%d.pem", i))
		require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
		paths = append(paths, path)
	}
	return paths
}

func Test_NetworkAccess_ConcurrentAddRootCAsAndTLSRoundTrips_NoRace(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	// The first file trusts the test server, the others only add unrelated CAs for the mutator to write.
	serverCAPath := filepath.Join(t.TempDir(), "server-ca.pem")
	require.NoError(t, os.WriteFile(serverCAPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600))
	extraCAPaths := writeTestCAFiles(t, t.TempDir(), concurrencyIterations)

	access := NewNetworkAccess(newConcurrencyConfig(server.URL))
	// Trust the server before the readers start, so a verification failure can only come from the race.
	require.NoError(t, access.AddRootCAs(serverCAPath))

	addRootCAs := func() {
		for _, path := range extraCAPaths {
			assert.NoError(t, access.AddRootCAs(path))
		}
	}
	tlsRoundTrips := func() {
		for range concurrencyIterations {
			getAndCheck(t, access.GetHttpClient(), server.URL)
		}
	}

	runConcurrently(t, addRootCAs, tlsRoundTrips, tlsRoundTrips)
}

// Callbacks run outside the lock, so they may call back into the same NetworkAccess without deadlocking.
func Test_NetworkAccess_CallbacksCallingBackIntoNetworkAccess_DoNotDeadlock(t *testing.T) {
	var received []http.Header
	var receivedMu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedMu.Lock()
		received = append(received, r.Header.Clone())
		receivedMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	unauthorized := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(unauthorized.Close)

	access := NewNetworkAccess(newConcurrencyConfig(server.URL))
	access.AddDynamicHeaderField("X-Reentrant", func(values []string) []string {
		access.AddHeaderField("X-Set-From-Dynamic", "1")
		access.AddDynamicHeaderField("X-Late", func(v []string) []string { return v })
		_ = access.GetLogger()
		_ = access.Clone()
		return append(values, "dyn")
	})
	access.AddMiddleware(func(next http.RoundTripper) http.RoundTripper {
		access.AddHeaderField("X-Set-From-Middleware", "1")
		_ = access.Clone()
		return next
	})
	// The error handler runs for every response, so the one that always fails lives on its own network access.
	failing := NewNetworkAccess(newConcurrencyConfig(unauthorized.URL))
	failing.AddErrorHandler(func(_ error, _ context.Context) error {
		_ = failing.GetErrorHandler()
		_ = failing.Clone()
		return snyk.NewUnauthorisedError("no auth")
	})

	runConcurrently(t,
		func() {
			getAndCheck(t, access.GetHttpClient(), server.URL)
			getAndCheck(t, access.GetHttpClient(), server.URL)
		},
		func() {
			_ = addHeadersTo(t, access, server.URL)
		},
		func() {
			// The 401 goes through the error handler, which calls back into its network access.
			res, err := failing.GetUnauthorizedHttpClient().Get(unauthorized.URL)
			var snykErr snyk_errors.Error
			assert.ErrorAs(t, err, &snykErr)
			assert.Equal(t, "no auth", snykErr.Detail)
			if res != nil {
				assert.NoError(t, res.Body.Close())
			}
		},
	)

	receivedMu.Lock()
	defer receivedMu.Unlock()
	require.NotEmpty(t, received)
	last := received[len(received)-1]
	assert.Equal(t, "1", last.Get("X-Set-From-Dynamic"), "a header set by a callback applies to requests issued after it ran")
	assert.Equal(t, "1", last.Get("X-Set-From-Middleware"))
}

// Clone must hand out an independent copy: later mutations on either side must not leak into the other.
func Test_NetworkAccess_Clone_IsIndependentOfLaterMutations(t *testing.T) {
	server := newConcurrencyServer(t)
	original := NewNetworkAccess(newConcurrencyConfig(server.URL))
	original.AddHeaderField("X-Orig", "1")
	original.AddDynamicHeaderField("X-Dyn", func([]string) []string { return []string{"from-original-before-clone"} })

	clone := original.Clone()

	original.AddHeaderField("X-After", "1")
	original.RemoveHeaderField("X-Orig")
	original.AddDynamicHeaderField("X-Dyn", func([]string) []string { return []string{"from-original-after-clone"} })
	clone.AddHeaderField("X-Clone-Only", "1")

	cloneReq := addHeadersTo(t, clone, server.URL)
	assert.Equal(t, "1", cloneReq.Header.Get("X-Orig"))
	assert.Empty(t, cloneReq.Header.Get("X-After"))
	assert.Equal(t, "from-original-before-clone", cloneReq.Header.Get("X-Dyn"))
	assert.Equal(t, "1", cloneReq.Header.Get("X-Clone-Only"))

	originalReq := addHeadersTo(t, original, server.URL)
	assert.Empty(t, originalReq.Header.Get("X-Clone-Only"))
	assert.Empty(t, originalReq.Header.Get("X-Orig"))
	assert.Equal(t, "from-original-after-clone", originalReq.Header.Get("X-Dyn"))
}

// writeServerCAFile writes the certificate of server to a PEM file, so that a client can be told to trust it.
func writeServerCAFile(t *testing.T, server *httptest.Server) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "server-ca.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600))
	return path
}

// poolOf returns the trust pool of a network access created by NewNetworkAccess.
func poolOf(t *testing.T, access NetworkAccess) *x509.CertPool {
	t.Helper()
	network, ok := access.(*networkImpl)
	require.True(t, ok)
	return network.caPool
}

func Test_NetworkAccess_AddRootCAs_EmptyPathIsNoOp(t *testing.T) {
	access := NewNetworkAccess(newConcurrencyConfig("http://127.0.0.1"))

	require.NoError(t, access.AddRootCAs(""))
	assert.Nil(t, poolOf(t, access))
}

func Test_NetworkAccess_AddRootCAs_FailureLeavesPoolUnchanged(t *testing.T) {
	access := NewNetworkAccess(newConcurrencyConfig("http://127.0.0.1"))
	require.NoError(t, access.AddRootCAs(writeTestCAFiles(t, t.TempDir(), 1)[0]))
	before := poolOf(t, access).Subjects()

	missing := filepath.Join(t.TempDir(), "missing.pem")
	assert.Error(t, access.AddRootCAs(missing))
	assert.Equal(t, before, poolOf(t, access).Subjects())
}

func Test_NetworkAccess_AddRootCAs_FailureOnFreshNetworkStillPublishesSystemPool(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("x509.SystemCertPool is not available on Windows, so no pool is published there")
	}
	access := NewNetworkAccess(newConcurrencyConfig("http://127.0.0.1"))

	missing := filepath.Join(t.TempDir(), "missing.pem")
	assert.Error(t, access.AddRootCAs(missing))
	assert.NotNil(t, poolOf(t, access), "the system pool was published before the file failed, and still is")
}

// A client keeps the trust pool it was built with, so the CAs of a later AddRootCAs call reach only new clients.
func Test_NetworkAccess_AddRootCAs_ClientBuiltBeforeCallKeepsItsTrust(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	access := NewNetworkAccess(newConcurrencyConfig(server.URL))
	before := access.GetHttpClient()
	require.NoError(t, access.AddRootCAs(writeServerCAFile(t, server)))

	res, err := before.Get(server.URL)
	if res != nil {
		assert.NoError(t, res.Body.Close())
	}
	assert.Error(t, err, "a client built before the call must not trust the server CA added afterwards")

	getAndCheck(t, access.GetHttpClient(), server.URL)
}
