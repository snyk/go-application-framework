package networking

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
	"github.com/snyk/go-application-framework/pkg/networking/certs"
)

const concurrencyIterations = 100

// newConcurrencyConfig authenticates with a legacy token, so that GetHttpClient round trips need no OAuth exchange.
func newConcurrencyConfig(apiURL string) configuration.Configuration {
	config := getConfig()
	config.Set(configuration.API_URL, apiURL)
	config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, false)
	config.Set(configuration.AUTHENTICATION_TOKEN, "legacy-token")
	config.Set(configuration.AUTHENTICATION_BEARER_TOKEN, "")
	return config
}

func newStatusServer(t *testing.T, status int, received chan<- http.Header) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case received <- r.Header.Clone():
		default:
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(server.Close)
	return server
}

// runConcurrently fails instead of hanging when a function never returns, which is how a lock-order or re-entrancy
// bug shows up.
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
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("concurrent calls did not finish in time: possible deadlock")
	}
}

// getAndClose is called from several goroutines, so it reports with assert, never with require.
func getAndClose(t *testing.T, client *http.Client, url string) error {
	t.Helper()
	res, err := client.Get(url)
	if res != nil {
		assert.NoError(t, res.Body.Close())
	}
	return err
}

func Test_NetworkAccess_ConcurrentChangesAndRequests_NoRaceAndNoLostWrite(t *testing.T) {
	server := newStatusServer(t, http.StatusOK, nil)
	access := NewNetworkAccess(newConcurrencyConfig(server.URL))

	var built atomic.Int64
	addErrorHandler := func(int) { access.AddErrorHandler(func(err error, _ context.Context) error { return err }) }
	getErrorHandler := func(int) { _ = access.GetErrorHandler() }
	setLogger := func(int) {
		logger := zerolog.New(io.Discard).Level(zerolog.TraceLevel)
		access.SetLogger(&logger)
	}
	getLogger := func(int) { _ = access.GetLogger() }
	// One goroutine per method: a locked call after an unlocked access in the same goroutine would hide its race.
	steps := []func(i int){
		func(i int) { access.AddHeaderField(fmt.Sprintf("X-Static-%d", i%4), "value") },
		func(i int) { access.RemoveHeaderField(fmt.Sprintf("X-Static-%d", i%4)) },
		func(i int) {
			access.AddDynamicHeaderField(fmt.Sprintf("X-Test-%d", i%4), func(values []string) []string { return append(values, "dyn") })
		},
		func(int) {
			access.AddMiddleware(func(next http.RoundTripper) http.RoundTripper {
				built.Add(1)
				return next
			})
		},
		addErrorHandler,
		setLogger,
		func(int) { access.SetConfiguration(newConcurrencyConfig(server.URL)) },
		getLogger,
		func(int) { _ = access.GetConfiguration() },
		getErrorHandler,
		func(int) { assert.NoError(t, access.AddHeaders(httptest.NewRequest(http.MethodGet, server.URL, nil))) },
		func(int) { assert.NoError(t, getAndClose(t, access.GetHttpClient(), server.URL)) },
		func(int) { assert.NoError(t, getAndClose(t, access.Clone().GetUnauthorizedHttpClient(), server.URL)) },
	}
	repeat := func(steps ...func(int)) []func() {
		fns := make([]func(), len(steps))
		for n, step := range steps {
			fns[n] = func() {
				for i := range concurrencyIterations {
					step(i)
				}
			}
		}
		return fns
	}

	runConcurrently(t, repeat(steps...)...)
	// Repeated without the round trips: they read these fields too and crowd their accesses out of the race detector's history.
	runConcurrently(t, repeat(addErrorHandler, getErrorHandler, setLogger, getLogger)...)

	built.Store(0)
	access.AddMiddleware(func(next http.RoundTripper) http.RoundTripper {
		built.Add(1)
		return roundTripFunc(func(req *http.Request) (*http.Response, error) {
			req.Header.Set("X-Final-Middleware", "applied")
			return next.RoundTrip(req)
		})
	})
	access.AddErrorHandler(func(error, context.Context) error { return snyk.NewUnauthorisedError("final") })
	received := make(chan http.Header, 1)
	unauthorized := newStatusServer(t, http.StatusUnauthorized, received)

	err := getAndClose(t, access.GetUnauthorizedHttpClient(), unauthorized.URL)

	var snykErr snyk_errors.Error
	require.ErrorAs(t, err, &snykErr)
	assert.Equal(t, "final", snykErr.Detail)
	// One build per middleware of the concurrent phase, plus the final one.
	assert.Equal(t, int64(concurrencyIterations+1), built.Load())
	require.Len(t, received, 1)
	header := <-received
	assert.Equal(t, "applied", header.Get("X-Final-Middleware"))
	for i := range 4 {
		assert.Equal(t, []string{"dyn"}, header.Values(fmt.Sprintf("X-Test-%d", i)))
	}
}

func writePEMFile(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(path, data, 0o600))
	return path
}

// writeCAFiles writes n distinct CA certificates, because re-adding one certificate would not change the pool.
func writeCAFiles(t *testing.T, n int) ([]string, []*x509.Certificate) {
	t.Helper()
	paths, cas := make([]string, n), make([]*x509.Certificate, n)
	for i := range n {
		certPEM, _, err := certs.MakeSelfSignedCert(fmt.Sprintf("extra-ca-%d", i), nil, log.New(io.Discard, "", 0))
		require.NoError(t, err)
		block, _ := pem.Decode(certPEM)
		cas[i], err = x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		paths[i] = writePEMFile(t, certPEM)
	}
	return paths, cas
}

func Test_NetworkAccess_ConcurrentAddRootCAs_KeepEveryCA(t *testing.T) {
	access := NewNetworkAccess(newConcurrencyConfig("http://localhost"))
	paths, cas := writeCAFiles(t, 8)
	adds := make([]func(), len(paths))
	for i, path := range paths {
		adds[i] = func() { assert.NoError(t, access.AddRootCAs(path)) }
	}

	runConcurrently(t, adds...)

	network, ok := access.(*networkImpl)
	require.True(t, ok)
	for _, ca := range cas {
		_, err := ca.Verify(x509.VerifyOptions{Roots: network.caPool})
		assert.NoError(t, err, ca.Subject.CommonName)
	}
}

func Test_NetworkAccess_ConcurrentAddRootCAsAndTLSRoundTrips_NoRace(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(server.Close)
	access := NewNetworkAccess(newConcurrencyConfig(server.URL))
	require.NoError(t, access.AddRootCAs(writePEMFile(t, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))))
	extraCAs, _ := writeCAFiles(t, 5)

	// Each AddRootCAs starts after a client took the pool, and is not ordered with that client's handshake.
	clientBuilt := make(chan struct{})
	addRootCAs := func() {
		for _, path := range extraCAs {
			<-clientBuilt
			assert.NoError(t, access.AddRootCAs(path))
		}
	}
	tlsRoundTrips := func() {
		for range extraCAs {
			client := access.GetHttpClient()
			clientBuilt <- struct{}{}
			assert.NoError(t, getAndClose(t, client, server.URL))
		}
	}

	runConcurrently(t, addRootCAs, tlsRoundTrips)
}

func Test_NetworkAccess_CallbacksCallingBackIntoNetworkAccess_DoNotDeadlock(t *testing.T) {
	server := newStatusServer(t, http.StatusUnauthorized, nil)
	access := NewNetworkAccess(newConcurrencyConfig(server.URL))
	access.AddDynamicHeaderField("X-Reentrant", func(values []string) []string {
		access.AddHeaderField("X-Set-From-Dynamic", "1")
		access.AddDynamicHeaderField("X-Late", func(v []string) []string { return v })
		return values
	})
	access.AddMiddleware(func(next http.RoundTripper) http.RoundTripper {
		access.AddHeaderField("X-Set-From-Middleware", "1")
		return next
	})
	access.AddErrorHandler(func(error, context.Context) error {
		access.AddHeaderField("X-Set-From-Error-Handler", "1")
		return snyk.NewUnauthorisedError("no auth")
	})
	request := func() {
		var snykErr snyk_errors.Error
		assert.ErrorAs(t, getAndClose(t, access.GetUnauthorizedHttpClient(), server.URL), &snykErr)
	}

	runConcurrently(t, request, request, request)
}

func Test_NetworkAccess_Clone_DoesNotSeeLaterDynamicHeadersOfTheOriginal(t *testing.T) {
	original := NewNetworkAccess(newConcurrencyConfig("http://localhost"))
	clone := original.Clone()
	original.AddDynamicHeaderField("X-Original", func([]string) []string { return []string{"1"} })
	req := httptest.NewRequest(http.MethodGet, "http://localhost", nil)

	require.NoError(t, clone.AddHeaders(req))

	assert.Empty(t, req.Header.Values("X-Original"))
}
