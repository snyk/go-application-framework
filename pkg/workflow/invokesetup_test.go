package workflow

import (
	"context"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/networking"
)

const (
	guardErrorHandlerMessage  = "AddErrorHandler is not supported in an invoke hook: it replaces the error handler of the invocation"
	guardRootCAsMessage       = "AddRootCAs is not supported in an invoke hook: it widens the trust of every request of the invocation tree"
	guardSetConfigMessage     = "SetConfiguration is not supported in an invoke hook: the configuration of an invocation is fixed"
	guardMissingCAFileForTest = "missing-ca.pem"
)

// mustAddRootCAs calls AddRootCAs and panics with its error, so a call that the guard does not reject fails the expectation.
func mustAddRootCAs(na networking.NetworkAccess, path string) {
	if err := na.AddRootCAs(path); err != nil {
		panic(err)
	}
}

// guardedCalls are the calls that the network access of a hook rejects, each with the panic it raises. They are the same
// for the setup and for the engines of the hooks.
var guardedCalls = []struct {
	name    string
	call    func(networking.NetworkAccess)
	message string
}{
	{
		name: "AddErrorHandler",
		call: func(na networking.NetworkAccess) {
			na.AddErrorHandler(func(err error, _ context.Context) error { return err })
		},
		message: guardErrorHandlerMessage,
	},
	{
		name: "AddRootCAs",
		call: func(na networking.NetworkAccess) {
			mustAddRootCAs(na, guardMissingCAFileForTest)
		},
		message: guardRootCAsMessage,
	},
	{
		name: "SetConfiguration",
		call: func(na networking.NetworkAccess) {
			na.SetConfiguration(configuration.NewInMemory())
		},
		message: guardSetConfigMessage,
	},
}

// Test_NetworkAccessGuard_RejectsGuardedCallsWithoutChangingBase checks that each guarded call panics on the network access of
// the setup, and that the base keeps its error handler and configuration.
func Test_NetworkAccessGuard_RejectsGuardedCallsWithoutChangingBase(t *testing.T) {
	for _, tc := range guardedCalls {
		t.Run(tc.name, func(t *testing.T) {
			base := networking.NewNetworkAccess(configuration.NewInMemory())
			errHost := errors.New("host error handler")
			base.AddErrorHandler(func(error, context.Context) error { return errHost })
			baseCfg := base.GetConfiguration()
			setup := newInvokeSetup(NewWorkflowIdentifier("guard"), configuration.NewInMemory(), base)

			assert.PanicsWithValue(t, tc.message, func() { tc.call(setup.GetNetworkAccess()) })

			assert.ErrorIs(t, base.GetErrorHandler()(errors.New("request failed"), context.Background()), errHost,
				"the base keeps its error handler")
			assert.Same(t, baseCfg, base.GetConfiguration(), "the base keeps its configuration")
		})
	}
}

// Test_NetworkAccessGuard_AddRootCAsDoesNotWidenTrust checks the trust case: a CA that the guard rejects is not trusted by the
// base. The control base trusts the same CA once it adds it directly, so the server and the file are known to work.
func Test_NetworkAccessGuard_AddRootCAsDoesNotWidenTrust(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(server.Close)
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600))

	control := networking.NewNetworkAccess(configuration.NewInMemory())
	require.NoError(t, control.AddRootCAs(caPath))
	res, err := control.GetUnauthorizedHttpClient().Get(server.URL)
	require.NoError(t, err, "positive control: the CA is trusted once added directly")
	_ = res.Body.Close()

	base := networking.NewNetworkAccess(configuration.NewInMemory())
	setup := newInvokeSetup(NewWorkflowIdentifier("guard-ca"), configuration.NewInMemory(), base)
	assert.PanicsWithValue(t, guardRootCAsMessage, func() { mustAddRootCAs(setup.GetNetworkAccess(), caPath) })

	res, err = base.GetUnauthorizedHttpClient().Get(server.URL)
	if res != nil {
		_ = res.Body.Close()
	}
	assert.Error(t, err, "the base does not trust the CA that the guard rejected")
}

// Test_NetworkAccessGuard_ForwardsOtherMethodsToBase checks that the methods the guard does not reject reach the base: a header,
// a middleware or a logger set through the guard is seen by the base, a read returns the base state, and Clone returns an
// unguarded clone of the base.
func Test_NetworkAccessGuard_ForwardsOtherMethodsToBase(t *testing.T) {
	base := networking.NewNetworkAccess(configuration.NewInMemory())
	setup := newInvokeSetup(NewWorkflowIdentifier("forward"), configuration.NewInMemory(), base)
	guard := setup.GetNetworkAccess()

	guard.AddHeaderField("X-Static", "static")
	guard.AddDynamicHeaderField("X-Dynamic", func([]string) []string { return []string{"dynamic"} })
	guard.AddHeaderField("X-Removed", "removed")
	guard.RemoveHeaderField("X-Removed")
	var middlewareRuns atomic.Int32
	guard.AddMiddleware(func(next http.RoundTripper) http.RoundTripper {
		return probeRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			middlewareRuns.Add(1)
			return next.RoundTrip(r)
		})
	})
	logger := zerolog.Nop()
	guard.SetLogger(&logger)

	req, err := http.NewRequest(http.MethodGet, "https://example.invalid/", nil)
	require.NoError(t, err)
	require.NoError(t, base.AddHeaders(req))
	assert.Equal(t, "static", req.Header.Get("X-Static"), "the header reaches the base")
	assert.Equal(t, "dynamic", req.Header.Get("X-Dynamic"), "the dynamic header reaches the base")
	assert.Empty(t, req.Header.Get("X-Removed"), "the removal reaches the base")

	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(server.Close)
	res, err := base.GetUnauthorizedHttpClient().Get(server.URL)
	require.NoError(t, err)
	_ = res.Body.Close()
	assert.Equal(t, int32(1), middlewareRuns.Load(), "the middleware reaches the base")
	assert.Same(t, &logger, base.GetLogger(), "the logger reaches the base")

	assert.Same(t, setup.GetConfiguration(), guard.GetConfiguration(), "the configuration is the setup configuration")
	assert.NotNil(t, guard.GetAuthenticator(), "the authenticator comes from the base")
	assert.NotNil(t, guard.GetRoundTripper())
	assert.NotNil(t, guard.GetHttpClient())
	assert.NotNil(t, guard.GetUnauthorizedHttpClient())

	clone := guard.Clone()
	assert.NotSame(t, base, clone, "Clone returns a clone of the base")
	cloneReq, err := http.NewRequest(http.MethodGet, "https://example.invalid/", nil)
	require.NoError(t, err)
	require.NoError(t, clone.AddHeaders(cloneReq))
	assert.Equal(t, "static", cloneReq.Header.Get("X-Static"), "the clone carries the headers of the base")
	assert.NotPanics(t, func() {
		clone.AddErrorHandler(func(err error, _ context.Context) error { return err })
	}, "a clone carries no guard")
}
