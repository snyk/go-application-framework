package networking

import (
	"crypto/x509"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"sync"

	"github.com/rs/zerolog"
	"github.com/snyk/go-httpauth/pkg/httpauth"

	"github.com/snyk/go-application-framework/internal/proxy"
	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/networking/certs"
	"github.com/snyk/go-application-framework/pkg/networking/middleware"
	networktypes "github.com/snyk/go-application-framework/pkg/networking/network_types"
)

//go:generate go tool github.com/golang/mock/mockgen -source=networking.go -destination ../mocks/networking.go -package mocks -self_package github.com/snyk/go-application-framework/pkg/networking/

type keyTypeString string

// InteractionIdKey is the name to be used for any interaction ID keys
// e.g. It should be used if setting the interaction ID into a context.Context
const InteractionIdKey = keyTypeString("interactionId")

var _ networktypes.NetworkClients = NetworkAccess(nil)

// NetworkAccess is the interface for network access.
// It provides methods to get an HTTP client with default behaviors that handle authentication headers for Snyk API calls.
type NetworkAccess interface {
	networktypes.NetworkClients
	// AddHeaders adds all the custom and authentication headers to the request.
	AddHeaders(request *http.Request) error
	// GetRoundTripper returns the http.RoundTripper that is used by the http.Client.
	GetRoundTripper() http.RoundTripper
	// AddHeaderField adds a header field to the default header.
	AddHeaderField(key, value string)
	// AddDynamicHeaderField adds a dynamic header field to the request.
	AddDynamicHeaderField(key string, f DynamicHeaderFunc)
	// RemoveHeaderField removes a static header field value from requests.
	RemoveHeaderField(key string)
	// AddRootCAs adds the root CAs from the given PEM file. Call it before building clients. Calling it during an invocation is
	// not supported: it does not signal the call with an error, clients built before the call keep their trust pool, and on the
	// network access of an invocation tree the CAs also reach invocations started later.
	AddRootCAs(pemFileLocation string) error
	// AddErrorHandler registers an error handler for the underlying http.RoundTripper.
	AddErrorHandler(networktypes.ErrorHandlerFunc)
	// GetErrorHandler returns the registered error handler.
	GetErrorHandler() networktypes.ErrorHandlerFunc
	// GetAuthenticator returns the authenticator.
	GetAuthenticator() auth.Authenticator
	// AddMiddleware registers a middleware wrapping the underlying http.RoundTripper,
	// outside all internal middleware. Each registration wraps the previous one, so the
	// last registered is the outermost: it sees a request first and its response last.
	AddMiddleware(networktypes.MiddlewareFunc)

	SetLogger(logger *zerolog.Logger)
	SetConfiguration(configuration configuration.Configuration)
	GetLogger() *zerolog.Logger
	GetConfiguration() configuration.Configuration

	Clone() NetworkAccess
}

type DynamicHeaderFunc func([]string) []string

// networkImpl is the default implementation of the NetworkAccess interface.
//
// Every field is guarded by mu. Locks are only held to read or write fields: maps and slices are copied under the
// lock, and the copies are used after it is released. This keeps callbacks (dynamic header functions, middleware,
// error handlers) and I/O out of the critical section, so they may call back into the same networkImpl.
// caPool is copy-on-write: AddRootCAs publishes a new pool instead of changing one that transports already use.
type networkImpl struct {
	mu             sync.RWMutex
	caMu           sync.Mutex // serializes AddRootCAs, which reads the file outside of mu
	config         configuration.Configuration
	staticHeader   http.Header
	dynamicHeaders map[string]DynamicHeaderFunc
	proxy          func(req *http.Request) (*url.URL, error)
	errorHandler   networktypes.ErrorHandlerFunc
	middleware     []networktypes.MiddlewareFunc
	caPool         *x509.CertPool
	logger         *zerolog.Logger
}

// networkState is a copy of the networkImpl fields that are needed to build a round tripper.
type networkState struct {
	config       configuration.Configuration
	logger       *zerolog.Logger
	proxy        func(req *http.Request) (*url.URL, error)
	caPool       *x509.CertPool
	errorHandler networktypes.ErrorHandlerFunc
	middleware   []networktypes.MiddlewareFunc
}

// defaultHeadersRoundTripper is a custom http.RoundTripper which decorates the request with default headers.
type defaultHeadersRoundTripper struct {
	encapsulatedRoundTripper http.RoundTripper
	networkAccess            *networkImpl
	logLevel                 zerolog.Level
}

func (rt *defaultHeadersRoundTripper) logRoundTrip(request *http.Request, response *http.Response, err error) {
	if rt.networkAccess == nil {
		return
	}
	logger := rt.networkAccess.GetLogger()
	if logger == nil || shouldNotLog(logger.GetLevel(), rt.logLevel) {
		return
	}

	LogRequest(request, logger)
	LogResponse(response, logger)

	if err != nil {
		logger.WithLevel(rt.logLevel).Msgf("< error: %s", err.Error())
	}
}

// RoundTrip is an implementation of the http.RoundTripper interface.
func (rt *defaultHeadersRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	newRequest := request.Clone(request.Context())
	rt.networkAccess.addDefaultHeader(newRequest)
	response, err := rt.encapsulatedRoundTripper.RoundTrip(newRequest)

	rt.logRoundTrip(newRequest, response, err)

	return response, err
}

func (rt *defaultHeadersRoundTripper) SetLogLevel(level zerolog.Level) {
	rt.logLevel = level
}

// NewNetworkAccess returns a networkImpl instance.
func NewNetworkAccess(config configuration.Configuration) NetworkAccess {
	// prepare logger
	logger := zerolog.New(io.Discard)

	n := &networkImpl{
		config:         config,
		staticHeader:   http.Header{},
		logger:         &logger,
		proxy:          proxy.FromEnvironment,
		dynamicHeaders: map[string]DynamicHeaderFunc{},
	}

	extraCaCertFile := config.GetString(configuration.ADD_TRUSTED_CA_FILE)
	if len(extraCaCertFile) > 0 {
		err := n.AddRootCAs(extraCaCertFile)
		if err != nil {
			logger.Printf("Failed to AddRootCAs from '%s' (%v)\n", extraCaCertFile, err)
		} else {
			logger.Print("Using additional CAs from file:", extraCaCertFile)
		}
	}

	return n
}

// AddHeaderField enables to set static header field values to requests. Existing values will be replaced.
// For more flexibility, see AddDynamicHeaderField().
func (n *networkImpl) AddHeaderField(key, value string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.staticHeader.Add(key, value)
}

// RemoveHeaderField removes a static header field value from requests.
func (n *networkImpl) RemoveHeaderField(key string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	// Remove the specified header from the request
	n.staticHeader.Del(key)
}

// AddErrorHandler registers an error handler for the underlying http.RoundTripper and registers the response middleware
// that maps non 2xx status codes to Error Catalog errors.
func (n *networkImpl) AddErrorHandler(handler networktypes.ErrorHandlerFunc) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.errorHandler = handler
}

func (n *networkImpl) GetErrorHandler() networktypes.ErrorHandlerFunc {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.errorHandler
}

// AddMiddleware registers a middleware wrapping the underlying http.RoundTripper,
// outside all internal middleware. Each registration wraps the previous one, so the
// last registered is the outermost: it sees a request first and its response last.
func (n *networkImpl) AddMiddleware(m networktypes.MiddlewareFunc) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.middleware = append(n.middleware, m)
}

// AddDynamicHeaderField enables to define functions that will be invoked when a header field is added to a request.
// The function receives a string slice of existing values and should return the final values associated to the header field.
// This function extends the possibilities that AddHeaderField() offers for static header fields.
func (n *networkImpl) AddDynamicHeaderField(key string, f DynamicHeaderFunc) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.dynamicHeaders[key] = f
}

func (n *networkImpl) AddHeaders(request *http.Request) error {
	n.addDefaultHeader(request)
	return middleware.AddAuthenticationHeader(n.GetAuthenticator(), n.GetConfiguration(), request)
}

// addDefaultHeader adds the default headers request.
func (n *networkImpl) addDefaultHeader(request *http.Request) {
	// Copy the headers under the lock; the dynamic header functions run after it is released.
	dynamicHeaders, staticHeader := n.headerSnapshot()

	// add/replace request headers by dynamic headers
	for k, determineHeader := range dynamicHeaders {
		existingValues := request.Header.Values(k)
		newValues := determineHeader(existingValues)
		request.Header.Del(k)
		for _, nv := range newValues {
			request.Header.Add(k, nv)
		}
	}

	// add/replace request headers by default headers
	for k, v := range staticHeader {
		request.Header.Del(k)
		for i := range v {
			request.Header.Add(k, v[i])
		}
	}
}

// headerSnapshot returns copies of the dynamic and static header fields.
func (n *networkImpl) headerSnapshot() (map[string]DynamicHeaderFunc, http.Header) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return maps.Clone(n.dynamicHeaders), n.staticHeader.Clone()
}

// state returns a copy of the fields that round trippers are built from.
func (n *networkImpl) state() networkState {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return networkState{
		config:       n.config,
		logger:       n.logger,
		proxy:        n.proxy,
		caPool:       n.caPool,
		errorHandler: n.errorHandler,
		middleware:   slices.Clone(n.middleware),
	}
}

func (n *networkImpl) getUnauthorizedRoundTripper() http.RoundTripper {
	s := n.state()
	//nolint:errcheck // breaking api change needed to fix this
	transport := http.DefaultTransport.(*http.Transport) //nolint:forcetypeassert // panic here is reasonable
	var crt http.RoundTripper = n.configureRoundTripper(transport)

	crt = middleware.NewRetryMiddleware(s.config, s.logger, crt, middleware.WithErrorHandler(s.errorHandler))

	if s.errorHandler != nil {
		crt = middleware.NewNetworkStackErrorHandlerMiddleware(crt, s.errorHandler)
		crt = middleware.NewReponseMiddleware(crt, s.config, s.errorHandler)
	}

	for _, m := range s.middleware {
		crt = m(crt)
	}

	rt := defaultHeadersRoundTripper{
		networkAccess:            n,
		encapsulatedRoundTripper: crt,
		logLevel:                 defaultNetworkLogLevel,
	}
	return &rt
}

func (n *networkImpl) GetRoundTripper() http.RoundTripper {
	rt := n.getUnauthorizedRoundTripper()
	s := n.state()
	return middleware.NewAuthHeaderMiddlewareWithLogger(s.config, n.GetAuthenticator(), rt, s.logger)
}

func (n *networkImpl) configureRoundTripper(base *http.Transport) *http.Transport {
	s := n.state()
	// configure insecure
	insecure := s.config.GetBool(configuration.INSECURE_HTTPS)
	authenticationMechanism := httpauth.AuthenticationMechanismFromString(s.config.GetString(configuration.PROXY_AUTHENTICATION_MECHANISM))
	transport := base.Clone()
	transport = middleware.ApplyTlsConfig(transport, insecure, s.caPool)
	transport = middleware.ConfigureProxy(transport, s.logger, s.proxy, authenticationMechanism)
	return transport
}

func (n *networkImpl) GetHttpClient() *http.Client {
	client := *http.DefaultClient
	client.Transport = n.GetRoundTripper()
	return &client
}

func (n *networkImpl) GetUnauthorizedHttpClient() *http.Client {
	client := *http.DefaultClient
	client.Transport = n.getUnauthorizedRoundTripper()
	return &client
}

// AddRootCAs adds the root CAs from the given PEM file. The pool is copied before the certificates are added and the
// copy is published, so transports that already use the previous pool are not affected. As before, a pool that was
// created (the system pool, when none was set) is published even if the file then fails to load.
func (n *networkImpl) AddRootCAs(pemFileLocation string) error {
	if len(pemFileLocation) == 0 {
		return nil
	}

	n.caMu.Lock()
	defer n.caMu.Unlock()

	n.mu.RLock()
	current := n.caPool
	n.mu.RUnlock()

	var pool *x509.CertPool
	if current == nil {
		var err error
		if pool, err = x509.SystemCertPool(); err != nil {
			return err
		}
	} else {
		pool = current.Clone()
	}

	err := certs.AddCertificatesToPool(pool, pemFileLocation)

	n.mu.Lock()
	defer n.mu.Unlock()
	n.caPool = pool
	return err
}

func (n *networkImpl) GetAuthenticator() auth.Authenticator {
	authClient := n.GetUnauthorizedHttpClient()
	return auth.CreateAuthenticator(n.GetConfiguration(), authClient)
}

func (n *networkImpl) SetLogger(logger *zerolog.Logger) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.logger = logger
}

func (n *networkImpl) SetConfiguration(configuration configuration.Configuration) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.config = configuration
}

func (n *networkImpl) GetLogger() *zerolog.Logger {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.logger
}

func (n *networkImpl) GetConfiguration() configuration.Configuration {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.config
}

func (n *networkImpl) Clone() NetworkAccess {
	n.mu.RLock()
	config := n.config
	logger := n.logger
	staticHeader := n.staticHeader.Clone()
	dynamicHeaders := make(map[string]DynamicHeaderFunc, len(n.dynamicHeaders))
	for key, dynHeaderFunc := range n.dynamicHeaders {
		dynamicHeaders[key] = dynHeaderFunc
	}
	proxyFunc := n.proxy
	errorHandler := n.errorHandler
	middlewares := slices.Clone(n.middleware)
	caPool := n.caPool
	n.mu.RUnlock()

	// config.Clone may take the configuration's own locks, and caPool is never modified once published,
	// so both are handled after the lock is released.
	clone := &networkImpl{
		config:         config.Clone(),
		logger:         logger,
		staticHeader:   staticHeader,
		dynamicHeaders: dynamicHeaders,
		proxy:          proxyFunc,
		errorHandler:   errorHandler,
		middleware:     middlewares,
	}

	if caPool != nil {
		clone.caPool = caPool.Clone()
	}

	return clone
}
