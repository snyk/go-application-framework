package workflow

import (
	"net/http"

	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/networking"
)

// CreateNetworkAccessFromEngine returns the network access that uses the given configuration for its credentials and host.
// The network access of the engine is returned when it is bound to the given configuration, otherwise a clone bound to the
// given one. Through the engine of an invocation, the network access is the base stack of the invocation tree, which is
// bound to the configuration of the invocation.
// The result may be the engine's shared instance, so callers must only read from it, never mutate it.
func CreateNetworkAccessFromEngine(engine Engine, config configuration.Configuration) networking.NetworkAccess {
	access := engine.GetNetworkAccess()
	if config == access.GetConfiguration() {
		return access
	}

	return CreateNetworkAccess(access, config)
}

// CreateNetworkAccess always returns a fresh clone of base bound to the given configuration.
// It does not call engine accessors, so it is safe to use while the engine lock is held.
func CreateNetworkAccess(base networking.NetworkAccess, config configuration.Configuration) networking.NetworkAccess {
	networkAccess := base.Clone()
	networkAccess.SetConfiguration(config)
	return networkAccess
}

type configBoundNetworkAccess struct {
	networking.NetworkAccess
	config configuration.Configuration
}

func newConfigBoundNetworkAccess(base networking.NetworkAccess, config configuration.Configuration) networking.NetworkAccess {
	return &configBoundNetworkAccess{NetworkAccess: base, config: config}
}

func (v *configBoundNetworkAccess) bound() networking.NetworkAccess {
	return CreateNetworkAccess(v.NetworkAccess, v.config)
}

func (v *configBoundNetworkAccess) GetConfiguration() configuration.Configuration {
	return v.config
}

func (v *configBoundNetworkAccess) GetHttpClient() *http.Client {
	return v.bound().GetHttpClient()
}

func (v *configBoundNetworkAccess) GetUnauthorizedHttpClient() *http.Client {
	return v.bound().GetUnauthorizedHttpClient()
}

func (v *configBoundNetworkAccess) GetRoundTripper() http.RoundTripper {
	return v.bound().GetRoundTripper()
}

func (v *configBoundNetworkAccess) AddHeaders(request *http.Request) error {
	return v.bound().AddHeaders(request)
}

func (v *configBoundNetworkAccess) GetAuthenticator() auth.Authenticator {
	return v.bound().GetAuthenticator()
}

func (v *configBoundNetworkAccess) Clone() networking.NetworkAccess {
	return v.bound()
}
