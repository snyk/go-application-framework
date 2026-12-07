package workflow

import (
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/networking"
	networktypes "github.com/snyk/go-application-framework/pkg/networking/network_types"
)

// invokeSetup is the InvokeSetup of one root invocation.
type invokeSetup struct {
	workflowID    Identifier
	config        configuration.Configuration
	networkAccess networking.NetworkAccess
}

var _ InvokeSetup = (*invokeSetup)(nil)

func newInvokeSetup(id Identifier, config configuration.Configuration, base networking.NetworkAccess) *invokeSetup {
	return &invokeSetup{workflowID: id, config: config, networkAccess: networkAccessGuard{NetworkAccess: base}}
}

func (s *invokeSetup) GetWorkflowIdentifier() Identifier {
	return s.workflowID
}

func (s *invokeSetup) GetConfiguration() configuration.Configuration {
	return s.config
}

func (s *invokeSetup) GetNetworkAccess() networking.NetworkAccess {
	return s.networkAccess
}

// networkAccessGuard forwards every method of the base network access except AddErrorHandler. That panics because it
// replaces, rather than chains, the error handler of the invocation. A deny-list: a method added to
// networking.NetworkAccess is forwarded unless it is listed here.
type networkAccessGuard struct {
	networking.NetworkAccess
}

// AddErrorHandler panics; the hook runner recovers and logs it.
func (networkAccessGuard) AddErrorHandler(networktypes.ErrorHandlerFunc) {
	panic("AddErrorHandler is not supported in a pre-invoke hook: it replaces the error handler of the invocation")
}
