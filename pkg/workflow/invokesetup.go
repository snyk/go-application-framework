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

// networkAccessGuard is the network access that a pre-invoke hook gets. It forwards every method of the base network access
// except AddErrorHandler. This is a deny-list: a method that is added to networking.NetworkAccess later is forwarded unless
// it is listed here.
type networkAccessGuard struct {
	networking.NetworkAccess
}

// AddErrorHandler panics. It replaces the error handler of the invocation instead of chaining it, so a hook that called it
// would silently stop the error collection of the invocation. The hook runner recovers and logs the panic.
func (networkAccessGuard) AddErrorHandler(networktypes.ErrorHandlerFunc) {
	panic("AddErrorHandler is not supported in a pre-invoke hook: it replaces the error handler of the invocation")
}
