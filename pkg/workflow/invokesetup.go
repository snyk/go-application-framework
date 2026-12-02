package workflow

import (
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/networking"
	networktypes "github.com/snyk/go-application-framework/pkg/networking/network_types"
)

// invokeSetup is the InvokeSetup of one root invocation. Its changes go to the base network stack of the invocation.
type invokeSetup struct {
	workflowID Identifier
	config     configuration.Configuration
	base       networking.NetworkAccess
}

var _ InvokeSetup = (*invokeSetup)(nil)

func newInvokeSetup(id Identifier, config configuration.Configuration, base networking.NetworkAccess) *invokeSetup {
	return &invokeSetup{workflowID: id, config: config, base: base}
}

func (s *invokeSetup) GetWorkflowIdentifier() Identifier {
	return s.workflowID
}

func (s *invokeSetup) GetConfiguration() configuration.Configuration {
	return s.config
}

func (s *invokeSetup) AddMiddleware(middleware networktypes.MiddlewareFunc) {
	s.base.AddMiddleware(middleware)
}

func (s *invokeSetup) AddHeaderField(key, value string) {
	s.base.AddHeaderField(key, value)
}
