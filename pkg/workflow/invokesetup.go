package workflow

import (
	"sync"

	"github.com/rs/zerolog"

	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/networking"
	networktypes "github.com/snyk/go-application-framework/pkg/networking/network_types"
)

// invokeSetup is the InvokeSetup of one root invocation. Its changes go to the base network stack of the invocation, from
// which the workflows of the invocation derive their network access. Once the pre-invoke hooks have returned, the setup is
// frozen: the nested workflows clone the base from then on, so a later change is ignored and logged.
type invokeSetup struct {
	workflowID Identifier
	config     configuration.Configuration
	base       networking.NetworkAccess
	logger     *zerolog.Logger

	// mu makes a change and the freeze mutually exclusive, so a change never lands after the freeze.
	mu     sync.Mutex
	frozen bool
}

var _ InvokeSetup = (*invokeSetup)(nil)

func newInvokeSetup(id Identifier, config configuration.Configuration, base networking.NetworkAccess, logger *zerolog.Logger) *invokeSetup {
	return &invokeSetup{workflowID: id, config: config, base: base, logger: logger}
}

func (s *invokeSetup) GetWorkflowIdentifier() Identifier {
	return s.workflowID
}

func (s *invokeSetup) GetConfiguration() configuration.Configuration {
	return s.config
}

func (s *invokeSetup) AddMiddleware(middleware networktypes.MiddlewareFunc) {
	s.change("AddMiddleware", func() { s.base.AddMiddleware(middleware) })
}

func (s *invokeSetup) AddHeaderField(key, value string) {
	s.change("AddHeaderField", func() { s.base.AddHeaderField(key, value) })
}

// change applies a change to the base network stack, unless the setup is frozen.
func (s *invokeSetup) change(method string, apply func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.frozen {
		s.logger.Warn().Msgf("InvokeSetup.%s called after the pre-invoke hooks returned, the change is ignored", method)
		return
	}
	apply()
}

// freeze ends the changes of the setup. The engine calls it once all pre-invoke hooks of the invocation have returned.
func (s *invokeSetup) freeze() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.frozen = true
}
