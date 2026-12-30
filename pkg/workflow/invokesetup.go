package workflow

import (
	"context"
	"reflect"

	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/networking"
	networktypes "github.com/snyk/go-application-framework/pkg/networking/network_types"
)

// invokeSetup is the InvokeSetup of one root invocation.
type invokeSetup struct {
	workflowID    Identifier
	config        configuration.Configuration
	networkAccess networking.NetworkAccess
	values        []contextValue
}

type contextValue struct{ key, value any }

var _ InvokeSetup = (*invokeSetup)(nil)

func newInvokeSetup(id Identifier, config configuration.Configuration, base networking.NetworkAccess) *invokeSetup {
	return &invokeSetup{workflowID: id, config: config, networkAccess: guardNetworkAccess(newConfigBoundNetworkAccess(base, config))}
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

func (s *invokeSetup) SetContextValue(key, value any) {
	// Fail here, inside the hook where the runner recovers, rather than in bindValues, where context.WithValue would panic.
	if key == nil || !reflect.TypeOf(key).Comparable() {
		panic("SetContextValue needs a comparable, non-nil key")
	}
	s.values = append(s.values, contextValue{key, value})
}

// bindValues returns ctx with the values that the pre-invoke hooks set, bound in order.
func (s *invokeSetup) bindValues(ctx context.Context) context.Context {
	for _, v := range s.values {
		ctx = context.WithValue(ctx, v.key, v.value)
	}
	return ctx
}

// guardNetworkAccess returns the view of base that a hook gets: see networkAccessGuard.
func guardNetworkAccess(base networking.NetworkAccess) networking.NetworkAccess {
	return &networkAccessGuard{NetworkAccess: base}
}

// networkAccessGuard is the network access that a hook gets for the invocation tree it runs in. It forwards every method of the
// base except AddErrorHandler, AddRootCAs and SetConfiguration, which panic. The first replaces the error handler of the
// invocation, the second widens the trust of every request of the tree, and the third replaces its configuration. The hook
// runner recovers and logs the panic. A deny-list: a method added to networking.NetworkAccess is forwarded unless it is listed
// here. Clone is forwarded too, so a clone carries no guard: it is independent of the invocation.
//
// The guard wraps only the view of a hook. The base itself stays unguarded, so a workflow that a hook invokes runs on it, as an
// ordinary workflow does.
type networkAccessGuard struct {
	networking.NetworkAccess
}

// AddErrorHandler panics; the hook runner recovers and logs it.
func (*networkAccessGuard) AddErrorHandler(networktypes.ErrorHandlerFunc) {
	panic("AddErrorHandler is not supported in an invoke hook: it replaces the error handler of the invocation")
}

// AddRootCAs panics; the hook runner recovers and logs it.
func (*networkAccessGuard) AddRootCAs(string) error {
	panic("AddRootCAs is not supported in an invoke hook: it widens the trust of every request of the invocation tree")
}

// SetConfiguration panics; the hook runner recovers and logs it.
func (*networkAccessGuard) SetConfiguration(configuration.Configuration) {
	panic("SetConfiguration is not supported in an invoke hook: the configuration of an invocation is fixed")
}
