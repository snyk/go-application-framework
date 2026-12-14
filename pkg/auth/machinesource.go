package auth

import (
	"context"
	"errors"
	"sync"

	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

// MachineAssertion is a client assertion for the machine's client id. Its assertion type is currently always the
// JWT bearer URN (machineenrollment.ClientAssertionType), so it is not a field yet. The struct may gain fields,
// so callers must build it with keyed literals only.
type MachineAssertion struct {
	ClientID  string
	Assertion string
}

// MachineClientAssertionSource supplies client assertions without exposing the machine's key.
//
// ClientAssertion must honour ctx: its deadline and cancellation bound the call. It must be safe for
// concurrent use, because the authenticator calls it both under and outside its refresh mutex.
// Each call should return a new assertion.
type MachineClientAssertionSource interface {
	ClientAssertion(ctx context.Context, audience string) (MachineAssertion, error)
}

// SystemMachineSource is the machine's source as detected on this host. Source is set only when Managed is
// true. Its fields may gain members, but existing members keep their meaning.
type SystemMachineSource struct {
	Source  MachineClientAssertionSource
	Managed bool
}

// Errors a MachineClientAssertionSource reports. They are distinct from ErrNoStoredClientCredential and
// from machinecredential.ErrNotEnrolled: those mean "fall through to other authentication", which must
// not happen on a managed machine.
var (
	// ErrMachineSourceUnavailable means the source could not produce an assertion: it was unreachable, not
	// trusted, timed out, or answered something unusable.
	ErrMachineSourceUnavailable = errors.New("machine credential service unavailable")
	// ErrMachineSourceDenied means the source refused the request on policy: the audience is not enrolled
	// or the request is denied.
	ErrMachineSourceDenied = errors.New("machine credential service denied the request")
	// ErrMachineSourceUnsupported means the source does not understand the request: a version mismatch between
	// the CLI and the signing service, or a client bug. It is not a reachability failure.
	ErrMachineSourceUnsupported = errors.New("machine credential service does not support this request")
	// ErrMachineSourceNotEnrolled means the source holds no credential for this machine.
	ErrMachineSourceNotEnrolled = errors.New("machine credential service reports no credential")
)

// errMachineSourceMisconfigured is returned when a machine source is registered with a value that is not a
// MachineClientAssertionSource. This is a broken installation, not a choice, so the request fails whatever the
// OAuth flag, rather than treating the registration as absent.
var errMachineSourceMisconfigured = machinecredential.ErrRegistrationMisconfigured

// registeredMachineSource is the one typed check of a machine source registration, shared by the
// authenticator and the tenant lookup. A registration of the wrong type is an error, never an absent source.
func registeredMachineSource(c configuration.Configuration) (MachineClientAssertionSource, bool, error) {
	source, registered, ok := machinecredential.Registered[MachineClientAssertionSource](c)
	if registered && !ok {
		return nil, true, errMachineSourceMisconfigured
	}
	return source, registered, nil
}

// SetMachineClientAssertionSource registers source on c, so that an authenticator built from c mints
// with it when the machine has no stored credential of its own. The registration is a default function,
// so it survives Clone and Derive. A nil source registers nothing. The registration is stored as given:
// any caching is the source's own concern.
func SetMachineClientAssertionSource(c configuration.Configuration, source MachineClientAssertionSource) {
	if source == nil {
		return
	}
	machinecredential.Register(c, source)
}

// machineAssertionProvider adapts a MachineClientAssertionSource to ClientAssertionProvider. The client id
// comes from the source, not from the authenticator, and is stored under a mutex: refresh and token
// exchange call ClientAssertion from paths that hold different locks.
type machineAssertionProvider struct {
	source MachineClientAssertionSource

	mu       sync.Mutex
	clientID string
}

func (p *machineAssertionProvider) ClientAssertion(ctx context.Context, _ string, tokenURL string) (string, string, error) {
	_, assertionType, assertion, err := p.mint(ctx, tokenURL)
	return assertionType, assertion, err
}

// mint returns the client id, assertion type and assertion from one call to the source, so that the id
// always belongs to the assertion it is sent with. The stored id only feeds error messages.
func (p *machineAssertionProvider) mint(ctx context.Context, tokenURL string) (string, string, string, error) {
	assertion, err := p.source.ClientAssertion(ctx, tokenURL)
	if err != nil {
		return "", "", "", err
	}
	if assertion.ClientID == "" || assertion.Assertion == "" {
		return "", "", "", ErrMachineSourceUnavailable
	}
	p.mu.Lock()
	p.clientID = assertion.ClientID
	p.mu.Unlock()
	return assertion.ClientID, machineenrollment.ClientAssertionType, assertion.Assertion, nil
}

// assertedClientID returns the client id of the latest assertion, or "" before the first one.
func (p *machineAssertionProvider) assertedClientID() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.clientID
}

// isMachineSourceError reports whether err came from a machine source rather than from the token endpoint.
func isMachineSourceError(err error) bool {
	return errors.Is(err, ErrMachineSourceUnavailable) ||
		errors.Is(err, ErrMachineSourceUnsupported) ||
		errors.Is(err, ErrMachineSourceDenied) ||
		errors.Is(err, ErrMachineSourceNotEnrolled)
}
