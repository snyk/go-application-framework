//go:build linux || darwin

package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/snyk/go-application-framework/internal/signingclient"
	"github.com/snyk/go-application-framework/internal/signingwire"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

// assertionAsker is the daemon client the system source asks. It is an interface so that the source's own rules
// can be tested without a socket.
type assertionAsker interface {
	SignClientAssertion(ctx context.Context, audience string) (signingwire.Assertion, error)
}

// DetectSystemMachineSource reports whether this machine is managed, and if so returns the source that asks the
// signing daemon for assertions. An unmanaged machine gets a zero value.
//
// The marker and the socket are the compiled-in ones, or the ones under the service directory that config names
// with the internal key signingwire.ServiceDirConfigKey. The key is read on each call and is not cached. The
// directory is a location only: the daemon is still trusted only when its peer runs as the marker's owner.
//
// A directory that cannot be used (relative, or with a socket path too long for this platform) is a configuration
// error. The machine is then reported as managed, and every request fails with that error, so the request does not
// fall through to other credentials. Detection itself never returns an error.
func DetectSystemMachineSource(config configuration.Configuration) SystemMachineSource {
	locations, err := signingwire.Resolve(config.GetString(signingwire.ServiceDirConfigKey))
	if err != nil {
		return SystemMachineSource{Source: &unusableDirectorySource{err: err}, Managed: true}
	}
	return detectSystemMachineSource([]string{locations.Marker}, locations.Socket)
}

// detectSystemMachineSource is DetectSystemMachineSource with the paths injected. The daemon is trusted
// through the marker: the peer must run as the marker's owner.
func detectSystemMachineSource(markerPaths []string, socketPath string) SystemMachineSource {
	markerPath, managed := signingclient.MarkerPresent(markerPaths)
	if !managed {
		return SystemMachineSource{}
	}
	return SystemMachineSource{
		Source: newSystemSource(
			signingclient.New(signingclient.Config{SocketPath: socketPath, MarkerPath: markerPath}),
			socketPath, markerPath, machineSourceFailureTTL,
		),
		Managed: true,
	}
}

// unusableDirectorySource is the source of a managed machine whose service directory cannot be used. It fails every
// request with ErrMachineSourceUnavailable and the configuration error, which names no secret.
type unusableDirectorySource struct {
	err error
}

func (s *unusableDirectorySource) ClientAssertion(context.Context, string) (MachineAssertion, error) {
	return MachineAssertion{}, &sourceError{
		msg:      "machine credential service directory is not usable: " + s.err.Error() + ". " + machineCredentialRemedy,
		sentinel: ErrMachineSourceUnavailable,
	}
}

// newSystemSource returns the source for one registration. It owns the failure cache, so the cache lives as long
// as the registration and is kept per audience.
func newSystemSource(daemon assertionAsker, socketPath, markerPath string, failureTTL time.Duration) *systemSource {
	return &systemSource{
		daemon:     daemon,
		socketPath: socketPath,
		markerPath: markerPath,
		failures:   newFailureCache(failureTTL),
	}
}

// machineCredentialRemedy ends every message that blocks a request on this machine. It describes the way out
// and holds no secret: the user's own credentials, or an administrator.
const machineCredentialRemedy = "To use your own credentials, set a personal access token or run `snyk auth`. " +
	"Otherwise contact your administrator."

// systemSource converts the daemon's answers to MachineAssertion and to the Err sentinels. Its messages name
// the socket and the marker so that the user knows what to ask an administrator about.
type systemSource struct {
	daemon     assertionAsker
	socketPath string
	markerPath string
	failures   *failureCache
}

// ClientAssertion asks the daemon, and reuses a recent unavailable answer for the same audience.
func (s *systemSource) ClientAssertion(ctx context.Context, audience string) (MachineAssertion, error) {
	return s.failures.call(ctx, audience, func(ctx context.Context) (MachineAssertion, error) {
		assertion, err := s.daemon.SignClientAssertion(ctx, audience)
		if err != nil {
			return MachineAssertion{}, s.sourceError(err, audience)
		}
		return MachineAssertion{ClientID: assertion.ClientID, Assertion: assertion.Assertion}, nil
	})
}

func (s *systemSource) sourceError(err error, audience string) error {
	var failure *signingwire.FailureError
	if errors.As(err, &failure) {
		switch failure.Code {
		case signingwire.CodeNotEnrolled:
			return &sourceError{
				msg:      "machine credential service reports no credential. " + machineCredentialRemedy,
				sentinel: ErrMachineSourceNotEnrolled,
			}
		case signingwire.CodeDenied:
			return &sourceError{
				msg:      "denied by the machine credential service. " + machineCredentialRemedy,
				sentinel: ErrMachineSourceDenied,
			}
		case signingwire.CodeAudienceNotAllowed:
			return &sourceError{
				msg:      fmt.Sprintf("API URL not enrolled for this machine (requested audience %q). %s", audience, machineCredentialRemedy),
				sentinel: ErrMachineSourceDenied,
			}
		case signingwire.CodeUnsupportedOp, signingwire.CodeBadRequest:
			// The request does not match what the service understands: a version mismatch or a client bug.
			return &sourceError{
				msg:      "the machine credential service does not support this request (bad request or protocol version mismatch): upgrade the signing service or the CLI",
				sentinel: ErrMachineSourceUnsupported,
			}
		default:
			// internal and any code this client does not know: fail closed.
			return s.unavailable("the signing service failed", nil)
		}
	}
	var unavailableErr *signingwire.UnavailableError
	if errors.As(err, &unavailableErr) {
		return s.unavailable(unavailableErr.Reason, unavailableErr.Cause)
	}
	return s.unavailable("unexpected error", nil)
}

// unavailable is the message for a source that could not answer. cause is the caller's context error when the
// caller ended the request, and nil otherwise.
func (s *systemSource) unavailable(reason string, cause error) error {
	return &sourceError{
		msg: fmt.Sprintf("machine credential service unavailable (%s) at %s. This machine uses a machine credential "+
			"by default (marker %s). %s If the machine is no longer managed, an administrator must remove the marker.",
			reason, s.socketPath, s.markerPath, machineCredentialRemedy),
		sentinel: ErrMachineSourceUnavailable,
		cause:    cause,
	}
}

// sourceError has a fixed message. It matches its sentinel with errors.Is, and its cause too when there is one.
type sourceError struct {
	msg      string
	sentinel error
	cause    error
}

func (e *sourceError) Error() string { return e.msg }

func (e *sourceError) Unwrap() []error {
	if e.cause == nil {
		return []error{e.sentinel}
	}
	return []error{e.sentinel, e.cause}
}
