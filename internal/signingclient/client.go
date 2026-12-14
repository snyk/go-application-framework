//go:build linux || darwin

// Package signingclient asks the machine credential daemon for a client assertion over its Unix socket.
// It decides whether the daemon is trusted before it sends anything, and it treats the answer as untrusted
// data. It imports signingwire, and machineenrollment for the assertion type constant, and never pkg/auth.
package signingclient

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"time"

	"github.com/snyk/go-application-framework/internal/fileowner"
	"github.com/snyk/go-application-framework/internal/peercred"
	"github.com/snyk/go-application-framework/internal/signingwire"
)

// defaultTimeout bounds one whole exchange, dial included.
const defaultTimeout = 2 * time.Second

// errNotUnix is returned when the connection is not a Unix socket, which the peer check requires.
var errNotUnix = peercred.ErrNotUnix

// Config is where the daemon is and which machine marker vouches for it.
type Config struct {
	SocketPath string
	// MarkerPath is the managed marker. The daemon must run as the owner of this file.
	MarkerPath string
	// Timeout bounds one exchange. Zero means the default of 2 seconds.
	Timeout time.Duration
	// ownerOf reads the owner uid of the marker. It is nil in production, and tests replace it to model
	// a different owner, which cannot be created without root.
	ownerOf func(fs.FileInfo) (uint32, bool)
}

// Client requests client assertions. It holds no state between calls and is safe for concurrent use.
type Client struct {
	cfg Config
}

// New returns a Client for cfg.
func New(cfg Config) *Client {
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultTimeout
	}
	if cfg.ownerOf == nil {
		cfg.ownerOf = fileowner.Owner
	}
	return &Client{cfg: cfg}
}

// SignClientAssertion asks the daemon for an assertion addressed to audience. It returns a
// *signingwire.FailureError when the daemon answered with an error, and an error matching
// signingwire.ErrUnavailable when it could not be reached, trusted or understood.
//
// If the caller's context ends the exchange, the error is unavailable and wraps the context's error, so that
// errors.Is reports the cancellation or the deadline. Nothing is retried or substituted.
func (c *Client) SignClientAssertion(callerCtx context.Context, audience string) (signingwire.Assertion, error) {
	answer, err := c.signClientAssertion(callerCtx, audience)
	var unavailableErr *signingwire.UnavailableError
	if err != nil && errors.As(err, &unavailableErr) && callerCtx.Err() != nil {
		return signingwire.Assertion{}, &signingwire.UnavailableError{Reason: "request ended by the caller", Cause: callerCtx.Err()}
	}
	return answer, err
}

func (c *Client) signClientAssertion(callerCtx context.Context, audience string) (signingwire.Assertion, error) {
	ctx, cancel := context.WithTimeout(callerCtx, c.cfg.Timeout)
	defer cancel()

	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", c.cfg.SocketPath)
	if err != nil {
		return signingwire.Assertion{}, unavailable("socket not reachable")
	}
	defer func() { _ = conn.Close() }()
	// The timeout is set before the cancellation hook is registered, so that a cancellation during the trust
	// check is never overwritten by this deadline. A canceled context then interrupts a blocked read or write
	// at once, instead of waiting for the timeout.
	if deadline, ok := ctx.Deadline(); ok {
		if deadlineErr := conn.SetDeadline(deadline); deadlineErr != nil {
			return signingwire.Assertion{}, &signingwire.UnavailableError{Reason: "deadline not set", Cause: deadlineErr}
		}
	}
	// If the deadline cannot be set now, the hook closes the connection, so a blocked read or write still returns.
	stop := context.AfterFunc(ctx, func() {
		if deadlineErr := conn.SetDeadline(time.Now()); deadlineErr != nil {
			_ = conn.Close()
		}
	})
	defer stop()

	if err = c.checkTrust(conn); err != nil {
		return signingwire.Assertion{}, err
	}

	request, err := json.Marshal(signingwire.Request{
		V:    signingwire.Version,
		Op:   signingwire.OpSignClientAssertion,
		Args: signingwire.SignArgs{Audience: audience},
	})
	if err != nil {
		return signingwire.Assertion{}, unavailable("request not encoded")
	}
	if err = signingwire.WriteFrame(conn, request); err != nil {
		return signingwire.Assertion{}, unavailable("request not sent")
	}
	payload, err := signingwire.ReadFrame(conn)
	if err != nil {
		return signingwire.Assertion{}, unavailable("no valid response")
	}

	var response signingwire.Response
	if err = json.Unmarshal(payload, &response); err != nil {
		return signingwire.Assertion{}, unavailable("response is not valid")
	}
	if !response.OK {
		if response.Error == nil {
			return signingwire.Assertion{}, unavailable("response is not valid")
		}
		return signingwire.Assertion{}, &signingwire.FailureError{Code: response.Error.Code, Message: response.Error.Message}
	}
	if response.Result == nil {
		return signingwire.Assertion{}, unavailable("response is not valid")
	}
	if err = checkAssertion(*response.Result, audience, time.Now()); err != nil {
		return signingwire.Assertion{}, err
	}
	return *response.Result, nil
}

func unavailable(reason string) error {
	return &signingwire.UnavailableError{Reason: reason}
}
