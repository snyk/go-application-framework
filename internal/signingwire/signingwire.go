// Package signingwire defines the frame format, messages and error values of the machine credential
// signing socket. Both the client and the daemon use it, and it imports nothing from the framework, so
// that neither side depends on the other.
package signingwire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Version is the protocol version carried in every message. It is advisory: the socket name carries
// the compatibility version.
const Version = 1

// OpSignClientAssertion is the only operation of protocol version 1.
const OpSignClientAssertion = "sign_client_assertion"

// MaxFrameBytes caps the JSON payload of a frame in both directions. A larger frame is a new socket
// version.
const MaxFrameBytes = 16384

// Error codes an answering daemon may return. A code outside this set is treated as unavailable by
// the client.
const (
	CodeNotEnrolled        = "not_enrolled"
	CodeDenied             = "denied"
	CodeAudienceNotAllowed = "audience_not_allowed"
	CodeBadRequest         = "bad_request"
	CodeUnsupportedOp      = "unsupported_op"
	CodeInternal           = "internal"
)

// MaxClientIDBytes is the longest client id the protocol carries.
const MaxClientIDBytes = 256

// ValidClientID reports whether id is 1 to MaxClientIDBytes bytes of printable ASCII: no control character, no
// space, no byte of 0x80 or above. The client checks each reply with it, and the daemon checks its key file with
// it, so a client id that the daemon accepts is one the client accepts.
func ValidClientID(id string) bool {
	if id == "" || len(id) > MaxClientIDBytes {
		return false
	}
	for i := 0; i < len(id); i++ {
		if id[i] <= ' ' || id[i] == 0x7f || id[i] >= 0x80 {
			return false
		}
	}
	return true
}

// ErrUnavailable matches every failure to get a usable answer from the daemon: unreachable, untrusted,
// timed out, or an answer that is not valid. An answered error is a FailureError instead.
var ErrUnavailable = errors.New("machine credential service unavailable")

// ErrFrameTooLarge is returned for a frame whose declared payload exceeds MaxFrameBytes.
var ErrFrameTooLarge = errors.New("frame exceeds the size limit")

// UnavailableError reports a daemon that could not be reached or trusted, or whose answer was unusable.
// Reason is a fixed string written by the client, never an operating system or decoder message.
// Cause is the caller's context error when the caller's context ended the exchange, the local error when the
// connection could not be prepared, and nil otherwise, so that errors.Is reports the cancellation or the deadline. The exchange is still unavailable: nothing falls back.
type UnavailableError struct {
	Reason string
	Cause  error
}

func (e *UnavailableError) Error() string { return e.Reason }

// Is makes errors.Is(err, ErrUnavailable) true.
func (e *UnavailableError) Is(target error) bool { return target == ErrUnavailable }

// Unwrap returns Cause, which may be nil.
func (e *UnavailableError) Unwrap() error { return e.Cause }

// FailureError is an error the daemon answered with. Message is a fixed string from the daemon.
type FailureError struct {
	Code    string
	Message string
}

func (e *FailureError) Error() string { return fmt.Sprintf("%s: %s", e.Code, e.Message) }

// Request is a client message.
type Request struct {
	V    int      `json:"v"`
	Op   string   `json:"op"`
	Args SignArgs `json:"args"`
}

// SignArgs are the arguments of OpSignClientAssertion.
type SignArgs struct {
	Audience string `json:"audience"`
}

// Response is a daemon message: either Result or Error is set, according to OK.
type Response struct {
	V      int        `json:"v"`
	OK     bool       `json:"ok"`
	Result *Assertion `json:"result,omitempty"`
	Error  *ErrorBody `json:"error,omitempty"`
}

// Assertion is a successful answer: the client id and the assertion for it.
type Assertion struct {
	ClientID      string `json:"client_id"`
	AssertionType string `json:"assertion_type"`
	Assertion     string `json:"assertion"`
}

// ErrorBody is a failed answer.
type ErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// WriteFrame writes payload as one frame: a 4-byte big-endian length followed by the payload.
func WriteFrame(w io.Writer, payload []byte) error {
	if len(payload) > MaxFrameBytes {
		return ErrFrameTooLarge
	}
	frame := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(payload)))
	copy(frame[4:], payload)
	_, err := w.Write(frame)
	return err
}

// ReadFrame reads one frame and returns its payload. A declared length above MaxFrameBytes is rejected
// before any payload is read, so the caller can close the connection without a response.
func ReadFrame(r io.Reader) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(header[:])
	if n > MaxFrameBytes {
		return nil, ErrFrameTooLarge
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}
