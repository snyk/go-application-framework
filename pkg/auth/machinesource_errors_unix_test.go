//go:build linux || darwin

package auth

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/snyk/go-application-framework/internal/signingwire"
)

// Each daemon answer maps to one sentinel. Daemon message text never reaches the error.
func TestSystemSource_SourceErrorMapsEachAnswerToItsSentinel(t *testing.T) {
	source := &systemSource{socketPath: "/run/snyk/signing.v1.sock", markerPath: "/etc/snyk/managed"}
	const audience = "https://api.example.test/oauth2/token"
	cases := map[string]struct {
		err      error
		sentinel error
		contains string
	}{
		"not enrolled": {&signingwire.FailureError{Code: signingwire.CodeNotEnrolled, Message: "daemon-secret"}, ErrMachineSourceNotEnrolled, ""},
		"denied":       {&signingwire.FailureError{Code: signingwire.CodeDenied, Message: "daemon-secret"}, ErrMachineSourceDenied, ""},
		"audience not allowed": {&signingwire.FailureError{Code: signingwire.CodeAudienceNotAllowed, Message: "daemon-secret"},
			ErrMachineSourceDenied, audience},
		"unsupported op":  {&signingwire.FailureError{Code: signingwire.CodeUnsupportedOp, Message: "daemon-secret"}, ErrMachineSourceUnsupported, "upgrade the signing service"},
		"bad request":     {&signingwire.FailureError{Code: signingwire.CodeBadRequest, Message: "daemon-secret"}, ErrMachineSourceUnsupported, "upgrade the signing service"},
		"internal":        {&signingwire.FailureError{Code: signingwire.CodeInternal, Message: "daemon-secret"}, ErrMachineSourceUnavailable, "the signing service failed"},
		"unknown code":    {&signingwire.FailureError{Code: "something_new", Message: "daemon-secret"}, ErrMachineSourceUnavailable, "the signing service failed"},
		"unavailable":     {&signingwire.UnavailableError{Reason: "socket not reachable"}, ErrMachineSourceUnavailable, "socket not reachable"},
		"unexpected type": {errors.New("plain"), ErrMachineSourceUnavailable, "unexpected error"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := source.sourceError(tc.err, audience)

			assert.True(t, errors.Is(err, tc.sentinel), "got %v", err)
			assert.NotContains(t, err.Error(), "daemon-secret")
			if tc.contains != "" {
				assert.Contains(t, err.Error(), tc.contains)
			}
		})
	}
}

// Every message that stops a request on a machine source gives the same way out: the user's own credentials, or an
// administrator. The text describes the default, not an override, and holds no secret.
func TestSystemSource_EveryBlockingMessageGivesTheRemedy(t *testing.T) {
	source := &systemSource{socketPath: "/run/snyk/signing.v1.sock", markerPath: "/etc/snyk/managed"}
	const audience = "https://api.example.test/oauth2/token"
	failures := map[string]error{
		"unavailable":   &signingwire.UnavailableError{Reason: "socket not reachable"},
		"not enrolled":  &signingwire.FailureError{Code: signingwire.CodeNotEnrolled, Message: "daemon-secret"},
		"denied":        &signingwire.FailureError{Code: signingwire.CodeDenied, Message: "daemon-secret"},
		"audience":      &signingwire.FailureError{Code: signingwire.CodeAudienceNotAllowed, Message: "daemon-secret"},
		"unknown error": errors.New("plain"),
	}
	for name, failure := range failures {
		t.Run(name, func(t *testing.T) {
			err := source.sourceError(failure, audience)

			assert.Contains(t, err.Error(), "set a personal access token or run `snyk auth`")
			assert.Contains(t, err.Error(), "contact your administrator")
			assert.NotContains(t, err.Error(), "overrides")
			assert.NotContains(t, err.Error(), "daemon-secret")
		})
	}
}

// Version skew is not a reachability failure: the message names the version, and does not send the user to an
// administrator.
func TestSystemSource_VersionSkewIsUnsupportedWithAnUpgradeHint(t *testing.T) {
	source := &systemSource{socketPath: "/run/snyk/signing.v1.sock", markerPath: "/etc/snyk/managed"}
	for _, code := range []string{signingwire.CodeUnsupportedOp, signingwire.CodeBadRequest} {
		err := source.sourceError(&signingwire.FailureError{Code: code, Message: "daemon-secret"}, "https://api.example.test/oauth2/token")

		assert.ErrorIs(t, err, ErrMachineSourceUnsupported, code)
		assert.False(t, errors.Is(err, ErrMachineSourceUnavailable), "%s is not an unavailable service", code)
		assert.Contains(t, err.Error(), "upgrade the signing service or the CLI")
		assert.NotContains(t, err.Error(), "administrator")
		assert.NotContains(t, err.Error(), "daemon-secret")
	}
}

// When the caller's context ended, the unavailable error wraps the context's error and still matches the
// sentinel. The caller can tell its own cancellation from an unreachable daemon, and nothing falls back.
func TestSystemSource_CallerCancellationIsWrappedAndStillUnavailable(t *testing.T) {
	source := &systemSource{socketPath: "/run/snyk/signing.v1.sock", markerPath: "/etc/snyk/managed"}
	cause := &signingwire.UnavailableError{Reason: "no valid response", Cause: context.Canceled}

	err := source.sourceError(cause, "https://api.example.test/oauth2/token")

	assert.ErrorIs(t, err, context.Canceled)
	assert.ErrorIs(t, err, ErrMachineSourceUnavailable)
	assert.Contains(t, err.Error(), "no valid response")
}
