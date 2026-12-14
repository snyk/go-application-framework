//go:build linux || darwin

package signingd

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/internal/signingwire"
)

// answer returns the daemon's response to one request payload. The audience is matched byte for byte
// against the allowlist, and the assertion claims come from the identity alone, never from the request.
func answer(ctx context.Context, store KeyStore, payload []byte) signingwire.Response {
	var req signingwire.Request
	if err := json.Unmarshal(payload, &req); err != nil || req.V != signingwire.Version {
		return failure(signingwire.CodeBadRequest, "malformed request")
	}
	if req.Op != signingwire.OpSignClientAssertion {
		return failure(signingwire.CodeUnsupportedOp, "unsupported operation")
	}
	audience := req.Args.Audience
	if audience == "" {
		return failure(signingwire.CodeBadRequest, "audience is required")
	}

	credential, audiences, err := store.Load(ctx)
	if errors.Is(err, ErrNotEnrolled) {
		return failure(signingwire.CodeNotEnrolled, "this machine has no credential")
	}
	if err != nil {
		return failure(signingwire.CodeInternal, "credential store unavailable")
	}
	if !slices.Contains(audiences, audience) {
		return failure(signingwire.CodeAudienceNotAllowed, "audience is not enrolled for this machine")
	}

	assertion, err := machineenrollment.ClientAssertion(credential.Key, credential.ClientID, audience, time.Now())
	if err != nil {
		return failure(signingwire.CodeInternal, "signing failed")
	}
	return signingwire.Response{
		V:  signingwire.Version,
		OK: true,
		Result: &signingwire.Assertion{
			ClientID:      credential.ClientID,
			AssertionType: machineenrollment.ClientAssertionType,
			Assertion:     assertion,
		},
	}
}

func failure(code, message string) signingwire.Response {
	return signingwire.Response{
		V:     signingwire.Version,
		OK:    false,
		Error: &signingwire.ErrorBody{Code: code, Message: message},
	}
}
