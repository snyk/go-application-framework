//go:build linux || darwin

package signingclient

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/internal/signingwire"
)

// Limits on the daemon's reply, frozen for socket v1 with the reply contract. The reply is untrusted input: a
// daemon that is trusted by peer uid can still be a rogue or broken answerer, so nothing in it is used before
// these checks pass.
//
//   - The maximum assertion lifetime is ten minutes: exp must be in (now, now+10 min].
//   - The maximum assertion size is the frame limit. The assertion travels in one frame, so no larger reply can
//     arrive, and deriving the limit from the frame keeps the two from drifting apart. It is not a separate
//     8 KiB literal.
//   - The client id is 1 to 256 bytes of printable ASCII: no control character, no space, no byte of 0x80 or above.
//   - aud must be a JSON string equal to the token URL. A one-element array is refused on purpose: the daemon
//     signs a single string, and accepting an array would widen the reply contract.
const (
	maxAssertionBytes    = signingwire.MaxFrameBytes
	maxClaimBytes        = 256
	maxAssertionLifetime = 10 * time.Minute
)

// checkAssertion checks that a reply is an assertion for this request and nothing else. The signature is
// NOT verified: the client has no key, and the token endpoint verifies it. The claims are read so that a
// reply for another client or another token URL is refused here, before it reaches the token request.
// Every failure carries a fixed reason.
func checkAssertion(a signingwire.Assertion, audience string, now time.Time) error {
	if err := checkAssertionEnvelope(a); err != nil {
		return err
	}
	parts := strings.Split(a.Assertion, ".")
	if err := checkHeader(parts[0]); err != nil {
		return err
	}
	claims, err := decodeClaims(parts[1])
	if err != nil {
		return unavailable("response assertion is not valid")
	}
	if err := checkParties(claims, a.ClientID, audience); err != nil {
		return err
	}
	if err := checkExpiry(claims, now); err != nil {
		return err
	}
	return checkJTI(claims)
}

// checkAssertionEnvelope checks the reply fields before the assertion is parsed: the assertion type, the client
// id, and an assertion of three non-empty segments within the frame limit.
func checkAssertionEnvelope(a signingwire.Assertion) error {
	if a.AssertionType != machineenrollment.ClientAssertionType {
		return unavailable("response assertion type is not supported")
	}
	if !signingwire.ValidClientID(a.ClientID) {
		return unavailable("response client id is not valid")
	}
	if a.Assertion == "" || len(a.Assertion) > maxAssertionBytes {
		return unavailable("response assertion is not valid")
	}
	parts := strings.Split(a.Assertion, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return unavailable("response assertion is not valid")
	}
	return nil
}

// checkParties requires iss and sub to be the client id, and aud to be the token URL the request was for.
func checkParties(claims map[string]any, clientID, audience string) error {
	if iss, ok := claims["iss"].(string); !ok || iss != clientID {
		return unavailable("response iss does not match the client id")
	}
	if sub, ok := claims["sub"].(string); !ok || sub != clientID {
		return unavailable("response sub does not match the client id")
	}
	if aud, ok := claims["aud"].(string); !ok || aud != audience {
		return unavailable("response aud does not match the token URL")
	}
	return nil
}

// checkExpiry requires exp to be an integer within the assertion lifetime after now.
func checkExpiry(claims map[string]any, now time.Time) error {
	exp, ok := claims["exp"].(json.Number)
	if !ok {
		return unavailable("response exp is not valid")
	}
	seconds, err := exp.Int64()
	if err != nil {
		return unavailable("response exp is not valid")
	}
	expiry := time.Unix(seconds, 0)
	if !expiry.After(now) || expiry.After(now.Add(maxAssertionLifetime)) {
		return unavailable("response exp is not within ten minutes")
	}
	return nil
}

// checkJTI requires a non-empty jti of at most maxClaimBytes.
func checkJTI(claims map[string]any) error {
	if jti, ok := claims["jti"].(string); !ok || jti == "" || len(jti) > maxClaimBytes {
		return unavailable("response jti is not valid")
	}
	return nil
}

// checkHeader requires the header segment to be a base64url JSON object. Its contents are not used.
func checkHeader(segment string) error {
	raw, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return unavailable("response assertion is not valid")
	}
	var header map[string]json.RawMessage
	if err := json.Unmarshal(raw, &header); err != nil || header == nil {
		return unavailable("response assertion is not valid")
	}
	return nil
}

// decodeClaims decodes the payload segment into a JSON object. Numbers are kept as json.Number so that
// exp can be required to be an integer.
func decodeClaims(segment string) (map[string]any, error) {
	raw, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var claims map[string]any
	if err := decoder.Decode(&claims); err != nil {
		return nil, err
	}
	if claims == nil {
		return nil, errors.New("claims are not an object")
	}
	return claims, nil
}
