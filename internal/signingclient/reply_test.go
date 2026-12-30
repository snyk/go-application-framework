//go:build linux || darwin

package signingclient

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/internal/signingwire"
)

var replyNow = time.Unix(1_800_000_000, 0)

// replyCase edits the claims or the assertion of an otherwise valid reply. A case that sets raw keeps
// that string as the assertion; otherwise the (edited) claims are encoded.
type replyCase struct {
	name string
	edit func(a *signingwire.Assertion, claims map[string]any)
	raw  string
	want string
}

func TestCheckAssertion_RejectsEachUnusableReply(t *testing.T) {
	cases := []replyCase{
		{name: "assertion type is not the JWT bearer URN", edit: func(a *signingwire.Assertion, _ map[string]any) {
			a.AssertionType = "urn:ietf:params:oauth:client-assertion-type:saml2-bearer"
		}, want: "response assertion type is not supported"},
		{name: "client id is empty", edit: func(a *signingwire.Assertion, _ map[string]any) { a.ClientID = "" },
			want: "response client id is not valid"},
		{name: "client id is longer than 256 bytes", edit: func(a *signingwire.Assertion, _ map[string]any) {
			a.ClientID = strings.Repeat("c", 257)
		}, want: "response client id is not valid"},
		{name: "assertion is one byte longer than the frame limit", raw: strings.Repeat("a", signingwire.MaxFrameBytes+1), want: "response assertion is not valid"},
		{name: "assertion has two segments", raw: "aaa.bbb", want: "response assertion is not valid"},
		{name: "assertion has an empty signature", raw: "aaa.bbb.", want: "response assertion is not valid"},
		{name: "header is not base64url", raw: "!!.e30.c2ln", want: "response assertion is not valid"},
		{name: "header is not a JSON object", raw: "ImhlYWRlciI.e30.c2ln", want: "response assertion is not valid"},
		{name: "payload is not JSON", raw: "e30.bm90LWpzb24.c2ln", want: "response assertion is not valid"},
		{name: "iss differs from the client id", edit: func(_ *signingwire.Assertion, c map[string]any) {
			c["iss"] = "someone-else"
		}, want: "response iss does not match the client id"},
		{name: "sub is missing", edit: func(_ *signingwire.Assertion, c map[string]any) { delete(c, "sub") },
			want: "response sub does not match the client id"},
		{name: "aud is another token URL (rogue reply)", edit: func(_ *signingwire.Assertion, c map[string]any) {
			c["aud"] = "https://attacker.example.test/oauth2/token"
		}, want: "response aud does not match the token URL"},
		{name: "aud is an array", edit: func(_ *signingwire.Assertion, c map[string]any) {
			c["aud"] = []string{testAudience}
		}, want: "response aud does not match the token URL"},
		{name: "exp is missing", edit: func(_ *signingwire.Assertion, c map[string]any) { delete(c, "exp") },
			want: "response exp is not valid"},
		{name: "exp is a string", edit: func(_ *signingwire.Assertion, c map[string]any) { c["exp"] = "1800000300" },
			want: "response exp is not valid"},
		{name: "exp is fractional", edit: func(_ *signingwire.Assertion, c map[string]any) {
			c["exp"] = 1_800_000_300.5
		}, want: "response exp is not valid"},
		{name: "exp is not after now", edit: func(_ *signingwire.Assertion, c map[string]any) {
			c["exp"] = replyNow.Unix()
		}, want: "response exp is not within ten minutes"},
		{name: "exp is more than ten minutes ahead", edit: func(_ *signingwire.Assertion, c map[string]any) {
			c["exp"] = replyNow.Add(10*time.Minute + time.Second).Unix()
		}, want: "response exp is not within ten minutes"},
		{name: "jti is missing", edit: func(_ *signingwire.Assertion, c map[string]any) { delete(c, "jti") },
			want: "response jti is not valid"},
		{name: "jti is empty", edit: func(_ *signingwire.Assertion, c map[string]any) { c["jti"] = "" },
			want: "response jti is not valid"},
		{name: "jti is longer than 256 bytes", edit: func(_ *signingwire.Assertion, c map[string]any) {
			c["jti"] = strings.Repeat("j", 257)
		}, want: "response jti is not valid"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := map[string]any{
				"iss": "client-1",
				"sub": "client-1",
				"aud": testAudience,
				"exp": replyNow.Add(5 * time.Minute).Unix(),
				"jti": "jti-1",
			}
			a := signingwire.Assertion{ClientID: "client-1", AssertionType: machineenrollment.ClientAssertionType}
			if tc.edit != nil {
				tc.edit(&a, claims)
			}
			if tc.raw != "" {
				a.Assertion = tc.raw
			} else {
				a.Assertion = encodeAssertion(t, claims)
			}

			err := checkAssertion(a, testAudience, replyNow)

			require.Error(t, err)
			assert.True(t, errors.Is(err, signingwire.ErrUnavailable), "got %v", err)
			assert.EqualError(t, err, tc.want)
		})
	}
}

func TestCheckAssertion_AcceptsAWellFormedReplyWithinTheWindow(t *testing.T) {
	claims := map[string]any{
		"iss": "client-1",
		"sub": "client-1",
		"aud": testAudience,
		"exp": replyNow.Add(10 * time.Minute).Unix(), // the boundary is inclusive
		"jti": "jti-1",
	}
	a := signingwire.Assertion{
		ClientID:      "client-1",
		AssertionType: machineenrollment.ClientAssertionType,
		Assertion:     encodeAssertion(t, claims),
	}

	assert.NoError(t, checkAssertion(a, testAudience, replyNow))
}

func TestCheckAssertion_EmptyAssertionIsRejected(t *testing.T) {
	a := signingwire.Assertion{ClientID: "client-1", AssertionType: machineenrollment.ClientAssertionType}

	err := checkAssertion(a, testAudience, replyNow)

	assert.EqualError(t, err, "response assertion is not valid")
}

// A reply that looks valid but names another token URL must not reach the caller, even though the client
// is talking to a trusted daemon.
func TestSignClientAssertion_RogueReplyForAnotherAudienceIsRejected(t *testing.T) {
	f := newFixture(t)
	rogueClaims := validClaims(time.Now())
	rogueClaims["aud"] = "https://attacker.example.test/oauth2/token"
	rogue := signingwire.Assertion{
		ClientID:      "client-1",
		AssertionType: machineenrollment.ClientAssertionType,
		Assertion:     encodeAssertion(t, rogueClaims),
	}
	daemon := startFakeDaemon(t, f.socketPath, func(signingwire.Request) []byte { return okReply(t, rogue) })

	answer, err := clientFor(f).SignClientAssertion(context.Background(), testAudience)

	require.Error(t, err)
	assert.Equal(t, signingwire.Assertion{}, answer)
	assert.True(t, errors.Is(err, signingwire.ErrUnavailable))
	assert.EqualError(t, err, "response aud does not match the token URL")
	assert.Equal(t, int32(1), daemon.requests.Load(), "the request was sent to the trusted daemon, and its reply was refused")
}

// paddedAssertion is a well-formed assertion whose header is padded, so that the test chooses its size.
func paddedAssertion(t *testing.T, claims map[string]any, padBytes int) string {
	t.Helper()
	header, err := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "pad": strings.Repeat("p", padBytes)})
	require.NoError(t, err)
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(header) + "." +
		base64.RawURLEncoding.EncodeToString(payload) + "." +
		base64.RawURLEncoding.EncodeToString([]byte("not-a-real-signature"))
}

// The assertion limit is the frame limit, not a separate 8 KiB literal: an assertion of 9 KiB that fits in a
// frame is accepted.
func TestCheckAssertion_LimitIsTheFrameNotEightKiB(t *testing.T) {
	claims := validClaims(replyNow)
	assertion := paddedAssertion(t, claims, 9<<10)
	require.Greater(t, len(assertion), 8<<10)
	require.LessOrEqual(t, len(assertion), signingwire.MaxFrameBytes)

	err := checkAssertion(signingwire.Assertion{ClientID: "client-1", AssertionType: machineenrollment.ClientAssertionType, Assertion: assertion}, testAudience, replyNow)

	assert.NoError(t, err)
}

// The client id is printable ASCII: a control character or a non-ASCII byte is refused, so that the id is
// safe to show in messages and to compare with logs.
func TestCheckAssertion_ClientIDIsPrintableASCII(t *testing.T) {
	cases := map[string]string{
		"NUL":                 "client\x00",
		"newline":             "client\n1",
		"tab":                 "client\t1",
		"space":               "client 1",
		"DEL":                 "client\x7f",
		"non-ASCII letter":    "clienté",
		"non-ASCII high byte": "client\xff",
	}
	for name, clientID := range cases {
		t.Run(name, func(t *testing.T) {
			claims := validClaims(replyNow)
			claims["iss"], claims["sub"] = clientID, clientID
			a := signingwire.Assertion{ClientID: clientID, AssertionType: machineenrollment.ClientAssertionType, Assertion: encodeAssertion(t, claims)}

			err := checkAssertion(a, testAudience, replyNow)

			assert.EqualError(t, err, "response client id is not valid")
		})
	}
}
